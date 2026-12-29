//! Bounded staging for both directions. The temporary handle contains only
//! authenticated ciphertext. Its per-file key lives only with this attempt.
use std::io::{self, Cursor, SeekFrom};
use std::sync::Arc;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use sha2::{Digest, Sha256};
use tokio::fs::File;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::Mutex;
use tokio_util::io::StreamReader;

use super::attachment::MAX_ATTACHMENT_BYTES;
use super::{Result, invalid};

const WIDTH: usize = 64 * 1024;
const TAG: usize = 16;

fn nonce(index: usize) -> XNonce {
    let mut value = [0u8; 24];
    value[..8].copy_from_slice(&(index as u64).to_be_bytes());
    XNonce::from(value)
}

// Reserve logical payload bytes for the entire operation, including staging,
// crypto and vendor sends. One reservation covers all files in a message.
const PROCESS_BUDGET: usize = 4 * MAX_ATTACHMENT_BYTES;

#[derive(Clone)]
pub(super) struct MediaBudget {
    _permit: Arc<tokio::sync::OwnedSemaphorePermit>,
}

impl MediaBudget {
    pub(super) async fn reserve(bytes: usize) -> Result<Self> {
        static POOL: std::sync::OnceLock<Arc<tokio::sync::Semaphore>> = std::sync::OnceLock::new();
        let pool = POOL.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(PROCESS_BUDGET)));
        Self::acquire(pool.clone(), bytes).await
    }

    async fn acquire(pool: Arc<tokio::sync::Semaphore>, bytes: usize) -> Result<Self> {
        if bytes > MAX_ATTACHMENT_BYTES {
            return Err(invalid("message media budget exceeded"));
        }
        let permit = pool
            .acquire_many_owned(bytes.max(1) as u32)
            .await
            .map_err(invalid)?;
        Ok(Self {
            _permit: Arc::new(permit),
        })
    }
}

pub struct AttachmentWriter {
    budget: MediaBudget,
    limit: usize,
    file: File,
    cipher: XChaCha20Poly1305,
    digest: Sha256,
    pending: Vec<u8>,
    len: usize,
    index: usize,
}

impl AttachmentWriter {
    pub async fn new() -> Result<Self> {
        Self::with_limit(MAX_ATTACHMENT_BYTES).await
    }
    pub async fn with_limit(limit: usize) -> Result<Self> {
        Self::with_budget(MediaBudget::reserve(limit).await?, limit).await
    }
    pub(super) async fn with_budget(budget: MediaBudget, limit: usize) -> Result<Self> {
        let file = tokio::task::spawn_blocking(tempfile::tempfile)
            .await
            .map_err(invalid)?
            .map_err(invalid)?;
        let mut key = [0u8; 32];
        getrandom::fill(&mut key).map_err(invalid)?;
        let cipher = XChaCha20Poly1305::new_from_slice(&key).map_err(invalid)?;
        key.fill(0);
        Ok(Self {
            budget,
            limit,
            file: File::from_std(file),
            cipher,
            digest: Sha256::new(),
            pending: Vec::with_capacity(WIDTH),
            len: 0,
            index: 0,
        })
    }
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub async fn push(&mut self, mut bytes: &[u8]) -> Result<()> {
        if bytes.len() > self.limit - self.len {
            return Err(invalid("attachment budget exceeded"));
        }
        self.digest.update(bytes);
        self.len += bytes.len();
        while !bytes.is_empty() {
            let take = bytes.len().min(WIDTH - self.pending.len());
            self.pending.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.pending.len() == WIDTH {
                self.flush_piece().await?;
            }
        }
        Ok(())
    }
    async fn flush_piece(&mut self) -> Result<()> {
        let index = self.index;
        self.index += 1;
        let sealed = self
            .cipher
            .encrypt(&nonce(index), self.pending.as_slice())
            .map_err(invalid)?;
        self.file.write_all(&sealed).await.map_err(invalid)?;
        self.pending.clear();
        Ok(())
    }
    pub async fn finish(mut self) -> Result<VerifiedMedia> {
        if !self.pending.is_empty() {
            self.flush_piece().await?;
        }
        self.file.flush().await.map_err(invalid)?;
        Ok(VerifiedMedia(Arc::new(MediaFile {
            _budget: self.budget,
            file: Mutex::new(self.file),
            cipher: self.cipher,
            len: self.len,
            digest: format!("sha256:{}", hex::encode(self.digest.finalize())),
        })))
    }
}

struct MediaFile {
    _budget: MediaBudget,
    file: Mutex<File>,
    cipher: XChaCha20Poly1305,
    len: usize,
    digest: String,
}

#[derive(Clone)]
pub struct VerifiedMedia(Arc<MediaFile>);

impl std::fmt::Debug for VerifiedMedia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedMedia")
            .field("len", &self.len())
            .finish_non_exhaustive()
    }
}

impl VerifiedMedia {
    pub fn len(&self) -> usize {
        self.0.len
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub(super) fn digest(&self) -> &str {
        &self.0.digest
    }

    /// Independent cursors support repeated references and multipart sends.
    pub fn reader(&self) -> impl AsyncRead + Unpin + Send + 'static + use<> {
        let stream =
            futures::stream::try_unfold((self.clone(), 0usize), |(media, index)| async move {
                let remaining = media.len().saturating_sub(index * WIDTH);
                if remaining == 0 {
                    return Ok::<_, io::Error>(None);
                }
                let mut sealed = vec![0u8; remaining.min(WIDTH) + TAG];
                {
                    let mut file = media.0.file.lock().await;
                    file.seek(SeekFrom::Start((index * (WIDTH + TAG)) as u64))
                        .await?;
                    file.read_exact(&mut sealed).await?;
                }
                let bytes = media
                    .0
                    .cipher
                    .decrypt(&nonce(index), sealed.as_slice())
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "attachment staging failed authentication",
                        )
                    })?;
                Ok(Some((Cursor::new(bytes), (media, index + 1))))
            });
        StreamReader::new(Box::pin(stream))
    }

    /// For transports whose SDK requires an owned request body.
    pub async fn into_bytes(self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.len());
        self.reader().read_to_end(&mut out).await.map_err(invalid)?;
        Ok(out)
    }
}

#[cfg(test)]
#[tokio::test]
async fn batch_reservation_survives_staging_and_cloned_readers() {
    let pool = Arc::new(tokio::sync::Semaphore::new(8));
    let budget = MediaBudget::acquire(pool.clone(), 8).await.unwrap();
    let mut writer = AttachmentWriter::with_budget(budget.clone(), 4)
        .await
        .unwrap();
    assert!(writer.push(&[1; 5]).await.is_err());
    writer.push(&[1; 4]).await.unwrap();
    let first = writer.finish().await.unwrap();
    let second = AttachmentWriter::with_budget(budget, 4)
        .await
        .unwrap()
        .finish()
        .await
        .unwrap();
    let reader = first.reader();
    assert_eq!(first.into_bytes().await.unwrap(), vec![1; 4]);
    drop(second);
    assert_eq!(pool.available_permits(), 0);
    drop(reader);
    assert_eq!(pool.available_permits(), 8);
}
