//! Host-facing archive capability. Only the manager receives this handle.
//! The backing engine, wrapping key and arbitrary ciphertext operations are private.
use std::path::Path;

use arkret::{CommittedEventRef, KeyBytes, RealmActorId};
use arkret_bridge_manager_archive::{ArchiveError, ManagerArchiveVault as Archive};

use crate::{BridgeError, Result};

impl From<ArchiveError> for BridgeError {
    fn from(error: ArchiveError) -> Self {
        BridgeError::Database(error.to_string())
    }
}

#[derive(Debug)]
pub struct ManagerArchiveVault(Archive);

impl ManagerArchiveVault {
    pub fn open(path: &Path, wrapping_key: KeyBytes) -> Result<Self> {
        Ok(Self(Archive::open(path, wrapping_key)?))
    }
    pub(crate) fn require_distinct_authoring_key(&self, authoring_key: &[u8]) -> Result<()> {
        Ok(self.0.require_distinct_authoring_key(authoring_key)?)
    }
    pub(crate) fn matches_wrapping_key(&self, key: &[u8]) -> bool {
        self.0.matches_wrapping_key(key)
    }
    pub(crate) fn bind_manager(
        &self,
        applet: &arkret::AppletId,
        service: &arkret::DidCoreId,
    ) -> Result<()> {
        Ok(self.0.bind_manager(applet, service)?)
    }
    pub(crate) fn read_record(&self, key: &str) -> Result<Option<KeyBytes>> {
        Ok(self.0.read_record(key)?)
    }
    pub(crate) fn compare_exchange_record(
        &self,
        key: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool> {
        Ok(self.0.compare_exchange_record(key, expected, replacement)?)
    }
    pub fn prepare_recipient(&self, actor: &RealmActorId, intent: &str) -> Result<[u8; 32]> {
        Ok(self.0.prepare_recipient(actor, intent)?)
    }
    pub(crate) fn prepare_candidate_recipient(&self, subject_digest: &str) -> Result<[u8; 32]> {
        Ok(self.0.prepare_candidate_recipient(subject_digest)?)
    }
    pub(crate) fn accept_recipient(
        &self,
        actor: &RealmActorId,
        intent: &str,
        reference: &CommittedEventRef,
        expected_public: &[u8; 32],
    ) -> Result<()> {
        Ok(self
            .0
            .accept_recipient(actor, intent, reference, expected_public)?)
    }
    pub(crate) fn accept_candidate_recipient(
        &self,
        actor: &RealmActorId,
        subject_digest: &str,
        reference: &CommittedEventRef,
        expected_public: &[u8; 32],
    ) -> Result<()> {
        Ok(self
            .0
            .accept_candidate_recipient(actor, subject_digest, reference, expected_public)?)
    }
    pub(crate) fn import_recipient_keys(
        &self,
        actor: &RealmActorId,
        keys: &[arkret_models_applet::RealmActorContentBackupPrivateRecipientKey],
        record_key: &str,
        record: &[u8],
    ) -> Result<()> {
        Ok(self
            .0
            .import_recipient_keys(actor, keys, record_key, record)?)
    }
    pub(crate) fn with_accepted_key<T>(
        &self,
        actor: &RealmActorId,
        reference: &CommittedEventRef,
        operation: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        self.0
            .with_accepted_key(actor, reference, |key| Ok(operation(key)))?
    }
    pub(crate) fn with_prepared_key<T>(
        &self,
        actor: &RealmActorId,
        intent: &str,
        operation: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        self.0
            .with_prepared_key(actor, intent, |key| Ok(operation(key)))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn path() -> std::path::PathBuf {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        std::env::temp_dir().join(format!(
            "arkret-manager-archive-{}.redb",
            hex::encode(nonce)
        ))
    }

    #[test]
    fn manager_archive_cannot_share_an_open_daily_journal_database() {
        let path = path();
        let daily = crate::FileAuthoringStore::new(path.clone()).unwrap();
        assert!(ManagerArchiveVault::open(&path, KeyBytes::new(vec![41; 32])).is_err());
        drop(daily);
        assert!(ManagerArchiveVault::open(&path, KeyBytes::new(vec![41; 32])).is_err());
        std::fs::remove_file(path).unwrap();
    }
}
