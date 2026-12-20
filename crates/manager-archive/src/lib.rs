//! Manager-only archive custody, deliberately outside daily authoring storage.
//!
//! Its database and wrapping key are explicit manager capabilities. Neither is
//! placed in shared runtime configuration or a managed Device/authoring object.

use std::path::Path;
use std::sync::Mutex;

use arkret_identity::RealmAuthorityKeyDirectory;
use arkret_keystore::KeyBytes;
use arkret_wire::{CommittedEventRef, RealmActorId};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition, TableHandle};

#[derive(Debug, thiserror::Error)]
#[error("manager archive vault: {0}")]
pub struct ArchiveError(String);

pub type Result<T> = std::result::Result<T, ArchiveError>;

const KEYS: TableDefinition<&str, &[u8]> = TableDefinition::new("manager_archive_keys");
const RECORDS: TableDefinition<&str, &[u8]> = TableDefinition::new("manager_archive_records");

#[cfg(test)]
mod custody_tests;

/// Possession of this object is the manager's local archive capability. A daily
/// Device never receives it, its wrapping key or a generic decrypt adapter.
pub struct ManagerArchiveVault {
    database: Mutex<Option<Database>>,
    wrapping_key: KeyBytes,
}

impl std::fmt::Debug for ManagerArchiveVault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ManagerArchiveVault")
            .field("private_material", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn invalid(error: impl std::fmt::Display) -> ArchiveError {
    ArchiveError(error.to_string())
}

impl ManagerArchiveVault {
    /// Open a distinct, process-locked manager database. Using the already-open
    /// daily journal file fails at its OS lock rather than sharing its engine.
    /// The caller supplies a separately unlocked manager key; no Config fallback
    /// or derivation from a Device/control/authoring key is permitted.
    pub fn open(path: &Path, wrapping_key: KeyBytes) -> Result<Self> {
        if wrapping_key.as_slice().len() != 32 {
            return Err(invalid("independent wrapping key must contain 32 bytes"));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(invalid)?;
        }
        let database = Database::create(path).map_err(invalid)?;
        {
            let transaction = database.begin_read().map_err(invalid)?;
            if transaction
                .list_tables()
                .map_err(invalid)?
                .any(|table| table.name() != KEYS.name() && table.name() != RECORDS.name())
                || transaction
                    .list_multimap_tables()
                    .map_err(invalid)?
                    .next()
                    .is_some()
            {
                return Err(invalid(
                    "manager archive cannot share another store's database",
                ));
            }
        }
        let mut transaction = database.begin_write().map_err(invalid)?;
        transaction
            .set_durability(Durability::Immediate)
            .map_err(invalid)?;
        transaction.set_two_phase_commit(true);
        transaction.open_table(KEYS).map_err(invalid)?;
        transaction.open_table(RECORDS).map_err(invalid)?;
        transaction.commit().map_err(invalid)?;
        let vault = Self {
            database: Mutex::new(Some(database)),
            wrapping_key,
        };
        vault.with_database(|database| {
            let mut transaction = database.begin_write().map_err(invalid)?;
            transaction
                .set_durability(Durability::Immediate)
                .map_err(invalid)?;
            transaction.set_two_phase_commit(true);
            {
                let mut table = transaction.open_table(KEYS).map_err(invalid)?;
                let key = "manager-archive/v1/wrapping-key-confirmation";
                let existing = table
                    .get(key)
                    .map_err(invalid)?
                    .map(|value| value.value().to_vec());
                if let Some(existing) = existing {
                    if vault.decrypt(key, &existing)?.as_slice() != [0x61; 32] {
                        return Err(invalid("wrapping key confirmation differs"));
                    }
                } else {
                    let encrypted = vault.encrypt(key, &[0x61; 32])?;
                    table.insert(key, encrypted.as_slice()).map_err(invalid)?;
                }
            }
            transaction.commit().map_err(invalid)?;
            Ok(())
        })?;
        Ok(vault)
    }

    pub fn require_distinct_authoring_key(&self, authoring_key: &[u8]) -> Result<()> {
        if authoring_key.len() == self.wrapping_key.as_slice().len()
            && authoring_key
                .iter()
                .zip(self.wrapping_key.as_slice())
                .fold(0u8, |difference, (left, right)| difference | (left ^ right))
                == 0
        {
            return Err(invalid(
                "manager archive and daily authoring keys must be independent",
            ));
        }
        Ok(())
    }

    pub fn matches_wrapping_key(&self, key: &[u8]) -> bool {
        key.len() == self.wrapping_key.as_slice().len()
            && key
                .iter()
                .zip(self.wrapping_key.as_slice())
                .fold(0u8, |difference, (left, right)| difference | (left ^ right))
                == 0
    }

    pub fn bind_manager(
        &self,
        applet: &arkret_wire::AppletId,
        service: &arkret_wire::DidCoreId,
    ) -> Result<()> {
        let key = "manager-archive/v1/deployment-owner";
        let expected =
            arkret_canonical::canonical_json_bytes(&(applet, service)).map_err(invalid)?;
        self.compare_exchange_record(key, None, &expected)?;
        let owner = self
            .read_record(key)?
            .ok_or_else(|| invalid("manager vault owner disappeared"))?;
        if owner.as_slice() != expected {
            return Err(invalid(
                "manager archive belongs to another Applet or Service deployment",
            ));
        }
        Ok(())
    }

    fn key(actor: &RealmActorId, kind: &str, identity: &impl serde::Serialize) -> Result<String> {
        Ok(format!(
            "manager-archive/v1/{kind}/{}",
            arkret_canonical::canonical_sha256(&(actor, identity)).map_err(invalid)?
        ))
    }

    fn encrypt(&self, key: &str, private: &[u8]) -> Result<Vec<u8>> {
        if private.len() != 32 {
            return Err(invalid("archive private keys must contain 32 bytes"));
        }
        self.encrypt_payload(key, private)
    }

    fn encrypt_payload(&self, key: &str, private: &[u8]) -> Result<Vec<u8>> {
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce).map_err(invalid)?;
        let cipher =
            XChaCha20Poly1305::new_from_slice(self.wrapping_key.as_slice()).map_err(invalid)?;
        let aead_nonce = XNonce::from(nonce);
        let encrypted = cipher
            .encrypt(
                &aead_nonce,
                Payload {
                    msg: private,
                    aad: key.as_bytes(),
                },
            )
            .map_err(|_| invalid("archive encryption failed"))?;
        let mut record = Vec::with_capacity(24 + encrypted.len());
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&encrypted);
        Ok(record)
    }

    fn decrypt(&self, key: &str, record: &[u8]) -> Result<KeyBytes> {
        if record.len() != 24 + 32 + 16 {
            return Err(invalid("encrypted archive key has an invalid length"));
        }
        self.decrypt_payload(key, record)
    }

    fn decrypt_payload(&self, key: &str, record: &[u8]) -> Result<KeyBytes> {
        if record.len() < 24 + 16 {
            return Err(invalid("encrypted manager record is truncated"));
        }
        let cipher =
            XChaCha20Poly1305::new_from_slice(self.wrapping_key.as_slice()).map_err(invalid)?;
        let nonce = XNonce::try_from(&record[..24]).map_err(invalid)?;
        cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &record[24..],
                    aad: key.as_bytes(),
                },
            )
            .map(KeyBytes::new)
            .map_err(|_| invalid("archive key authentication failed"))
    }

    fn with_database<T>(&self, operation: impl FnOnce(&Database) -> Result<T>) -> Result<T> {
        let mut database = self.database.lock().map_err(invalid)?;
        let current = database
            .as_ref()
            .ok_or_else(|| invalid("vault has an unknown durable outcome; reopen it"))?;
        let result = operation(current);
        if result.is_err() {
            // A write error may have committed. Fail closed until a fresh open
            // establishes a durability barrier; never regenerate an old intent.
            *database = None;
        }
        result
    }

    pub fn read_record(&self, key: &str) -> Result<Option<KeyBytes>> {
        self.with_database(|database| {
            let transaction = database.begin_read().map_err(invalid)?;
            let table = transaction.open_table(RECORDS).map_err(invalid)?;
            table
                .get(key)
                .map_err(invalid)?
                .map(|record| self.decrypt_payload(key, record.value()))
                .transpose()
        })
    }

    /// Compare plaintext bytes while retaining only authenticated ciphertext in
    /// the distinct manager database. A failed/unknown commit poisons the handle
    /// and can only be reconciled by a cold reopen, never by regenerating keys.
    pub fn compare_exchange_record(
        &self,
        key: &str,
        expected: Option<&[u8]>,
        replacement: &[u8],
    ) -> Result<bool> {
        self.with_database(|database| {
            let mut transaction = database.begin_write().map_err(invalid)?;
            transaction
                .set_durability(Durability::Immediate)
                .map_err(invalid)?;
            transaction.set_two_phase_commit(true);
            {
                let mut table = transaction.open_table(RECORDS).map_err(invalid)?;
                let existing = table
                    .get(key)
                    .map_err(invalid)?
                    .map(|record| self.decrypt_payload(key, record.value()))
                    .transpose()?;
                if existing.as_ref().map(KeyBytes::as_slice) != expected {
                    return Ok(false);
                }
                let encrypted = self.encrypt_payload(key, replacement)?;
                table.insert(key, encrypted.as_slice()).map_err(invalid)?;
            }
            transaction.commit().map_err(invalid)?;
            Ok(true)
        })
    }

    /// Freeze an independently random recipient before any public declaration.
    /// The same intent recovers exactly its original private key after restart.
    pub fn prepare_recipient(&self, actor: &RealmActorId, intent: &str) -> Result<[u8; 32]> {
        if intent.is_empty() || intent.len() > 256 {
            return Err(invalid("recipient intent must be bounded and nonempty"));
        }
        let key = Self::key(actor, "prepared", &intent)?;
        self.prepare_key(&key)
    }

    /// The subject digest binds the exact Realm/Applet and stable provisioning
    /// identity before inception. The future Actor ID depends on this public
    /// key through the WebVH SCID, so it cannot key the initial private intent.
    pub fn prepare_candidate_recipient(&self, subject_digest: &str) -> Result<[u8; 32]> {
        self.prepare_key(&Self::candidate_key(subject_digest)?)
    }

    fn candidate_key(subject_digest: &str) -> Result<String> {
        let digest = subject_digest
            .strip_prefix("sha256:")
            .filter(|value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .ok_or_else(|| invalid("candidate custody requires a canonical subject digest"))?;
        if digest.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(invalid(
                "candidate subject digest must be canonical lowercase",
            ));
        }
        Ok(format!("manager-archive/v1/candidate/{digest}"))
    }

    fn prepare_key(&self, key: &str) -> Result<[u8; 32]> {
        self.with_database(|database| {
            let mut transaction = database.begin_write().map_err(invalid)?;
            transaction
                .set_durability(Durability::Immediate)
                .map_err(invalid)?;
            transaction.set_two_phase_commit(true);
            let public = {
                let mut table = transaction.open_table(KEYS).map_err(invalid)?;
                let existing = table
                    .get(key)
                    .map_err(invalid)?
                    .map(|value| value.value().to_vec());
                if let Some(existing) = existing {
                    let private = self.decrypt(key, &existing)?;
                    arkret_crypto::hpke::x25519_public_key(private.as_slice()).map_err(invalid)?
                } else {
                    let pair = arkret_crypto::hpke::generate_x25519_keypair().map_err(invalid)?;
                    let encrypted = self.encrypt(key, pair.private_key())?;
                    table.insert(key, encrypted.as_slice()).map_err(invalid)?;
                    *pair.public_key()
                }
            };
            transaction.commit().map_err(invalid)?;
            Ok(public)
        })
    }

    /// Bind only an independently verified accepted declaration to its already
    /// durable private key. No current authorization is inferred from this row.
    pub fn accept_recipient(
        &self,
        actor: &RealmActorId,
        intent: &str,
        reference: &CommittedEventRef,
        expected_public: &[u8; 32],
    ) -> Result<()> {
        let prepared = Self::key(actor, "prepared", &intent)?;
        let accepted = Self::key(actor, "accepted", reference)?;
        self.accept_key(&prepared, &accepted, expected_public)
    }

    pub fn accept_candidate_recipient(
        &self,
        actor: &RealmActorId,
        subject_digest: &str,
        reference: &CommittedEventRef,
        expected_public: &[u8; 32],
    ) -> Result<()> {
        let prepared = Self::candidate_key(subject_digest)?;
        let accepted = Self::key(actor, "accepted", reference)?;
        self.accept_key(&prepared, &accepted, expected_public)
    }

    fn accept_key(&self, prepared: &str, accepted: &str, expected_public: &[u8; 32]) -> Result<()> {
        self.with_database(|database| {
            let mut transaction = database.begin_write().map_err(invalid)?;
            transaction
                .set_durability(Durability::Immediate)
                .map_err(invalid)?;
            transaction.set_two_phase_commit(true);
            {
                let mut table = transaction.open_table(KEYS).map_err(invalid)?;
                let raw = table
                    .get(prepared)
                    .map_err(invalid)?
                    .ok_or_else(|| invalid("declared recipient intent is missing"))?
                    .value()
                    .to_vec();
                let private = self.decrypt(prepared, &raw)?;
                if arkret_crypto::hpke::x25519_public_key(private.as_slice()).map_err(invalid)?
                    != *expected_public
                {
                    return Err(invalid(
                        "accepted recipient differs from durable private custody",
                    ));
                }
                let existing = table
                    .get(accepted)
                    .map_err(invalid)?
                    .map(|value| value.value().to_vec());
                if let Some(existing) = existing {
                    if self.decrypt(accepted, &existing)?.as_slice() != private.as_slice() {
                        return Err(invalid(
                            "recipient original already binds another private key",
                        ));
                    }
                } else {
                    let encrypted = self.encrypt(accepted, private.as_slice())?;
                    table
                        .insert(accepted, encrypted.as_slice())
                        .map_err(invalid)?;
                }
            }
            transaction.commit().map_err(invalid)?;
            Ok(())
        })
    }

    /// Only the manager facade uses this for its verified private handover or
    /// history-only recovery. The Device facade never owns a vault capability.
    pub fn import_recipient_keys(
        &self,
        actor: &RealmActorId,
        keys: &[arkret_models_applet::RealmActorContentBackupPrivateRecipientKey],
        record_key: &str,
        record: &[u8],
    ) -> Result<()> {
        self.with_database(|database| {
            let mut transaction = database.begin_write().map_err(invalid)?;
            transaction
                .set_durability(Durability::Immediate)
                .map_err(invalid)?;
            transaction.set_two_phase_commit(true);
            {
                let mut table = transaction.open_table(KEYS).map_err(invalid)?;
                for entry in keys {
                    entry.content_backup_recipient.validate().map_err(invalid)?;
                    let private = entry.private_key_base64url.expose();
                    if arkret_canonical::base64url_encode(
                        arkret_crypto::hpke::x25519_public_key(private).map_err(invalid)?,
                    ) != entry.content_backup_recipient.public_key_base64url
                    {
                        return Err(invalid(
                            "imported archive key differs from its original recipient",
                        ));
                    }
                    let key = Self::key(actor, "accepted", &entry.recipient_ref)?;
                    let existing = table
                        .get(key.as_str())
                        .map_err(invalid)?
                        .map(|record| self.decrypt(&key, record.value()))
                        .transpose()?;
                    if let Some(existing) = existing {
                        if existing.as_slice() != private {
                            return Err(invalid(
                                "archive import conflicts with an existing original key",
                            ));
                        }
                    } else {
                        let encrypted = self.encrypt(&key, private)?;
                        table
                            .insert(key.as_str(), encrypted.as_slice())
                            .map_err(invalid)?;
                    }
                }
            }
            {
                let mut table = transaction.open_table(RECORDS).map_err(invalid)?;
                let existing = table
                    .get(record_key)
                    .map_err(invalid)?
                    .map(|value| self.decrypt_payload(record_key, value.value()))
                    .transpose()?;
                if let Some(existing) = existing {
                    if existing.as_slice() != record {
                        return Err(invalid("archive import changed its frozen private outcome"));
                    }
                } else {
                    let encrypted = self.encrypt_payload(record_key, record)?;
                    table
                        .insert(record_key, encrypted.as_slice())
                        .map_err(invalid)?;
                }
            }
            transaction.commit().map_err(invalid)?;
            Ok(())
        })
    }

    pub fn with_accepted_key<T>(
        &self,
        actor: &RealmActorId,
        reference: &CommittedEventRef,
        operation: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        let key = Self::key(actor, "accepted", reference)?;
        self.with_stored_key(&key, operation)
    }

    pub fn with_prepared_key<T>(
        &self,
        actor: &RealmActorId,
        intent: &str,
        operation: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        self.with_stored_key(&Self::key(actor, "prepared", &intent)?, operation)
    }

    fn with_stored_key<T>(
        &self,
        key: &str,
        operation: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        self.with_database(|database| {
            let transaction = database.begin_read().map_err(invalid)?;
            let table = transaction.open_table(KEYS).map_err(invalid)?;
            let raw = table
                .get(key)
                .map_err(invalid)?
                .ok_or_else(|| invalid("original recipient private custody is missing"))?;
            let private = self.decrypt(key, raw.value())?;
            operation(private.as_slice())
        })
    }
}

/// Acceptance-time governance is additional to the SDK's original crypto
/// verification. Apply it before fetching histories or mutating a vault.
pub fn validate_archive_commit_tenures(
    manifest: &arkret_models_applet::RealmActorArchiveInventoryManifest,
    authority: &arkret_identity::VerifiedRealmAuthority,
) -> Result<()> {
    if &manifest.realm_actor_id.realm_id != authority.realm_id() {
        return Err(invalid("archive belongs to another verified Realm"));
    }
    for commit in archive_commits(manifest) {
        commit.validate_shape().map_err(invalid)?;
        let did =
            arkret_identity::verification_method_did(commit.signature.verification_method.as_str())
                .map_err(invalid)?;
        let station = arkret_wire::project_did_to_core_id(&did).map_err(invalid)?;
        if commit.realm_id() != Some(authority.realm_id())
            || authority.authority_service_at(commit.governance_generation) != Some(&station)
            || !authority.authorizes_issuer_at(
                &station,
                Some(&commit.authority_ref),
                commit.committed_at,
            )
        {
            return Err(invalid(
                "archive Commit is outside its verified Realm governance tenure",
            ));
        }
    }
    Ok(())
}

fn archive_commits(
    manifest: &arkret_models_applet::RealmActorArchiveInventoryManifest,
) -> Vec<&arkret_wire::StreamCommit> {
    use arkret_models_applet::RealmActorArchiveInventoryEntry;

    let mut commits = Vec::new();
    for entry in &manifest.entries {
        match entry {
            RealmActorArchiveInventoryEntry::Series(entry) => commits.push(&entry.source.commit),
            RealmActorArchiveInventoryEntry::Recipient(entry) => {
                commits.push(&entry.declaration.commit);
                if let Some(begin) = &entry.recovery_begin {
                    commits.push(&begin.commit);
                }
            }
            RealmActorArchiveInventoryEntry::Backup(_) => {}
        }
    }
    commits
}

/// Preserve the existing Garth Commit rule: its key is qualified at acceptance,
/// while the SDK addresses that key by the original signature coordinate.
pub fn validate_archive_commit_coordinates(
    manifest: &arkret_models_applet::RealmActorArchiveInventoryManifest,
    authority: &arkret_identity::VerifiedRealmAuthority,
    keys: &dyn RealmAuthorityKeyDirectory,
) -> Result<()> {
    validate_archive_commit_tenures(manifest, authority)?;
    for commit in archive_commits(manifest) {
        validate_commit_key_times(commit, keys)?;
    }
    Ok(())
}

pub fn validate_commit_key_times(
    commit: &arkret_wire::StreamCommit,
    keys: &dyn RealmAuthorityKeyDirectory,
) -> Result<()> {
    let method = &commit.signature.verification_method;
    let signed = keys
        .public_key_at(method, commit.signature.created_at)
        .ok_or_else(|| invalid("archive Commit lacks its original signing-time key"))?
        .ed25519_bytes()
        .map_err(invalid)?;
    let accepted = keys
        .public_key_at(method, commit.committed_at)
        .ok_or_else(|| invalid("archive Commit lacks its original acceptance-time key"))?
        .ed25519_bytes()
        .map_err(invalid)?;
    if signed != accepted {
        return Err(invalid(
            "archive Commit signing key was not effective at its acceptance time",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actor(byte: u8) -> RealmActorId {
        RealmActorId::new(
            arkret_wire::RealmId::from_event_id(&arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [byte; 32],
            )),
            arkret_wire::DidCoreId::new("ak:did_core:webvh:zarchive").unwrap(),
        )
        .unwrap()
    }

    fn path() -> std::path::PathBuf {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        std::env::temp_dir().join(format!(
            "arkret-manager-archive-{}.redb",
            hex::encode(nonce)
        ))
    }

    #[test]
    fn archive_recipient_survives_cold_open_with_independent_key_and_actor_partition() {
        let path = path();
        let original = {
            let vault = ManagerArchiveVault::open(&path, KeyBytes::new(vec![31; 32])).unwrap();
            let original = vault.prepare_recipient(&actor(1), "creation").unwrap();
            assert_eq!(
                original,
                vault.prepare_recipient(&actor(1), "creation").unwrap()
            );
            assert_ne!(
                original,
                vault.prepare_recipient(&actor(2), "creation").unwrap()
            );
            assert_ne!(
                original,
                vault.prepare_recipient(&actor(1), "replacement").unwrap()
            );
            assert!(vault.require_distinct_authoring_key(&[31; 32]).is_err());
            vault.require_distinct_authoring_key(&[32; 32]).unwrap();
            assert!(!format!("{vault:?}").contains("31"));
            original
        };
        assert!(ManagerArchiveVault::open(&path, KeyBytes::new(vec![32; 32])).is_err());
        let reopened = ManagerArchiveVault::open(&path, KeyBytes::new(vec![31; 32])).unwrap();
        assert_eq!(
            original,
            reopened.prepare_recipient(&actor(1), "creation").unwrap()
        );
        drop(reopened);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn candidate_archive_key_precedes_actor_identity_and_binds_exact_original_after_cold_open() {
        let path = path();
        let subject = arkret_canonical::canonical_sha256(&(
            "managed-candidate",
            &actor(1).realm_id,
            "applet",
            "creation",
        ))
        .unwrap();
        let other = arkret_canonical::canonical_sha256(&(
            "managed-candidate",
            &actor(2).realm_id,
            "applet",
            "creation",
        ))
        .unwrap();
        let reference = CommittedEventRef {
            event_id: arkret_wire::EventId::from_digest(
                arkret_canonical::DigestSuite::Sha256,
                [4; 32],
            ),
            commit_id: arkret_wire::StreamCommitId::from_digest([5; 32]),
            stream_ref: arkret_wire::StreamRef::RealmControl {
                realm_id: actor(1).realm_id.clone(),
            },
            stream_position: 1,
        };
        let public = {
            let vault = ManagerArchiveVault::open(&path, KeyBytes::new(vec![42; 32])).unwrap();
            let public = vault.prepare_candidate_recipient(&subject).unwrap();
            assert_ne!(public, vault.prepare_candidate_recipient(&other).unwrap());
            assert!(
                vault
                    .prepare_candidate_recipient("unbounded caller key")
                    .is_err()
            );
            public
        };
        {
            let vault = ManagerArchiveVault::open(&path, KeyBytes::new(vec![42; 32])).unwrap();
            assert_eq!(public, vault.prepare_candidate_recipient(&subject).unwrap());
            vault
                .accept_candidate_recipient(&actor(1), &subject, &reference, &public)
                .unwrap();
        }
        let vault = ManagerArchiveVault::open(&path, KeyBytes::new(vec![42; 32])).unwrap();
        vault
            .with_accepted_key(&actor(1), &reference, |private| {
                assert_eq!(
                    arkret_crypto::hpke::x25519_public_key(private).unwrap(),
                    public
                );
                Ok(())
            })
            .unwrap();
        drop(vault);
        std::fs::remove_file(path).unwrap();
    }
}
