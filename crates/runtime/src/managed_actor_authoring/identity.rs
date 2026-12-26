use super::*;
impl ManagedActorAuthoringService {
    pub(super) async fn identity_for(&self, subject: &str) -> Result<ManagedActorIdentity> {
        if let Some(record) = self
            .store
            .clone()
            .managed_actor_identity_async(subject.to_owned())
            .await?
        {
            return self.decode_identity(subject, record);
        }
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(|error| BridgeError::Runtime(error.to_string()))?;
        let hpke = arkret::crypto::hpke::generate_x25519_keypair()
            .map_err(|error| BridgeError::Runtime(error.to_string()))?;
        let endpoint = ManagedActorIdentity {
            device_id: arkret::DeviceId::new_v7_at(
                arkret_canonical::Timestamp::now()
                    .as_millisecond()
                    .try_into()
                    .map_err(|_| BridgeError::Runtime("invalid device time".into()))?,
            ),
            seed,
            hpke: hpke.private_key().to_vec(),
        };
        let candidate = ManagedActorIdentityRecord {
            encrypted_key_material: self.encrypt_key_material(subject, &endpoint)?,
        };
        let record = self
            .store
            .clone()
            .install_managed_actor_identity_async(subject.to_owned(), candidate)
            .await?;
        self.decode_identity(subject, record)
    }
    pub(super) fn decode_identity(
        &self,
        subject: &str,
        record: ManagedActorIdentityRecord,
    ) -> Result<ManagedActorIdentity> {
        self.decrypt_key_material(subject, &record.encrypted_key_material)
    }
    pub(super) fn encrypt_key_material<T: Serialize>(
        &self,
        subject_key: &str,
        material: &T,
    ) -> Result<String> {
        let mut nonce = [0_u8; 24];
        getrandom::fill(&mut nonce).map_err(|error| {
            BridgeError::Runtime(format!("managed actor nonce RNG failed: {error}"))
        })?;
        let key = Key::from(self.key_encryption_key);
        let nonce = XNonce::from(nonce);
        let cipher = XChaCha20Poly1305::new(&key);
        let plaintext = canonical_json_bytes(material)?;
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: &plaintext,
                    aad: subject_key.as_bytes(),
                },
            )
            .map_err(|_| BridgeError::Runtime("managed actor key encryption failed".to_owned()))?;
        Ok(format!(
            "v1.{}.{}",
            arkret::base64url_encode(nonce),
            arkret::base64url_encode(ciphertext)
        ))
    }

    pub(super) fn decrypt_key_material<T: for<'de> Deserialize<'de>>(
        &self,
        subject_key: &str,
        encoded: &str,
    ) -> Result<T> {
        Self::decrypt_record(self.key_encryption_key, subject_key, encoded)
    }

    pub(super) fn decrypt_record<T: for<'de> Deserialize<'de>>(
        encryption_key: [u8; 32],
        subject_key: &str,
        encoded: &str,
    ) -> Result<T> {
        let mut parts = encoded.split('.');
        if parts.next() != Some("v1") {
            return Err(BridgeError::Database(
                "managed actor encrypted key material has an unknown version".to_owned(),
            ));
        }
        let nonce = arkret::base64url_decode(parts.next().unwrap_or_default())?;
        let ciphertext = arkret::base64url_decode(parts.next().unwrap_or_default())?;
        if parts.next().is_some() || nonce.len() != 24 {
            return Err(BridgeError::Database(
                "managed actor encrypted key material is malformed".to_owned(),
            ));
        }
        let key = Key::from(encryption_key);
        let cipher = XChaCha20Poly1305::new(&key);
        let nonce = XNonce::try_from(nonce.as_slice()).expect("nonce length was validated");
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: &ciphertext,
                    aad: subject_key.as_bytes(),
                },
            )
            .map_err(|_| {
                BridgeError::Config(
                    "managed actor key material cannot be decrypted with the configured key"
                        .to_owned(),
                )
            })?;
        serde_json::from_slice(&plaintext).map_err(|error| {
            BridgeError::Database(format!("managed actor key plaintext is invalid: {error}"))
        })
    }
}
