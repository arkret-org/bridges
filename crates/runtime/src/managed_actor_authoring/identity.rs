use super::*;

impl ManagedActorAuthoringService {
    pub(super) async fn identity_for(
        &self,
        subject_key: &str,
        request: &AppletManagedActorAuthoringRequest,
        content_backup_public_key: &[u8; 32],
    ) -> Result<ManagedActorIdentity> {
        if let Some(record) = self
            .store
            .clone()
            .managed_actor_identity_async(subject_key.to_owned())
            .await?
        {
            return self.decode_identity(subject_key, record);
        }
        let candidate = self.generate_identity(subject_key, request, content_backup_public_key)?;
        let winner = self
            .store
            .clone()
            .install_managed_actor_identity_async(subject_key.to_owned(), candidate)
            .await?;
        self.decode_identity(subject_key, winner)
    }

    pub(super) fn generate_identity(
        &self,
        subject_key: &str,
        request: &AppletManagedActorAuthoringRequest,
        content_backup_public_key: &[u8; 32],
    ) -> Result<ManagedActorIdentityRecord> {
        let arkret_bridge_identity_control::NewIdentity {
            inception,
            roots,
            controller_seed,
        } = arkret_bridge_identity_control::prepare_identity(
            &self.principal_endpoint,
            subject_key,
            request.issued_at,
            content_backup_public_key,
        )?;
        let did = Did::new(inception.did.clone())?;
        let method_history_head = canonical_sha256(&inception.log_entry)?;
        let document: arkret::W3cDidDocument =
            serde_json::from_value(inception.log_entry["state"].clone())?;
        let document_digest =
            arkret::identity::document_canonical_digest(&document).map_err(|error| {
                BridgeError::App(format!("managed actor document digest failed: {error}"))
            })?;
        let witness_records = Vec::<Value>::new();
        let witness_proofs_digest = Hash::new(canonical_sha256(&witness_records)?)?;
        let boundary = ResolutionMethodEvidenceBoundary {
            from_method_history_head: method_history_head.clone(),
            from_version_id: inception.version_id.clone(),
            to_method_history_head: method_history_head.clone(),
            to_version_id: inception.version_id.clone(),
        };
        let method_history_evidence = ResolutionMethodHistoryEvidence::WebvhLog {
            boundary,
            evidence: DidBindingEvidenceReceipt {
                kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
                method: "webvh".to_owned(),
                document_digest,
                method_proofs: vec![DidBindingMethodProof {
                    kind: arkret::DidBindingMethodProofKind::WebvhLog,
                    history_head: method_history_head.clone(),
                    witnesses: Vec::new(),
                    witness_proofs_digest,
                }],
            },
            log_entries: vec![inception.log_entry],
            witness_records,
        };
        let initial_resolution = ResolutionCommitment {
            did: did.clone(),
            method_history_head,
            version_id: inception.version_id,
        };
        let encrypted_key_material = self.encrypt_key_material(subject_key, &roots)?;
        Ok(ManagedActorIdentityRecord {
            actor_did: did.to_string(),
            initial_resolution_json: serde_json::to_string(&initial_resolution).map_err(
                |error| {
                    BridgeError::Runtime(format!("managed actor resolution encode failed: {error}"))
                },
            )?,
            method_history_evidence_json: serde_json::to_string(&method_history_evidence).map_err(
                |error| {
                    BridgeError::Runtime(format!(
                        "managed actor method evidence encode failed: {error}"
                    ))
                },
            )?,
            encrypted_key_material,
            encrypted_controller_material: Some(self.encrypt_key_material(
                &format!("managed-controller/v1/{subject_key}"),
                &arkret::base64url_encode(controller_seed),
            )?),
        })
    }

    pub(super) fn decode_identity(
        &self,
        subject_key: &str,
        record: ManagedActorIdentityRecord,
    ) -> Result<ManagedActorIdentity> {
        // Authenticate/decrypt on every load. A deployment with the wrong key
        // must fail before replaying or issuing an identity it cannot control.
        let key_material: ManagedActorKeyMaterial =
            self.decrypt_key_material(subject_key, &record.encrypted_key_material)?;
        let did = Did::new(record.actor_did)?;
        let actor_id = project_did_to_core_id(&did)?;
        let initial_resolution =
            serde_json::from_str(&record.initial_resolution_json).map_err(|error| {
                BridgeError::Database(format!(
                    "stored managed actor resolution is invalid: {error}"
                ))
            })?;
        let method_history_evidence = serde_json::from_str(&record.method_history_evidence_json)
            .map_err(|error| {
                BridgeError::Database(format!(
                    "stored managed actor method evidence is invalid: {error}"
                ))
            })?;
        let verified_root =
            verify_managed_actor_root(&did, &method_history_evidence, &key_material)?;
        let native_evidence = arkret::AppletManagedActorMethodHistoryEvidence::try_from(
            method_history_evidence.clone(),
        )?;
        let original_document: arkret::W3cDidDocument =
            serde_json::from_value(
                native_evidence.webvh_material().1.first().ok_or_else(|| {
                    BridgeError::Database("native inception original missing".into())
                })?["state"]
                    .clone(),
            )?;
        let content_backup_recipient =
            arkret::identity::realm_actor_content_backup_recipient_from_document(
                &original_document,
                &DidUrl::new(format!("{did}#content-backup"))
                    .map_err(|error| BridgeError::Database(error.to_owned()))?,
            )
            .map_err(|error| BridgeError::Database(error.to_string()))?;
        let identity = ManagedActorIdentity {
            actor_id,
            initial_resolution,
            method_history_evidence,
            root_verification_method: verified_root.verification_method,
            root_public_key: verified_root.public_key,
            content_backup_recipient,
        };
        // The three stored columns describe one identity. A row whose actor,
        // resolution commitment and method evidence disagree cannot be used to
        // author anything, so it fails here rather than downstream.
        let boundary = identity.method_history_evidence.boundary();
        if project_did_to_core_id(&identity.initial_resolution.did)? != identity.actor_id
            || boundary.to_method_history_head != identity.initial_resolution.method_history_head
            || boundary.to_version_id != identity.initial_resolution.version_id
            || verified_root.principal_id != identity.actor_id
            || verified_root.log_head_digest.as_str()
                != identity.initial_resolution.method_history_head
            || verified_root.did_version_id != identity.initial_resolution.version_id
        {
            return Err(BridgeError::Database(
                "stored managed actor identity, resolution and method evidence disagree".into(),
            ));
        }
        Ok(identity)
    }

    pub(super) fn decode_original_controller(
        &self,
        subject: &str,
        record: &ManagedActorIdentityRecord,
        identity: &ManagedActorIdentity,
    ) -> Result<SigningKey> {
        let raw = record
            .encrypted_controller_material
            .as_ref()
            .ok_or_else(|| {
                BridgeError::Database(
                    "daily controller key is unavailable; native recovery custody is independent"
                        .into(),
                )
            })?;
        let seed: String =
            self.decrypt_key_material(&format!("managed-controller/v1/{subject}"), raw)?;
        let seed = decode_managed_actor_seed("controller_seed", &seed)?;
        let native: ManagedActorKeyMaterial =
            self.decrypt_key_material(subject, &record.encrypted_key_material)?;
        if seed == decode_managed_actor_seed("root_seed", &native.root_seed)?
            || seed == decode_managed_actor_seed("next_root_seed", &native.next_root_seed)?
        {
            return Err(BridgeError::Database(
                "daily controller must not share a native update key".into(),
            ));
        }
        let key = SigningKey::from_bytes(&seed);
        let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } =
            &identity.method_history_evidence
        else {
            return Err(BridgeError::Database(
                "controller requires native inception".into(),
            ));
        };
        let document: arkret::W3cDidDocument =
            serde_json::from_value(log_entries[0]["state"].clone())?;
        let method = DidUrl::new(format!(
            "{}#managed-controller",
            identity.initial_resolution.did
        ))
        .map_err(|e| BridgeError::Database(e.to_string()))?;
        arkret::identity::validate_verification_method_relationship(
            &document,
            &method,
            &identity.initial_resolution.did,
            arkret::identity::DidVerificationRelationship::AssertionMethod,
        )
        .map_err(|e| BridgeError::Database(e.to_string()))?;
        let actual =
            arkret::identity::jws::resolve_ed25519_pubkey_from_document(&document, method.as_str())
                .map_err(|e| BridgeError::Database(e.to_string()))?;
        if key.verifying_key() != actual {
            return Err(BridgeError::Database(
                "daily controller differs from retained inception".into(),
            ));
        }
        Ok(key)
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
        let key = Key::from(self.key_encryption_key);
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
