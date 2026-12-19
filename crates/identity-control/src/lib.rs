//! WebVH inception and historical proof verification for a managed principal.
//! Manager custody supplies only its archive recipient public key. No Device,
//! journal, network resolver or private archive capability is required.

mod successor;
use arkret::canonical::canonical_sha256;
use arkret::signatures::PublicKeyMaterial;
use arkret::{Did, DidCoreId, Hash, ResolutionMethodHistoryEvidence, project_did_to_core_id};
use arkret_wire::DidUrl;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
pub use successor::{ControlHistory, ControlSuccessor, prepare_successor};

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("{0}")]
    Database(String),
    #[error("{0}")]
    Runtime(String),
    #[error("{0}")]
    App(String),
}

type Result<T> = std::result::Result<T, IdentityError>;

fn invalid(error: impl std::fmt::Display) -> IdentityError {
    IdentityError::Database(error.to_string())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedActorKeyMaterial {
    pub root_seed: String,
    pub next_root_seed: String,
}

pub struct VerifiedManagedActorRoot {
    pub principal_id: DidCoreId,
    pub log_head_digest: Hash,
    pub did_version_id: String,
    pub verification_method: DidUrl,
    pub public_key: PublicKeyMaterial,
}

pub struct NewIdentity {
    pub inception: arkret::webvh::PreparedPrincipalInception,
    pub roots: ManagedActorKeyMaterial,
    pub controller_seed: [u8; 32],
}

pub fn prepare_identity(
    principal_endpoint: &url::Url,
    subject_key: &str,
    issued_at: arkret_canonical::Timestamp,
    content_backup_public_key: &[u8; 32],
) -> Result<NewIdentity> {
    let mut root_seed = [0_u8; 32];
    let mut next_root_seed = [0_u8; 32];
    let mut controller_seed = [0_u8; 32];
    getrandom::fill(&mut root_seed).map_err(|error| {
        IdentityError::Runtime(format!("managed actor root RNG failed: {error}"))
    })?;
    getrandom::fill(&mut next_root_seed).map_err(|error| {
        IdentityError::Runtime(format!("managed actor next-root RNG failed: {error}"))
    })?;
    getrandom::fill(&mut controller_seed).map_err(|error| {
        IdentityError::Runtime(format!("managed actor controller RNG failed: {error}"))
    })?;
    let local_id = subject_key
        .strip_prefix("sha256:")
        .unwrap_or(subject_key)
        .chars()
        .take(32)
        .collect::<String>();
    let next_key = arkret::ed25519_pubkey_to_did_key_multibase(
        SigningKey::from_bytes(&next_root_seed)
            .verifying_key()
            .as_bytes(),
    );
    let inception =
        arkret::webvh::prepare_realm_actor_inception(&arkret::webvh::RealmActorInceptionInput {
            principal_endpoint,
            local_id: &local_id,
            controller_public_key: &SigningKey::from_bytes(&controller_seed)
                .verifying_key()
                .to_bytes(),
            content_backup_public_key,
            version_created_at: issued_at,
            root_seed: &root_seed,
            next_root_public_key_multibase: &next_key,
        })
        .map_err(|error| {
            IdentityError::App(format!("managed actor WebVH inception failed: {error}"))
        })?;

    Ok(NewIdentity {
        inception,
        roots: ManagedActorKeyMaterial {
            root_seed: arkret::base64url_encode(root_seed),
            next_root_seed: arkret::base64url_encode(next_root_seed),
        },
        controller_seed,
    })
}

pub fn verify_managed_actor_root(
    did: &Did,
    method_history_evidence: &ResolutionMethodHistoryEvidence,
    key_material: &ManagedActorKeyMaterial,
) -> Result<VerifiedManagedActorRoot> {
    let ResolutionMethodHistoryEvidence::WebvhLog { log_entries, .. } = method_history_evidence
    else {
        return Err(IdentityError::Database(
            "stored managed actor identity does not carry WebVH inception history".into(),
        ));
    };
    let [entry] = log_entries.as_slice() else {
        return Err(IdentityError::Database(
            "stored managed actor identity must carry exactly its WebVH inception entry".into(),
        ));
    };
    let version_created_at = entry
        .get("versionTime")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            IdentityError::Database(
                "stored managed actor WebVH inception has no versionTime".into(),
            )
        })?
        .parse()
        .map_err(|error| {
            IdentityError::Database(format!(
                "stored managed actor WebVH inception versionTime is invalid: {error}"
            ))
        })?;
    let validated = arkret::webvh::validate_webvh_history_at(did, log_entries, version_created_at)
        .map_err(|error| {
            IdentityError::Database(format!(
                "stored managed actor WebVH inception proof is invalid: {error}"
            ))
        })?;
    let verification_method = entry
        .pointer("/proof/0/verificationMethod")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            IdentityError::Database(
                "stored managed actor WebVH inception has no root verification method".into(),
            )
        })?;
    let expected_verification_method = format!(
        "did:key:{}#{}",
        validated.active_update_key_multibase, validated.active_update_key_multibase
    );
    if verification_method != expected_verification_method {
        return Err(IdentityError::Database(
            "stored managed actor WebVH proof method differs from its active update key".into(),
        ));
    }
    let verification_method = DidUrl::new(verification_method.to_owned()).map_err(|error| {
        IdentityError::Database(format!(
            "stored managed actor root verification method is invalid: {error}"
        ))
    })?;
    let next_root_key_hash = entry
        .pointer("/parameters/nextKeyHashes/0")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            IdentityError::Database(
                "stored managed actor WebVH inception has no next-root commitment".into(),
            )
        })?;
    let root_seed = decode_managed_actor_seed("root_seed", &key_material.root_seed)?;
    let public_key = PublicKeyMaterial::Ed25519Raw {
        bytes: SigningKey::from_bytes(&root_seed)
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    let validated_root_key = PublicKeyMaterial::Ed25519Multibase {
        value: validated.active_update_key_multibase,
    };
    if public_key.ed25519_bytes().map_err(invalid)?
        != validated_root_key.ed25519_bytes().map_err(invalid)?
    {
        return Err(IdentityError::Database(
            "stored managed actor root seed does not match its verified WebVH inception".into(),
        ));
    }
    let next_root_seed = decode_managed_actor_seed("next_root_seed", &key_material.next_root_seed)?;
    let next_root_multibase = arkret::ed25519_pubkey_to_did_key_multibase(
        SigningKey::from_bytes(&next_root_seed)
            .verifying_key()
            .as_bytes(),
    );
    if arkret::webvh::webvh_next_key_hash(&next_root_multibase).map_err(|error| {
        IdentityError::Database(format!(
            "stored managed actor next-root key is invalid: {error}"
        ))
    })? != next_root_key_hash
    {
        return Err(IdentityError::Database(
            "stored managed actor next-root seed does not match its WebVH commitment".into(),
        ));
    }
    Ok(VerifiedManagedActorRoot {
        principal_id: project_did_to_core_id(did).map_err(invalid)?,
        log_head_digest: Hash::new(canonical_sha256(entry).map_err(invalid)?).map_err(invalid)?,
        did_version_id: validated.version_id,
        verification_method,
        public_key,
    })
}

pub fn decode_managed_actor_seed(name: &str, encoded: &str) -> Result<[u8; 32]> {
    let decoded = arkret::base64url_decode(encoded).map_err(|error| {
        IdentityError::Database(format!("stored managed actor {name} is invalid: {error}"))
    })?;
    decoded.try_into().map_err(|value: Vec<u8>| {
        IdentityError::Database(format!(
            "stored managed actor {name} must be 32 bytes, got {}",
            value.len()
        ))
    })
}
