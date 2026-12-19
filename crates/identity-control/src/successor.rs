//! Prepare a verified control successor without mutating live custody.
//! The caller freezes the successor alongside the signed update in one CAS.
use std::collections::BTreeMap;

use arkret::{
    ActorId, DidBindingEvidenceKind, DidBindingEvidenceReceipt, DidBindingMethodProof,
    RealmActorControlValue, ResolutionCommitment, ResolutionMethodEvidenceBoundary,
};
use serde_json::json;

use super::*;

pub struct ControlHistory<'a> {
    pub log_entries: &'a [Value],
    pub next_root_seed: &'a str,
    pub controllers: &'a BTreeMap<String, String>,
}

pub struct ControlSuccessor {
    pub payload: arkret::RealmActorControlUpdatePayload,
    pub entry: Value,
    pub next_root_seed: String,
    pub controller_seed: String,
}

pub fn prepare_successor(
    history: ControlHistory<'_>,
    actor: &ActorId,
    current: &RealmActorControlValue,
    reference: &arkret::CommittedEventRef,
    at: arkret_canonical::Timestamp,
    retire_previous: bool,
    target_did: Option<&Did>,
) -> Result<ControlSuccessor> {
    let ControlHistory {
        log_entries,
        next_root_seed,
        controllers,
    } = history;
    if retire_previous && target_did.is_some() {
        return Err(invalid(
            "relocation and old-method retirement are separate accepted steps",
        ));
    }
    let did = target_did.unwrap_or(&current.resolution.did);
    let last = log_entries
        .last()
        .ok_or_else(|| invalid("control history is empty"))?;
    let previous_at: arkret_canonical::Timestamp = last["versionTime"]
        .as_str()
        .ok_or_else(|| invalid("control history time missing"))?
        .parse()
        .map_err(|_| invalid("control history time invalid"))?;
    if at.as_second() <= previous_at.as_second() {
        return Err(invalid(
            "control rotation must wait for the next native log second",
        ));
    }
    let mut next_seed = [0_u8; 32];
    let mut next_root = [0_u8; 32];
    if retire_previous {
        next_seed = decode_managed_actor_seed(
            "current_controller",
            controllers
                .get(current.control_method_kid.as_str())
                .ok_or_else(|| invalid("accepted controller has no retained key"))?,
        )?;
    } else {
        getrandom::fill(&mut next_seed).map_err(|e| invalid(e.to_string()))?;
    }
    getrandom::fill(&mut next_root).map_err(|e| invalid(e.to_string()))?;
    let signing = SigningKey::from_bytes(&next_seed);
    let public = arkret::ed25519_pubkey_to_did_key_multibase(signing.verifying_key().as_bytes());
    let method = if retire_previous {
        current.control_method_kid.clone()
    } else {
        DidUrl::new(format!("{did}#control-{public}")).map_err(invalid)?
    };
    let mut state = last["state"].clone();
    if target_did.is_some() {
        state["id"] = json!(did);
        let mut aliases = state["alsoKnownAs"].as_array().cloned().unwrap_or_default();
        aliases.retain(|alias| alias != &json!(did));
        if !aliases.contains(&json!(current.resolution.did)) {
            aliases.push(json!(current.resolution.did));
        }
        state["alsoKnownAs"] = json!(aliases);
        for method in state["verificationMethod"]
            .as_array_mut()
            .ok_or_else(|| invalid("relocation document methods missing"))?
        {
            if method["controller"] == json!(current.resolution.did) {
                method["controller"] = json!(did);
            }
        }
    }
    if retire_previous {
        let obsolete = |value: &Value| {
            let id = value
                .as_str()
                .or_else(|| value.get("id").and_then(Value::as_str));
            id.is_some_and(|id| id != method.as_str() && controllers.contains_key(id))
        };
        for relation in ["verificationMethod", "assertionMethod", "authentication"] {
            state[relation]
                .as_array_mut()
                .ok_or_else(|| invalid("control document methods missing"))?
                .retain(|value| !obsolete(value));
        }
    } else {
        state["verificationMethod"]
            .as_array_mut()
            .ok_or_else(|| invalid("control document methods missing"))?
            .push(
                json!({"id":method,"type":"Multikey","controller":did,"publicKeyMultibase":public}),
            );
        for relation in ["assertionMethod", "authentication"] {
            state[relation]
                .as_array_mut()
                .ok_or_else(|| invalid("control document relationship missing"))?
                .push(json!(method));
        }
    }
    let update_seed = decode_managed_actor_seed("next_root_seed", next_root_seed)?;
    let next_public = arkret::ed25519_pubkey_to_did_key_multibase(
        SigningKey::from_bytes(&next_root)
            .verifying_key()
            .as_bytes(),
    );
    let (entry, version_id) = if target_did.is_some() {
        let next = arkret::webvh::prepare_webvh_relocation(&arkret::webvh::WebvhRelocationInput {
            current_did: current.resolution.did.as_str(),
            target_did: did.as_str(),
            previous_entries: log_entries,
            version_created_at: at,
            current_update_seed: &update_seed,
            next_update_public_key_multibase: &next_public,
            state: &state,
        })
        .map_err(|error| invalid(error.to_string()))?;
        (next.log_entry, next.version_id)
    } else {
        let next = arkret::webvh::prepare_service_rotation(&arkret::webvh::ServiceRotationInput {
            did: did.as_str(),
            previous_entries: log_entries,
            state: &state,
            current_update_seed: &update_seed,
            next_update_public_key_multibase: &next_public,
            version_created_at: at,
        })
        .map_err(|error| invalid(error.to_string()))?;
        (next.log_entry, next.version_id)
    };
    let head = canonical_sha256(&entry).map_err(invalid)?;
    let document: arkret::W3cDidDocument = serde_json::from_value(state).map_err(invalid)?;
    let witnesses = Vec::<Value>::new();
    let evidence = ResolutionMethodHistoryEvidence::WebvhLog {
        boundary: ResolutionMethodEvidenceBoundary {
            from_method_history_head: canonical_sha256(&log_entries[0]).map_err(invalid)?,
            from_version_id: log_entries[0]["versionId"]
                .as_str()
                .ok_or_else(|| invalid("native inception version missing"))?
                .to_owned(),
            to_method_history_head: head.clone(),
            to_version_id: version_id.clone(),
        },
        evidence: DidBindingEvidenceReceipt {
            kind: DidBindingEvidenceKind::AkDidBindingEvidenceV1,
            method: "webvh".into(),
            document_digest: arkret::identity::document_canonical_digest(&document)
                .map_err(|e| invalid(e.to_string()))?,
            method_proofs: vec![DidBindingMethodProof {
                kind: arkret::DidBindingMethodProofKind::WebvhLog,
                history_head: head.clone(),
                witnesses: vec![],
                witness_proofs_digest: Hash::new(canonical_sha256(&witnesses).map_err(invalid)?)
                    .map_err(invalid)?,
            }],
        },
        log_entries: log_entries
            .iter()
            .cloned()
            .chain(std::iter::once(entry.clone()))
            .collect(),
        witness_records: witnesses,
    };
    let transcript = arkret::RealmActorControlAcceptanceTranscript {
        actor_id: actor.clone(),
        expected_commit_id: reference.commit_id.clone(),
        next_resolution: ResolutionCommitment {
            did: did.clone(),
            method_history_head: head,
            version_id,
        },
        method_history_evidence: serde_json::from_value(
            serde_json::to_value(evidence).map_err(invalid)?,
        )
        .map_err(invalid)?,
        next_control_method_kid: method.clone(),
    };
    let signature = arkret::signatures::detached_object::sign_detached_object(
        &transcript,
        arkret::DetachedSignatureContext::RealmActorControlAcceptance,
        method.clone(),
        at,
        &signing,
    )
    .map_err(|e| invalid(e.to_string()))?;
    let payload = arkret::RealmActorControlUpdatePayload {
        expected_commit_id: transcript.expected_commit_id,
        next_resolution: transcript.next_resolution,
        method_history_evidence: transcript.method_history_evidence,
        next_control_method_kid: method.clone(),
        next_method_signature: signature,
    };
    arkret::identity::verify_realm_actor_control_successor(
        actor,
        &current.resolution,
        &current.control_method_kid,
        &payload,
        at,
    )
    .map_err(|e| invalid(e.to_string()))?;

    Ok(ControlSuccessor {
        payload,
        entry,
        next_root_seed: arkret::base64url_encode(next_root),
        controller_seed: arkret::base64url_encode(next_seed),
    })
}
