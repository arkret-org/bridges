use arkret::{ContentBlockKind, MessageCreatePayload};
use serde_json::json;

use crate::content::{
    build_message_create_payload, extract_attachments, media_content_block, media_content_kind,
    text_content_block,
};
use crate::types::{AppChangeOutcome, AppDeleteReason, Attachment};
use crate::{
    ChannelRealmMappingConfig, PORTAL_STRAND_TRACK, json_scalar_id_string,
    redaction_payload_for_app_delete,
};

const STRAND_ID: &str = "ak:strand:AbrgMKK4KXMpRsGsFrsEQEsjo207metUd4zt8yjzB-UH";

#[test]
fn channel_mapping_config_rejects_unknown_keys() {
    let error = serde_json::from_value::<ChannelRealmMappingConfig>(json!({
        "app_channel": "room-1",
        "realm_id": "ak:realm:0196419b-0000-7000-8000-000000000000",
        "allias": "typo-must-not-be-ignored"
    }))
    .unwrap_err();

    assert!(error.to_string().contains("unknown field `allias`"));
}

#[test]
fn messaging_config_rejects_unknown_top_level_keys() {
    let error = serde_json::from_value::<crate::MessagingConfig>(json!({
        "mapings": []
    }))
    .unwrap_err();

    assert!(error.to_string().contains("unknown field `mapings`"));
}

#[test]
fn json_scalar_id_string_accepts_string_and_integer_ids() {
    assert_eq!(
        json_scalar_id_string(&json!(" msg-1 ")).as_deref(),
        Some(" msg-1 ")
    );
    assert_eq!(json_scalar_id_string(&json!(42)).as_deref(), Some("42"));
    assert_eq!(
        json_scalar_id_string(&json!(9007199254740993u64)).as_deref(),
        Some("9007199254740993")
    );
}

#[test]
fn json_scalar_id_string_rejects_empty_or_non_scalar_ids() {
    assert!(json_scalar_id_string(&json!("")).is_none());
    assert!(json_scalar_id_string(&json!(null)).is_none());
    assert!(json_scalar_id_string(&json!({"id": "nested"})).is_none());
}

fn media_attachment() -> Attachment {
    Attachment {
        blob_ref: "ak:blob:Aaqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq".to_owned(),
        media_type: Some("image/png".to_owned()),
        filename: Some("shot.png".to_owned()),
        size: Some(2048),
        caption: "look at this".to_owned(),
        plaintext: None,
    }
}

#[test]
fn text_payload_matches_message_create_schema_shape() {
    let content = text_content_block("hello", false);
    let payload =
        serde_json::to_value(build_message_create_payload(STRAND_ID, content, Vec::new()).unwrap())
            .unwrap();
    assert_eq!(payload["strand_id"], STRAND_ID);
    assert_eq!(payload["track_name"], PORTAL_STRAND_TRACK);
    assert_eq!(payload["content"]["kind"], "ak.content.text");
    assert_eq!(payload["content"]["body"], "hello");
    // Closed-schema hygiene: no stray top-level body / media fields.
    assert!(payload.get("body").is_none());
    assert!(payload.get("blob").is_none());
    assert!(payload.get("blob_refs").is_none());
}

#[test]
fn media_payload_uses_blob_refs_and_forbidden_field_names_are_absent() {
    let att = media_attachment();
    let content = media_content_block(&att).unwrap();
    let payload = serde_json::to_value(
        build_message_create_payload(STRAND_ID, content, vec![att.blob_ref.clone()]).unwrap(),
    )
    .unwrap();
    assert_eq!(payload["content"]["kind"], "ak.content.image");
    assert_eq!(payload["content"]["body"], "look at this");
    assert_eq!(payload["content"]["blob_ref"], att.blob_ref);
    assert_eq!(payload["content"]["media_type"], "image/png");
    assert_eq!(payload["content"]["size_bytes"], 2048);
    // content_block schema forbids `size` (byte counts are `size_bytes`)
    // and removed flat fields must not leak into the payload.
    assert!(payload["content"].get("size").is_none());
    assert!(payload["content"].get("mimetype").is_none());
    assert_eq!(payload["blob_refs"][0], att.blob_ref);
    assert!(payload.get("blob").is_none());
}

#[test]
fn media_kind_follows_mime_category_and_file_requires_filename() {
    assert_eq!(
        media_content_kind(Some("video/mp4")),
        ContentBlockKind::Video
    );
    assert_eq!(
        media_content_kind(Some("audio/ogg")),
        ContentBlockKind::Audio
    );
    assert_eq!(
        media_content_kind(Some("application/pdf")),
        ContentBlockKind::File
    );
    assert_eq!(media_content_kind(None), ContentBlockKind::File);

    let mut att = media_attachment();
    att.media_type = Some("application/pdf".to_owned());
    att.filename = None;
    let block = media_content_block(&att).unwrap().to_value().unwrap();
    // `filename` is MUST for ak.content.file even when upstream gave none.
    assert!(
        block["filename"]
            .as_str()
            .is_some_and(|name| !name.is_empty())
    );
}

#[test]
fn extraction_reads_spec_shaped_payloads() {
    let att = media_attachment();
    let content = media_content_block(&att).unwrap();
    let payload =
        build_message_create_payload(STRAND_ID, content, vec![att.blob_ref.clone()]).unwrap();

    assert_eq!(payload.plain_body().unwrap(), "look at this");
    assert_eq!(payload.strand_id.as_str(), STRAND_ID);
    let extracted = extract_attachments(&payload).unwrap().remove(0);
    assert_eq!(extracted.blob_ref, att.blob_ref);
    assert_eq!(extracted.media_type.as_deref(), Some("image/png"));
    assert!(extracted.filename.is_none());
    assert_eq!(extracted.size, Some(2048));
    assert_eq!(extracted.caption, "look at this");
}

#[test]
fn extraction_handles_composite_payloads() {
    let composite = serde_json::from_value::<MessageCreatePayload>(json!({
        "strand_id": STRAND_ID,
        "track_name": "discussion",
        "content": {
            "kind": "ak.content.composite",
            "body": "caption text",
            "parts": [
                { "kind": "ak.content.text", "body": "caption text" },
                {
                    "kind": "ak.content.file",
                    "body": "spec.pdf",
                    "blob_ref": "ak:blob:Abu7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7u7",
                    "media_type": "application/pdf",
                    "filename": "spec.pdf",
                    "size_bytes": 7
                },
                {"kind":"ak.content.image","body":"chart","blob_ref":"ak:blob:AczMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM", "media_type":"image/png","size_bytes":12}
            ]
        }
    }))
    .unwrap();
    let mut composite = composite;
    let content = composite.content.as_mut().unwrap();
    let duplicate = content.parts[1].clone();
    content.parts.push(content.parts[0].clone());
    content.parts.push(duplicate);
    let actor = arkret::ActorId::account(arkret::AccountId::new(
        serde_json::from_value(json!("ak:did_core:web:holder.example")).unwrap(),
        serde_json::from_value(json!("ak:did_core:web:a.example")).unwrap(),
    ));
    let forwarded = arkret::ContentBlock::from_value(json!({
        "kind":"ak.content.forwarded", "body":"summary",
        "forwarded":{"forwarded_messages":[{
            "claimed_sender_label":"Alice",
            "snapshot_content":{"kind":"ak.content.text","body":"original"}
        }]}
    }))
    .unwrap();
    let snapshot = crate::content::display_parts(&forwarded, &actor).unwrap();
    assert!(matches!(&snapshot[..], [crate::DisplayPart::Text(text)]
        if text.contains(&actor.to_string()) && text.contains("unverified): Alice")));
    let display = crate::content::display_parts(content, &actor).unwrap();
    assert!(matches!(
        &display[..],
        [
            crate::DisplayPart::Text(_),
            crate::DisplayPart::Media { index: 0, .. },
            crate::DisplayPart::Media { index: 1, .. },
            crate::DisplayPart::Text(_),
            crate::DisplayPart::Media { index: 2, .. }
        ]
    ));
    let parts = extract_attachments(&composite).unwrap();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0].blob_ref, parts[2].blob_ref);
    assert_eq!(parts[1].media_type.as_deref(), Some("image/png"));
    assert_eq!(parts[1].size, Some(12));
    let extracted = &parts[0];
    assert_eq!(extracted.filename.as_deref(), Some("spec.pdf"));
    assert_eq!(extracted.size, Some(7));
}

#[test]
fn app_delete_recall_builds_message_redact_payload() {
    let target_event_id = "ak:event:AcuTkvesoi9I-a82lRObr46_TuorpNOfeSLt8XCCajYY";
    let payload = redaction_payload_for_app_delete(target_event_id, AppDeleteReason::UserDeleted)
        .expect("redaction payload result")
        .expect("redaction payload");
    let payload = serde_json::to_value(payload).unwrap();
    assert_eq!(
        payload["message_id"],
        "ak:message:AcuTkvesoi9I-a82lRObr46_TuorpNOfeSLt8XCCajYY"
    );
    assert_eq!(payload["reason"], "external_user_delete");
    // `message_redact_payload` is a closed schema: assert the exact emitted key
    // set rather than naming individual keys that must be absent.
    let mut keys: Vec<&str> = payload
        .as_object()
        .expect("payload object")
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["message_id", "reason"]);
}

#[test]
fn app_delete_expiry_is_not_a_redaction() {
    assert!(
        redaction_payload_for_app_delete(
            "ak:event:AcuTkvesoi9I-a82lRObr46_TuorpNOfeSLt8XCCajYY",
            AppDeleteReason::DisappearingExpiry,
        )
        .expect("redaction payload result")
        .is_none()
    );
    assert_eq!(
        AppDeleteReason::DisappearingExpiry.ignored_reason_code(),
        "app_delete_disappearing_expiry_not_redaction"
    );
    assert_eq!(
        AppChangeOutcome::Ignored {
            reason_code: AppDeleteReason::RetentionExpiry.ignored_reason_code(),
        },
        AppChangeOutcome::Ignored {
            reason_code: "app_delete_retention_expiry_not_redaction",
        }
    );
}
