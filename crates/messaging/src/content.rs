//! Spec-shaped `ak.message.create` payload assembly and parsing.
//!
//! Builds the authoritative `message_create_payload` from app-side messages and
//! extracts displayable text / media back out of arkret-shaped content blocks
//! (`zh/models/content-types.md`).

use arkret::{BlobRef, ContentBlock, ContentBlockKind, MessageCreatePayload, StrandId};
use arkret_bridge_runtime::{BridgeError, Result};
use serde_json::{Value, json};

use crate::PORTAL_STRAND_TRACK;
use crate::types::Attachment;

/// Build the spec `content_block` for plain text
/// (`zh/models/content-types.md` §4.1: `{ "kind": "ak.content.text", "body" }`).
pub fn text_content_block(body: &str, markdown: bool) -> ContentBlock {
    if markdown {
        ContentBlock::markdown_text(body)
    } else {
        ContentBlock::text(body)
    }
}

/// Map a MIME type to the spec media content kind
/// (`zh/models/content-types.md` §4.2–§4.5).
pub(crate) fn media_content_kind(media_type: Option<&str>) -> ContentBlockKind {
    match media_type.and_then(|mime| mime.split('/').next()) {
        Some("image") => ContentBlockKind::Image,
        Some("video") => ContentBlockKind::Video,
        Some("audio") => ContentBlockKind::Audio,
        _ => ContentBlockKind::File,
    }
}

/// Build the spec media `content_block` (`zh/models/content-types.md` §4.2–§4.5:
/// `blob_ref` / `media_type` / `size_bytes` / `filename` as block fields; the
/// payload-level `blob_refs[]` listing is added by the submit path). Note the
/// schema explicitly forbids the field name `size` — byte counts are
/// `size_bytes`.
pub fn media_content_block(att: &Attachment) -> Result<ContentBlock> {
    let blob = BlobRef::new(att.blob_ref.clone())
        .map_err(|e| BridgeError::App(format!("invalid blob_ref: {e}")))?;
    let kind = media_content_kind(att.media_type.as_deref());
    let filename = att
        .filename
        .clone()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "attachment".to_owned());
    let body = if att.caption.is_empty() {
        filename.clone()
    } else {
        att.caption.clone()
    };
    let mut block = ContentBlock::new(kind, body)
        .with_field("blob_ref", Value::String(blob.as_str().to_owned()));
    let mime = att
        .media_type
        .as_ref()
        .ok_or_else(|| BridgeError::App("missing media type".to_owned()))?;
    block = block.with_field("media_type", Value::String(mime.clone()));
    if block.kind == ContentBlockKind::File {
        block = block.with_field("filename", Value::String(filename));
    }
    if let Some(size) = att.size {
        block = block.with_field("size_bytes", json!(size));
    }
    block.validate_media_carrier(false)?;
    Ok(block)
}

/// Assemble the authoritative `ak.message.create` payload
/// (`event-payload.schema.json#/$defs/message_create_payload`, closed schema:
/// required `strand_id` + `track_name`, body in `content`, media listed in
/// `blob_refs[]`).
pub(crate) fn build_message_create_payload(
    strand_id: &str,
    content: ContentBlock,
    blob_refs: Vec<String>,
) -> Result<MessageCreatePayload> {
    let strand_id = StrandId::new(strand_id.to_owned())?;
    let mut payload = MessageCreatePayload::with_content(strand_id, PORTAL_STRAND_TRACK, content);
    if !blob_refs.is_empty() {
        payload.blob_refs = blob_refs.into();
    }
    Ok(payload)
}

/// Preserve every leaf in wire order, including repeated blob references.
pub(crate) fn display_parts(
    content: &ContentBlock,
    actor: &arkret::ActorId,
) -> Result<Vec<crate::DisplayPart>> {
    use crate::DisplayPart;
    let mut output = Vec::new();
    let mut pending = vec![content];
    let mut media = 0;
    while let Some(block) = pending.pop() {
        let part = match &block.kind {
            ContentBlockKind::Composite => {
                pending.extend(block.parts.iter().rev());
                continue;
            }
            ContentBlockKind::Forwarded => {
                let mut summary = format!("Snapshot forwarded by {actor}");
                if let Some(entries) = block
                    .extra
                    .get("forwarded")
                    .and_then(|v| v["forwarded_messages"].as_array())
                {
                    for entry in entries {
                        if let Some(label) = entry["claimed_sender_label"].as_str() {
                            summary.push_str(&format!("\nClaimed source (unverified): {label}"));
                        }
                    }
                }
                summary.push('\n');
                summary.push_str(&block.body);
                DisplayPart::Text(summary)
            }
            ContentBlockKind::Code => DisplayPart::Code {
                language: block
                    .extra
                    .get("language")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                code: block
                    .extra
                    .get("code")
                    .and_then(Value::as_str)
                    .ok_or_else(|| BridgeError::Rejected("missing code block payload".into()))?
                    .to_owned(),
            },
            ContentBlockKind::Text
                if block.extra.get("format").is_some_and(|f| f == "markdown") =>
            {
                DisplayPart::Markdown(block.body.clone())
            }
            kind if kind.is_media() => {
                let index = media;
                media += 1;
                DisplayPart::Media {
                    index,
                    filename: block.filename().unwrap_or("attachment").to_owned(),
                    caption: block.body.clone(),
                }
            }
            _ => DisplayPart::Text(block.body.clone()),
        };
        output.push(part);
    }
    Ok(output)
}

/// Preserve the original order of all media parts, including nested composites.
pub fn extract_attachments(payload: &MessageCreatePayload) -> Result<Vec<Attachment>> {
    let mut attachments = Vec::new();
    let mut pending = payload.content.iter().collect::<Vec<_>>();
    while let Some(block) = pending.pop() {
        pending.extend(block.parts.iter().rev());
        if matches!(
            block.kind,
            ContentBlockKind::Image
                | ContentBlockKind::File
                | ContentBlockKind::Video
                | ContentBlockKind::Audio
        ) {
            let blob_ref = block
                .blob_ref()
                .ok_or_else(|| BridgeError::Rejected("media part lacks a blob reference".into()))?;
            attachments.push(Attachment {
                blob_ref: blob_ref.to_owned(),
                media_type: block.media_type().map(str::to_owned),
                filename: block.filename().map(str::to_owned),
                size: block.size_bytes(),
                caption: block.body.clone(),
                plaintext: None,
            });
        }
    }
    Ok(attachments)
}
