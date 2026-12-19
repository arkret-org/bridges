use super::*;

/// Send an outbound vendor API request, parse the JSON response, apply the
/// vendor-specific success predicate, and wrap every failure as
/// `BridgeError::App` with the message sensitive-value-redacted.
///
/// This collapses the `send → .json::<Value>() → success check → redacted error`
/// skeleton shared by the HTTP outbound bridges (Slack `ok==true`, Feishu/WeChat
/// `code/errcode==0`, Zulip `result=="success"`, …). The per-bridge differences
/// — the success flag key and the path the caller reads the message id from —
/// stay with the caller: `is_success` expresses the success rule, and the caller
/// extracts the id from the returned [`Value`]. `label` names the call for error
/// messages (e.g. `"Slack chat.postMessage"`).
pub async fn send_json_expect(
    request: reqwest::RequestBuilder,
    label: &str,
    is_success: impl Fn(&Value) -> bool,
) -> Result<Value> {
    let body = send_json_expect_status(request, label).await?;
    if !is_success(&body) {
        return Err(BridgeError::App(format!(
            "{label} did not acknowledge the request"
        )));
    }
    Ok(body)
}

/// Keep credentials and arbitrary vendor response bodies out of audit records.
pub async fn send_json_expect_status(
    request: reqwest::RequestBuilder,
    label: &str,
) -> Result<Value> {
    send_json_accept_status(request, label, |_, _| false).await
}

/// Decode a platform-specific acknowledgement (for example, a duplicate
/// request with a matching vendor acceptance header) with the same size cap.
pub async fn send_json_accept_status(
    request: reqwest::RequestBuilder,
    label: &str,
    accept: impl Fn(reqwest::StatusCode, &reqwest::header::HeaderMap) -> bool,
) -> Result<Value> {
    let response = request.send().await.map_err(|e| {
        let detail = format!(
            "{label} request failed: {}",
            e.status().map_or_else(
                || "transport error".to_string(),
                |status| status.to_string()
            )
        );
        if e.is_connect() {
            BridgeError::NotSent(detail)
        } else if e.is_builder() {
            BridgeError::Rejected(detail)
        } else {
            BridgeError::Runtime(detail)
        }
    })?;
    let status = response.status();
    let accepted = status.is_success() || accept(status, response.headers());
    // A refusal is already conclusive, even if reading its diagnostic
    // body would fail. Do not wait on that body or log vendor payloads.
    if !accepted {
        return Err(vendor_response_error(
            &response,
            format!("{label} failed status={status}"),
        ));
    }
    let mut response = response;
    const MAX_BYTES: usize = 1024 * 1024;
    let mut bytes = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| {
        BridgeError::Runtime(format!("{label} response interrupted (status={status})"))
    })? {
        if chunk.len() > MAX_BYTES - bytes.len() {
            return Err(BridgeError::Schema(format!(
                "{label} JSON response exceeds {MAX_BYTES} bytes"
            )));
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        BridgeError::Schema(format!("{label} invalid JSON response (status={status})"))
    })
}

/// Preserve transient delivery failures for the next worker attempt.
pub fn vendor_response_error(response: &reqwest::Response, detail: String) -> BridgeError {
    if response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let now = std::time::SystemTime::now();
        let hint = response
            .headers()
            .get_all(reqwest::header::RETRY_AFTER)
            .iter()
            .filter_map(|header| {
                let value = header.to_str().ok()?.trim();
                if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                    value
                        .parse::<u64>()
                        .ok()
                        .map(std::time::Duration::from_secs)
                } else {
                    httpdate::parse_http_date(value)
                        .ok()
                        .map(|at| at.duration_since(now).unwrap_or_default())
                }
            })
            .max();
        return BridgeError::RateLimited(hint);
    }
    vendor_http_error(response.status().as_u16(), detail)
}

pub fn vendor_http_error(status: u16, detail: String) -> BridgeError {
    match status {
        401 => BridgeError::Authentication,
        408 => BridgeError::NotSent(detail),
        429 => BridgeError::RateLimited(None),
        400..=499 => BridgeError::Rejected(detail),
        500..=599 => BridgeError::Runtime(detail),
        _ => BridgeError::App(detail),
    }
}
