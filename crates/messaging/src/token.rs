use std::time::Duration;

use arkret_bridge_runtime::{BridgeError, Result};
use serde_json::Value;

use crate::send_json_expect_status;

/// How a vendor token response reports request success.
#[derive(Clone, Copy)]
pub enum VendorTokenCheck {
    /// The token endpoint is successful when the HTTP status is 2xx.
    HttpStatus,
    /// The token endpoint is successful when the parsed JSON body matches.
    JsonBody(fn(&Value) -> bool),
}

/// Build credentials lazily after the shared cache checks its persisted TTL.
/// Never quote vendor token responses in errors (even on HTTP 200 rejection).
pub async fn fetch_vendor_token(
    cache: &arkret_bridge_runtime::cache::TokenCache,
    label: &str,
    check: VendorTokenCheck,
    token_pointer: &str,
    ttl_pointer: &str,
    build: impl FnOnce() -> Result<reqwest::RequestBuilder>,
) -> Result<String> {
    cache
        .get_or_try_refresh(|| async {
            let body = send_json_expect_status(build()?, label).await?;
            if let VendorTokenCheck::JsonBody(ok) = check
                && !ok(&body)
            {
                return Err(BridgeError::Authentication);
            }
            vendor_token_from_body(&body, label, token_pointer, ttl_pointer)
        })
        .await
}

fn vendor_token_from_body(
    body: &Value,
    label: &str,
    token_pointer: &str,
    ttl_pointer: &str,
) -> Result<(String, Duration)> {
    let token = body
        .pointer(token_pointer)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .ok_or(BridgeError::Authentication)?;
    // QQ returns decimal seconds as a string. Do not guess a lifetime when
    // a vendor omits the expiration or reports an invalid duration.
    let seconds = body
        .pointer(ttl_pointer)
        .and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()))
        .filter(|v| *v > 0 && *v <= u32::MAX as u64)
        .ok_or_else(|| BridgeError::Schema(format!("{label} missing valid token lifetime")))?;
    Ok((token.to_owned(), Duration::from_secs(seconds)))
}

#[test]
fn vendor_token_expiry_in_seconds() {
    for ttl in [serde_json::json!(123), serde_json::json!("123")] {
        let (token, lifetime) = vendor_token_from_body(
            &serde_json::json!({"data":{"access_token":"tok","expires_in":ttl}}),
            "token",
            "/data/access_token",
            "/data/expires_in",
        )
        .unwrap();
        assert_eq!(token, "tok");
        assert_eq!(lifetime, Duration::from_secs(123));
    }
}
