//! Unified error type.

use thiserror::Error;

pub type Result<T> = std::result::Result<T, BridgeError>;

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("vendor schema error: {0}")]
    Schema(String),

    #[error("no active Service grant for bridge error audit")]
    AuditUnauthorized,

    #[error("vendor rate limit reached")]
    RateLimited(Option<std::time::Duration>),

    #[error("vendor authentication failed")]
    Authentication,

    #[error("configuration error: {0}")]
    Config(String),

    #[error("database error: {0}")]
    Database(String),

    #[error("arkret protocol error: {0}")]
    Arkret(String),

    #[error("app adapter error: {0}")]
    App(String),

    #[error("runtime error: {0}")]
    Runtime(String),

    /// The attempted message was conclusively not accepted and may be retried.
    #[error("external message not sent: {0}")]
    NotSent(String),

    /// A definitive refusal for which automatic retries would not help.
    #[error("external request rejected: {0}")]
    Rejected(String),

    /// A remote effect cannot be ruled out. Only receipt reconciliation is safe.
    #[error("external outcome unknown, reconcile the vendor receipt")]
    DeliveryUnknown,

    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

impl BridgeError {
    /// Access-token acquisition runs before the vendor message request.
    pub fn before_send(self) -> Self {
        match self {
            Self::Rejected(_)
            | Self::Config(_)
            | Self::NotSent(_)
            | Self::RateLimited(_)
            | Self::Authentication => self,
            _ => Self::NotSent(self.to_string()),
        }
    }

    /// Whether this failure is plausibly transient and worth a retry by the
    /// caller (e.g. the platform redelivering a webhook, or the outbound
    /// consumer re-attempting).
    ///
    /// Retriable: arkret server unreachable / 5xx / connection pool exhaustion /
    /// generic runtime hiccups ([`BridgeError::Arkret`] / [`BridgeError::Database`]
    /// / [`BridgeError::Runtime`]). Deterministic (not worth retrying): bad
    /// input, missing realm mapping, malformed config
    /// ([`BridgeError::App`] / [`BridgeError::Config`] / [`BridgeError::Other`]).
    pub fn is_retriable(&self) -> bool {
        matches!(
            self,
            BridgeError::NotSent(_)
                | BridgeError::RateLimited(_)
                | BridgeError::Arkret(_)
                | BridgeError::Database(_)
                | BridgeError::Runtime(_)
        )
    }
}

fn arkret_failure(message: String, hint: arkret_wire::problem_details::RetryHint) -> BridgeError {
    use arkret_wire::problem_details::RetryHint;
    match hint {
        RetryHint::MalformedOrOverflow => BridgeError::Rejected(message),
        RetryHint::FloorMs(ms) => {
            BridgeError::RateLimited(Some(std::time::Duration::from_millis(ms)))
        }
        RetryHint::Absent => BridgeError::Arkret(message),
    }
}

impl From<arkret::Error> for BridgeError {
    fn from(e: arkret::Error) -> Self {
        arkret_failure(e.to_string(), e.retry_hint())
    }
}

impl From<arkret_event_draft::EventDraftError> for BridgeError {
    fn from(error: arkret_event_draft::EventDraftError) -> Self {
        BridgeError::Arkret(error.to_string())
    }
}

impl From<arkret::http_client::Error> for BridgeError {
    fn from(e: arkret::http_client::Error) -> Self {
        arkret_failure(e.to_string(), e.retry_hint())
    }
}

impl From<arkret::identifiers::IdentifierError> for BridgeError {
    fn from(e: arkret::identifiers::IdentifierError) -> Self {
        BridgeError::Arkret(e.to_string())
    }
}

impl From<arkret::WireError> for BridgeError {
    fn from(e: arkret::WireError) -> Self {
        BridgeError::Arkret(e.to_string())
    }
}

impl From<arkret::canonical::CanonicalError> for BridgeError {
    fn from(error: arkret::canonical::CanonicalError) -> Self {
        BridgeError::Arkret(error.to_string())
    }
}

impl From<serde_json::Error> for BridgeError {
    fn from(error: serde_json::Error) -> Self {
        BridgeError::Arkret(error.to_string())
    }
}

impl From<arkret::signatures::Error> for BridgeError {
    fn from(e: arkret::signatures::Error) -> Self {
        BridgeError::Arkret(e.to_string())
    }
}

#[cfg(feature = "db")]
impl From<diesel::result::Error> for BridgeError {
    fn from(e: diesel::result::Error) -> Self {
        BridgeError::Database(e.to_string())
    }
}

#[cfg(feature = "db")]
impl From<horme::Error> for BridgeError {
    fn from(e: horme::Error) -> Self {
        BridgeError::Database(e.to_string())
    }
}

pub fn redact_sensitive_url_values(input: impl AsRef<str>) -> String {
    let mut value = input.as_ref().to_owned();
    for key in [
        "access_token",
        "secret",
        "corpsecret",
        "appsecret",
        "password",
        "guid",
    ] {
        redact_query_value(&mut value, key);
    }
    redact_telegram_bot_token(&mut value);
    value
}

fn redact_query_value(value: &mut String, key: &str) {
    let needle = format!("{key}=");
    let mut search_from = 0;
    loop {
        let lower = value.to_ascii_lowercase();
        let Some(relative_start) = lower[search_from..].find(&needle) else {
            break;
        };
        let start = search_from + relative_start;
        let prefix_ok = start == 0 || matches!(value.as_bytes()[start - 1], b'?' | b'&');
        let value_start = start + needle.len();
        if !prefix_ok {
            search_from = value_start;
            continue;
        }
        let value_end = value[value_start..]
            .find(query_value_terminator)
            .map(|relative_end| value_start + relative_end)
            .unwrap_or_else(|| value.len());
        if value_end > value_start {
            value.replace_range(value_start..value_end, "<redacted>");
            search_from = value_start + "<redacted>".len();
        } else {
            search_from = value_start;
        }
    }
}

fn query_value_terminator(c: char) -> bool {
    matches!(
        c,
        '&' | ' ' | '\t' | '\r' | '\n' | '"' | '\'' | ')' | ']' | '}'
    )
}

fn redact_telegram_bot_token(value: &mut String) {
    let mut search_from = 0;
    while let Some(relative_start) = value[search_from..].find("/bot") {
        let value_start = search_from + relative_start + "/bot".len();
        let value_end = value[value_start..]
            .find(telegram_token_terminator)
            .map(|relative_end| value_start + relative_end)
            .unwrap_or_else(|| value.len());
        if value_end > value_start {
            value.replace_range(value_start..value_end, "<redacted>");
            search_from = value_start + "<redacted>".len();
        } else {
            search_from = value_start;
        }
    }
}

fn telegram_token_terminator(c: char) -> bool {
    matches!(
        c,
        '/' | ' ' | '\t' | '\r' | '\n' | '"' | '\'' | ')' | ']' | '}'
    )
}

#[cfg(test)]
mod tests {
    use super::redact_sensitive_url_values;

    #[test]
    fn malformed_arkret_retry_hint_stays_terminal_before_send() {
        use arkret_wire::problem_details::RetryHint;
        assert!(
            !super::arkret_failure("bad hint".into(), RetryHint::MalformedOrOverflow)
                .before_send()
                .is_retriable()
        );
        assert!(
            matches!(super::arkret_failure("wait".into(), RetryHint::FloorMs(4200)), super::BridgeError::RateLimited(Some(delay)) if delay.as_millis() == 4200)
        );
    }

    #[test]
    fn redacts_sensitive_query_values() {
        let input =
            "request failed for https://api.example.test/path?corpsecret=abc&access_token=def&ok=1";
        let redacted = redact_sensitive_url_values(input);
        assert_eq!(
            redacted,
            "request failed for https://api.example.test/path?corpsecret=<redacted>&access_token=<redacted>&ok=1"
        );
    }

    #[test]
    fn redacts_telegram_bot_token_path_segment() {
        let input =
            "error for url (https://api.telegram.org/file/bot123456:ABCDEF/photos/file.jpg)";
        let redacted = redact_sensitive_url_values(input);
        assert_eq!(
            redacted,
            "error for url (https://api.telegram.org/file/bot<redacted>/photos/file.jpg)"
        );
    }
}
