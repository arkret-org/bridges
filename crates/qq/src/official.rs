//! Tencent QQ Bot API v2. OpenIDs belong to a configured app, never OneBot UINs.
use std::sync::Arc;
use std::time::Duration;

use arkret_bridge_messaging::runtime::cache::TokenCache;
use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    AppMessageRef, InboundAppMessage, MessageContext, OutboundAppMessage, SenderRenderStyle,
    VendorTokenCheck, fetch_vendor_token, send_json_expect_status, vendor_response_error, webhook,
};
use ed25519_dalek::{Signature, Signer, SigningKey};
use salvo::affix_state;
use salvo::prelude::*;
use serde_json::{Value, json};

pub struct Official {
    app_id: String,
    app_secret: String,
    signing: Arc<SigningKey>,
    tokens: TokenCache,
}

arkret_bridge_messaging::runtime::zeroize_on_drop!(Official, app_secret);
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 240
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
fn resource(channel: &str) -> Result<String> {
    let Some((kind, id)) = channel.split_once('/') else {
        return Err(BridgeError::Config("Missing QQ OpenID".into()));
    };
    if !matches!(kind, "groups" | "users") || !valid_id(id) {
        return Err(BridgeError::Config("Invalid QQ OpenID".into()));
    }
    Ok(format!("https://api.sgroup.qq.com/v2/{kind}/{id}/messages"))
}
impl Official {
    pub fn new(ctx: &MessageContext, app_id: String, app_secret: String) -> Result<Self> {
        if app_id.is_empty()
            || !app_id.bytes().all(|b| b.is_ascii_digit())
            || app_secret.trim().is_empty()
        {
            return Err(BridgeError::Config("QQ Bot credentials required".into()));
        }
        // Tencent botgo's seed is the first 32 bytes of the repeated secret.
        let raw = zeroize::Zeroizing::new(app_secret);
        let app_secret = raw.trim().to_owned();
        let seed = zeroize::Zeroizing::new(std::array::from_fn(|i| {
            app_secret.as_bytes()[i % app_secret.len()]
        }));
        let signing = Arc::new(SigningKey::from_bytes(&seed));
        Ok(Self {
            tokens: ctx.token_cache(&format!("qq-official:{app_id}")),
            app_id,
            app_secret,
            signing,
        })
    }
    async fn auth(&self, ctx: &MessageContext) -> Result<String> {
        let token = fetch_vendor_token(
            &self.tokens,
            "QQ Bot token",
            VendorTokenCheck::HttpStatus,
            "/access_token",
            "/expires_in",
            || {
                Ok(ctx
                    .http
                    .post("https://bots.qq.com/app/getAppAccessToken")?
                    .json(&json!({"appId":self.app_id,"clientSecret":self.app_secret})))
            },
        )
        .await?;
        Ok(format!("QQBot {token}"))
    }
    pub async fn send(
        &self,
        ctx: &MessageContext,
        msg: OutboundAppMessage,
    ) -> Result<AppMessageRef> {
        let req = ctx
            .http
            .post(resource(&msg.app_channel)?)?
            .header(
                "Authorization",
                self.auth(ctx).await.map_err(BridgeError::before_send)?,
            )
            .header("X-Union-Appid", &self.app_id)
            .json(&json!({"msg_type":0,"content":msg.rendered_body(SenderRenderStyle::Plain)}));
        let response = send_json_expect_status(req, "QQ Bot send").await?;
        let app_message_id = webhook::non_empty_string_at(&response, "/id")
            .ok_or_else(|| BridgeError::Schema("QQ Bot missing message ID".into()))?;
        Ok(AppMessageRef::Single(app_message_id))
    }
    pub async fn redact(&self, ctx: &MessageContext, channel: &str, id: &str) -> Result<()> {
        if !valid_id(id) {
            return Err(BridgeError::App("Invalid QQ Bot message ID".into()));
        }
        let response = ctx
            .http
            .delete(format!("{}/{id}", resource(channel)?))?
            .header("Authorization", self.auth(ctx).await?)
            .header("X-Union-Appid", &self.app_id)
            .send()
            .await
            .map_err(|_| BridgeError::Runtime("QQ Bot recall failed".into()))?;
        if !response.status().is_success() {
            return Err(vendor_response_error(
                &response,
                "QQ Bot recall rejected".into(),
            ));
        }
        Ok(())
    }
    pub fn router(&self, ctx: Arc<MessageContext>) -> Router {
        Router::with_path("webhooks/qq")
            .hoop(affix_state::inject(State {
                replay: ctx.replay_window(Duration::from_secs(602)),
                ctx,
                signing: self.signing.clone(),
            }))
            .post(delivery)
    }
}

#[derive(Clone)]
struct State {
    ctx: Arc<MessageContext>,
    replay: Arc<webhook::ReplayWindow>,
    signing: Arc<SigningKey>,
}

#[handler]
async fn delivery(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let Some(state) = webhook::require_state::<State>(depot, res) else {
        return;
    };
    let Some(raw) = webhook::raw_body(req, res).await else {
        return;
    };
    let ts = req
        .header::<String>("x-signature-timestamp")
        .unwrap_or_default();
    let signature = req
        .header::<String>("x-signature-ed25519")
        .and_then(|s| hex::decode(s).ok())
        .and_then(|b| Signature::from_slice(&b).ok());
    if !webhook::unix_timestamp_is_fresh(&ts, Duration::from_secs(300))
        || !signature.is_some_and(|sig| {
            state
                .signing
                .verifying_key()
                .verify_strict(&[ts.as_bytes(), raw.as_ref()].concat(), &sig)
                .is_ok()
        })
    {
        webhook::unauthorized(res, "QQ Bot invalid delivery");
        return;
    }
    let Ok(frame) = serde_json::from_slice::<Value>(&raw) else {
        webhook::bad_request(res, "Invalid QQ Bot JSON");
        return;
    };
    let d = &frame["d"];
    match frame["op"].as_u64() {
        Some(13) => {
            let (Some(token), Some(time)) = (d["plain_token"].as_str(), d["event_ts"].as_str())
            else {
                webhook::bad_request(res, "Invalid QQ challenge");
                return;
            };
            if token.is_empty() || !webhook::unix_timestamp_is_fresh(time, Duration::from_secs(300))
            {
                webhook::bad_request(res, "Invalid QQ challenge time");
                return;
            }
            let sig = state
                .signing
                .sign(&[time.as_bytes(), token.as_bytes()].concat());
            webhook::ok_json(
                res,
                json!({"plain_token":token,"signature":hex::encode(sig.to_bytes())}),
            );
            return;
        }
        Some(1) => {
            webhook::ok_json(res, json!({"op":11,"d":d.as_u64()}));
            return;
        }
        Some(0) => {}
        _ => {
            webhook::bad_request(res, "Invalid QQ Bot opcode");
            return;
        }
    }
    let (kind, target, user) = match frame["t"].as_str() {
        Some("GROUP_AT_MESSAGE_CREATE") => (
            "groups",
            d["group_openid"].as_str(),
            d["author"]["member_openid"].as_str(),
        ),
        Some("C2C_MESSAGE_CREATE") => (
            "users",
            d["author"]["user_openid"].as_str(),
            d["author"]["user_openid"].as_str(),
        ),
        _ => {
            webhook::ok_json(res, json!({"op":12,"d":0}));
            return;
        }
    };
    let (Some(target), Some(user), Some(id)) = (
        target.filter(|v| valid_id(v)),
        user.filter(|v| valid_id(v)),
        webhook::non_empty_string_at(d, "/id"),
    ) else {
        webhook::bad_request(res, "Missing QQ OpenID or message ID");
        return;
    };
    let channel = format!("{kind}/{target}");
    let sender = format!("{kind}/{user}");
    let result = if let Some(body) = webhook::non_empty_string_at(d, "/content") {
        webhook::submit_deduped(
            state.ctx.clone(),
            "qq-official",
            &state.replay,
            InboundAppMessage {
                mentioned_users: Vec::new(),
                reply_to_id: None,
                app_channel: channel,
                app_user: sender,
                app_message_id: id,
                body,
            },
        )
        .await
    } else {
        webhook::unsupported_media_deduped(
            &state.ctx,
            &state.replay,
            "qq-official",
            channel,
            sender,
            id,
            "attachment",
        )
        .await
    };
    webhook::ok_json(
        res,
        json!({"op":12,"d":u8::from(result==webhook::SubmitResponseBody::Retry)}),
    );
}

#[cfg(all(test, feature = "sqlite"))]
#[tokio::test]
async fn challenge_verifies_signed_bytes_and_freshness() {
    use arkret_bridge_messaging::test_support::{config, context};
    use salvo::test::{ResponseExt, TestClient};
    let ctx = context::<crate::qq::QqApp>(config()).await;
    let official = Official::new(&ctx, "123".into(), "  abc  ".into()).unwrap();
    let key = &Official::new(&ctx, "123".into(), "abc".into())
        .unwrap()
        .signing;
    assert_eq!(official.app_secret, "abc");
    let service = salvo::Service::new(official.router(ctx));
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .to_string();
    let body = json!({"op":13,"d":{"plain_token":"challenge","event_ts":ts}}).to_string();
    for (time, tamper) in [("1", false), (ts.as_str(), true), (ts.as_str(), false)] {
        let sig = key.sign(format!("{time}{body}").as_bytes());
        let mut response = TestClient::post("http://bridge.example/webhooks/qq")
            .add_header("x-signature-timestamp", time, true)
            .add_header("x-signature-ed25519", hex::encode(sig.to_bytes()), true)
            .body(if tamper {
                format!("{body} ")
            } else {
                body.clone()
            })
            .send(&service)
            .await;
        if tamper || time == "1" {
            assert_eq!(response.status_code, Some(StatusCode::UNAUTHORIZED));
        } else {
            let reply: Value = response.take_json().await.unwrap();
            assert_eq!(reply["plain_token"], "challenge");
            assert_eq!(
                reply["signature"],
                hex::encode(key.sign(format!("{ts}challenge").as_bytes()).to_bytes())
            );
        }
    }
}
