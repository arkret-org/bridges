//! A Connector token alone is not evidence of an activity's author or body.
use std::collections::HashMap;

use arkret_bridge_messaging::runtime::{BridgeError, Result};
use arkret_bridge_messaging::{
    MessageContext, VendorTokenCheck, fetch_vendor_token, send_json_expect_status, webhook,
};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::teams::{TEAMS_REACTIONS, TeamsApp};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GraphConfig {
    pub tenant_id: String,
    conversations: HashMap<String, Location>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Location {
    Chat {
        chat_id: String,
    },
    Channel {
        team_id: String,
        channel_id: String,
        root_message_id: Option<String>,
    },
}

pub(crate) fn validate(config: &crate::AppConfig) -> Result<()> {
    let tenant = &config.graph.tenant_id;
    let valid_id = tenant.len() == 36
        && tenant.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        });
    let policy = &config.inbound_jwt;
    if !valid_id
        || config.graph.conversations.is_empty()
        || policy.audience != config.app_id
        || policy.issuer != "https://api.botframework.com"
        || policy.jwks_url != "https://login.botframework.com/v1/.well-known/keys"
        || !config
            .service_url
            .starts_with("https://smba.trafficmanager.net/")
        || config.service_url.contains(['?', '#'])
    {
        return Err(BridgeError::Config(
            "Invalid Teams tenant, channel bindings, service endpoint or JWT policy".into(),
        ));
    }
    Ok(())
}

fn mismatch() -> BridgeError {
    BridgeError::App("Teams activity lacks matching evidence".into())
}
fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    webhook::str_at(v, key)
        .filter(|s| !matches!(*s, "" | "." | ".."))
        .ok_or_else(mismatch)
}

impl Location {
    fn message_url(&self, base: &str, id: &str) -> Result<Url> {
        let mut url = Url::parse(base).map_err(|_| mismatch())?;
        let mut path = url.path_segments_mut().map_err(|_| mismatch())?;
        match self {
            Self::Chat { chat_id } => {
                path.extend(["chats", chat_id, "messages", id]);
            }
            Self::Channel {
                team_id,
                channel_id,
                root_message_id,
            } => {
                path.extend(["teams", team_id, "channels", channel_id, "messages"]);
                if let Some(root) = root_message_id.as_deref().filter(|root| *root != id) {
                    path.extend([root, "replies"]);
                }
                path.push(id);
            }
        }
        drop(path);
        Ok(url)
    }
}

impl TeamsApp {
    pub(crate) fn root_message<'a>(&'a self, conversation: &str) -> Result<Option<&'a str>> {
        match self.graph.conversations.get(conversation) {
            Some(Location::Channel {
                root_message_id: Some(root),
                ..
            }) if !matches!(root.as_str(), "" | "." | "..") => Ok(Some(root)),
            Some(
                Location::Channel {
                    root_message_id: None,
                    ..
                }
                | Location::Chat { .. },
            ) => Ok(None),
            _ => Err(BridgeError::Config(
                "unknown Teams conversation or invalid root".into(),
            )),
        }
    }

    async fn graph_token(&self, ctx: &MessageContext) -> Result<String> {
        fetch_vendor_token(
            &self.graph_cache,
            "Teams Graph token",
            VendorTokenCheck::HttpStatus,
            "/access_token",
            "/expires_in",
            || {
                let token_url = format!(
                    "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
                    self.graph.tenant_id
                );
                Ok(ctx.http.post(token_url)?.form(&[
                    ("client_id", self.app_id.as_str()),
                    ("client_secret", self.app_password.as_str()),
                    ("grant_type", "client_credentials"),
                    ("scope", "https://graph.microsoft.com/.default"),
                ]))
            },
        )
        .await
    }

    pub(crate) async fn verified_activity(
        &self,
        ctx: &MessageContext,
        mut activity: Value,
    ) -> Result<Value> {
        let tenant = self.graph.tenant_id.as_str();
        if activity["channelId"] != "msteams"
            || field(&activity, "/serviceUrl")?.trim_end_matches('/')
                != self.service_url.trim_end_matches('/')
            || field(&activity, "/channelData/tenant/id")? != tenant
            || activity
                .pointer("/conversation/tenantId")
                .is_some_and(|v| v != tenant)
        {
            return Err(mismatch());
        }
        let conversation = field(&activity, "/conversation/id")?;
        let location = self
            .graph
            .conversations
            .get(conversation)
            .ok_or_else(mismatch)?;
        let actor = field(&activity, "/from/id")?;
        let reaction = activity["type"] == "messageReaction";
        let target = field(&activity, if reaction { "/replyToId" } else { "/id" })?;
        let mut url = Url::parse(&self.service_url).map_err(|_| mismatch())?;
        url.path_segments_mut()
            .map_err(|_| mismatch())?
            .pop_if_empty()
            .extend(["v3", "conversations", conversation, "members", actor]);
        let member = send_json_expect_status(
            ctx.http
                .get(url)?
                .bearer_auth(self.access_token(ctx).await?),
            "Teams member",
        )
        .await?;
        let aad = field(&member, "/aadObjectId")?;
        if member["id"] != actor
            || member["tenantId"] != tenant
            || activity
                .pointer("/from/aadObjectId")
                .is_some_and(|v| v != aad)
        {
            return Err(mismatch());
        }
        let msg = send_json_expect_status(
            ctx.http
                .get(location.message_url(&self.graph_base, target)?)?
                .bearer_auth(self.graph_token(ctx).await?),
            "Teams Graph message",
        )
        .await?;
        if msg["id"] != target
            || !msg["deletedDateTime"].is_null()
            || msg["messageType"] != "message"
        {
            return Err(mismatch());
        }
        if reaction {
            verify_reactions(&mut activity, &msg, aad)?;
        } else {
            if field(&msg, "/from/user/id")? != aad {
                return Err(mismatch());
            }
            // The bearer token does not authenticate the caller's replyToId.
            // Only the Graph copy may determine the parent of a new message.
            let parent = msg["replyToId"].as_str();
            if let Some(root) = self.root_message(conversation)?
                && ((target == root && parent.is_some())
                    || (target != root && parent != Some(root)))
            {
                return Err(mismatch());
            }
            activity["replyToId"] = msg["replyToId"].clone();
            if activity["type"] == "messageUpdate" {
                activity["timestamp"] = field(&msg, "/lastEditedDateTime")?.into();
            }
            // Use the server representation, including markup as literal text.
            activity["text"] = msg["body"]["content"].clone();
            activity["attachments"] = msg["attachments"].clone();
        }
        Ok(activity)
    }
}

fn verify_reactions(activity: &mut Value, msg: &Value, aad: &str) -> Result<()> {
    let current = msg["reactions"].as_array().ok_or_else(mismatch)?;

    for (key, added) in [("reactionsRemoved", false), ("reactionsAdded", true)] {
        let Some(items) = activity.get_mut(key) else {
            continue;
        };
        for item in items.as_array_mut().ok_or_else(mismatch)? {
            let code = field(item, "/type")?;
            let Some((_, emoji)) = TEAMS_REACTIONS.iter().find(|(k, _)| *k == code) else {
                continue;
            };
            let matches_actor = |r: &Value| {
                r.pointer("/user/user/id").and_then(Value::as_str) == Some(aad)
                    && (r["reactionType"] == code || r["reactionType"] == *emoji)
            };
            let active = current.iter().find(|r| matches_actor(r));
            if added != active.is_some() {
                return Err(mismatch());
            }
            let version = if let Some(entry) = active {
                field(entry, "/createdDateTime")?
            } else {
                // Absence by itself does not identify a removal or its actor.
                msg["messageHistory"]
                    .as_array()
                    .ok_or_else(mismatch)?
                    .iter()
                    .filter(|h| h["actions"] == "reactionRemoved" && matches_actor(&h["reaction"]))
                    .filter_map(|h| webhook::str_at(h, "/modifiedDateTime"))
                    .max()
                    .ok_or_else(mismatch)?
            };
            item["graphVersion"] = version.into();
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "sqlite"))]
#[tokio::test]
async fn signed_delivery_checks_mapping_and_corroborates_once() {
    use std::sync::Arc;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use arkret_bridge_messaging::MessageBridge;
    use arkret_bridge_messaging::runtime::VendorHttp;
    use arkret_bridge_messaging::test_support::{config, context, signed_callback};
    use salvo::test::TestClient;
    use serde_json::json;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (token, keys) = signed_callback(
        json!({"iss":"connector","aud":"app","exp":now+300,"nbf":now-5,"serviceUrl":base}),
    );
    let (counter, mock) = arkret_bridge_messaging::test_support::serve_evidence(
        listener,
        move |path| match path {
            "/keys" => keys.clone(),
            "/v3/conversations/channel/members/user" => {
                json!({"id":"user","aadObjectId":"aad","tenantId":"tenant"})
            }
            "/v1.0/chats/chat/messages/m" => {
                json!({"id":"m","messageType":"message","from":{"user":{"id":"aad"}},"body":{"content":""},"attachments":[]})
            }
            path => panic!("unexpected request {path}"),
        },
    );
    let mut cfg = config();
    cfg.bridge.bridge_id = "teams".into();
    cfg.extensions.insert("mappings".into(),json!([{"app_channel":"channel","realm_id":"ak:realm:AfF-hFqRoMbajXkPapH-xaq0xwK-UKt2ph2zTs9JZRAO"}]));
    let mut ctx = context::<TeamsApp>(cfg).await;
    Arc::get_mut(&mut ctx).unwrap().http = VendorHttp::loopback(&base).unwrap();
    let jwt = webhook::JwtVerifier::local_fixture(webhook::JwtAuthConfig {
        issuer: "connector".into(),
        audience: "app".into(),
        jwks_url: format!("{base}/keys"),
    })
    .await
    .unwrap();
    let bot = ctx.token_cache("bot");
    let graph = ctx.token_cache("graph");
    for cache in [&bot, &graph] {
        cache
            .get_or_try_refresh(|| async { Ok(("test".into(), Duration::from_secs(3600))) })
            .await
            .unwrap();
    }
    let cfg = serde_json::from_value(
        json!({"tenant_id":"tenant","conversations":{"channel":{"kind":"chat","chat_id":"chat"}}}),
    )
    .unwrap();
    let mut app = TeamsApp::new("app", "secret", &base, Arc::new(jwt), bot, cfg, graph);
    app.graph_base = format!("{base}/v1.0");
    let service = salvo::Service::new(Arc::new(app).webhook_router(ctx).unwrap().unwrap());
    for (channel, expected) in [("unknown", 1), ("channel", 3), ("channel", 3)] {
        let response=TestClient::post("http://bridge.example/api/messages")
            .add_header("authorization",format!("Bearer {token}"),true)
            .json(&json!({"type":"message","channelId":"msteams","id":"m","serviceUrl":base,"channelData":{"tenant":{"id":"tenant"}},"conversation":{"id":channel},"from":{"id":"user"}}))
            .send(&service).await;
        assert_eq!(
            response.status_code,
            Some(salvo::http::StatusCode::OK),
            "channel {channel}, requests {}",
            counter.load(Ordering::SeqCst)
        );
        assert_eq!(counter.load(Ordering::SeqCst), expected);
    }
    mock.abort();
    let _ = mock.await;
}
