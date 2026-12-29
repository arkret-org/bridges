use super::*;

pub async fn run_message_bridge<M, F>(config: runtime::Config, factory: F) -> Result<()>
where
    M: MessageBridge,
    F: FnOnce(Arc<MessageContext>) -> Result<M>,
{
    let instance = bridge_tenant(&config);
    if instance.trim().is_empty() || instance.trim() != instance || instance.contains("CHANGE_ME") {
        return Err(BridgeError::Config(
            "bridge.tenant_id must be present without surrounding whitespace".into(),
        ));
    }
    arkret_wire::validate_bounded_non_typed_identifier(&instance, 256).map_err(|_| {
        BridgeError::Config("bridge.tenant_id must identify the external instance".into())
    })?;
    Box::pin(runtime::run_bridge(
        config,
        move |core_ctx: Arc<BridgeContext>| {
            let store = Arc::new(MessageStore::new(
                core_ctx.db.clone(),
                bridge_protocol(&core_ctx.config),
                bridge_tenant(&core_ctx.config),
            )?);
            let messaging_config = messaging_config(&core_ctx.config)?;
            // Apply any static channel↔realm mappings from configuration so a bridge
            // is operable out of the box without hand-written SQL.
            for mapping in &messaging_config.mappings {
                store.upsert_channel_realm(
                    &mapping.app_channel,
                    &mapping.realm_id,
                    mapping.alias.as_deref(),
                )?;
            }
            let ctx = Arc::new(MessageContext::new(core_ctx, store, M::INBOUND_MARKDOWN)?);
            let user = Arc::new(factory(ctx.clone())?);
            ctx.core().set_resolver(Arc::new(MessageResolver::new(
                ctx.store.clone(),
                &ctx.core().config,
                user.capabilities().max_native_attachments > 0,
            )));
            Ok(MessageAdapter { user, ctx })
        },
    ))
    .await
}

pub(crate) fn provider_config<C: serde::de::DeserializeOwned>(
    config: &mut runtime::Config,
) -> anyhow::Result<C> {
    let app = match config.app.take() {
        Value::Null => json!({}),
        value => value,
    };
    fn validate_fields(value: &Value) -> anyhow::Result<()> {
        match value {
            Value::Object(fields) => {
                for field in fields.values() {
                    validate_fields(field)?;
                }
            }
            Value::Array(items) => {
                for item in items {
                    validate_fields(item)?;
                }
            }
            Value::String(s) => {
                anyhow::ensure!(!s.trim().is_empty(), "config.app contains a blank field")
            }
            _ => {}
        }
        Ok(())
    }
    validate_fields(&app)?;
    serde_json::from_value(app).map_err(|e| {
        let message = e.to_string();
        if message.starts_with("missing field ") {
            anyhow::anyhow!("config.app {message}")
        } else {
            anyhow::anyhow!("config.app contains an invalid field or value")
        }
    })
}

/// Parse the same product and adapter fields used by the CLI, without opening
/// a database or treating sample credentials as deployment authority.
pub fn check_sample<C: serde::de::DeserializeOwned>(path: &str) -> anyhow::Result<()> {
    let mut config = runtime::Config::load(path)?;
    messaging_config(&config)?;
    messaging_bridge_config(&config)?;
    AppletId::new(config.arkret.applet_id.clone())?;
    config
        .arkret
        .managed_actor_authoring
        .device
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("missing sample Device actions"))?
        .validate()?;
    provider_config::<C>(&mut config)?;
    Ok(())
}

/// Generate the shared CLI entry point and a typed check for the shipped sample.
#[macro_export]
macro_rules! declare_bridge {
    ($config:ty, $about:literal, $route:literal, $factory:expr $(,)?) => {
        $crate::declare_bridge!($config, $about, $factory);
        #[cfg(all(test, feature = "sqlite"))]
        #[tokio::test]
        async fn rejects_missing_and_forged_callback_credentials() {
            $crate::test_support::rejects_invalid_callbacks::<$config, _, _>(
                concat!(env!("CARGO_MANIFEST_DIR"), "/config/config.sample.yaml"),
                $route,
                $factory,
            )
            .await;
        }
    };
    ($config:ty, $about:literal, $factory:expr $(,)?) => {
        #[tokio::main]
        async fn main() -> anyhow::Result<()> {
            Box::pin($crate::bridge_main::<$config, _, _>($about, $factory)).await
        }
        #[test]
        fn sample_configuration() -> anyhow::Result<()> {
            $crate::check_sample::<$config>(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/config/config.sample.yaml"
            ))
        }
    };
}

/// Run the bridge CLI with a provider-specific configuration and constructor.
pub async fn bridge_main<C, M, F>(about: &str, factory: F) -> anyhow::Result<()>
where
    C: serde::de::DeserializeOwned,
    M: MessageBridge,
    F: FnOnce(C, Arc<MessageContext>) -> Result<M>,
{
    // Use the invoked binary name (e.g. `arkret-bridge-slack`) for help/version
    // output instead of hardcoding one shared name here.
    let bin_name = std::env::args()
        .next()
        .as_deref()
        .map(std::path::Path::new)
        .and_then(|p| p.file_stem())
        .and_then(|s| s.to_str())
        .unwrap_or("arkret-bridge")
        .to_owned();
    let matches = clap::Command::new(bin_name)
        .version(env!("CARGO_PKG_VERSION"))
        .about(about.to_owned())
        .arg(
            clap::Arg::new("config")
                .short('c')
                .long("config")
                .value_name("FILE")
                .help("Configuration file path (.yaml)")
                .default_value("config.yaml"),
        )
        .subcommand(
            clap::Command::new("reconcile")
                .about("Resolve one outbound attempt offline using a verified vendor decision")
                .arg(clap::Arg::new("channel").required(true))
                .arg(clap::Arg::new("event").required(true))
                .arg(
                    clap::Arg::new("attempt")
                        .required(true)
                        .value_parser(clap::value_parser!(i64)),
                )
                .arg(
                    clap::Arg::new("receipt")
                        .long("receipt")
                        .value_name("APP_MESSAGE_ID"),
                )
                .arg(
                    clap::Arg::new("media-receipts")
                        .long("media-receipts")
                        .value_delimiter(',')
                        .value_name("ID,ID,..."),
                )
                .arg(
                    clap::Arg::new("rejected")
                        .long("rejected")
                        .action(clap::ArgAction::SetTrue),
                )
                .group(
                    clap::ArgGroup::new("resolution")
                        .args(["receipt", "media-receipts", "rejected"])
                        .required(true),
                ),
        )
        .get_matches();
    let config_path = matches
        .get_one::<String>("config")
        .expect("config has a default value");

    let mut config = runtime::Config::load(config_path)?;
    runtime::logging::init(&config.logging);
    if let Some(args) = matches.subcommand_matches("reconcile") {
        let channel =
            MessageChannel::configured(&config, args.get_one::<String>("channel").unwrap())?;
        let event = args.get_one::<String>("event").unwrap();
        let attempt = *args.get_one::<i64>("attempt").unwrap();
        let receipt = if let Some(ids) = args.get_many::<String>("media-receipts") {
            let ids: Vec<_> = ids.cloned().collect();
            anyhow::ensure!(
                channel.protocol == "telegram"
                    && ids.len() <= 10
                    && ids
                        .iter()
                        .all(|s| s.parse::<i32>().is_ok_and(|v| v > 0 && v.to_string() == *s)),
                "invalid Telegram receipt list"
            );
            Some(AppMessageRef::Media(ids))
        } else {
            args.get_one::<String>("receipt")
                .cloned()
                .map(AppMessageRef::Single)
        };
        anyhow::ensure!(
            attempt > 0 && receipt.as_ref().is_none_or(AppMessageRef::valid),
            "invalid attempt or receipt"
        );
        let encoded = receipt
            .map(|value| serde_json::to_string(&value))
            .transpose()?;
        let store = runtime::run_blocking(move || {
            let db = runtime::db::DatabaseManager::connect(&config.database)?;
            MessageStore::new(
                Arc::new(db),
                bridge_protocol(&config),
                bridge_tenant(&config),
            )
        })
        .await?;
        Arc::new(store)
            .reconcile(channel, event, attempt, encoded.as_deref())
            .await?;
        return Ok(());
    }

    reject_sample_values(&config.app)?;
    let app_config = provider_config::<C>(&mut config)?;
    run_message_bridge(config, move |ctx| factory(app_config, ctx)).await?;
    Ok(())
}

// Example files remain parseable for schema checks. Never deploy their credentials.
fn reject_sample_values(value: &Value) -> anyhow::Result<()> {
    match value {
        Value::Object(fields) => {
            for (k, v) in fields {
                anyhow::ensure!(
                    !k.contains("CHANGE_ME"),
                    "replace the config.app sample identifiers"
                );
                reject_sample_values(v)?;
            }
        }
        Value::Array(items) => {
            for v in items {
                reject_sample_values(v)?;
            }
        }
        Value::String(s) => anyhow::ensure!(
            !s.contains("CHANGE_ME")
                && !matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "changeme" | "replace_me" | "your_token_here"
                ),
            "replace the config.app sample credentials"
        ),
        _ => {}
    }
    Ok(())
}

#[test]
fn rejects_nested_sample_credentials_without_disclosing_values() {
    for value in [
        json!({"entries":[{"key":"cli_CHANGE_ME_secret"}]}),
        json!({"CHANGE_ME_chat":"id"}),
        json!("-----BEGIN PRIVATE KEY-----\nCHANGE_ME\n"),
    ] {
        let error = reject_sample_values(&value).unwrap_err();
        assert!(!error.to_string().contains("CHANGE_ME"));
    }
    reject_sample_values(&json!({"key":"configured"})).unwrap();
}
