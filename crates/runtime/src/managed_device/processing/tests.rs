use super::*;

fn runtime(path: &std::path::Path) -> ManagedDeviceRuntime {
    let config: crate::Config = serde_json::from_value(serde_json::json!({
        "bridge": {"bridge_id":"native-reply-test"},
        "arkret": {
            "server_url":"https://station.example", "applet_base_url":"https://applet.example",
            "service_did":"did:webvh:zservicescid:applet.example", "trust_domain":"ak:trust_domain:example.net",
            "applet_id":"ak:applet:01904100-0000-7000-8000-bbbbbbbbbbbb", "signing_key_seed_hex":"22".repeat(32),
            "verification_method_fragment":"#key-1", "trusted_server_did":"did:webvh:zstationscid:station.example",
            "applet_namespaces":{"realms":[],"handles":[]},
            "managed_actor_authoring":{"principal_endpoint":"https://applet.example", "key_encryption_key_hex":"33".repeat(32)}
        }
    })).unwrap();
    let store = Arc::new(crate::FileAuthoringStore::new(path.to_owned()).unwrap());
    ManagedDeviceRuntime::new(Arc::new(ArkretEdge::new(Arc::new(config), store).unwrap())).unwrap()
}

#[tokio::test]
async fn provider_claim_and_output_survive_restart_without_duplicate_handoff() {
    let path = std::env::temp_dir().join(format!(
        "arkret-native-reply-{}.redb",
        crate::realm_governance::nonce().unwrap()
    ));
    let ticket = NativeReplyTicket {
        key: "managed-native-reply/v1/test".into(),
        input_digest: canonical_sha256(&"original-input").unwrap(),
        source: None,
    };
    {
        let runtime = runtime(&path);
        assert!(
            runtime
                .save_reply(&ticket, None, ReplyPhase::Ready)
                .await
                .unwrap()
        );
        let (first, second) = tokio::join!(
            runtime.claim_native_reply(&ticket, &"frozen-request"),
            runtime.claim_native_reply(&ticket, &"frozen-request")
        );
        let first = first.unwrap();
        let second = second.unwrap();
        assert_ne!(first.is_some(), second.is_some());
        let claim = first.or(second).unwrap();
        runtime
            .retain_native_reply_output(&claim, "retained reply")
            .await
            .unwrap();
        runtime
            .retain_native_reply_output(&claim, "retained reply")
            .await
            .unwrap();
        assert!(
            runtime
                .retain_native_reply_output(&claim, "changed reply")
                .await
                .is_err()
        );
        let raw = runtime.reply_record(&ticket).await.unwrap().unwrap().0;
        assert!(!raw.contains("retained reply"));
        assert!(
            runtime
                .claim_native_reply(&ticket, &"second-request")
                .await
                .unwrap()
                .is_none()
        );
    }
    {
        let runtime = runtime(&path);
        let (_, record) = runtime.reply_record(&ticket).await.unwrap().unwrap();
        assert!(
            matches!(record.phase, ReplyPhase::Output { text, .. } if text == "retained reply")
        );
        let wrong = NativeReplyTicket {
            key: ticket.key.clone(),
            input_digest: canonical_sha256(&"changed-input").unwrap(),
            source: None,
        };
        assert!(runtime.reply_record(&wrong).await.is_err());
        let event = arkret::EventId::from_digest(arkret::canonical::DigestSuite::Sha256, [19; 32]);
        runtime.finish_native_reply(&ticket, &event).await.unwrap();
        runtime.finish_native_reply(&ticket, &event).await.unwrap();
        let other = arkret::EventId::from_digest(arkret::canonical::DigestSuite::Sha256, [20; 32]);
        assert!(runtime.finish_native_reply(&ticket, &other).await.is_err());
        assert!(
            runtime
                .claim_native_reply(&ticket, &"second-request")
                .await
                .unwrap()
                .is_none()
        );
    }
    std::fs::remove_file(path).unwrap();
}

#[tokio::test]
async fn expired_unknown_provider_cannot_claim_again_or_retain_late_output() {
    let path = std::env::temp_dir().join(format!(
        "arkret-native-reply-{}.redb",
        crate::realm_governance::nonce().unwrap()
    ));
    let ticket = NativeReplyTicket {
        key: "managed-native-reply/v1/unknown".into(),
        input_digest: canonical_sha256(&"input").unwrap(),
        source: None,
    };
    {
        let runtime = runtime(&path);
        runtime
            .save_reply(
                &ticket,
                None,
                ReplyPhase::Started {
                    owner: "original-owner".into(),
                    expires_at: arkret_canonical::Timestamp::now()
                        - jiff::SignedDuration::from_secs(1),
                    request_digest: canonical_sha256(&"request").unwrap(),
                },
            )
            .await
            .unwrap();
    }
    {
        let runtime = runtime(&path);
        assert!(
            runtime
                .claim_native_reply(&ticket, &"request")
                .await
                .unwrap()
                .is_none()
        );
        let claim = NativeReplyClaim {
            ticket,
            owner: "original-owner".into(),
        };
        assert!(
            runtime
                .retain_native_reply_output(&claim, "late response")
                .await
                .is_err()
        );
    }
    std::fs::remove_file(path).unwrap();
}
