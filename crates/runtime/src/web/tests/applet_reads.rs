//! Direct handler contract tests. The HTTP authentication and authorization
//! gates are exercised separately, not by this resolver fixture.
use arkret::{ActorId, RealmId};
use arkret_models_applet::AppletProtocolMetadata;

use super::*;
use crate::{AppletResolver, ResolvedActor, ResolvedLocation, ResolvedRealm};

fn event(byte: u8) -> arkret::EventId {
    arkret::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [byte; 32])
}

fn realm() -> RealmId {
    RealmId::from_event_id(&event(1))
}

fn actor() -> ActorId {
    ActorId::realm(arkret_wire::RealmActorId::from_creation(realm(), &event(2)))
}

struct Directory;

impl AppletResolver for Directory {
    fn resolve_actor(&self, raw: &str) -> Option<ResolvedActor> {
        (raw == arkret::canonical::canonical_json_string(&actor()).unwrap()).then(|| {
            ResolvedActor {
                actor_id: actor(),
                display_name: Some("Taylor".into()),
                external_ref: None,
            }
        })
    }

    fn resolve_location(
        &self,
        _: &str,
        _: Option<&str>,
        _: &str,
    ) -> crate::Result<Option<ResolvedLocation>> {
        panic!("unexpected location lookup")
    }

    fn resolve_realm(&self, _: &str) -> Option<ResolvedRealm> {
        panic!("unexpected realm lookup")
    }

    fn resolve_protocol(&self, _: &str) -> Option<AppletProtocolMetadata> {
        panic!("unexpected protocol lookup")
    }
}

fn handler() -> (BridgeAppletHandler, Config) {
    let dir = tempfile::tempdir().unwrap();
    let store = crate::FileAuthoringStore::new(dir.path().join("journal.redb")).unwrap();
    let config = applet_web_config();
    let edge = crate::ArkretEdge::new(Arc::new(config.clone()), Arc::new(store)).unwrap();
    let authority = DidAuthority::new(config.arkret.trust_domain.clone()).unwrap();
    (
        BridgeAppletHandler::new(&edge, Some(Arc::new(Directory)), Arc::new(authority)).unwrap(),
        config,
    )
}

#[test]
fn ping() {
    let (handler, config) = handler();
    let pong = AppletHandler::ping(&handler).unwrap();
    assert_eq!(pong.applet_id.as_str(), config.arkret.applet_id.as_str());
    assert_eq!(
        pong.service_id,
        project_did_to_core_id(&config.arkret.service_did).unwrap()
    );
    assert_eq!(
        pong.protocol_version,
        arkret_wire::ServiceProtocolVersion::V1
    );
    println!(
        "BridgeAppletHandler::ping {}",
        ServiceOperationId::EDGE_APPLET_READ_PING_V1
    );
}

#[test]
fn describe() {
    let (handler, config) = handler();
    let body = AppletHandler::describe(&handler).unwrap();
    body.validate().unwrap();
    assert!(!body.development_mode);
    assert_eq!(body.service_kind, arkret::ServiceKind::AppletService);
    assert_eq!(
        body.service_id,
        project_did_to_core_id(&config.arkret.service_did).unwrap()
    );
    assert_eq!(body.trust_domain, config.arkret.trust_domain);
    println!(
        "BridgeAppletHandler::describe {}",
        ServiceOperationId::EDGE_APPLET_READ_DESCRIBE_V1
    );
}

#[test]
fn resolve_actor() {
    let (handler, _) = handler();
    let raw = arkret::canonical::canonical_json_string(&actor()).unwrap();
    let view = AppletHandler::resolve_actor(&handler, &raw).unwrap();
    view.validate().unwrap();
    assert_eq!(view.actor_id, Some(actor()));
    assert_eq!(view.display_name.as_deref(), Some("Taylor"));
    let other = ActorId::realm(arkret_wire::RealmActorId::from_creation(realm(), &event(3)));
    let missing = AppletHandler::resolve_actor(
        &handler,
        &arkret::canonical::canonical_json_string(&other).unwrap(),
    )
    .unwrap();
    missing.validate().unwrap();
    assert!(!missing.exists);
    println!(
        "BridgeAppletHandler::resolve_actor {}",
        ServiceOperationId::EDGE_APPLET_ACTOR_READ_RESOLVE_V1
    );
}
