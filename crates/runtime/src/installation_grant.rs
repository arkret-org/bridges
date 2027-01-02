use arkret::ScopeRef;
use arkret_models_applet::AppletRegistrationPayload;
use arkret_models_applet::applet_installation_authority::{
    AppletAuthorityMaterialRequestBody, AppletAuthorityMaterialResponseBody,
    AppletInstallationCurrentBinding,
};
use arkret_models_applet::exact_current_state::{
    ExactCurrentState, ExactCurrentStateReadResponseBody,
};
use arkret_models_kernel::governance::grant_constraint::{
    CapabilityGrant, CapabilityGrantStatus, GrantConstraintEffect, GrantConstraintKind,
    GrantConstraintSubkind,
};

use crate::{BridgeError, Result};

fn invalid(detail: impl std::fmt::Display) -> BridgeError {
    BridgeError::Database(detail.to_string())
}

/// Candidate discovery uses the same global lifetime as the Station. Action
/// constraints, approval and lineage are rechecked by the governing Station.
pub(crate) fn active_at(grant: &CapabilityGrant, now: arkret_canonical::Timestamp) -> bool {
    grant.status == CapabilityGrantStatus::Active
        && grant
            .constraints
            .iter()
            .filter(|c| {
                c.constraint_kind == GrantConstraintKind::Temporal
                    && c.effect == GrantConstraintEffect::Allow
                    && c.applies_to_actions.is_empty()
                    && c.recurrence.is_none()
            })
            .all(|c| {
                c.not_before.is_none_or(|start| start <= now)
                    && c.expires_at.is_none_or(|end| now < end)
            })
}

/// Check current registration and grant evidence. Callers needing an original
/// installation source must additionally use an independently retained hint.
/// `current_binding` alone does not prove that an arbitrary business parent
/// belongs to the installation aggregate; the hint comes from its actual
/// install outcome, or from an already accepted creation's authorization ref.
pub(crate) fn source_grants(
    applet: &arkret::AppletId,
    service: &arkret::DidCoreId,
    request: &AppletAuthorityMaterialRequestBody,
    material: &AppletAuthorityMaterialResponseBody,
    registration: Option<(&arkret::EventId, &arkret::Hash)>,
) -> Result<Vec<CapabilityGrant>> {
    material.validate_for_request(applet, request)?;
    let AppletInstallationCurrentBinding::Active {
        registration_ref,
        registration_epoch,
        service_id,
    } = &material.current_binding
    else {
        return Err(BridgeError::App(
            "exact Applet installation is inactive".into(),
        ));
    };
    let original = material
        .registration
        .as_ref()
        .ok_or_else(|| invalid("missing registration for grant material"))?;
    let payload: AppletRegistrationPayload =
        serde_json::from_value(serde_json::to_value(&original.event.payload)?)?;
    if service_id != service
        || payload.service_id != *service
        || payload.applet_id != *applet
        || &payload.registration_epoch != registration_epoch
        || registration_ref.event_id != original.event.event_id
        || registration_ref.commit_id != original.commit.commit_id
        || registration_ref.stream_ref != original.commit.stream_ref
        || registration_ref.stream_position != original.commit.stream_position
        || registration.is_some_and(|(event, epoch)| {
            event != &registration_ref.event_id || epoch != registration_epoch
        })
    {
        return Err(invalid(
            "installation source differs from its current registration",
        ));
    }
    // SDK validation binds the full set of originals and unique current rows.
    // A revoked sibling cannot authorize business, nor hide an active sibling.
    let mut grants = Vec::new();
    let now = arkret_canonical::Timestamp::now();
    for entry in &material.current_states {
        let ExactCurrentStateReadResponseBody::Present {
            current_state: ExactCurrentState::CapabilityGrant(row),
            ..
        } = entry
        else {
            continue;
        };
        let mut bindings = row.value.constraints.iter().filter(|constraint| {
            constraint.constraint_kind == GrantConstraintKind::AuthorityControl
                && constraint.constraint_subkind == Some(GrantConstraintSubkind::AppletAuthority)
        });
        if row.selector.grant_id != row.value.id
            || bindings
                .next()
                .and_then(|binding| binding.registration_epoch.as_ref())
                != Some(registration_epoch)
            || bindings.next().is_some()
        {
            return Err(invalid(
                "installation grant differs from the active registration",
            ));
        }
        if active_at(&row.value, now) {
            grants.push(row.value.clone());
        }
    }
    if grants.is_empty() {
        return Err(BridgeError::App(
            "installation source grant is not active".into(),
        ));
    }
    grants.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(grants)
}

pub(crate) async fn verified_source_grant(
    edge: &crate::ArkretEdge,
    route: &crate::realm_governance::RealmRoute,
    scope: &ScopeRef,
    id: &arkret::GrantId,
    registration: Option<(&arkret::EventId, &arkret::Hash)>,
) -> Result<CapabilityGrant> {
    let request = AppletAuthorityMaterialRequestBody {
        effective_scope: scope.clone(),
        grant_ids: vec![id.clone()],
    };

    verified_source_grants(edge, route, &request, registration)
        .await?
        .pop()
        .ok_or_else(|| invalid("installation source has no exact current grant"))
}

pub(crate) async fn verify_installation_outcome(
    edge: &crate::ArkretEdge,
    scope: &ScopeRef,
    outcome: &arkret_models_applet::AppletInstallResponseBody,
) -> Result<Vec<CapabilityGrant>> {
    if &outcome.applet_id != edge.applet_identifier()
        || &outcome.service_id != edge.service_actor_id()
    {
        return Err(invalid("installation belongs to another Applet or Service"));
    }
    let request = AppletAuthorityMaterialRequestBody {
        effective_scope: scope.clone(),
        grant_ids: outcome.capability_grant_refs.clone(),
    };
    request.validate()?;
    let route = edge.realm_route(scope.require_realm_id()?).await?;
    verified_source_grants(
        edge,
        &route,
        &request,
        Some((&outcome.registration_event_ref, &outcome.registration_epoch)),
    )
    .await
}

async fn verified_source_grants(
    edge: &crate::ArkretEdge,
    route: &crate::realm_governance::RealmRoute,
    request: &AppletAuthorityMaterialRequestBody,
    registration: Option<(&arkret::EventId, &arkret::Hash)>,
) -> Result<Vec<CapabilityGrant>> {
    request.validate()?;
    let material = route
        .client
        .applet_authority_material(edge.applet_identifier(), request)
        .await
        .map_err(|error| match error {
            arkret::http_client::Error::Api {
                status: 401 | 403 | 404,
                ..
            } => BridgeError::App("installation not visible".into()),
            other => BridgeError::from(other),
        })?;
    let original = material
        .registration
        .as_ref()
        .ok_or_else(|| invalid("missing registration for grant material"))?;
    let commits: Vec<_> = std::iter::once(&original.commit)
        .chain(material.grant_events.iter().map(|pair| &pair.commit))
        .collect();
    let keys = garth::historical_station_keys::fetch_historical_station_keys_for_commits(
        &route.client,
        &route.bundle,
        &commits,
    )
    .await
    .map_err(|error| invalid(error.to_string()))?;
    for original in std::iter::once(original).chain(&material.grant_events) {
        route
            .authority
            .verify_committed_item(
                &arkret::CommittedEventFullView {
                    event: original.event.clone(),
                    commit: original.commit.clone(),
                },
                &keys,
            )
            .map_err(|error| invalid(error.to_string()))?;
    }
    if material.current_states.iter().any(|row| {
        !matches!(row, ExactCurrentStateReadResponseBody::Present { governance_generation, .. }
                if *governance_generation == route.authority.current_generation())
    }) {
        return Err(invalid(
            "installation current belongs to another governance cut",
        ));
    }
    source_grants(
        &arkret::AppletId::new(edge.applet_id())?,
        edge.service_actor_id(),
        request,
        &material,
        registration,
    )
}
