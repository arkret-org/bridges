//! Local hints from accepted installation results, never another authority rail.

use arkret_models_applet::AppletInstallResponseBody;
use arkret_models_applet::applet_installation_authority::AppletAuthorityMaterialRequestBody;
#[cfg(test)]
use arkret_models_applet::{
    AppletRegistrationPayload,
    applet_installation_authority::{
        AppletAuthorityMaterialResponseBody, AppletInstallationCurrentBinding,
    },
    exact_current_state::{ExactCurrentState, ExactCurrentStateReadResponseBody},
};
use arkret_models_kernel::governance::grant_constraint::CapabilityGrant;

use super::*;
#[cfg(test)]
use crate::installation_grant::source_grant;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationHint {
    effective_scope: ScopeRef,
    outcome: AppletInstallResponseBody,
}

impl crate::managed_actor_authoring::DeviceValue for InstallationHint {
    const PREFIX: &'static str = "managed-installation-source/v1/";
}

fn hint_key(applet: &str, service: &arkret::DidCoreId, scope: &ScopeRef) -> Result<String> {
    Ok(format!(
        "managed-installation-source/v1/{}",
        canonical_sha256(&(applet, service, scope))?
    ))
}

fn source_request(
    applet: &str,
    scope: &ScopeRef,
    creation_scope: &ScopeRef,
    creation_source: Option<&arkret::GrantId>,
    hint: Option<&InstallationHint>,
) -> Result<(
    AppletAuthorityMaterialRequestBody,
    Option<(arkret::EventId, arkret::Hash)>,
)> {
    if scope.require_realm_id()? != creation_scope.require_realm_id()? {
        return Err(invalid(
            "installation source must stay in the actor's Realm",
        ));
    }
    if scope == creation_scope && hint.is_none() {
        let creation_source = creation_source.ok_or_else(|| {
            invalid("a replacement Service requires its own accepted installation outcome")
        })?;
        return Ok((
            AppletAuthorityMaterialRequestBody {
                effective_scope: scope.clone(),
                grant_ids: vec![creation_source.clone()],
            },
            None,
        ));
    }
    let hint = hint.ok_or_else(|| {
        invalid("another scope requires its actual accepted installation outcome")
    })?;
    if &hint.effective_scope != scope || hint.outcome.applet_id.as_str() != applet {
        return Err(invalid(
            "installation hint belongs to another Applet or scope",
        ));
    }
    let id =
        hint.outcome.capability_grant_refs.first().ok_or_else(|| {
            invalid("accepted installation outcome has no capability grant source")
        })?;
    Ok((
        AppletAuthorityMaterialRequestBody {
            effective_scope: scope.clone(),
            grant_ids: vec![id.clone()],
        },
        Some((
            hint.outcome.registration_event_ref.clone(),
            hint.outcome.registration_epoch.clone(),
        )),
    ))
}

impl ManagedDeviceRuntime {
    /// Remember the result returned by an actual installation operation for a
    /// second scope or replacement Service. The host passes the exact SDK install
    /// result before starting that Service's managed business work. This is a
    /// local source hint, not proof of membership in
    /// the installation aggregate or a cached business allow. Every use reads
    /// fresh exact material; the Station still enforces the exact installation.
    pub async fn remember_installation_outcome(
        &self,
        effective_scope: &ScopeRef,
        outcome: &AppletInstallResponseBody,
    ) -> Result<()> {
        let hint = InstallationHint {
            effective_scope: effective_scope.clone(),
            outcome: outcome.clone(),
        };
        self.read_installation_hint(&hint).await?;
        let key = hint_key(
            self.edge.applet_id(),
            self.edge.service_actor_id(),
            effective_scope,
        )?;
        let current = self.read(&key).await?;
        let next = self.store.seal(&key, &hint)?;
        if !self.cas(&key, current, next).await? {
            return Err(invalid(
                "installation source changed concurrently; retry the same outcome",
            ));
        }
        Ok(())
    }

    async fn read_installation_hint(&self, hint: &InstallationHint) -> Result<CapabilityGrant> {
        if !matches!(hint.effective_scope, ScopeRef::Realm { .. })
            || hint.outcome.applet_id.as_str() != self.edge.applet_id()
            || hint.outcome.service_id != *self.edge.service_actor_id()
        {
            return Err(invalid(
                "installation hint belongs to another Applet or scope",
            ));
        }
        let id = hint.outcome.capability_grant_refs.first().ok_or_else(|| {
            invalid("accepted installation outcome has no capability grant source")
        })?;
        self.exact_source_grant(
            &hint.effective_scope,
            id,
            Some((
                &hint.outcome.registration_event_ref,
                &hint.outcome.registration_epoch,
            )),
        )
        .await
    }

    pub(super) async fn subject_installation_source(
        &self,
        device: &ManagedDevice,
    ) -> Result<arkret::GrantId> {
        let original = self.edge.retained_managed_actor(&device.actor_id)?;
        let creation = crate::managed_authoring::creation_payload(
            crate::managed_authoring::creation_event(&original)?,
        )?;
        let key = hint_key(
            self.edge.applet_id(),
            self.edge.service_actor_id(),
            &device.effective_scope,
        )?;
        let hint = self
            .read(&key)
            .await?
            .map(|raw| self.store.open::<InstallationHint>(&key, &raw))
            .transpose()?;
        let (request, mut registration) = source_request(
            self.edge.applet_id(),
            &device.effective_scope,
            &creation.creation_scope,
            (creation.service_id == *self.edge.service_actor_id())
                .then_some(&creation.creation_authorization_ref),
            hint.as_ref(),
        )?;
        if registration.is_none() {
            let arkret::RealmActorMaterial::Event {
                producer_signer_fact,
                ..
            } = &original.authoring_context.material.material
            else {
                return Err(invalid("creation source lost its original signer fact"));
            };
            let arkret_models_kernel::authority_commit::HistoricalProducerSignerFact::Service(fact) =
                producer_signer_fact
            else {
                return Err(invalid(
                    "creation source requires its historical Service fact",
                ));
            };
            registration = Some((
                creation.registration_ref,
                fact.key.registration_epoch.clone(),
            ));
        }
        Ok(self
            .exact_source_grant(
                &device.effective_scope,
                &request.grant_ids[0],
                registration.as_ref().map(|(event, epoch)| (event, epoch)),
            )
            .await?
            .id)
    }

    pub(super) async fn exact_source_grant(
        &self,
        scope: &ScopeRef,
        id: &arkret::GrantId,
        registration: Option<(&arkret::EventId, &arkret::Hash)>,
    ) -> Result<CapabilityGrant> {
        let route = self.edge.realm_route(scope.require_realm_id()?).await?;
        self.edge
            .source_grant(&route, scope, id, registration)
            .await
    }
}

#[cfg(test)]
mod tests;
