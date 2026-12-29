//! Fence local workers using the Service-authenticated current Bot state.
use super::*;
const RETIRED_PREFIX: &str = "managed-retired-device/v1/";
pub(super) fn retirement_key(actor: &ActorId, device_operation: &str) -> Result<String> {
    Ok(format!(
        "{RETIRED_PREFIX}{}",
        canonical_sha256(&(actor, device_operation))?
    ))
}

impl ManagedDeviceRuntime {
    pub(super) async fn is_retired_device(&self, actor: &ActorId, operation: &str) -> Result<bool> {
        Ok(self
            .read(&retirement_key(actor, operation)?)
            .await?
            .is_some())
    }
    pub(super) async fn endpoint_active(
        &self,
        device: &ManagedDevice,
    ) -> std::result::Result<bool, &'static str> {
        use arkret_models_applet::RealmActorStatusSetPayloadState::Active;
        let state = self
            .control_state(&device.actor_id)
            .await
            .map_err(|_| "control_query")?;
        let (_, _, record) = self
            .accepted_device_record(device)
            .await
            .map_err(|_| "device_material")?;
        Ok(state.governance_status == Active
            && state.owner_status == Active
            && state
                .active_endpoint_keys
                .contains(&payload(&record).map_err(|_| "device_material")?)
            && state.registration_ref
                == crate::managed_authoring::creation_payload(&record.creation)
                    .map_err(|_| "device_material")?
                    .registration_ref)
    }
}
