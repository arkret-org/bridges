# Bridge adapter contract

The [Arkret v1 specification](https://github.com/arkret-org/arkret/tree/main/spec/v1) is authoritative for wire formats and Applet operations. This page describes this repository's adapter boundary, not a separate wire contract.

- Platform adapters implement the [MessageBridge trait](../crates/messaging/src/lib.rs). Declare the transport via the trait's inbound mode; verify platform callbacks in the platform adapter before dispatch.
- Use the shared [message types](../crates/messaging/src/types.rs), including the optional attachment. Do not reimplement Arkret event authoring in an adapter.
- The [runtime](../crates/runtime/src/lib.rs) owns Applet Edge handling and managed device state. The managed device pulls Arkret content; native content delivery dispatches through the messaging sink. Do not add a parallel endpoint that pushes room messages to an adapter.
- Keep platform protocol details in the adapter. Confirm callers outside this workspace, including Savfox, before deleting any public shared API.

Use the trait and checked-in adapter implementations as the working examples for Rust signatures. Run the adapter tests and the shared messaging or runtime tests when touching those layers.
