//! Kubo IPFS RPC client.
//!
//! All APIs here require a running Kubo daemon and are native-only.
//! Enabled with the `kubo` feature flag.

#![allow(dead_code)]

#[cfg(all(not(target_arch = "wasm32"), feature = "kubo"))]
#[allow(clippy::module_inception)]
mod kubo;
#[cfg(all(not(target_arch = "wasm32"), feature = "kubo"))]
mod pinning;
#[cfg(all(not(target_arch = "wasm32"), feature = "kubo"))]
mod resolver;

#[cfg(all(not(target_arch = "wasm32"), feature = "kubo"))]
pub use kubo::{IpnsPublishOptions, KuboClient, KuboKey, DEFAULT_KUBO_TIMEOUT};
#[cfg(all(not(target_arch = "wasm32"), feature = "kubo"))]
pub use pinning::{
    delete_local_pins_named_in_background, delete_remote_pins_named_in_background,
    in_flight_pin_name, remote_pin_replace_named, PinCleanupRequest, PinCleanupScheduler,
};
#[cfg(all(not(target_arch = "wasm32"), feature = "kubo"))]
pub use resolver::KuboDidResolver;
