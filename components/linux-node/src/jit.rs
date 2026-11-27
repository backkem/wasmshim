//! The run-time translation tier's host (feature `jit`): the engine's modules
//! are instantiated through `translate:jit`, "instantiate this module against my memory".
//! Browser builds import it; a host that does not serve it declines, and the node
//! interprets what ahead-of-time translation did not cover, exactly as without the feature.

#![allow(unsafe_code)] // generated bindings

wit_bindgen::generate!({ world: "translate:jit/engine", path: "../../crates/translate-kit/wit" });

use translate::jit::jit::{Error, instantiate, release};

/// `translate:jit` as the engine's [`wasmshim_aarch64_engine::jit::Instantiate`].
#[cfg_attr(feature = "jit-model", allow(dead_code))]
struct HostJit {
    /// The host said `unsupported`: stop asking.
    off: bool,
}

impl wasmshim_aarch64_engine::jit::Instantiate for HostJit {
    fn instantiate(&mut self, module: &[u8], funcs: u32) -> Option<u32> {
        if self.off {
            return None;
        }
        match instantiate(module, funcs) {
            Ok(first) => Some(first),
            Err(Error::Unsupported) => {
                self.off = true;
                None
            }
            // This module only: the engine keeps going.
            Err(Error::Invalid(_) | Error::Declined(_)) => None,
        }
    }

    /// The engine is done with a module; an error is counted by the engine, never retried.
    fn release(&mut self, first: u32, funcs: u32) -> bool {
        release(first, funcs).is_ok()
    }

    fn stopped(&self) -> bool {
        self.off
    }
}

/// Turns the tier on with `policy` (`--jit-policy`), a block trigger at `threshold` if one is
/// given (`--jit-threshold`; `Some(0)`: the tier stays off), within `max_records` live records
/// and `max_funcs` live functions (`--jit-max-records`, `--jit-max-funcs`). A policy with no
/// trigger leaves it off too.
pub fn enable(
    threshold: Option<u32>,
    max_records: u32,
    max_funcs: u32,
    policy: wasmshim_aarch64_engine::jit::Policy,
) {
    let policy = wasmshim_aarch64_engine::jit::Policy {
        threshold: threshold.unwrap_or(policy.threshold),
        max_records,
        max_funcs,
        ..policy
    };
    if threshold == Some(0) || !policy.on() {
        return;
    }
    // Feature `jit-model`: the tier's work counted, nothing it translates run
    // (`wasmshim_aarch64_engine::model`).
    #[cfg(feature = "jit-model")]
    let host: Box<dyn wasmshim_aarch64_engine::jit::Instantiate> =
        Box::new(wasmshim_aarch64_engine::model::Host::default());
    #[cfg(not(feature = "jit-model"))]
    let host: Box<dyn wasmshim_aarch64_engine::jit::Instantiate> = Box::new(HostJit { off: false });
    wasmshim_aarch64_engine::jit::enable(host, policy);
}
