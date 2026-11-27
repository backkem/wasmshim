//! `translate:jit`, declined: a node built with its `jit` feature imports it, and this runner
//! answers every call `unsupported`. The engine then runs what was translated ahead of time
//! and interprets the rest, with the same results as with any host that serves the tier
//! (nothing a guest observes depends on it), so `wasmshim-run` is the reference a host that
//! does serve it is compared with. wasmtime gives a host no handle on a component's memory and
//! table, which instantiating a module against them would need.

wasmtime::component::bindgen!({
    path: "../translate-kit/wit",
    world: "translate:jit/engine",
});

use translate::jit::jit::{Error, Host};

/// The host side of `translate:jit` that declines.
#[derive(Default)]
pub struct Decline;

impl Host for Decline {
    fn instantiate(&mut self, module: Vec<u8>, funcs: u32) -> Result<u32, Error> {
        let _ = (module, funcs);
        Err(Error::Unsupported)
    }

    /// Never called (no module was instantiated); every range is unknown here.
    fn release(&mut self, first: u32, funcs: u32) -> Result<(), Error> {
        Err(Error::Invalid(format!(
            "no module at {first} ({funcs} functions)"
        )))
    }
}

pub use translate::jit::jit::add_to_linker;
