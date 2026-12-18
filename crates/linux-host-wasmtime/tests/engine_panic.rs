//! A panic in the engine module reaches its host in words: the call fails with the panic's
//! message, not only with a trap.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu_remote::{Reply, service};

#[test]
fn a_panic_in_the_engine_is_said_by_its_host() {
    let p = Pair::new(Tier::Aot);
    let err = p
        .remote()
        .with_link(|e| e.call(service::READ, &[999, 0], &[], &mut Reply::default()))
        .expect_err("no address space 999");
    let said = err.to_string();
    assert!(
        said.contains("the engine panicked:") && said.contains("no such address space"),
        "{said}"
    );
}
