//! Client and engine say which version of their services they speak: a node checks once that
//! its engine speaks its own, and a service the engine does not know is refused in a reply the
//! client recognises, never answered with nothing.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu_remote::{Reply, abi, service};

#[test]
fn the_engine_speaks_its_clients_version() {
    let p = Pair::new(Tier::Aot);
    assert_eq!(p.remote().check_version(), Ok(()));
}

#[test]
fn a_service_the_engine_does_not_know_is_refused() {
    let p = Pair::new(Tier::Aot);
    let mut reply = Reply::default();
    p.remote()
        .with_link(|e| e.call(999, &[], &[], &mut reply))
        .expect("a refusal, not a trap");
    assert_eq!(reply.values, [abi::UNKNOWN, 999]);
    // Its neighbour, which the engine knows, answers as ever.
    let mut reply = Reply::default();
    p.remote()
        .with_link(|e| e.call(service::VERSION, &[], &[], &mut reply))
        .expect("an answer");
    assert_eq!(reply.values, [abi::VERSION]);
}

#[test]
#[should_panic(expected = "the engine does not know service 999")]
fn the_client_stops_at_a_refused_service() {
    let p = Pair::new(Tier::Aot);
    p.remote().call(999, &[], &[], |_| ());
}
