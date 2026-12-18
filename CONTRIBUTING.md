# Contributing

Thanks for looking. This is an experimental project, so the bar is "small, tested and
deterministic", not "finished".

## Set up

Rust comes from `rust-toolchain.toml`. `wasm-tools` 1.261.0 validates the built node,
`wasmtime` 50.0.1 runs a test built as wasm, and `curl` downloads image artifacts:

```sh
cargo install --locked wasm-tools@1.261.0 wasmtime-cli@50.0.1
```

## Before you open a pull request

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test
# the EROFS reader's bounds where `usize` is 32 bits
CARGO_TARGET_WASM32_WASIP2_RUNNER=wasmtime cargo test --target wasm32-wasip2 -p wasmshim-linux-erofs --test bounds
cargo xtask build         # the node builds and validates as a component
cargo xtask check-deps    # the layers still point one way
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace   # the docs build, links included
```

## What we look for

- **Determinism is a feature, flakiness is a bug.** No wall clock, no host randomness, no
  `HashMap` order in anything a guest can observe.
- **A guest never panics the host side.** System-call arguments, guest pointers and lengths,
  ELF files and images are untrusted. Bad input is an errno or a fault, never an `unwrap`.
- **Follow Linux, and say where you do not.** Cite the man page or the kernel source for a
  behaviour, and write down what is not modelled. What rests on neither is marked "gk"
  (general knowledge, not checked against a source or a reference machine) until it is.
- **Respect the layers** (`cargo xtask check-deps`). Execution (`wasmshim-cpu*`,
  `wasmshim-aarch64*`) never depends on the Linux side or on `wasmshim-kernel`; `wasmshim-kernel`
  depends only on `wasmshim-cpu`; a personality never names a CPU.
- **Interpreter and translator agree.** A change to one comes with the other, and the
  differential test (`crates/cpu-aarch64-translate/tests/differential.rs`) covers it.
- **`unsafe` stays where it is**, each block with a `SAFETY` comment: the engine's dispatch
  and state files (`crates/cpu-aarch64-engine`), the engine module's glue
  (`crates/cpu-aarch64-engine-module`), the runner's loads of what it compiled before
  (`wasmtime`'s `deserialize_file`, in `crates/linux-run`), and generated bindings.

## License

Contributions are accepted under the project's dual license, MIT or Apache-2.0, without
additional terms.
