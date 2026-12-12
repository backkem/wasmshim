//! Links the empty ahead-of-time translation object the node's engine looks up: a component that
//! embeds the node links it itself (the node's own build script links it only into the plain
//! node).
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("wasm32") {
        return;
    }
    let out = std::path::PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let path = out.join("linux-aot-empty.o");
    let (bytes, _) = wasmshim_aarch64_translate::aot::object(&[]);
    std::fs::write(&path, bytes).expect("write the empty AOT object");
    println!("cargo:rustc-link-arg={}", path.display());
}
