//! `wasmshim:engine/link`, served: a node built with `engine-link` hands this runner its engine's
//! core module, and the runner runs it in an [`EngineInstance`] of its own store, compiling the
//! translations its run-time tier asks for. The runner never learns what the calls mean; the
//! engine retires the same instructions wherever it runs, so a run is the same run as with the
//! in-node engines, only faster where translated code runs.

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use wasmtime::Module;

use wasmshim_cpu_remote::Reply;
use wasmshim_wasmtime::{EngineInstance, HostStats, engine_config};

wasmtime::component::bindgen!({
    path: "../guest-cpu-remote/wit",
    world: "wasmshim:engine/client",
    imports: { default: trappable },
});

use wasmshim::engine::link::Host;

/// The engine a node opened, if it did.
#[derive(Default)]
pub struct EngineLink {
    engine: Option<EngineInstance>,
    reply: Reply,
    /// Calls served, and the wall time spent in them (the engine's run included).
    pub calls: u64,
    /// Calls by service number.
    pub by_service: std::collections::BTreeMap<u32, u64>,
    pub busy: Duration,
    /// Wall time to compile and instantiate the engine's module.
    pub opened_in: Duration,
    /// Where compiled engine modules are kept (the runner's compile cache), if anywhere.
    pub cache: Option<std::path::PathBuf>,
    /// Whether the module came from the cache.
    pub cached: bool,
}

impl EngineLink {
    /// A link no node has opened yet, keeping compiled engine modules in `cache` if given.
    pub fn new(cache: Option<std::path::PathBuf>) -> Self {
        Self {
            cache,
            ..Self::default()
        }
    }

    /// `module` compiled for `engine`, from the cache when it holds it (keyed by the module's
    /// SHA-256 and the engine's compatibility hash, as the node's own artifact is).
    #[allow(unsafe_code)]
    fn compile(&mut self, engine: &wasmtime::Engine, module: &[u8]) -> Result<Module, String> {
        let Some(dir) = &self.cache else {
            return Module::new(engine, module).map_err(|e| e.to_string());
        };
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        std::hash::Hash::hash(&engine.precompile_compatibility_hash(), &mut hasher);
        let key: String = Sha256::digest(module)[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let artifact = dir.join(format!(
            "engine-{key}-{:016x}.cwasm",
            std::hash::Hasher::finish(&hasher)
        ));
        if artifact.is_file() {
            // SAFETY: as for the node's artifact (`load`): the cache directory is the user's own,
            // only this runner writes it, always with `Module::serialize` output for an engine
            // of the same compatibility hash (in the name); wasmtime checks the header and the
            // configuration, and a bad file is compiled again.
            if let Ok(m) = unsafe { Module::deserialize_file(engine, &artifact) } {
                self.cached = true;
                return Ok(m);
            }
        }
        let m = Module::new(engine, module).map_err(|e| e.to_string())?;
        if let Ok(bytes) = m.serialize() {
            let _ = std::fs::create_dir_all(dir);
            let tmp = artifact.with_extension(format!("tmp{}", std::process::id()));
            if std::fs::write(&tmp, bytes).is_ok() {
                let _ = std::fs::rename(&tmp, &artifact);
            }
        }
        Ok(m)
    }

    /// What the engine's host side did: modules compiled, cache hits, compile time.
    pub fn host_stats(&self) -> Option<HostStats> {
        self.engine.as_ref().map(EngineInstance::stats)
    }
}

impl Host for EngineLink {
    fn open(&mut self, module: Vec<u8>) -> wasmtime::Result<Result<(), String>> {
        if self.engine.is_some() {
            return Ok(Err("the engine is open already".into()));
        }
        let t = Instant::now();
        let opened = wasmtime::Engine::new(&engine_config())
            .map_err(|e| e.to_string())
            .and_then(|engine| self.compile(&engine, &module))
            .and_then(|m| EngineInstance::from_module(&m).map_err(|e| e.to_string()));
        self.opened_in = t.elapsed();
        Ok(opened.map(|e| self.engine = Some(e)))
    }

    fn call(
        &mut self,
        service: u32,
        args: Vec<u64>,
        input: Vec<u8>,
    ) -> wasmtime::Result<(Vec<u64>, Vec<u8>)> {
        let Some(engine) = self.engine.as_mut() else {
            wasmtime::bail!("wasmshim:engine/link: a call before open");
        };
        let t = Instant::now();
        engine
            .call(service, &args, &input, &mut self.reply)
            .map_err(|e| wasmtime::format_err!("wasmshim:engine/link: {e}"))?;
        self.calls += 1;
        *self.by_service.entry(service).or_default() += 1;
        self.busy += t.elapsed();
        Ok((
            std::mem::take(&mut self.reply.values),
            std::mem::take(&mut self.reply.output),
        ))
    }
}

pub use wasmshim::engine::link::add_to_linker;
