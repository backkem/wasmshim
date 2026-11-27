//! The run-time translation tier: code that ahead-of-time translation did
//! not cover is translated while the guest runs, the way Rosetta 2 pairs install-time
//! translation with a just-in-time translator for what it could not see (generated code, paths
//! no profile took).
//!
//! The engine counts the executions of every block its interpreter runs. When one reaches
//! [`Policy::threshold`], it asks the tier ([`Tier::hot`]); the tier translates the block's page
//! with every hot entry it knows of that page plus the page's warm neighbours (blocks that ran
//! at least [`Policy::warm`] times), in exactly the shape of an ahead-of-time translation (the
//! front half's page translation, [`crate::module::page_module`]), and the host instantiates
//! the module against the engine's memory and table ([`Instantiate`]). The engine then installs
//! the entries ([`Installed`]) as it installs ahead-of-time ones, with the page's code version.
//!
//! * **Invisible.** The translation is the same code an ahead-of-time build of the same page
//!   and entries would link, so it retires exactly the instructions the interpreter would and
//!   stops at the same points; only wall time changes. A host that declines costs nothing but
//!   speed.
//! * **The translation cache** is keyed by page content ([`crate::aot::page_key`]): the same
//!   bytes mapped elsewhere (another process, a re-mapped library, a JIT that wrote the same
//!   code again) reuse the compiled functions without a compile.
//! * **Reclaimed.** Each translation counts its users: the engine's installed regions in live
//!   address spaces ([`Tier::installed`], [`Tier::unused`]). One without users is *idle*: it
//!   stays cached for reuse until room is needed, and then the least recently installed idle
//!   translation goes first, its functions given back to the host ([`Instantiate::release`]).
//!   A page state goes when its page gets a new version or its address space goes
//!   ([`Tier::space_gone`]). The order is the tier's own install counter, never time or host
//!   state, so two runs of one machine evict the same translations.
//! * **Bounded.** [`Policy::max_funcs`] live functions and [`Policy::max_records`] live records
//!   (page states plus cached translations, [`Tier::records`]). Room is made by evicting idle
//!   translations; the tier refuses new translations only while every cached one is in use,
//!   and a page version is translated at most [`Policy::retranslations`] times.
//!
//! The tier is ISA-neutral: a front half supplies [`FrontHalf::page_module`], an engine supplies
//! the page bytes, counts and installs, a host supplies [`Instantiate`].

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::aot::{PageKey, page_key};
use crate::module::PageModule;

/// A host's "instantiate this module against my memory" capability.
pub trait Instantiate {
    /// Compiles `module` (the shape [`crate::module`] documents), instantiates it against the
    /// engine's memory, table and step and fill functions, puts its `funcs` exports `f0`,
    /// `f1`, … in consecutive slots of the engine's function table and returns the index of
    /// `f0`; `None` if it declines (no capability, a full table, an invalid module).
    fn instantiate(&mut self, module: &[u8], funcs: u32) -> Option<u32>;

    /// The engine is done with the functions `first` .. `first + funcs` (exactly what one
    /// `instantiate` returned): nothing reaches them any more. `false` if the host refused the
    /// range. The default keeps them (a host that never frees).
    fn release(&mut self, first: u32, funcs: u32) -> bool {
        let _ = (first, funcs);
        true
    }

    /// `true` once the host will decline every module (it cannot instantiate any, or no
    /// longer): the tier then turns itself off instead of translating pages for nothing.
    fn stopped(&self) -> bool {
        false
    }
}

/// A front half's page translation as a module.
pub trait FrontHalf {
    /// The module of the page `bytes` with block entries at `entries` (page offsets).
    fn page_module(&self, bytes: &[u8], entries: &[u16]) -> PageModule;

    /// The guest instructions [`FrontHalf::page_module`] would translate for these entries,
    /// without translating them (what [`Policy::budget`] weighs). The default translates.
    fn insns(&self, bytes: &[u8], entries: &[u16]) -> usize {
        self.page_module(bytes, entries).insns
    }
}

/// When and how much to translate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Interpreted executions of a block before its page is translated (`0`: never).
    pub threshold: u32,
    /// Interpreted executions that make a block of the same page part of the translation.
    pub warm: u32,
    /// Most translations of one version of one page (each adds entries).
    pub retranslations: u8,
    /// Most live functions in the host's table (of translations cached, in use or idle).
    pub max_funcs: u32,
    /// Most live records in the engine's memory: page states plus cached translations
    /// ([`Tier::records`]).
    pub max_records: u32,
    /// Interpreted instructions in one page, since it was last reported, that make the page
    /// hot whichever of its blocks runs next (`0`: only [`Policy::threshold`] does). The
    /// engine counts them.
    pub page_insns: u32,
    /// A retranslation translates only the entries no translation of the page version has
    /// yet (the earlier ones stay installed), instead of all of them again.
    pub incremental: bool,
    /// Retired instructions per guest instruction translated (`0`: no budget). A compile
    /// waits until the machine has retired this many instructions for every instruction
    /// translated so far, its own included ([`Tier::retired`]); the engine reports the page
    /// again later. Installs from the cache are free.
    pub budget: u32,
    /// The engine looks a page up in the translation cache the first time it runs a block of
    /// it (per address space and code version, [`Tier::probe`]): code translated before
    /// (another process, an earlier run of the same program) runs translated from its first
    /// execution instead of after [`Policy::threshold`] more.
    pub probe: bool,
    /// Interpreted instructions in a page, since its last translation, per guest instruction
    /// the next translation would translate (`0`: off): a page is translated only once
    /// interpreting it has cost about what translating it will ([`Tier::heat`]; the engine
    /// counts with [`Policy::page_insns`]). Rent until the rent paid equals the price, then buy.
    pub rent: u32,
    /// Guest instructions charged to every translation besides those it translates, in
    /// [`Policy::rent`]: what a module costs whatever its size (a compile, an instantiation),
    /// so a page with a few hot instructions does not pay its rent at once.
    pub rent_base: u32,
}

impl Default for Policy {
    /// The policy a node runs by default: see `docs/design/engines-and-translation.md`, "What
    /// the tier costs, counted".
    fn default() -> Self {
        Self {
            threshold: 0,
            warm: 64,
            retranslations: 8,
            max_funcs: 1 << 20,
            max_records: 1 << 16,
            page_insns: 16_000,
            incremental: true,
            budget: 0,
            probe: true,
            rent: RENT,
            rent_base: RENT_BASE,
        }
    }
}

/// [`Policy::rent`] by default.
pub const RENT: u32 = 1000;
/// [`Policy::rent_base`] by default.
pub const RENT_BASE: u32 = 64;

impl Policy {
    /// The block trigger alone, as the tier ran before it paid rent: a block's page is
    /// translated when the block has run `threshold` times interpreted (`0`: never), with
    /// every block of the page that ran twice, and translated again, whole, as more get hot.
    pub fn blocks(threshold: u32) -> Self {
        Self {
            threshold,
            warm: 2,
            page_insns: 0,
            incremental: false,
            probe: false,
            rent: 0,
            rent_base: 0,
            ..Self::default()
        }
    }

    /// The heat a page needs before any translation of it can pay its rent: [`Policy::rent`]
    /// times [`Policy::rent_base`] (saturating).
    pub fn rent_floor(&self) -> u32 {
        self.rent.saturating_mul(self.rent_base)
    }

    /// `true` if the tier translates anything: a block trigger or a page trigger.
    pub fn on(&self) -> bool {
        self.threshold > 0 || self.page_insns > 0
    }
}

/// What the tier holds in the engine's memory ([`Tier::records`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Records {
    /// Per-page states (one per hot page version of a live address space).
    pub pages: usize,
    /// Cached translations, in use or idle.
    pub translations: usize,
    /// Block entries held by both (each a few bytes).
    pub entries: usize,
    /// Functions of the cached translations: the host's live slots.
    pub funcs: u64,
    /// Cached translations no installed region uses.
    pub idle: usize,
}

/// Statistics (never guest-visible).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    /// Hot blocks the engine reported.
    pub hot: u64,
    /// Pages translated and instantiated.
    pub compiled: u64,
    /// Translations found in the cache (no compile).
    pub cache_hits: u64,
    /// Translations the host declined.
    pub declined: u64,
    /// Hot blocks on pages that reached their retranslation limit, or with no room (every
    /// cached translation in use at a cap).
    pub refused: u64,
    /// Bytes of Wasm and guest instructions translated.
    pub wasm_bytes: u64,
    pub insns: u64,
    /// Functions the host was given (over the whole run).
    pub funcs: u64,
    /// Idle translations evicted to make room; their functions released.
    pub evicted: u64,
    /// Releases the host refused (the engine does not retry).
    pub release_errors: u64,
    /// Translations (compiled or from the cache) of a page version translated before.
    pub retranslated: u64,
    /// Compiles put off by [`Policy::budget`].
    pub deferred: u64,
    /// Pages not translated yet because they have not paid [`Policy::rent`].
    pub renting: u64,
    /// Cache lookups of [`Tier::probe`], and the installs they found.
    pub probes: u64,
    pub probed: u64,
}

/// What the engine installs: block entries at page offsets, each `(offset, table slot, block
/// index)`, valid for the page's code version the engine read the bytes at.
pub type Install = Vec<(u16, u32, u16)>;

/// A translation to install: its id (the engine tells the tier about its users by it,
/// [`Tier::installed`], [`Tier::unused`]) and its entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub id: u32,
    pub entries: Install,
}

/// A page asked for, waiting for the host (the two-phase form of [`Tier::hot`] for engines that
/// cannot call the host synchronously).
#[derive(Clone, Debug)]
pub struct Request {
    pub module: PageModule,
    key: PageKey,
    entries: Vec<u16>,
}

/// What [`Tier::plan`] decided.
#[derive(Debug)]
pub enum Plan {
    /// Nothing to do (the page is at its limit, no room, or the tier is off).
    None,
    /// A translation from the cache.
    Install(Installed),
    /// A module for the host.
    Compile(Request),
}

/// A translation the host holds.
#[derive(Clone, Debug)]
struct Cached {
    key: PageKey,
    /// The entries translated (sorted).
    entries: Vec<u16>,
    install: Install,
    first: u32,
    funcs: u32,
    /// Installed regions that use it, in live address spaces.
    users: u32,
    /// The install counter at its last install (the eviction order among idle ones).
    tick: u64,
}

/// Per page version: the entries asked for so far and how often it was translated.
#[derive(Clone, Debug, Default)]
struct HotPage {
    entries: Vec<u16>,
    translations: u8,
}

/// The run-time tier of one machine (shared by its CPUs and address spaces).
#[derive(Clone, Debug, Default)]
pub struct Tier {
    pub policy: Policy,
    pub stats: Stats,
    /// By (address space, page address, code version): the engine's identity of a page.
    pages: BTreeMap<(u64, u64, u64), HotPage>,
    /// Translations by id, and their ids by content.
    translations: BTreeMap<u32, Cached>,
    by_key: BTreeMap<PageKey, Vec<u32>>,
    /// Idle translations by (last install tick, id): the oldest first.
    idle: BTreeMap<(u64, u32), ()>,
    next_id: u32,
    tick: u64,
    /// Functions of the cached translations.
    funcs: u64,
    /// Ranges to give back to the host, oldest first ([`Tier::take_releases`]).
    releases: Vec<(u32, u32)>,
    /// Instructions the machine has retired so far: the engine sets it before [`Tier::plan`]
    /// ([`Policy::budget`]).
    pub retired: u64,
    /// Instructions the page of the next [`Tier::plan`] interpreted since its last translation:
    /// the engine sets it ([`Policy::rent`]).
    pub heat: u64,
    /// The last plan put its compile off ([`Tier::take_deferred`]).
    deferred: bool,
    /// [`Policy::budget`]: the retired instructions the last compile put off waits for.
    wait: u64,
}

impl Tier {
    /// A tier with `policy`.
    pub fn new(policy: Policy) -> Self {
        Self {
            policy,
            ..Self::default()
        }
    }

    /// What the tier holds now.
    pub fn records(&self) -> Records {
        let entries = self.pages.values().map(|p| p.entries.len()).sum::<usize>()
            + self
                .translations
                .values()
                .map(|c| c.entries.len() + c.install.len())
                .sum::<usize>();
        Records {
            pages: self.pages.len(),
            translations: self.translations.len(),
            entries,
            funcs: self.funcs,
            idle: self.idle.len(),
        }
    }

    /// `true` if the engine should count blocks and report hot ones.
    pub fn enabled(&self) -> bool {
        self.policy.on()
    }

    fn records_now(&self) -> usize {
        self.pages.len() + self.translations.len()
    }

    /// Evicts idle translations, least recently installed first, until `records` more records
    /// and `funcs` more functions fit. `false` if they cannot (every cached translation is in
    /// use): nothing is evicted then.
    fn make_room(&mut self, records: usize, funcs: u64) -> bool {
        let fits = |t: &Self| {
            t.records_now() + records <= t.policy.max_records as usize
                && t.funcs + funcs <= u64::from(t.policy.max_funcs)
        };
        // Can evicting every idle translation make it fit? Then evict only as many as needed.
        let idle_funcs: u64 = self
            .idle
            .keys()
            .map(|&(_, id)| u64::from(self.translations[&id].funcs))
            .sum();
        if self.records_now() - self.idle.len() + records > self.policy.max_records as usize
            || self.funcs - idle_funcs + funcs > u64::from(self.policy.max_funcs)
        {
            return false;
        }
        while !fits(self) {
            let Some((&(tick, id), ())) = self.idle.iter().next() else {
                return false;
            };
            self.idle.remove(&(tick, id));
            self.evict(id);
        }
        true
    }

    /// Drops translation `id` (idle) and queues its functions for release.
    fn evict(&mut self, id: u32) {
        let Some(c) = self.translations.remove(&id) else {
            return;
        };
        if let Some(ids) = self.by_key.get_mut(&c.key) {
            ids.retain(|&i| i != id);
            if ids.is_empty() {
                self.by_key.remove(&c.key);
            }
        }
        self.funcs -= u64::from(c.funcs);
        self.stats.evicted += 1;
        self.releases.push((c.first, c.funcs));
    }

    /// The block at page offset `offset` of the page `bytes` became hot. `page` identifies the
    /// page version to the engine (address space, page address, code version); `warm` lists the
    /// offsets of other blocks of that page and their interpreted executions. Decides what to
    /// do: install from the cache, compile, or nothing. May queue releases
    /// ([`Tier::take_releases`]): give them to the host before the compile it asks for.
    pub fn plan(
        &mut self,
        front: &dyn FrontHalf,
        page: (u64, u64, u64),
        bytes: &[u8],
        offset: u16,
        warm: &[(u16, u32)],
    ) -> Plan {
        self.stats.hot += 1;
        self.deferred = false;
        if !self.enabled() || !self.page_state(page) {
            self.stats.refused += 1;
            return Plan::None;
        }
        let hot = &self.pages[&page];
        if hot.translations >= self.policy.retranslations {
            self.stats.refused += 1;
            return Plan::None;
        }
        let mut new = Vec::with_capacity(warm.len() + 1);
        new.push(offset);
        for &(o, n) in warm {
            if n >= self.policy.warm {
                new.push(o);
            }
        }
        new.sort_unstable();
        new.dedup();
        let all = union(&hot.entries, &new);
        let wanted = if self.policy.incremental {
            new.retain(|o| hot.entries.binary_search(o).is_err());
            new
        } else {
            all.clone()
        };
        if wanted.is_empty() {
            // Everything asked for is translated already (a block that only its translation's
            // own code reaches, run interpreted after an indirect branch).
            self.stats.refused += 1;
            return Plan::None;
        }
        let again = hot.translations > 0;
        let key = page_key(bytes);
        let cached = self.by_key.get(&key).and_then(|ids| {
            ids.iter()
                .copied()
                .find(|id| covers(&self.translations[id].entries, &wanted))
        });
        if let Some(id) = cached {
            self.commit(page, all, again);
            self.stats.cache_hits += 1;
            // Installed again: no longer idle while the engine installs it.
            let c = &self.translations[&id];
            self.idle.remove(&(c.tick, id));
            return Plan::Install(Installed {
                id,
                entries: c.install.clone(),
            });
        }
        // What the translation would translate (decoded, not translated), when a policy weighs it.
        let size = if self.policy.rent > 0 || self.policy.budget > 0 {
            front.insns(bytes, &wanted) as u64
        } else {
            0
        };
        if self.policy.rent > 0
            && self.heat
                < (size + u64::from(self.policy.rent_base))
                    .saturating_mul(u64::from(self.policy.rent))
        {
            self.stats.renting += 1;
            return Plan::None;
        }
        if self.policy.budget > 0 {
            let budget = u64::from(self.policy.budget);
            let need = (self.stats.insns + size).saturating_mul(budget);
            if need > self.retired {
                self.stats.deferred += 1;
                self.deferred = true;
                // Until then every compile waits ([`Tier::admits`]).
                self.wait = need;
                return Plan::None;
            }
        }
        let module = front.page_module(bytes, &wanted);
        let room = self.make_room(1, u64::from(module.funcs));
        // (A refusal for room counts as a translation of the page, as it always has.)
        self.commit(page, all, again && room);
        if !room {
            self.stats.refused += 1;
            return Plan::None;
        }
        Plan::Compile(Request {
            module,
            key,
            entries: wanted,
        })
    }

    /// Makes sure page version `page` has a state (its older versions' states go). `false` if
    /// there is no room for one.
    fn page_state(&mut self, page: (u64, u64, u64)) -> bool {
        if self.pages.contains_key(&page) {
            return true;
        }
        // The page's older versions in this address space are dead: their states go.
        let (space, at, version) = page;
        let old: Vec<_> = self
            .pages
            .range((space, at, 0)..=(space, at, u64::MAX))
            .map(|(k, _)| *k)
            .filter(|k| k.2 != version)
            .collect();
        for k in old {
            self.pages.remove(&k);
        }
        if !self.make_room(1, 0) {
            return false;
        }
        self.pages.insert(page, HotPage::default());
        true
    }

    /// A translation of `page` goes ahead: the page has `entries` from now on.
    fn commit(&mut self, page: (u64, u64, u64), entries: Vec<u16>, again: bool) {
        if again {
            self.stats.retranslated += 1;
        }
        if let Some(hot) = self.pages.get_mut(&page) {
            hot.entries = entries;
            hot.translations = hot.translations.saturating_add(1);
        }
    }

    /// Before reading the page of a report, with the instructions it interpreted since its last
    /// translation (`heat`): `false` (the report counts as renting) while that cannot pay the
    /// rent of even the smallest translation ([`Policy::rent`] times [`Policy::rent_base`]),
    /// so the engine skips the plan. Cheap: no page is read, hashed or decoded.
    pub fn affords(&mut self, heat: u64) -> bool {
        self.heat = heat;
        if heat >= u64::from(self.policy.rent_floor()) {
            return true;
        }
        self.stats.hot += 1;
        self.stats.renting += 1;
        false
    }

    /// Before [`Tier::plan`], with the instructions the machine retired so far: `false` (and
    /// the report counts as put off) while [`Policy::budget`] cannot allow any compile yet, so
    /// the engine skips the plan and reports the block again later. Cheap: no page is read.
    pub fn admits(&mut self, retired: u64) -> bool {
        self.retired = retired;
        let budget = u64::from(self.policy.budget);
        if budget == 0
            || (self.stats.insns.saturating_mul(budget) <= retired && self.wait <= retired)
        {
            return true;
        }
        self.stats.hot += 1;
        self.stats.deferred += 1;
        false
    }

    /// `true` once after a [`Tier::plan`] that put its compile off ([`Policy::budget`]): the
    /// engine should report the page again later (it counts the block from zero).
    pub fn take_deferred(&mut self) -> bool {
        core::mem::take(&mut self.deferred)
    }

    /// [`Policy::probe`]: page version `page` (bytes `bytes`) runs for the first time in its
    /// address space. A cached translation of the same content (the one with the most entries)
    /// to install, or `None` (no such translation, or no room for the page's state).
    pub fn probe(&mut self, page: (u64, u64, u64), bytes: &[u8]) -> Option<Installed> {
        if !self.enabled() || !self.policy.probe || self.translations.is_empty() {
            return None;
        }
        self.stats.probes += 1;
        let key = page_key(bytes);
        self.by_key.get(&key)?;
        if !self.page_state(page) {
            return None;
        }
        // Making room evicts idle translations only: look the key up again after it.
        let id = self.by_key.get(&key).and_then(|ids| {
            ids.iter()
                .copied()
                .max_by_key(|id| (self.translations[id].entries.len(), *id))
        })?;
        let c = &self.translations[&id];
        let (tick, entries, install) = (c.tick, c.entries.clone(), c.install.clone());
        self.idle.remove(&(tick, id));
        if let Some(hot) = self.pages.get_mut(&page) {
            hot.entries = union(&hot.entries, &entries);
        }
        self.stats.probed += 1;
        Some(Installed {
            id,
            entries: install,
        })
    }

    /// The entries translation `id` translated (page offsets, sorted), while it is cached.
    pub fn entries(&self, id: u32) -> Option<&[u16]> {
        self.translations.get(&id).map(|c| c.entries.as_slice())
    }

    /// The host's answer to a [`Plan::Compile`]: the table index of `f0`, or `None` if it
    /// declined. Returns what to install.
    pub fn compiled(&mut self, req: Request, first: Option<u32>) -> Option<Installed> {
        let Some(first) = first else {
            self.stats.declined += 1;
            return None;
        };
        self.stats.compiled += 1;
        self.stats.wasm_bytes += req.module.bytes.len() as u64;
        self.stats.insns += req.module.insns as u64;
        self.stats.funcs += u64::from(req.module.funcs);
        let install: Install = req
            .module
            .entries
            .iter()
            .map(|&(off, func, block)| (off, first + func, block))
            .collect();
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.funcs += u64::from(req.module.funcs);
        self.by_key.entry(req.key).or_default().push(id);
        self.translations.insert(
            id,
            Cached {
                key: req.key,
                entries: req.entries,
                install: install.clone(),
                first,
                funcs: req.module.funcs,
                users: 0,
                tick: self.tick,
            },
        );
        Some(Installed {
            id,
            entries: install,
        })
    }

    /// The engine installed `regions` regions of translation `id` (0: it installed nothing,
    /// the page changed meanwhile). Every [`Installed`] the tier hands out is answered by one
    /// call of this.
    pub fn installed(&mut self, id: u32, regions: u32) {
        self.tick += 1;
        let tick = self.tick;
        if let Some(c) = self.translations.get_mut(&id) {
            self.idle.remove(&(c.tick, id));
            c.users += regions;
            c.tick = tick;
            if c.users == 0 {
                self.idle.insert((tick, id), ());
            }
        }
    }

    /// One installed region of translation `id` is gone (its code changed, it was superseded,
    /// or its address space went).
    pub fn unused(&mut self, id: u32) {
        if let Some(c) = self.translations.get_mut(&id) {
            c.users = c.users.saturating_sub(1);
            if c.users == 0 {
                self.idle.insert((c.tick, id), ());
            }
        }
    }

    /// The code of the page at `page` of address space `space` changed: its states go (the new
    /// code gets one when it is hot).
    pub fn page_changed(&mut self, space: u64, page: u64) {
        let gone: Vec<_> = self
            .pages
            .range((space, page, 0)..=(space, page, u64::MAX))
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            self.pages.remove(&k);
        }
    }

    /// Address space `space` is gone: its page states go (its regions are reported by
    /// [`Tier::unused`]).
    pub fn space_gone(&mut self, space: u64) {
        let gone: Vec<_> = self
            .pages
            .range((space, 0, 0)..=(space, u64::MAX, u64::MAX))
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            self.pages.remove(&k);
        }
    }

    /// The ranges to give back to the host, oldest first; the tier forgets them.
    pub fn take_releases(&mut self) -> Vec<(u32, u32)> {
        core::mem::take(&mut self.releases)
    }

    /// The host refused a release (the engine does not retry).
    pub fn release_failed(&mut self) {
        self.stats.release_errors += 1;
    }

    /// [`Tier::plan`] and the host calls in one step, for engines that can call the host
    /// synchronously: releases first, then the compile.
    pub fn hot(
        &mut self,
        front: &dyn FrontHalf,
        host: &mut dyn Instantiate,
        page: (u64, u64, u64),
        bytes: &[u8],
        offset: u16,
        warm: &[(u16, u32)],
    ) -> Option<Installed> {
        let plan = self.plan(front, page, bytes, offset, warm);
        for (first, funcs) in self.take_releases() {
            if !host.release(first, funcs) {
                self.release_failed();
            }
        }
        match plan {
            Plan::None => None,
            Plan::Install(i) => Some(i),
            Plan::Compile(req) => {
                let first = host.instantiate(&req.module.bytes, req.module.funcs);
                if host.stopped() {
                    // Off for good: no more counting, no more translations to throw away.
                    self.policy.threshold = 0;
                    self.policy.page_insns = 0;
                }
                self.compiled(req, first)
            }
        }
    }
}

/// The sorted union of two sorted lists.
fn union(a: &[u16], b: &[u16]) -> Vec<u16> {
    let mut v: Vec<u16> = a.iter().chain(b).copied().collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// `true` if the sorted `have` contains every element of the sorted `want`.
fn covers(have: &[u16], want: &[u16]) -> bool {
    let mut i = 0;
    for w in want {
        while i < have.len() && have[i] < *w {
            i += 1;
        }
        if i == have.len() || have[i] != *w {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;
    impl FrontHalf for Fake {
        fn page_module(&self, _bytes: &[u8], entries: &[u16]) -> PageModule {
            PageModule {
                bytes: alloc::vec![0; 8],
                funcs: 1,
                entries: entries
                    .iter()
                    .enumerate()
                    .map(|(i, &o)| (o, 0, i as u16))
                    .collect(),
                insns: entries.len(),
            }
        }
    }

    /// A host that appends, and records what it was given back.
    #[derive(Default)]
    struct Host {
        next: u32,
        released: Vec<(u32, u32)>,
    }
    impl Instantiate for Host {
        fn instantiate(&mut self, _m: &[u8], funcs: u32) -> Option<u32> {
            let first = self.next + 100;
            self.next += funcs;
            Some(first)
        }
        fn release(&mut self, first: u32, funcs: u32) -> bool {
            self.released.push((first, funcs));
            true
        }
    }

    /// `hot` and the engine's answer (it installs one region per translation).
    fn hot(
        t: &mut Tier,
        host: &mut Host,
        page: (u64, u64, u64),
        bytes: &[u8],
        off: u16,
    ) -> Option<Installed> {
        let i = t.hot(&Fake, host, page, bytes, off, &[])?;
        t.installed(i.id, 1);
        Some(i)
    }

    #[test]
    fn hot_pages_translate_with_warm_neighbours_and_hit_the_cache() {
        let mut t = Tier::new(Policy {
            threshold: 4,
            ..Policy::blocks(0)
        });
        let mut host = Host::default();
        let page = [7u8; 4096];
        let i = t
            .hot(
                &Fake,
                &mut host,
                (1, 0x1000, 0),
                &page,
                0x10,
                &[(0x20, 3), (0x30, 1)],
            )
            .expect("installed");
        assert_eq!(
            i.entries,
            [(0x10, 100, 0), (0x20, 100, 1)],
            "0x30 is not warm"
        );
        t.installed(i.id, 1);
        // The same content in another address space: from the cache, no compile.
        let c = t
            .hot(&Fake, &mut host, (2, 0x5000, 0), &page, 0x20, &[])
            .expect("cached");
        assert_eq!((c.id, c.entries[0].1), (i.id, 100));
        t.installed(c.id, 1);
        assert_eq!((t.stats.compiled, t.stats.cache_hits), (1, 1));
        // A new hot entry retranslates with every entry so far.
        let r = hot(&mut t, &mut host, (1, 0x1000, 0), &page, 0x40).expect("retranslated");
        assert_eq!(r.entries.len(), 3);
        assert_eq!(r.entries[0].1, 101);
    }

    #[test]
    fn pages_stop_at_their_limit_and_declines_cost_nothing() {
        let mut t = Tier::new(Policy {
            threshold: 1,
            retranslations: 1,
            ..Policy::blocks(0)
        });
        struct No;
        impl Instantiate for No {
            fn instantiate(&mut self, _m: &[u8], _f: u32) -> Option<u32> {
                None
            }
        }
        let page = [1u8; 4096];
        assert!(t.hot(&Fake, &mut No, (1, 0, 0), &page, 0, &[]).is_none());
        assert_eq!(t.stats.declined, 1);
        assert!(t.hot(&Fake, &mut No, (1, 0, 0), &page, 4, &[]).is_none());
        assert_eq!(t.stats.refused, 1);
        assert!(covers(&[1, 2, 3], &[1, 3]));
        assert!(!covers(&[1, 3], &[2]));
    }

    #[test]
    fn a_host_that_stops_turns_the_tier_off() {
        struct Gone;
        impl Instantiate for Gone {
            fn instantiate(&mut self, _m: &[u8], _f: u32) -> Option<u32> {
                None
            }
            fn stopped(&self) -> bool {
                true
            }
        }
        let mut t = Tier::new(Policy {
            threshold: 3,
            ..Policy::blocks(0)
        });
        assert!(t.enabled());
        assert!(
            t.hot(&Fake, &mut Gone, (1, 0, 0), &[0; 4096], 0, &[])
                .is_none()
        );
        assert!(!t.enabled(), "no more counting");
        assert_eq!(t.stats.declined, 1);
    }

    #[test]
    fn rewritten_code_keeps_one_page_state_and_its_translations_go_idle() {
        let mut t = Tier::new(Policy {
            threshold: 1,
            ..Policy::blocks(0)
        });
        let mut host = Host::default();
        for v in 0..3u64 {
            let i = hot(&mut t, &mut host, (1, 0x1000, v), &[v as u8 + 1; 4096], 0).unwrap();
            // The engine killed the previous version's region when the code changed.
            if v > 0 {
                t.unused(i.id - 1);
            }
        }
        let r = t.records();
        assert_eq!((r.pages, r.translations, r.idle, r.funcs), (1, 3, 2, 3));
        // The address space goes: its page state, and (reported by the engine) its region.
        t.space_gone(1);
        t.unused(2);
        let r = t.records();
        assert_eq!(
            (r.pages, r.translations, r.idle),
            (0, 3, 3),
            "cached for reuse"
        );
    }

    #[test]
    fn a_cap_evicts_idle_translations_oldest_first_and_releases_them() {
        let mut t = Tier::new(Policy {
            threshold: 1,
            max_funcs: 3,
            ..Policy::blocks(0)
        });
        let mut host = Host::default();
        // Rewritten many times: at most three live functions, the oldest idle one goes.
        for v in 0..10u64 {
            let i = hot(&mut t, &mut host, (1, 0x1000, v), &[v as u8 + 1; 4096], 0).unwrap();
            assert!(t.records().funcs <= 3);
            t.unused(i.id);
        }
        assert_eq!(t.stats.compiled, 10);
        assert_eq!(t.stats.evicted, 7);
        assert_eq!(
            host.released,
            (0..7).map(|n| (100 + n, 1)).collect::<Vec<_>>()
        );
        // The same content again, while it is still cached: no compile.
        let again = hot(&mut t, &mut host, (1, 0x1000, 10), &[10; 4096], 0).unwrap();
        assert_eq!(again.id, 9);
        assert_eq!(t.stats.cache_hits, 1);
    }

    #[test]
    fn a_page_whose_code_changed_loses_its_states() {
        let mut t = Tier::new(Policy {
            threshold: 1,
            ..Policy::blocks(0)
        });
        let mut host = Host::default();
        hot(&mut t, &mut host, (1, 0x1000, 0), &[1; 4096], 0).unwrap();
        hot(&mut t, &mut host, (1, 0x2000, 0), &[2; 4096], 0).unwrap();
        hot(&mut t, &mut host, (2, 0x1000, 0), &[1; 4096], 0).unwrap();
        t.page_changed(1, 0x1000);
        assert_eq!(t.records().pages, 2, "only that page of that address space");
    }

    #[test]
    fn translations_in_use_are_never_evicted() {
        let mut t = Tier::new(Policy {
            threshold: 1,
            max_funcs: 2,
            ..Policy::blocks(0)
        });
        let mut host = Host::default();
        // Two pages in use: no room for a third, and nothing evicted.
        hot(&mut t, &mut host, (1, 0x1000, 0), &[1; 4096], 0).unwrap();
        hot(&mut t, &mut host, (1, 0x2000, 0), &[2; 4096], 0).unwrap();
        assert!(hot(&mut t, &mut host, (1, 0x3000, 0), &[3; 4096], 0).is_none());
        assert_eq!((t.stats.refused, t.stats.evicted), (1, 0));
        assert!(host.released.is_empty());
        // The first goes idle: now the third fits, in its place.
        t.unused(0);
        assert!(hot(&mut t, &mut host, (1, 0x3000, 0), &[3; 4096], 4).is_some());
        assert_eq!(host.released, [(100, 1)]);
    }

    #[test]
    fn the_record_cap_counts_live_records() {
        let mut t = Tier::new(Policy {
            threshold: 1,
            max_records: 4,
            ..Policy::blocks(0)
        });
        let mut host = Host::default();
        for v in 0..20u64 {
            let i = hot(&mut t, &mut host, (1, 0x1000, v), &[v as u8 + 1; 4096], 0).unwrap();
            assert!(t.records().pages + t.records().translations <= 4);
            t.unused(i.id);
        }
        assert_eq!(t.stats.compiled, 20, "every version translated");
    }

    #[test]
    fn an_incremental_retranslation_translates_only_new_entries() {
        let mut t = Tier::new(Policy {
            threshold: 1,
            incremental: true,
            ..Policy::blocks(0)
        });
        let mut host = Host::default();
        let page = [5u8; 4096];
        let a = t
            .hot(&Fake, &mut host, (1, 0, 0), &page, 0x10, &[(0x20, 2)])
            .unwrap();
        t.installed(a.id, 1);
        assert_eq!(a.entries.len(), 2);
        let b = t
            .hot(&Fake, &mut host, (1, 0, 0), &page, 0x30, &[(0x20, 9)])
            .unwrap();
        assert_eq!(b.entries, [(0x30, 101, 0)], "only the new entry");
        assert_eq!(t.stats.retranslated, 1);
        // Nothing new: nothing to translate.
        assert!(
            t.hot(&Fake, &mut host, (1, 0, 0), &page, 0x30, &[])
                .is_none()
        );
    }

    #[test]
    fn rent_and_budget_put_a_compile_off_until_it_is_paid_for() {
        let mut t = Tier::new(Policy {
            threshold: 1,
            rent: 100,
            budget: 1000,
            ..Policy::blocks(0)
        });
        let mut host = Host::default();
        let page = [6u8; 4096];
        // Two entries (the fake translates one instruction each): rent 200, budget 2 000.
        let warm = [(0x20, 5)];
        t.heat = 199;
        assert!(t.admits(1_000_000));
        assert!(
            t.hot(&Fake, &mut host, (1, 0, 0), &page, 0x10, &warm)
                .is_none()
        );
        assert_eq!(t.stats.renting, 1);
        t.heat = 200;
        assert!(t.admits(1999));
        assert!(
            t.hot(&Fake, &mut host, (1, 0, 0), &page, 0x10, &warm)
                .is_none()
        );
        assert!(t.take_deferred(), "the budget put it off");
        assert!(
            !t.admits(1999),
            "and every compile waits until it allows one"
        );
        assert!(t.admits(2000));
        assert!(
            t.hot(&Fake, &mut host, (1, 0, 0), &page, 0x10, &warm)
                .is_some()
        );
        assert_eq!((t.stats.compiled, t.stats.deferred), (1, 2));
    }

    #[test]
    fn a_probe_installs_the_cached_translation_with_the_most_entries() {
        let mut t = Tier::new(Policy {
            threshold: 1,
            probe: true,
            ..Policy::blocks(0)
        });
        let mut host = Host::default();
        let page = [7u8; 4096];
        assert!(t.probe((1, 0, 0), &page).is_none(), "nothing cached yet");
        let a = hot(&mut t, &mut host, (1, 0, 0), &page, 0x10).unwrap();
        let b = hot(&mut t, &mut host, (1, 0, 0), &page, 0x20).unwrap();
        let p = t.probe((2, 0x7000, 0), &page).expect("cached");
        assert_eq!(p.id, b.id, "two entries beat one");
        assert_ne!(p.id, a.id);
        assert!(t.probe((3, 0, 0), &[8; 4096]).is_none(), "other bytes");
        assert_eq!((t.stats.probes, t.stats.probed), (2, 1));
    }

    #[test]
    fn eviction_follows_the_tier_s_own_counter() {
        let run = || {
            let mut t = Tier::new(Policy {
                threshold: 1,
                max_funcs: 4,
                ..Policy::blocks(0)
            });
            let mut host = Host::default();
            for v in 0..30u64 {
                let page = ((v % 3) * 0x1000, v / 3);
                // Some stay in use, so the cap refuses some: the refusals repeat too.
                if let Some(i) = hot(&mut t, &mut host, (1, page.0, page.1), &[v as u8; 4096], 0)
                    && v % 2 == 0
                {
                    t.unused(i.id);
                }
            }
            (t.stats, host.released)
        };
        assert_eq!(run(), run());
    }
}
