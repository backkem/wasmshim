//! Linux's SELinux security server (`security/selinux/ss`, and the access vector cache of
//! `security/selinux/avc.c`) as a state machine: the binary policy a process writes to
//! `/sys/fs/selinux/load`, the decisions made by it, and the security identifiers (SIDs) of
//! the contexts the kernel's objects carry.
//!
//! The kernel that embeds it owns everything else: selinuxfs and its files, the hooks where
//! processes, files and binder ask for decisions, the labels of files, the audit log. It asks
//! [`Security`] in the kernel's own terms ([`Class`] and its permission bits) and gets an
//! answer with the line to log ([`Decision`], [`Audit`]); a process asks through selinuxfs
//! in the policy's terms ([`Security::compute_av_user`] and the others), and nothing is kept
//! for those questions.
//!
//! # What is modelled
//!
//! * The binary policy of versions 20 to 33, as `policydb_read` reads it, refused whole on
//!   any malformation: the symbol tables, the type enforcement rules with extended
//!   permissions, rules under booleans, constraints, role and range transitions, transitions
//!   by name in both forms, object contexts, `genfscon`, and each type's attributes. The
//!   contexts it holds are checked as Linux checks them once read.
//! * Decisions (`compute_av`): the rules of every attribute of the source and target, then
//!   constraints and MLS constraints, the role allow rule a change of role needs, and type
//!   bounds; `handle_unknown` for a class or permission the policy lacks; permissive types
//!   and `enforce`; `auditallow` and `dontaudit`.
//! * New contexts (`compute_sid`): `type_transition`, `type_member`, `type_change`,
//!   transitions by name, `role_transition`, `range_transition`, the classes' `default_*`.
//! * SIDs: the initial ones from the policy, and one for each other context something
//!   carries, kept across a new policy by its name (a context the new one lacks is kept as a
//!   string and checked as unlabeled).
//! * The cache, which remembers what a permissive decision let through so that it is
//!   audited once until the cache is emptied (a new policy, `enforce`, booleans).
//!
//! # Bounds
//!
//! Policy bytes are untrusted: every count is checked against what follows before anything
//! is allocated, and no input panics. Constraint expressions are at most
//! [`policy::CEXPR_MAXDEPTH`] deep and [`policy::CEXPR_MAXLEN`] terms long. One decision
//! looks up each pair of the source's and target's attributes, or reads the class's rules
//! once when that is cheaper, so its cost is bounded by the policy's size. The table holds at
//! most [`SIDS_MAX`] contexts beyond the initial ones (`ENOMEM` past that), the cache at most
//! [`AVC_MAX`] decisions.
//!
//! The state is saved and loaded whole ([`Security::save`], [`Security::load`]): the policy's
//! bytes, the booleans, `enforce`, each SID's context by its string, and the cache.

pub mod classes;
mod context;
pub mod ebitmap;
pub mod policy;
mod read;
mod security;
mod services;

pub use classes::Class;
pub use read::Bad;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
#[cfg(test)]
mod tests;

pub use security::{
    AVC_MAX, AVD_FLAGS_PERMISSIVE, Audit, AvDecision, Decision, FsUse, Kind, LoadError, SIDS_MAX,
    Security, Sid, isid, untrusted,
};

#[cfg(test)]
mod count {
    use crate::policy;

    /// Reads the policies named in `SELINUX_POLICY_FILES` (separated by `;`) and prints what
    /// they hold.
    #[test]
    #[ignore]
    fn count() {
        let Ok(files) = std::env::var("SELINUX_POLICY_FILES") else {
            return;
        };
        for f in files.split(';') {
            let bytes = std::fs::read(f).unwrap();
            let t = std::time::Instant::now();
            let (p, n) = policy::read_counting(&bytes).unwrap();
            let el = t.elapsed();
            let attrs = p.types.iter().filter(|t| t.attribute).count();
            let xperm_rules: usize = p.te.xperms().values().map(Vec::len).sum();
            let by_spec = |m: u16| {
                p.te.rules()
                    .iter()
                    .filter(|r| r.0.specified & m != 0)
                    .count()
                    + p.te
                        .xperms()
                        .keys()
                        .filter(|k| k.specified & m != 0)
                        .count()
            };
            let ft: usize = p.filename_trans.values().map(Vec::len).sum();
            let attr_sizes: Vec<u32> = p.type_attr.iter().map(|e| e.len()).collect();
            let max_attrs = attr_sizes.iter().max().copied().unwrap_or(0);
            let mean_attrs = attr_sizes.iter().map(|&x| u64::from(x)).sum::<u64>() as f64
                / attr_sizes.len().max(1) as f64;
            println!(
                "{f}: {} bytes, read {n} in {el:?}; version {} config {:#x} mls {} unknown {:?}",
                bytes.len(),
                p.version,
                p.config,
                p.mls,
                p.unknown
            );
            println!(
                "  polcaps {:?} permissive {}",
                p.polcaps.iter().collect::<Vec<_>>(),
                p.permissive.len()
            );
            println!(
                "  commons {} classes {} roles {} types {} (attributes {attrs}, aliases {}) users {} bools {} sens {} cats {}",
                p.commons.len(),
                p.classes.len(),
                p.roles.len(),
                p.types.len(),
                p.type_names.len() - p.types.len(),
                p.users.len(),
                p.bools.len(),
                p.sens.len(),
                p.cats.len()
            );
            let cons: usize = p.classes.iter().map(|c| c.constraints.len()).sum();
            let vt: usize = p.classes.iter().map(|c| c.validatetrans.len()).sum();
            println!(
                "  avtab {} keys: allow {} auditallow {} auditdeny {} transition {} member {} change {} xperms keys {} xperm rules {xperm_rules}",
                p.te.len(),
                by_spec(policy::AVTAB_ALLOWED),
                by_spec(policy::AVTAB_AUDITALLOW),
                by_spec(policy::AVTAB_AUDITDENY),
                by_spec(policy::AVTAB_TRANSITION),
                by_spec(policy::AVTAB_MEMBER),
                by_spec(policy::AVTAB_CHANGE),
                by_spec(policy::AVTAB_XPERMS),
            );
            println!(
                "  conds {} constraints {cons} validatetrans {vt} role_trans {} role_allow {} filename_trans keys {} rules {ft} range_trans {} genfs {} ({} paths)",
                p.conds.len(),
                p.role_trans.len(),
                p.role_allow.len(),
                p.filename_trans.len(),
                p.range_trans.len(),
                p.genfs.len(),
                p.genfs.iter().map(|g| g.paths.len()).sum::<usize>()
            );
            println!(
                "  ocons {:?}",
                p.ocons.iter().map(Vec::len).collect::<Vec<_>>()
            );
            let longest = p
                .classes
                .iter()
                .flat_map(|c| c.constraints.iter().chain(&c.validatetrans))
                .map(|c| c.expr.len())
                .max();
            println!(
                "  permissive bits {:?}, su = {:?}",
                p.permissive.iter().collect::<Vec<_>>(),
                p.type_names.get(b"su".as_slice())
            );
            println!("  longest constraint expression {longest:?}");
            println!("  attributes per type: max {max_attrs} mean {mean_attrs:.1}");
            for name in [
                "servicemanager",
                "init",
                "kernel",
                "aidl_lazy_test_server",
                "shell",
                "system_server",
                "zygote",
                "untrusted_app",
                "servicemanager_exec",
                "aidl_lazy_test_service",
                "binder_device",
            ] {
                if let Some(&v) = p.type_names.get(name.as_bytes()) {
                    println!("  {name}: {} attributes", p.type_attr[v as usize - 1].len());
                }
            }
            for name in [
                "process",
                "binder",
                "service_manager",
                "file",
                "fd",
                "security",
            ] {
                if let Some(&v) = p.class_names.get(name.as_bytes()) {
                    let c = &p.classes[v as usize - 1];
                    println!(
                        "  class {name} = {v}: {} own perms, common {:?}, {} constraints",
                        c.perms.by_name.len(),
                        c.common,
                        c.constraints.len()
                    );
                }
            }
        }
    }
}
