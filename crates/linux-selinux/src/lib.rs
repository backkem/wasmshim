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
//! most [`SIDS_MAX`] contexts beyond the initial ones, taking at most [`SIDS_BYTES_MAX`] (a
//! policy may give a context any number of categories; `ENOMEM` past either), the cache at most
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
    AVC_MAX, AVD_FLAGS_PERMISSIVE, Audit, AvDecision, Decision, FsUse, Kind, LoadError,
    SIDS_BYTES_MAX, SIDS_MAX, Security, Sid, isid, untrusted,
};
