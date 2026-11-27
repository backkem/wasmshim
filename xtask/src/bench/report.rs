//! The bench's table (stdout) and JSON file: deterministic fields first, then the
//! measurements, marked as this machine's.

use std::fmt::Write as _;
use std::path::Path;

use super::json::Json;
use super::method::{digest, median, min};
use super::{Results, Sample};

/// `1234567` as `1,234,567`.
fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Translated instructions as a share of those the engine ran.
fn share((translated, interpreted): (u64, u64)) -> f64 {
    translated as f64 / (translated + interpreted).max(1) as f64
}

/// The medians of one set of samples: load, instantiate, run, process.
struct Phases {
    n: usize,
    load: Option<f64>,
    instantiate: Option<f64>,
    run: Option<f64>,
    run_min: Option<f64>,
    process: Option<f64>,
}

impl Phases {
    fn of<'a>(samples: impl Iterator<Item = &'a Sample>) -> Self {
        let s: Vec<&Sample> = samples.collect();
        let col = |f: fn(&Sample) -> f64| s.iter().map(|x| f(x)).collect::<Vec<_>>();
        let run = col(|x| x.timing.run);
        Self {
            n: s.len(),
            load: median(&col(|x| x.timing.load)),
            instantiate: median(&col(|x| x.timing.instantiate)),
            run: median(&run),
            run_min: min(&run),
            process: median(&col(|x| x.process)),
        }
    }

    fn json(&self, samples: &[&Sample]) -> Json {
        let secs = |x: Option<f64>| Json::opt(x, Json::Num);
        Json::obj([
            ("runs", Json::Int(self.n as u64)),
            ("median_load_s", secs(self.load)),
            ("median_instantiate_s", secs(self.instantiate)),
            ("median_run_s", secs(self.run)),
            ("min_run_s", secs(self.run_min)),
            ("median_process_s", secs(self.process)),
            (
                "samples",
                Json::Arr(
                    samples
                        .iter()
                        .map(|s| {
                            Json::obj([
                                ("load", Json::str(s.timing.how.as_str())),
                                ("load_s", Json::Num(s.timing.load)),
                                ("instantiate_s", Json::Num(s.timing.instantiate)),
                                ("run_s", Json::Num(s.timing.run)),
                                ("process_s", Json::Num(s.process)),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}

fn secs(x: Option<f64>) -> String {
    x.map_or_else(|| "-".to_owned(), |x| format!("{x:.3}"))
}

/// The readable table.
pub fn table(r: &Results<'_>) -> String {
    let mut t = String::new();
    let name_w = r
        .workloads
        .iter()
        .map(|w| w.name.len())
        .max()
        .unwrap_or(0)
        .max("workload".len());
    let var_w = r
        .variants
        .iter()
        .map(|v| v.name.len())
        .max()
        .unwrap_or(0)
        .max("variant".len());

    let _ = writeln!(
        t,
        "\nExact results (asserted: every variant and every run must give the same)"
    );
    let _ = writeln!(
        t,
        "{:name_w$}  {:>4}  {:>15}  {:>15}  stdout",
        "workload", "exit", "retired", "virtual ns"
    );
    for (w, row) in r.workloads.iter().zip(&r.cells) {
        if let Some(s) = row.iter().find_map(|c| c.samples.first()) {
            let o = &s.outcome;
            let _ = writeln!(
                t,
                "{:name_w$}  {:>4}  {:>15}  {:>15}  {}",
                w.name,
                o.exit,
                thousands(o.retired),
                thousands(o.virtual_ns),
                digest(&o.stdout)
            );
        }
    }

    let _ = writeln!(t, "\nNodes");
    let _ = writeln!(
        t,
        "{:var_w$}  {:>12}  {:>12}  options",
        "variant", "node bytes", "translations"
    );
    for (v, bytes) in r.variants.iter().zip(&r.node_bytes) {
        let added = r
            .plain_bytes
            .filter(|&p| *bytes > p)
            .map_or_else(|| "-".to_owned(), |p| format!("+{}", thousands(bytes - p)));
        let opts = if v.args.is_empty() {
            "(default)".to_owned()
        } else {
            v.args.join(" ")
        };
        let _ = writeln!(
            t,
            "{:var_w$}  {:>12}  {:>12}  {opts}",
            v.name,
            thousands(*bytes),
            added
        );
    }
    let _ = writeln!(
        t,
        "(translations: the node's size minus the plain node's, the bytes the translated code adds)"
    );

    let _ = writeln!(
        t,
        "\nShare of instructions that ran translated (asserted: at least the floor for {})",
        r.variants
            .iter()
            .filter(|v| v.floor)
            .map(|v| v.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    let _ = write!(t, "{:name_w$}", "workload");
    for v in &r.variants {
        let _ = write!(t, "  {:>8}", v.name);
    }
    let _ = writeln!(t, "  {:>8}", "floor");
    for (w, row) in r.workloads.iter().zip(&r.cells) {
        let _ = write!(t, "{:name_w$}", w.name);
        for c in row {
            let cell = c
                .samples
                .first()
                .and_then(|s| s.engine)
                .map_or_else(|| "-".to_owned(), |e| format!("{:.1}%", share(e) * 100.0));
            let _ = write!(t, "  {cell:>8}");
        }
        let floor = format!("{:.1}%", w.min_translated * 100.0);
        let _ = writeln!(t, "  {floor:>8}");
    }

    if r.check {
        return t;
    }
    let base = r.variants.first().map_or("", |v| v.name.as_str());
    let _ = writeln!(
        t,
        "\nWall time in seconds, measured on this machine (it varies between runs and machines)"
    );
    let _ = writeln!(
        t,
        "{:name_w$}  {:var_w$}  | first run, compiled (median of {})  | later runs, cached (median of {})",
        "", "", r.first, r.later
    );
    let _ = writeln!(
        t,
        "{:name_w$}  {:var_w$}  | {:>7} {:>7} {:>7}  | {:>7} {:>7} {:>7} {:>7}  | run vs {base}",
        "workload", "variant", "load", "run", "process", "load", "run", "min run", "process"
    );
    for (w, row) in r.workloads.iter().zip(&r.cells) {
        let base_run = row
            .first()
            .and_then(|c| Phases::of(c.samples.iter().filter(|s| !s.first)).run);
        for (v, c) in r.variants.iter().zip(row) {
            let f = Phases::of(c.samples.iter().filter(|s| s.first));
            let l = Phases::of(c.samples.iter().filter(|s| !s.first));
            let ratio = match (base_run, l.run) {
                (Some(b), Some(x)) if x > 0.0 => format!("{:.2}x", b / x),
                _ => "-".to_owned(),
            };
            let _ = writeln!(
                t,
                "{:name_w$}  {:var_w$}  | {:>7} {:>7} {:>7}  | {:>7} {:>7} {:>7} {:>7}  | {ratio}",
                w.name,
                v.name,
                secs(f.load),
                secs(f.run),
                secs(f.process),
                secs(l.load),
                secs(l.run),
                secs(l.run_min),
                secs(l.process),
            );
        }
    }
    let _ = writeln!(
        t,
        "(load: reading and compiling or deserializing the node; run: instantiation to exit; \
         process: the whole wasmshim-run process)"
    );
    t
}

/// `path` relative to `root` where it is inside it.
fn shown(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
        .replace('\\', "/")
}

fn strs<S: AsRef<str>>(items: &[S]) -> Json {
    Json::Arr(items.iter().map(|s| Json::str(s.as_ref())).collect())
}

/// The JSON file: what must agree, then what was measured.
pub fn json(r: &Results<'_>, root: &Path, exact: bool) -> String {
    let variants = r
        .variants
        .iter()
        .zip(&r.node_bytes)
        .map(|(v, &bytes)| {
            let added = r.plain_bytes.filter(|&p| bytes > p).map(|p| bytes - p);
            Json::obj([
                ("name", Json::str(&v.name)),
                ("node", Json::str(shown(&v.node, root))),
                ("args", strs(&v.args)),
                ("node_bytes", Json::Int(bytes)),
                ("translation_bytes", Json::opt(added, Json::Int)),
                ("held_to_floor", Json::Bool(v.floor)),
            ])
        })
        .collect();
    let workloads = r
        .workloads
        .iter()
        .zip(&r.cells)
        .map(|(w, row)| {
            let result = row.iter().find_map(|c| c.samples.first()).map(|s| {
                let o = &s.outcome;
                Json::obj([
                    ("exit", Json::Int(u64::from(o.exit))),
                    ("retired", Json::Int(o.retired)),
                    ("virtual_ns", Json::Int(o.virtual_ns)),
                    ("stdout_bytes", Json::Int(o.stdout.len() as u64)),
                    (
                        "stdout_sha256",
                        Json::str(wasmshim_image_pack::sha256_hex(&o.stdout)),
                    ),
                    (
                        "stderr_sha256",
                        Json::str(wasmshim_image_pack::sha256_hex(&o.stderr)),
                    ),
                ])
            });
            let engine = r
                .variants
                .iter()
                .zip(row)
                .map(|(v, c)| {
                    let e = c.samples.first().and_then(|s| s.engine);
                    let e = Json::opt(e, |e| {
                        Json::obj([
                            ("translated", Json::Int(e.0)),
                            ("interpreted", Json::Int(e.1)),
                            ("share", Json::Num(share(e))),
                        ])
                    });
                    (v.name.clone(), e)
                })
                .collect();
            Json::obj([
                ("name", Json::str(w.name)),
                ("what", Json::str(w.what)),
                ("argv", strs(w.argv)),
                ("result", Json::opt(result, |j| j)),
                ("min_translated_share", Json::Num(w.min_translated)),
                ("engine", Json::Obj(engine)),
            ])
        })
        .collect();
    let measurements = (!r.check).then(|| {
        let mut cells = Vec::new();
        for (w, row) in r.workloads.iter().zip(&r.cells) {
            for (v, c) in r.variants.iter().zip(row) {
                let first: Vec<&Sample> = c.samples.iter().filter(|s| s.first).collect();
                let later: Vec<&Sample> = c.samples.iter().filter(|s| !s.first).collect();
                cells.push(Json::obj([
                    ("workload", Json::str(w.name)),
                    ("variant", Json::str(&v.name)),
                    ("first", Phases::of(first.iter().copied()).json(&first)),
                    ("later", Phases::of(later.iter().copied()).json(&later)),
                ]));
            }
        }
        let unix_time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let cpus = std::thread::available_parallelism().map_or(0, |n| n.get());
        Json::obj([
            (
                "note",
                Json::str(
                    "wall-clock seconds measured on this machine at unix_time; they vary \
                     between runs and machines and are not results",
                ),
            ),
            ("unix_time", Json::Int(unix_time)),
            (
                "host",
                Json::obj([
                    ("os", Json::str(std::env::consts::OS)),
                    ("arch", Json::str(std::env::consts::ARCH)),
                    ("cpus", Json::Int(cpus as u64)),
                ]),
            ),
            ("first_runs", Json::Int(r.first as u64)),
            ("later_runs", Json::Int(r.later as u64)),
            ("cells", Json::Arr(cells)),
        ])
    });
    Json::obj([
        ("format", Json::Int(1)),
        ("mode", Json::str(if r.check { "check" } else { "bench" })),
        ("exact", Json::Bool(exact)),
        (
            "image",
            Json::obj([
                ("set", Json::str(r.set.name)),
                ("recipe", Json::str(r.set.recipe)),
                ("sha256", Json::str(&r.image_sha256)),
            ]),
        ),
        ("variants", Json::Arr(variants)),
        ("workloads", Json::Arr(workloads)),
        ("measurements", Json::opt(measurements, |j| j)),
    ])
    .pretty()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_read_well() {
        assert_eq!(thousands(0), "0");
        assert_eq!(thousands(999), "999");
        assert_eq!(thousands(1000), "1,000");
        assert_eq!(thousands(1_234_567_890), "1,234,567,890");
        assert_eq!(share((3, 1)), 0.75);
        assert_eq!(share((0, 0)), 0.0);
        assert_eq!(secs(None), "-");
        assert_eq!(secs(Some(1.23456)), "1.235");
    }
}
