//! The method: run order, medians, and the exactness comparison.

use std::fmt::Write as _;

/// The order in which the variants run for `workload` in `round`: rotated by one per round and
/// per workload, so over any `variants` consecutive rounds each variant runs first (and in every
/// other position) once, and no variant always follows another one's warm-up.
pub fn order(round: usize, workload: usize, variants: usize) -> Vec<usize> {
    (0..variants)
        .map(|i| (i + round + workload) % variants)
        .collect()
}

/// The median of `xs` (the mean of the middle two for an even count); `None` when empty.
/// Not-a-number values are ignored.
pub fn median(xs: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = xs.iter().copied().filter(|x| !x.is_nan()).collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(f64::total_cmp);
    let mid = v.len() / 2;
    Some(if v.len() % 2 == 1 {
        v[mid]
    } else {
        (v[mid - 1] + v[mid]) / 2.0
    })
}

/// The smallest of `xs`; `None` when empty.
pub fn min(xs: &[f64]) -> Option<f64> {
    xs.iter().copied().filter(|x| !x.is_nan()).reduce(f64::min)
}

/// What a run of a workload must reproduce exactly, whichever variant ran it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub stdout: Vec<u8>,
    /// The guest's stderr (without the lines the runner and `--stats` add).
    pub stderr: Vec<u8>,
    pub exit: u8,
    pub retired: u64,
    pub virtual_ns: u64,
}

/// A short, stable name of `bytes` for messages: the length and a SHA-256 prefix.
pub fn digest(bytes: &[u8]) -> String {
    let hex = wasmshim_image_pack::sha256_hex(bytes);
    format!("{} bytes, sha256 {}", bytes.len(), &hex[..16])
}

/// The fields in which `runs` (labelled, e.g. `interp run 2`) disagree, one line per field:
/// `retired: 100 (interp run 1, interp run 2); 101 (aot run 1)`. Empty when all agree.
pub fn disagreements(runs: &[(String, &Outcome)]) -> Vec<String> {
    type Field = (&'static str, fn(&Outcome) -> String);
    const FIELDS: &[Field] = &[
        ("stdout", |o| digest(&o.stdout)),
        ("stderr", |o| digest(&o.stderr)),
        ("exit status", |o| o.exit.to_string()),
        ("retired instructions", |o| o.retired.to_string()),
        ("virtual time (ns)", |o| o.virtual_ns.to_string()),
    ];
    let mut out = Vec::new();
    for (name, value) in FIELDS {
        // Values in order of first appearance, each with the runs that gave it.
        let mut seen: Vec<(String, Vec<&str>)> = Vec::new();
        for (label, outcome) in runs {
            let v = value(outcome);
            match seen.iter_mut().find(|(s, _)| *s == v) {
                Some((_, labels)) => labels.push(label),
                None => seen.push((v, vec![label])),
            }
        }
        if seen.len() > 1 {
            let mut line = format!("{name}: ");
            for (i, (v, labels)) in seen.iter().enumerate() {
                let sep = if i == 0 { "" } else { "; " };
                let _ = write!(line, "{sep}{v} ({})", labels.join(", "));
            }
            out.push(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn medians_of_odd_and_even_counts() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[3.0]), Some(3.0));
        assert_eq!(median(&[5.0, 1.0, 3.0]), Some(3.0));
        assert_eq!(median(&[4.0, 1.0, 3.0, 2.0]), Some(2.5));
        assert_eq!(median(&[f64::NAN, 2.0]), Some(2.0));
        assert_eq!(min(&[4.0, 1.0, 3.0]), Some(1.0));
        assert_eq!(min(&[]), None);
    }

    #[test]
    fn every_variant_runs_first_equally_often() {
        for variants in 1..=4 {
            for workload in 0..3 {
                let rounds: Vec<Vec<usize>> = (0..variants)
                    .map(|r| order(r, workload, variants))
                    .collect();
                // Each round is a permutation...
                for o in &rounds {
                    let mut s = o.clone();
                    s.sort();
                    assert_eq!(s, (0..variants).collect::<Vec<_>>());
                }
                // ...and over `variants` rounds every variant takes every position once.
                for pos in 0..variants {
                    let mut at: Vec<usize> = rounds.iter().map(|o| o[pos]).collect();
                    at.sort();
                    assert_eq!(at, (0..variants).collect::<Vec<_>>(), "position {pos}");
                }
            }
        }
        // The next workload of the same round starts with another variant.
        assert_ne!(order(0, 0, 2)[0], order(0, 1, 2)[0]);
        // Six rounds of three variants: each runs first twice.
        let mut firsts = [0; 3];
        for r in 0..6 {
            firsts[order(r, 0, 3)[0]] += 1;
        }
        assert_eq!(firsts, [2, 2, 2]);
    }

    fn outcome(stdout: &str, retired: u64) -> Outcome {
        Outcome {
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            exit: 0,
            retired,
            virtual_ns: retired,
        }
    }

    #[test]
    fn agreeing_runs_have_no_disagreements() {
        let a = outcome("x\n", 10);
        let runs = [
            ("interp run 1".to_owned(), &a),
            ("aot run 1".to_owned(), &a),
        ];
        assert!(disagreements(&runs).is_empty());
        assert!(disagreements(&[]).is_empty());
    }

    #[test]
    fn a_disagreement_names_the_field_the_values_and_the_runs() {
        let a = outcome("x\n", 10);
        let b = outcome("x\n", 11);
        let c = Outcome {
            exit: 1,
            ..outcome("y\n", 10)
        };
        let runs = [
            ("interp run 1".to_owned(), &a),
            ("aot run 1".to_owned(), &b),
            ("interp run 2".to_owned(), &a),
            ("extra run 1".to_owned(), &c),
        ];
        let d = disagreements(&runs);
        assert_eq!(
            d,
            [
                format!(
                    "stdout: {} (interp run 1, aot run 1, interp run 2); {} (extra run 1)",
                    digest(b"x\n"),
                    digest(b"y\n")
                ),
                "exit status: 0 (interp run 1, aot run 1, interp run 2); 1 (extra run 1)"
                    .to_owned(),
                "retired instructions: 10 (interp run 1, interp run 2, extra run 1); \
                 11 (aot run 1)"
                    .to_owned(),
                "virtual time (ns): 10 (interp run 1, interp run 2, extra run 1); 11 (aot run 1)"
                    .to_owned(),
            ]
        );
    }
}
