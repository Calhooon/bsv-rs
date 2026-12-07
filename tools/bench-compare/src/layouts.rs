//! The A/B judged over link layouts (#1346): each side of an attempt is measured in N
//! builds of one tree that differ in their link layout alone (`tools/layouts/measure.py`
//! makes them, each a `--measure --layout K` run), and a row's median for that side is the
//! least over its N layouts. Two builds of one source time differently by where the linker
//! put their functions, so one build a side judges the layout it drew as much as the change;
//! the least of N takes a slow layout out on either side. With `--layouts N` the `--ab`
//! pairs are read in order, N pairs an attempt: pair k holds layout k of the base and of
//! the head. Without `--layouts` nothing here runs.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Measurement, Result, Run};

/// The least number of layouts `--layouts` takes: one layout a side is the plain `--ab`.
pub(crate) const LEAST: usize = 2;

/// Reads `--layouts N`'s value.
pub(crate) fn parse(text: &str) -> Result<usize> {
    match text.parse::<usize>() {
        Ok(n) if n >= LEAST => Ok(n),
        _ => Err(format!(
            "--layouts takes a count of {LEAST} or more layouts a side, not {text:?} (one layout a side is the plain --ab)"
        )
        .into()),
    }
}

/// The attempts `--ab` judges when each side was measured in `n` layouts: the pairs given,
/// `n` an attempt, folded into one base and one head an attempt.
pub(crate) fn attempts(pairs: &[(Run, Run)], n: usize) -> Result<Vec<(Run, Run)>> {
    if pairs.len() != n && pairs.len() != 2 * n {
        return Err(format!(
            "--layouts {n} takes {n} --ab pairs for one attempt or {} for two, not {}: every side of every attempt is measured in the same {n} layouts",
            2 * n,
            pairs.len()
        )
        .into());
    }
    let mut out = Vec::new();
    for (attempt, chunk) in pairs.chunks(n).enumerate() {
        let attempt = attempt + 1;
        let bases: Vec<&Run> = chunk.iter().map(|(base, _)| base).collect();
        let heads: Vec<&Run> = chunk.iter().map(|(_, head)| head).collect();
        let base = least(&bases, n, &format!("attempt {attempt}'s base"))?;
        let head = least(&heads, n, &format!("attempt {attempt}'s head"))?;
        for (k, (b, h)) in chunk.iter().enumerate() {
            if let (Some(lb), Some(lh)) = (b.settings.layout, h.settings.layout) {
                if lb != lh {
                    return Err(format!(
                        "attempt {attempt}: pair {k} holds layout {lb} of the base and layout {lh} of the head; pair k holds layout k of each side"
                    )
                    .into());
                }
            }
        }
        out.push((base, head));
    }
    println!(
        "LAYOUTS {n}: each side's median of a row in an attempt is the least over its {n} layouts (0 to {})",
        n - 1
    );
    Ok(out)
}

/// One side of an attempt: its `n` runs, one a layout, held to one tree measured alike, and
/// folded into one run whose median of each row is the least of the `n` runs'.
fn least(runs: &[&Run], n: usize, side: &str) -> Result<Run> {
    let mut seen = BTreeSet::new();
    for run in runs {
        let Some(layout) = run.settings.layout else {
            return Err(format!(
                "{side}: a run names no layout; --layouts judges runs measured with --measure --layout K"
            )
            .into());
        };
        if !seen.insert(layout) {
            return Err(format!("{side}: layout {layout} is given twice").into());
        }
    }
    let expected: BTreeSet<u32> = (0..n).filter_map(|k| u32::try_from(k).ok()).collect();
    if seen != expected {
        return Err(format!(
            "{side}: the layouts given are {seen:?}, not 0 to {}: each side holds the same {n} layouts",
            n - 1
        )
        .into());
    }
    let lead = runs[0];
    for run in &runs[1..] {
        let alike = run.platform == lead.platform
            && run.machine == lead.machine
            && run.rustc == lead.rustc
            && run.source_commit == lead.source_commit
            && run.settings.without_layout() == lead.settings.without_layout()
            && run.corpus == lead.corpus
            && run.skipped == lead.skipped
            && run.only == lead.only;
        if !alike {
            return Err(format!(
                "{side}: its layouts are not one tree measured alike (the commit, the machine, the toolchain, the settings, the corpus, the skips and the rows narrowed are one for every layout)"
            )
            .into());
        }
        if !run.benchmarks.keys().eq(lead.benchmarks.keys()) {
            return Err(format!("{side}: its layouts measured other rows").into());
        }
    }
    let mut benchmarks: BTreeMap<String, Measurement> = BTreeMap::new();
    for id in lead.benchmarks.keys() {
        let mut best = &lead.benchmarks[id];
        for run in &runs[1..] {
            let m = &run.benchmarks[id];
            if m.p50_ns < best.p50_ns {
                best = m;
            }
        }
        benchmarks.insert(id.clone(), best.clone());
    }
    // The layout as cargo builds it carries the side's memory line and its other fields.
    let zero = runs
        .iter()
        .find(|run| run.settings.layout == Some(0))
        .copied()
        .unwrap_or(lead);
    let mut out = Run {
        benchmarks,
        ..zero.clone()
    };
    out.settings.layout = None;
    Ok(out)
}
