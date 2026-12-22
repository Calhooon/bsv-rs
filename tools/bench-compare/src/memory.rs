//! The streaming BEEF reader's memory line (#91): the rows `beef_stream_memory` prints, an
//! allocator's peak for each family, size and mode, and the rule each family is judged by.
//!
//! - `bytes` and `outputs` (the bytes grow, the element count does not): each row at 10 and
//!   at 100 MB is read against its 1 MB row after the script bytes of retained outputs, the
//!   reader's own count, are taken off both peaks. What is left may grow by at most the
//!   mode's factor ([`FACTORS`]: one in `structure`, two where scripts run) times the row's
//!   largest element, one chunk of the reader and [`SLACK`]. A row past that is `NOT FLAT`
//!   and fails the run: no row is let past its factor.
//! - `count` (the element count grows): the bytes an added entry costs, read against the
//!   1 MB row, are at most [`ENTRY_PIN`] at 10 and at 100 MB and do not rise from one to the
//!   other.

use serde_json::Value;

use crate::Result;

/// A megabyte, decimal: the sizes are 1, 10 and 100 of them.
const MB: u64 = 1_000_000;
const SIZES: [u64; 3] = [MB, 10 * MB, 100 * MB];
/// Every family with the two modes its rows are read in.
const FAMILIES: [(&str, [&str; 2]); 3] = [
    ("count", ["structure", "scripts"]),
    ("bytes", ["structure", "scripts"]),
    ("outputs", ["scripts", "two_pass"]),
];
/// The reader's chunk (`CHUNK` of `src/transaction/beef_stream/stream.rs`).
const CHUNK: u64 = 16 * 1024;
/// What a flat row may grow by beyond its factor's elements and one chunk. Measured at
/// `18067387` (`bytes` in structure mode): 161,474 bytes of growth against an element of
/// 99,999 and a chunk of 16,384, so 45,091 over; the element is built in a vector that
/// doubles.
const SLACK: u64 = 64 * 1024;
/// The bytes an added entry of the index may cost in the `count` family: the figure the
/// allocation pin of `tests/memory_profiling.rs` holds an element to. Measured at `18067387`:
/// 250.9 at 10 MB, 205.3 at 100 MB.
const ENTRY_PIN: f64 = 400.0;
/// The largest elements a mode's peak may grow by with the BEEF at a fixed count of entries
/// (#91, the comment of 2026-12-16). One pass over the structure holds the element it reads
/// once; a pass that runs scripts holds it once and, on a stack that owns its items, its
/// largest push once more. The two-pass reader runs scripts, so its factor is theirs.
const FACTORS: [(&str, u64); 3] = [("structure", 1), ("scripts", 2), ("two_pass", 2)];
/// The families judged by a factor, with the modes their rows are read in.
const BY_FACTOR: [(&str, [&str; 2]); 2] = [
    ("bytes", ["structure", "scripts"]),
    ("outputs", ["scripts", "two_pass"]),
];
/// The field of a row that holds the script bytes of retained outputs, the most the
/// reader's index answered over the reading (`BeefIndex::retained_outputs`).
pub(crate) const RETAINED: &str = "retained_output_script_bytes";
/// The mode whose reader lends no index, so its rows carry no count of retained outputs
/// and nothing is taken off them: its first pass learns which outputs a later input
/// spends, and its second keeps those alone.
const NO_INDEX: &str = "two_pass";

/// What the rule made of a run's rows.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Line {
    /// Each row that fails the run, as it is printed.
    pub(crate) failures: Vec<String>,
    /// The run was recorded before the bench printed the count of retained outputs: its
    /// rows of the families judged by a factor were not judged.
    pub(crate) before_the_count: bool,
}

fn family_of(row: &Value) -> Option<&str> {
    row.get("family").and_then(Value::as_str)
}

/// The rows of the families: those that name one. A row without a family is one of
/// `beef_stream`'s sampled resident-set rows.
pub(crate) fn rows(memory: &[Value]) -> Vec<&Value> {
    memory.iter().filter(|m| family_of(m).is_some()).collect()
}

fn row<'a>(rows: &[&'a Value], family: &str, mode: &str, bytes: u64) -> Result<&'a Value> {
    let mut found = rows
        .iter()
        .filter(|m| family_of(m) == Some(family) && m["mode"] == mode && m["bytes"] == bytes);
    match (found.next(), found.next()) {
        (Some(row), None) => Ok(row),
        _ => Err(format!("duplicate or missing memory row: {family}/{mode}/{bytes}").into()),
    }
}

fn number(row: &Value, field: &str) -> Result<u64> {
    row[field]
        .as_u64()
        .filter(|n| *n > 0)
        .ok_or_else(|| format!("a memory row has no {field}").into())
}

/// The families' rows are all there, once each, each a valid reading with its figures; or
/// there is none (a run recorded before the families, which is judged by nothing).
pub(crate) fn validate(memory: &[Value]) -> Result<()> {
    let rows = rows(memory);
    if rows.is_empty() {
        return Ok(());
    }
    if rows.len() != FAMILIES.len() * 2 * SIZES.len() {
        return Err("need every family at 1, 10 and 100 MB in both of its modes".into());
    }
    for (family, modes) in FAMILIES {
        for mode in modes {
            for bytes in SIZES {
                let row = row(&rows, family, mode, bytes)?;
                number(row, "peak_alloc_bytes")?;
                number(row, "largest_element_bytes")?;
                if row["verdict"] != "Valid" {
                    return Err(format!("{family}/{mode}/{bytes} was not read as valid").into());
                }
                if family == "count" {
                    number(row, "entries")?;
                }
            }
        }
    }
    Ok(())
}

fn peak(rows: &[&Value], family: &str, mode: &str, bytes: u64) -> Result<u64> {
    number(row(rows, family, mode, bytes)?, "peak_alloc_bytes")
}

/// The script bytes of retained outputs a row carries: the reader's own count, taken off
/// the row's peak. A row of [`NO_INDEX`] carries none and nothing is taken off it; any
/// other row without the count cannot be judged.
fn retained(row: &Value, mode: &str) -> Result<u64> {
    let field = &row[RETAINED];
    match (mode == NO_INDEX, field.as_u64()) {
        (true, None) if field.is_null() => Ok(0),
        (false, Some(bytes)) => Ok(bytes),
        (true, _) => Err(format!("a {mode} memory row carries retained output bytes").into()),
        (false, None) => Err(format!("a memory row has no {RETAINED}").into()),
    }
}

/// A row's peak with the retained output scripts taken off, and those bytes.
fn held(rows: &[&Value], family: &str, mode: &str, bytes: u64) -> Result<(u64, u64)> {
    let row = row(rows, family, mode, bytes)?;
    let (peak, retained) = (number(row, "peak_alloc_bytes")?, retained(row, mode)?);
    if retained >= peak {
        return Err(format!("{family}/{mode}/{bytes} retains more than its peak").into());
    }
    Ok((peak - retained, retained))
}

/// One row of a family judged by its mode's factor, at `bytes` against its 1 MB row: one
/// line, and whether it fails.
fn judge_factor(
    rows: &[&Value],
    family: &str,
    mode: &str,
    bytes: u64,
    line: &mut Line,
) -> Result<()> {
    let factor = FACTORS
        .iter()
        .find(|(of, _)| *of == mode)
        .map(|(_, factor)| *factor)
        .ok_or_else(|| format!("no factor for the mode {mode}"))?;
    let (small, small_retained) = held(rows, family, mode, MB)?;
    let (large, large_retained) = held(rows, family, mode, bytes)?;
    let element = number(row(rows, family, mode, bytes)?, "largest_element_bytes")?;
    let growth = large.saturating_sub(small);
    let bound = factor * element + CHUNK + SLACK;
    let size = bytes / MB;
    let taken = if mode == NO_INDEX {
        "this reader lends no index, so nothing is taken off".to_string()
    } else {
        format!(
            "retained output scripts taken off, {small_retained} bytes at 1 MB and \
             {large_retained} at {size} MB"
        )
    };
    let figures = format!(
        "the peak grows {growth} bytes from 1 MB ({small}) to {size} MB ({large}), {:.1} times \
         the largest element ({element}); {taken}; the bound is {factor} of the largest \
         element, one chunk and the slack, {bound}",
        growth as f64 / element as f64
    );
    let name = format!("{family}/{mode}/{size} MB");
    let text = if growth <= bound {
        format!("FLAT {name}: {figures}")
    } else {
        let over = growth - bound;
        let text = format!("NOT FLAT {name}: {figures}; {over} bytes past it");
        line.failures.push(text.clone());
        text
    };
    println!("{text}");
    Ok(())
}

/// The `count` family in one mode: what an added entry costs at 10 and at 100 MB.
fn judge_count(rows: &[&Value], mode: &str, line: &mut Line) -> Result<()> {
    let at = |bytes: u64| -> Result<(u64, u64)> {
        Ok((
            peak(rows, "count", mode, bytes)?,
            number(row(rows, "count", mode, bytes)?, "entries")?,
        ))
    };
    let (base_peak, base_entries) = at(MB)?;
    let per_entry = |bytes: u64| -> Result<f64> {
        let (peak, entries) = at(bytes)?;
        if entries <= base_entries {
            return Err(format!("count/{mode}/{bytes} holds no more entries than 1 MB").into());
        }
        Ok(peak.saturating_sub(base_peak) as f64 / (entries - base_entries) as f64)
    };
    let (ten, hundred) = (per_entry(10 * MB)?, per_entry(100 * MB)?);
    let figures = format!(
        "an added entry costs {ten:.1} bytes at 10 MB and {hundred:.1} at 100 MB; the pin is \
         {ENTRY_PIN:.0}, and the cost must not rise with the size"
    );
    let text = if ten > ENTRY_PIN || hundred > ENTRY_PIN || hundred > ten {
        let text = format!("NOT FLAT PER ENTRY count/{mode}: {figures}");
        line.failures.push(text.clone());
        text
    } else {
        format!("FLAT PER ENTRY count/{mode}: {figures}")
    };
    println!("{text}");
    Ok(())
}

/// No row of the families names the count of retained outputs: a run recorded before the
/// bench printed it. A row without the count cannot be held to a factor, so such a run's
/// `bytes` and `outputs` rows are neither passed nor failed. False for a run with no row
/// of the families.
pub(crate) fn before_the_count(memory: &[Value]) -> bool {
    let rows = rows(memory);
    !rows.is_empty() && rows.iter().all(|row| row.get(RETAINED).is_none())
}

/// Judges the families' rows of a run and prints one line a family and mode. `None` when
/// the run has no such row: nothing was judged, and the caller says so.
pub(crate) fn judge(memory: &[Value]) -> Result<Option<Line>> {
    validate(memory)?;
    let rows = rows(memory);
    if rows.is_empty() {
        return Ok(None);
    }
    // A run recorded before the bench printed the count (an older entry of
    // `benches/baseline.json`): no row names the field, so no row can be judged with its
    // retained output scripts off, and none is passed either.
    let mut line = Line {
        before_the_count: before_the_count(memory),
        ..Line::default()
    };
    if line.before_the_count {
        println!(
            "NOT JUDGED BY ITS FACTORS: no memory row of this run carries {RETAINED} (a run \
             recorded before the bench printed the reader's count of retained outputs); the \
             rows of the bytes and outputs families are neither passed nor failed, and the \
             count family alone is judged"
        );
    } else {
        for (family, modes) in BY_FACTOR {
            for mode in modes {
                for bytes in [10 * MB, 100 * MB] {
                    judge_factor(&rows, family, mode, bytes, &mut line)?;
                }
            }
        }
    }
    for mode in ["structure", "scripts"] {
        judge_count(&rows, mode, &mut line)?;
    }
    Ok(Some(line))
}

/// The verdict's first word. A failing row fails the run whatever else was judged. A run
/// recorded before the count has no row of the `bytes` or `outputs` family that a factor
/// was held to, so with no failure it is not a pass either: it is said not judged.
fn word(line: &Line) -> &'static str {
    match (line.failures.is_empty(), line.before_the_count) {
        (false, _) => "FAIL",
        (true, true) => NOT_JUDGED,
        (true, false) => "PASS",
    }
}

/// The verdict's word for a run recorded before the count, none of whose judged rows fails.
pub(crate) const NOT_JUDGED: &str = "NOT JUDGED BY ITS FACTORS";

/// [`judge`], then the verdict's line: whether the memory line fails the run. A run that
/// is not measured or not judged by its factors does not fail and is never said to pass.
pub(crate) fn fails(memory: &[Value]) -> Result<bool> {
    let Some(line) = judge(memory)? else {
        println!(
            "MEMORY LINE NOT MEASURED: this run holds no row of beef_stream_memory (a run \
             recorded before the bench, or beef_stream skipped); nothing of it was judged, \
             which is neither a pass nor a failure"
        );
        return Ok(false);
    };
    println!(
        "{} (memory line): {} rows not flat{}",
        word(&line),
        line.failures.len(),
        if line.before_the_count {
            "; the bytes and outputs rows not judged"
        } else {
            ""
        }
    );
    Ok(!line.failures.is_empty())
}

#[cfg(test)]
#[path = "memory_tests.rs"]
mod tests;
