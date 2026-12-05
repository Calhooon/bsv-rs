//! The streaming BEEF reader's memory line (#91): the rows `beef_stream_memory` prints, an
//! allocator's peak for each family, size and mode, and the rule each family is judged by.
//!
//! - `bytes` (the bytes grow, the element count does not): the peak at 100 MB less the peak
//!   at 1 MB is at most the largest element, one chunk of the reader and [`SLACK`]. A row
//!   past that is `NOT FLAT` and fails the run, unless it is a row of [`KNOWN`], which is
//!   printed `KNOWN NOT FLAT` with its figures and held under its own ceiling.
//! - `count` (the element count grows): the bytes an added entry costs, read against the
//!   1 MB row, are at most [`ENTRY_PIN`] at 10 and at 100 MB and do not rise from one to the
//!   other.
//! - `outputs` (the bytes sit in outputs nothing spends): printed, judged by nothing.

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
/// What a flat `bytes` row may grow by beyond one element and one chunk. Measured at
/// `18067387` (structure mode): 161,474 bytes of growth against an element of 99,999 and a
/// chunk of 16,384, so 45,091 over; the element is built in a vector that doubles.
const SLACK: u64 = 64 * 1024;
/// The bytes an added entry of the index may cost in the `count` family: the figure the
/// allocation pin of `tests/memory_profiling.rs` holds an element to. Measured at `18067387`:
/// 250.9 at 10 MB, 205.3 at 100 MB.
const ENTRY_PIN: f64 = 400.0;

/// A `bytes` row known not to be flat: its mode, the elements its growth is held under, and
/// why. Such a row never passes in silence: it is printed with its figures and counted in
/// the verdict's line, it fails past its ceiling, and it fails when it has become flat, so
/// the entry leaves this list with the change that mends it.
struct Known {
    mode: &'static str,
    elements: u64,
    why: &'static str,
}

const KNOWN: [Known; 1] = [Known {
    mode: "scripts",
    elements: 6,
    why: "while a transaction's scripts run the reader holds several copies of it \
          (4.9 elements measured at 18067387); #91's next step counts what is held",
}];

/// What the rule made of a run's rows.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Line {
    /// Each row that fails the run, as it is printed.
    pub(crate) failures: Vec<String>,
    /// Each row of [`KNOWN`] found as it is expected, as it is printed.
    pub(crate) known: Vec<String>,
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

/// The `bytes` family in one mode: one line, and whether it fails or is known.
fn judge_bytes(rows: &[&Value], mode: &str, line: &mut Line) -> Result<()> {
    let small = peak(rows, "bytes", mode, MB)?;
    let large = peak(rows, "bytes", mode, 100 * MB)?;
    let element = number(row(rows, "bytes", mode, 100 * MB)?, "largest_element_bytes")?;
    let growth = large.saturating_sub(small);
    let bound = element + CHUNK + SLACK;
    let figures = format!(
        "the peak grows {growth} bytes from 1 MB ({small}) to 100 MB ({large}), {:.1} times \
         the largest element ({element}); the bound is one element, one chunk and the slack, \
         {bound}",
        growth as f64 / element as f64
    );
    let known = KNOWN.iter().find(|k| k.mode == mode);
    let text = match (growth <= bound, known) {
        (true, None) => format!("FLAT bytes/{mode}: {figures}"),
        (true, Some(_)) => {
            let text = format!(
                "NOT FLAT bytes/{mode}: the row is listed as known not flat and is flat: take \
                 it off the list; {figures}"
            );
            line.failures.push(text.clone());
            text
        }
        (false, Some(k)) if growth <= k.elements * element + CHUNK + SLACK => {
            let text = format!(
                "KNOWN NOT FLAT bytes/{mode}: {figures}; expected, held under {} elements: {}",
                k.elements, k.why
            );
            line.known.push(text.clone());
            text
        }
        (false, _) => {
            let text = format!("NOT FLAT bytes/{mode}: {figures}");
            line.failures.push(text.clone());
            text
        }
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

/// Judges the families' rows of a run and prints one line a family and mode. `None` when
/// the run has no such row: nothing was judged, and the caller says so.
pub(crate) fn judge(memory: &[Value]) -> Result<Option<Line>> {
    validate(memory)?;
    let rows = rows(memory);
    if rows.is_empty() {
        return Ok(None);
    }
    let mut line = Line::default();
    for mode in ["structure", "scripts"] {
        judge_bytes(&rows, mode, &mut line)?;
    }
    for mode in ["structure", "scripts"] {
        judge_count(&rows, mode, &mut line)?;
    }
    for mode in ["scripts", "two_pass"] {
        let small = peak(&rows, "outputs", mode, MB)?;
        let large = peak(&rows, "outputs", mode, 100 * MB)?;
        println!(
            "MEASURED outputs/{mode}: the peak is {small} bytes at 1 MB and {large} at 100 MB \
             ({:.3} bytes a byte of BEEF added); not judged",
            large.saturating_sub(small) as f64 / (99 * MB) as f64
        );
    }
    Ok(Some(line))
}

/// [`judge`], then the verdict's line: whether the memory line fails the run.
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
        "{} (memory line): {} rows not flat; {} rows known not flat",
        if line.failures.is_empty() {
            "PASS"
        } else {
            "FAIL"
        },
        line.failures.len(),
        line.known.len()
    );
    Ok(!line.failures.is_empty())
}

#[cfg(test)]
#[path = "memory_tests.rs"]
mod tests;
