//! Run Criterion, then gate a change by an A/B of its base and its head measured on one
//! runner (medians, two attempts, #1107), or compare a run's p99 with a reviewed machine
//! baseline (the scoreboard's record).

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::Value;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const BENCHES: [&str; 11] = [
    "hash_bench",
    "primitives_bench",
    "script_bench",
    "memory_bench",
    "beef_stream",
    "merkle_path",
    "transaction_sign_verify",
    "wire_codec",
    "script_spend",
    "numbers",
    "numbers_large",
];
/// The benches `--skip` may name: each one's ids carry its name as their
/// prefix, so the comparison can drop exactly that bench's rows.
const SKIPPABLE: [&str; 7] = [
    "beef_stream",
    "merkle_path",
    "transaction_sign_verify",
    "wire_codec",
    "script_spend",
    "numbers",
    "numbers_large",
];
/// The bench a hosted runner does not measure (#514): its operands run to 16 MiB. A
/// machine's entry may leave it out by name (`--record --skip numbers_large`), the one skip an
/// entry may carry; a comparison with such an entry compares the rows both runs measured.
const HOSTED_SKIP: &str = "numbers_large";
/// The fewest samples a row of [`HOSTED_SKIP`] holds: its group sets ten, one iteration each,
/// which takes precedence over the tool's `--sample-size` (#514).
const LARGE_SAMPLES: usize = 10;
const MARGIN: f64 = 0.05;
/// The A/B's floor of absolute change (#1107): a row fails only when its median is over
/// `+MARGIN` and over this many nanoseconds in both attempts. Two builds of one source moved a
/// row under a microsecond by up to 42 ns in one attempt and 29 ns in both on a hosted runner
/// (run 46375297132), more than 5% of it; a row over `+MARGIN` in both and not over the floor
/// in both is [`Outcome::Unresolved`], named with its numbers, never a pass, but where its
/// counts judge it ([`counts::judges`], #1346).
const FLOOR_NS: f64 = 50.0;
const SAMPLES: usize = 100;
/// The one bench whose rows read the script corpus (`BSV_SCRIPT_CORPUS`); its ids carry its
/// name as their prefix. An A/B whose two runs report other corpora sets these rows apart and
/// judges the rest (#1247).
const CORPUS_BENCH: &str = "script_spend";
/// The bench that prints the reader's memory line (#91). It times nothing, so it is none of
/// [`BENCHES`]; it runs with `beef_stream` and is skipped with it.
const MEMORY_BENCH: &str = "beef_stream_memory";
/// The bench that holds the six rows of `numbers` at [`COUNT_MIB`] (#514), a target of their own
/// for what they cost under the hosted counts. Its ids carry `numbers` as their prefix, not its
/// own name, so it is none of [`BENCHES`] and none of [`SKIPPABLE`]: it runs with `numbers` and
/// is skipped with it, and every reading of a run finds its rows as rows of `numbers`.
const NUMBERS_MIB_BENCH: &str = "numbers_mib";
const CALLS: [&str; 28] = [
    "createAction",
    "signAction",
    "abortAction",
    "listActions",
    "internalizeAction",
    "listOutputs",
    "relinquishOutput",
    "getPublicKey",
    "revealCounterpartyKeyLinkage",
    "revealSpecificKeyLinkage",
    "encrypt",
    "decrypt",
    "createHmac",
    "verifyHmac",
    "createSignature",
    "verifySignature",
    "acquireCertificate",
    "listCertificates",
    "proveCertificate",
    "relinquishCertificate",
    "discoverByIdentityKey",
    "discoverByAttributes",
    "isAuthenticated",
    "waitForAuthentication",
    "getHeight",
    "getHeaderForHeight",
    "getNetwork",
    "getVersion",
];

/// The operand sizes of the rows `numbers` gained for the hosted counts (#514): 4 KiB, 64 KiB
/// and 1 MiB.
const COUNT_SIZES: [usize; 3] = [4096, 65_536, COUNT_MIB];
/// The largest of [`COUNT_SIZES`]: a row of it holds [`LARGE_SAMPLES`], set in its group.
const COUNT_MIB: usize = 1 << 20;

/// The sizes of the rows `numbers` gained below 1 KiB (#514): 32 to 512 bytes, between the
/// small rows' 16 bytes and the medium rows' 1 KiB.
const SHORT_SIZES: [usize; 5] = [32, 64, 128, 256, 512];

/// The rows `numbers` gained after its opening rows (#514): the product, the square and the
/// quotient at [`COUNT_SIZES`], those at [`COUNT_MIB`] measured by [`NUMBERS_MIB_BENCH`] under
/// the same ids, then the sum, the product, the square and the quotient at [`SHORT_SIZES`].
/// A run holds all of them or none ([`validate_run`]); an entry recorded before them holds
/// none and is named so ([`before_count_rows`]).
fn count_ids() -> Vec<String> {
    let mut ids = Vec::new();
    for op in ["mul", "sqr", "divrem"] {
        for side in ["oracle", "engine"] {
            for n in COUNT_SIZES {
                ids.push(format!("numbers/{op}/{side}/{n}"));
            }
        }
    }
    for op in ["add", "mul", "sqr", "divrem"] {
        for side in ["oracle", "engine"] {
            for n in SHORT_SIZES {
                ids.push(format!("numbers/{op}/{side}/{n}"));
            }
        }
    }
    ids
}

/// Whether `run` holds `numbers` as an entry recorded before [`count_ids`] holds it: rows of
/// the bench, none of those.
fn before_count_rows(run: &Run) -> bool {
    run.benchmarks.keys().any(|id| of_bench(id, "numbers"))
        && !count_ids().iter().any(|id| run.benchmarks.contains_key(id))
}

/// The rows of the two number benches (#514), as each names them: a run that holds a row of
/// one holds every opening row of it, and [`count_ids`] whole or not at all ([`validate_run`]);
/// a whole fresh run of this tree holds every row of both but where skipped
/// ([`require_number_rows`]). An entry recorded before the benches holds none.
fn number_ids(bench: &str) -> Vec<String> {
    let mut ids = Vec::new();
    if bench == "numbers" {
        ids = count_ids();
        for op in ["add", "mul", "div", "numequal"] {
            for n in [4, 8, 9, 16] {
                ids.push(format!("numbers/small/{op}/{n}"));
            }
        }
        for op in ["OP_ADD", "OP_MUL", "OP_DIV"] {
            for n in [8, 9] {
                ids.push(format!("numbers/spend_loop/{op}/{n}"));
            }
        }
        for side in ["oracle", "engine"] {
            for n in [1024, 16_384, 262_144] {
                ids.push(format!("numbers/mul/{side}/{n}"));
                ids.push(format!("numbers/divrem/{side}/{n}"));
            }
            ids.push(format!("numbers/mod/{side}/16384"));
        }
    } else if bench == HOSTED_SKIP {
        const MIB: usize = 1 << 20;
        for side in ["oracle", "engine"] {
            for n in [MIB, 4 * MIB, 16 * MIB] {
                ids.push(format!("numbers_large/mul/{side}/{n}"));
            }
            for n in [MIB, 4 * MIB, 8 * MIB] {
                ids.push(format!("numbers_large/divrem/{side}/{n}"));
            }
            for n in [MIB, 8 * MIB] {
                ids.push(format!("numbers_large/mod/{side}/{n}"));
            }
        }
        ids.push(format!("numbers_large/op_mul_step/{}", 16 * MIB));
    }
    ids
}

/// [`count_ids`] as the summary names them.
const COUNT_ROWS: &str = "numbers/{mul,sqr,divrem}/{oracle,engine}/{4096,65536,1048576} and numbers/{add,mul,sqr,divrem}/{oracle,engine}/{32,64,128,256,512}";

/// The two number benches.
const NUMBER_BENCHES: [&str; 2] = ["numbers", HOSTED_SKIP];

fn of_bench(id: &str, bench: &str) -> bool {
    id.strip_prefix(bench).is_some_and(|r| r.starts_with('/'))
}

/// The number benches a run neither skipped nor measured: an entry recorded before them.
fn absent_benches(run: &Run) -> Vec<&'static str> {
    NUMBER_BENCHES
        .into_iter()
        .filter(|b| !run.skips(b) && !run.benchmarks.keys().any(|id| of_bench(id, b)))
        .collect()
}

/// The fewest samples a row must hold: ten for a row of [`HOSTED_SKIP`] and for a row of
/// `numbers` at [`COUNT_MIB`] (the rows of [`NUMBERS_MIB_BENCH`]), whose groups set it, a
/// hundred for every other.
fn min_samples(id: &str) -> usize {
    let mib = format!("/{COUNT_MIB}");
    if of_bench(id, HOSTED_SKIP) || (of_bench(id, "numbers") && id.ends_with(&mib)) {
        LARGE_SAMPLES
    } else {
        SAMPLES
    }
}

fn required_ids() -> Vec<String> {
    let mut ids: Vec<String> = [
        "sha256",
        "sha512",
        "sha256d",
        "hash160",
        "sha256_hmac",
        "merkle_path/verify_depth20_10000",
        "transaction_sign_verify/sign_100_p2pkh",
        "transaction_sign_verify/verify_100_p2pkh",
        "script_spend/seed_block",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    for mode in ["structure", "scripts"] {
        for bytes in [1_000_000, 10_000_000] {
            ids.push(format!("beef_stream/{mode}/{bytes}"));
        }
    }
    for call in CALLS {
        for operation in [
            "request_encode",
            "request_decode",
            "result_encode",
            "result_decode",
        ] {
            ids.push(format!("wire_codec/{call}/{operation}"));
        }
    }
    ids
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Machine {
    model: String,
    cores: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Measurement {
    p50_ns: f64,
    p99_ns: f64,
    samples: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Run {
    platform: String,
    machine: Machine,
    rustc: String,
    source_commit: String,
    recorded_unix_seconds: u64,
    settings: Settings,
    corpus: Value,
    memory: Vec<Value>,
    benchmarks: BTreeMap<String, Measurement>,
    /// Benches not measured (`--skip`): neither a pass nor a regression.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    skipped: Vec<String>,
    /// The rows a run narrowed by `--only` measured, sorted; empty for a whole run (#1183).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    only: Vec<String>,
}

impl Run {
    fn skips(&self, bench: &str) -> bool {
        self.skipped.iter().any(|b| b == bench)
    }

    fn skips_id(&self, id: &str) -> bool {
        self.skipped.iter().any(|b| {
            id.strip_prefix(b.as_str())
                .is_some_and(|r| r.starts_with('/'))
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Settings {
    sample_size: usize,
    warm_up_seconds: u32,
    measurement_seconds: u32,
    features: String,
    percentile: String,
    /// `--extra-features F` (#514): one more feature the benches were built with, beside
    /// `features`; empty (and absent from `run.json`) for every run without it. Such a run
    /// enters no record and no p99 comparison; an A/B may set it on one side alone.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    extra_features: String,
    /// The link layout a `--measure --layout K` run timed (#1346): 0 the tree as cargo builds
    /// it, K the same objects relinked in the order `tools/layouts/mkorder.py` draws from seed
    /// K; absent (and absent from `run.json`) for every run measured without it. Two runs of
    /// other layouts are measured with other settings, so a plain `--ab` refuses them;
    /// `--layouts N` folds each side's N layouts into one run first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    layout: Option<u32>,
}

impl Settings {
    /// The `--features` text cargo is given.
    fn cargo_features(&self) -> String {
        if self.extra_features.is_empty() {
            self.features.clone()
        } else {
            format!("{},{}", self.features, self.extra_features)
        }
    }

    /// These settings less the extra feature: the tool's own, for every sound run.
    fn without_extra(&self) -> Self {
        Self {
            extra_features: String::new(),
            ..self.clone()
        }
    }

    /// These settings less the layout: one side's N layouts are one tree measured alike.
    fn without_layout(&self) -> Self {
        Self {
            layout: None,
            ..self.clone()
        }
    }
}

/// A feature name `--extra-features` takes: lower-case letters, digits and `-`, not `wallet`.
fn valid_feature(name: &str) -> bool {
    !name.is_empty()
        && name != "wallet"
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Default for Settings {
    fn default() -> Self {
        Self { sample_size: SAMPLES, warm_up_seconds: 1, measurement_seconds: 3,
            features: "wallet".into(),
            percentile: "linear interpolation of sorted sample time_ns / iterations; batch benches stay per batch".into(),
            extra_features: String::new(), layout: None }
    }
}

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Baseline {
    schema_version: u32,
    platforms: BTreeMap<String, Run>,
}

#[derive(Deserialize)]
struct Sample {
    iters: Vec<f64>,
    times: Vec<f64>,
}

#[derive(Deserialize)]
struct BenchmarkId {
    full_id: String,
}

struct Options {
    record: bool,
    baseline: PathBuf,
    output: PathBuf,
    from_run: Option<PathBuf>,
    skip: Vec<String>,
    /// `--measure`: run the benches and write `run.json`, compare nothing.
    measure: bool,
    /// `--repo DIR`: the tree whose benches `--measure` runs (the base's worktree of an A/B).
    bench_repo: Option<PathBuf>,
    /// `--ab BASE HEAD`, once or twice: saved runs of the base and the head, one attempt each.
    ab: Vec<(PathBuf, PathBuf)>,
    /// `--only ID`, repeatable, with `--measure`: the rows measured, sorted (#1183).
    only: Vec<String>,
    /// `--extra-features F`, with `--measure`: one more feature the benches are built with.
    extra_features: Option<String>,
    /// `--layout K`, with `--measure`: the link layout the run times, recorded in `run.json`.
    layout: Option<u32>,
    /// `--layouts N`, with `--ab`: each side of an attempt measured in N layouts (#1346).
    layouts: Option<usize>,
}

fn repository() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| "bench-compare must live at tools/bench-compare".into())
        .and_then(|path| Ok(path.canonicalize()?))
}

fn timestamp() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

/// A path the tool may write (`--output`, and `--baseline`, which `--record` writes), refused when
/// it begins with `-`: a flag taken for the path (`--output --help`) is never a folder or a file
/// to write. A name that does begin with `-` is written `./-name`.
fn path_to_write(flag: &str, value: String) -> Result<PathBuf> {
    if value.starts_with('-') {
        return Err(format!(
            "{flag} {value:?} begins with `-`: a flag is no path to write (write ./{value} to mean a path of that name)"
        )
        .into());
    }
    Ok(PathBuf::from(value))
}

fn options(repo: &Path) -> Result<Options> {
    let mut record = false;
    let mut baseline = repo.join("benches/baseline.json");
    let mut output = None;
    let mut from_run = None;
    let mut skip = Vec::new();
    let mut measure = false;
    let mut bench_repo = None;
    let mut ab = Vec::new();
    let mut only = Vec::new();
    let mut extra_features = None;
    let mut layout = None;
    let mut layouts = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--record" => record = true,
            "--baseline" => {
                baseline =
                    path_to_write("--baseline", args.next().ok_or("--baseline needs a path")?)?
            }
            "--output" => {
                output = Some(path_to_write(
                    "--output",
                    args.next().ok_or("--output needs a directory")?,
                )?)
            }
            "--from-run" => {
                from_run = Some(PathBuf::from(
                    args.next().ok_or("--from-run needs a run.json")?,
                ))
            }
            "--measure" => measure = true,
            "--repo" => {
                bench_repo = Some(PathBuf::from(
                    args.next().ok_or("--repo needs a directory")?,
                ))
            }
            "--ab" => {
                let base = args.next().ok_or("--ab needs a base run.json")?;
                let head = args.next().ok_or("--ab needs a head run.json")?;
                ab.push((PathBuf::from(base), PathBuf::from(head)));
            }
            "--only" => only.push(args.next().ok_or("--only needs a row id")?),
            "--extra-features" => {
                let name = args.next().ok_or("--extra-features needs a feature name")?;
                if !valid_feature(&name) {
                    return Err(
                        format!("--extra-features takes one feature name, not {name:?}").into(),
                    );
                }
                if extra_features.replace(name).is_some() {
                    return Err("--extra-features is given once".into());
                }
            }
            "--layout" => {
                let text = args.next().ok_or("--layout needs a layout number")?;
                let k: u32 = text
                    .parse()
                    .map_err(|_| format!("--layout takes a layout number, not {text:?}"))?;
                if layout.replace(k).is_some() {
                    return Err("--layout is given once".into());
                }
            }
            "--layouts" => {
                let n = layouts::parse(&args.next().ok_or("--layouts needs a count")?)?;
                if layouts.replace(n).is_some() {
                    return Err("--layouts is given once".into());
                }
            }
            "--skip" => {
                let bench = args.next().ok_or("--skip needs a bench name")?;
                if !SKIPPABLE.contains(&bench.as_str()) {
                    return Err(format!("--skip takes one of {SKIPPABLE:?}, not {bench}").into());
                }
                if !skip.contains(&bench) {
                    skip.push(bench);
                }
            }
            "--help" | "-h" => {
                println!("bench-compare [--record] [--baseline FILE] [--output DIR] [--from-run RUN.json] [--skip BENCH]...\n\
                    bench-compare --measure [--repo DIR] [--output DIR] [--extra-features F] [--skip BENCH]...\n\
                    bench-compare --measure --only ID [--only ID]... [--repo DIR] [--output DIR] [--extra-features F]\n\
                    bench-compare --ab BASE.json HEAD.json [--ab BASE2.json HEAD2.json]\n\
                    bench-compare --layouts N --ab BASE_L0.json HEAD_L0.json ... (N pairs an attempt, one or two attempts)\n\
                    Default: run all eleven benches and fail any p99 increase over 5% against the baseline entry.\n\
                    Every mode but --measure also judges the run's memory line (beef_stream_memory, run with\n\
                    beef_stream): a row of the bytes or outputs family that grows, its retained output scripts\n\
                    taken off, by more than its mode's factor of its largest element (structure 1, scripts 2),\n\
                    one chunk and the slack, and that no named allowance holds, or an entry's cost in the count\n\
                    family over its pin or dearer at 100 MB than at 10 MB, exits 1. A saved run whose rows carry\n\
                    no count of retained output scripts is NOT JUDGED BY ITS FACTORS: neither passed nor failed.\n\
                    --measure runs the benches of DIR (default this checkout) and writes run.json; it compares nothing.\n\
                    --ab compares the head's medians with the base's, measured on one runner: a row over +5% in the\n\
                    one attempt given exits 4 (measure again); given two attempts, a row fails only over +5% and\n\
                    over +50 ns in both; over +5% in both and not over 50 ns in both, it is unresolved (exit 5),\n\
                    but a row under 1000 ns on both sides of both attempts that the counts hold: READ BY ITS COUNTS,\n\
                    named with its figures and counted in the verdict's line, no part of the verdict (speed-stage1.yml).\n\
                    A script_spend row both runs measured over other script corpora is NOT COMPARABLE: named, not judged;\n\
                    the other rows are judged, and an A/B with no row left to compare is a setup error (exit 2).\n\
                    --record replaces only this platform's baseline; use in a PR explicitly requesting a baseline update.\n\
                    --from-run compares saved evidence without rerunning; cannot be used with --record.\n\
                    --skip BENCH (repeatable) does not run BENCH; it is reported as skipped, never as a pass or a regression.\n\
                    --record takes one skip, --skip numbers_large, the bench a hosted runner does not measure.\n\
                    --extra-features F (with --measure) builds the benches with feature F beside wallet; the run records it,\n\
                    enters no record and no p99 comparison, and --ab judges it against a run of the same rows without it.\n\
                    --layout K (with --measure) records in run.json that the run timed link layout K of the tree\n\
                    (0 as cargo builds it; tools/layouts/measure.py makes the others and passes it).\n\
                    --layouts N (with --ab) reads the pairs in order, N an attempt, pair k holding layout k of each side:\n\
                    a side's median of a row is the least over its N layouts, then the A/B rule as above.\n\
                    --only ID (repeatable, with --measure) measures the named rows alone, by an anchored filter;\n\
                    an id no bench of the tree lists is refused with the ids near it. --ab judges such runs only\n\
                    against runs narrowed to the same rows, and a narrowed run never enters the record.\n\
                    Exit 0 pass, 1 regression, 2 setup error, 3 no baseline entry for this platform/CPU/cores,\n\
                    4 an A/B attempt over the threshold that a second attempt must confirm,\n\
                    5 an A/B with no regression and rows over +5% in both attempts but not over 50 ns in both, which a hosted runner cannot resolve.\n\
                    Set CARGO_TARGET_DIR outside the checkout, and BSV_SCRIPT_CORPUS to corpus/seed unless --skip script_spend or every --only id is of another bench.");
                std::process::exit(0);
            }
            _ => return Err(format!("unknown argument: {arg}").into()),
        }
    }
    if record && from_run.is_some() {
        return Err("--record requires a fresh measurement; cannot use --from-run".into());
    }
    if record && skip.iter().any(|b| b != HOSTED_SKIP) {
        return Err(
            format!("--record needs every bench; its one skip is --skip {HOSTED_SKIP}").into(),
        );
    }
    if extra_features.is_some() && !measure {
        return Err("--extra-features builds a --measure run".into());
    }
    let modes = [record, from_run.is_some(), measure, !ab.is_empty()];
    if modes.iter().filter(|m| **m).count() > 1 {
        return Err("--record, --from-run, --measure and --ab are separate modes".into());
    }
    if ab.len() > 2 && layouts.is_none() {
        return Err("--ab takes one or two attempts".into());
    }
    if !ab.is_empty() && !skip.is_empty() {
        return Err(
            "--ab compares the saved runs as they name their skips; cannot use --skip".into(),
        );
    }
    if layout.is_some() && !measure {
        return Err("--layout records the layout a --measure run timed".into());
    }
    if layouts.is_some() && ab.is_empty() {
        return Err("--layouts reads the runs of --ab".into());
    }
    if bench_repo.is_some() && !measure {
        return Err("--repo names the tree --measure runs".into());
    }
    if !only.is_empty() && !measure {
        return Err("--only narrows a --measure run".into());
    }
    if !only.is_empty() && !skip.is_empty() {
        return Err("--only names the rows measured; cannot use --skip".into());
    }
    let only = only::normalized(&only)?;
    if from_run.is_some() && !skip.is_empty() {
        return Err(
            "--from-run compares the saved run as it names its skips; cannot use --skip".into(),
        );
    }
    let output = match output {
        Some(path) => path,
        None => {
            let base = std::env::var_os("BSV_BENCH_ARTIFACT_DIR")
                .or_else(|| std::env::var_os("CARGO_TARGET_DIR"))
                .or_else(|| std::env::var_os("TMPDIR"))
                .ok_or("set --output or BSV_BENCH_ARTIFACT_DIR/CARGO_TARGET_DIR/TMPDIR outside the checkout")?;
            PathBuf::from(base).join(format!("bench-run-{}-{}", timestamp()?, std::process::id()))
        }
    };
    Ok(Options {
        record,
        baseline,
        output,
        from_run,
        skip,
        measure,
        bench_repo,
        ab,
        only,
        extra_features,
        layout,
        layouts,
    })
}

fn command_output(command: &mut Command) -> Result<String> {
    let out = command.output()?;
    if !out.status.success() {
        return Err("machine or source metadata command failed".into());
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}

fn machine() -> Result<Machine> {
    let model = if cfg!(target_os = "macos") {
        command_output(Command::new("sysctl").args(["-n", "machdep.cpu.brand_string"]))?
    } else if cfg!(target_os = "linux") {
        let cpu = fs::read_to_string("/proc/cpuinfo")?;
        cpu.lines()
            .find_map(|line| {
                line.strip_prefix("model name")
                    .or_else(|| line.strip_prefix("Model"))
            })
            .and_then(|s| s.split_once(':'))
            .map(|(_, s)| s.trim().to_string())
            .ok_or("CPU model is unavailable")?
    } else {
        return Err("recording supports Linux and macOS CPU metadata".into());
    };
    Ok(Machine {
        model,
        cores: std::thread::available_parallelism()?.get(),
    })
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    let position = (sorted.len() - 1) as f64 * p;
    let low = position.floor() as usize;
    let high = position.ceil() as usize;
    sorted[low] + (sorted[high] - sorted[low]) * (position - low as f64)
}

fn measure(id: &str, sample: Sample) -> Result<Measurement> {
    let least = min_samples(id);
    if sample.iters.len() != sample.times.len() || sample.times.len() < least {
        return Err(format!("need at least {least} paired Criterion samples: {id}").into());
    }
    let mut values = Vec::with_capacity(sample.times.len());
    for (iters, time) in sample.iters.iter().zip(&sample.times) {
        if !iters.is_finite()
            || *iters < 1.0
            || iters.fract() != 0.0
            || !time.is_finite()
            || *time <= 0.0
        {
            return Err("nonpositive or nonfinite Criterion sample".into());
        }
        let value = time / iters;
        if !value.is_finite() || value <= 0.0 {
            return Err("invalid normalized sample".into());
        }
        values.push(value);
    }
    values.sort_by(f64::total_cmp);
    Ok(Measurement {
        p50_ns: percentile(&values, 0.50),
        p99_ns: percentile(&values, 0.99),
        samples: values.len(),
    })
}

fn measurements(root: &Path, result: &mut BTreeMap<String, Measurement>) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if !path.is_dir() {
            continue;
        }
        if path.file_name().is_some_and(|name| name == "new") && path.join("sample.json").is_file()
        {
            let id: BenchmarkId = serde_json::from_slice(&fs::read(path.join("benchmark.json"))?)?;
            let sample: Sample = serde_json::from_slice(&fs::read(path.join("sample.json"))?)?;
            let measured = measure(&id.full_id, sample)?;
            if result.insert(id.full_id, measured).is_some() {
                return Err("duplicate Criterion benchmark id".into());
            }
        } else {
            measurements(&path, result)?;
        }
    }
    Ok(())
}

/// What every run must hold whatever its tree's inventory: a machine, the settings, sound rows
/// and well-formed skips. An A/B's base is held to this alone (an older tree may lack a row
/// the head has, or a bench's file, which `--measure` then does not run); the head, and every
/// baseline entry, to [`validate_run`] whole.
fn validate_measured(run: &Run) -> Result<()> {
    if run.platform.is_empty()
        || run.machine.model.is_empty()
        || run.machine.cores == 0
        || run.settings.without_extra().without_layout() != Settings::default()
        || !(run.settings.extra_features.is_empty() || valid_feature(&run.settings.extra_features))
    {
        return Err("missing machine or incompatible benchmark settings".into());
    }
    if run.benchmarks.is_empty() {
        return Err("empty benchmark run".into());
    }
    for (id, m) in &run.benchmarks {
        if id.is_empty()
            || m.samples < min_samples(id)
            || !m.p50_ns.is_finite()
            || !m.p99_ns.is_finite()
            || m.p50_ns <= 0.0
            || m.p99_ns < m.p50_ns
        {
            return Err(format!("invalid measurement: {id}").into());
        }
    }
    for (i, bench) in run.skipped.iter().enumerate() {
        if !SKIPPABLE.contains(&bench.as_str()) || run.skipped[..i].contains(bench) {
            return Err(format!("invalid skipped bench: {bench}").into());
        }
    }
    if let Some(id) = run.benchmarks.keys().find(|id| run.skips_id(id)) {
        return Err(format!("a skipped bench was measured: {id}").into());
    }
    if !run.only.is_empty() {
        only::validate_narrowed(run)?;
    }
    Ok(())
}

fn validate_run(run: &Run) -> Result<()> {
    validate_measured(run)?;
    if !run.only.is_empty() {
        return Err(
            "a run narrowed by --only is no whole run: it enters no record and no p99 comparison"
                .into(),
        );
    }
    for id in required_ids() {
        if !run.skips_id(&id) && !run.benchmarks.contains_key(&id) {
            return Err(format!("missing benchmark: {id}").into());
        }
    }
    // A number bench is all or nothing: an entry recorded before it holds none of its rows.
    // The rows `numbers` gained later are all or nothing too: an entry recorded before them
    // holds the bench's opening rows alone.
    let later = count_ids();
    let before = before_count_rows(run);
    for bench in NUMBER_BENCHES {
        let held = run.benchmarks.keys().any(|id| of_bench(id, bench));
        if held
            && !number_ids(bench)
                .iter()
                .all(|id| run.benchmarks.contains_key(id) || (before && later.contains(id)))
        {
            return Err(
                format!("missing a row of {bench}: a run holds all of its rows or none").into(),
            );
        }
    }
    let wire = run
        .benchmarks
        .keys()
        .filter(|id| id.starts_with("wire_codec/"))
        .count();
    if !run.skips("wire_codec") && wire != 28 * 4 {
        return Err(format!("need all 112 wire codec measurements; found {wire}").into());
    }
    if !run.skips("script_spend")
        && (run.corpus["sha256"].as_str().is_none_or(|s| s.len() != 64)
            || run.corpus["rows"].as_u64().unwrap_or(0) == 0)
    {
        return Err("script corpus was absent or its provenance was not reported".into());
    }
    if run.skips("beef_stream") {
        if !run.memory.is_empty() {
            return Err("beef_stream was skipped but reported RSS".into());
        }
        return Ok(());
    }
    memory::validate(&run.memory)?;
    if run.memory.len() != 4 + memory::rows(&run.memory).len() {
        return Err("need both BEEF sizes in both modes for RSS".into());
    }
    for mode in ["structure", "scripts"] {
        for bytes in [1_000_000_u64, 10_000_000] {
            let rows: Vec<_> = run
                .memory
                .iter()
                .filter(|m| m.get("family").is_none() && m["mode"] == mode && m["bytes"] == bytes)
                .collect();
            if rows.len() != 1 {
                return Err("duplicate or missing BEEF RSS measurement".into());
            }
            let start = rows[0]["start_rss_bytes"]
                .as_u64()
                .ok_or("missing start RSS")?;
            let peak = rows[0]["peak_rss_bytes"]
                .as_u64()
                .ok_or("missing peak RSS")?;
            if peak < start || rows[0]["delta_rss_bytes"].as_u64() != Some(peak - start) {
                return Err("inconsistent RSS high water".into());
            }
        }
    }
    Ok(())
}

fn outside_checkout(path: &Path, repo: &Path) -> Result<()> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    if absolute
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        return Err("output paths must not contain parent components".into());
    }
    let mut parent = absolute.as_path();
    while !parent.exists() {
        parent = parent
            .parent()
            .ok_or("output path has no existing ancestor")?;
    }
    if parent.canonicalize()?.starts_with(repo) {
        return Err("build and measurement output must be outside the checkout".into());
    }
    Ok(())
}

/// The benches `--measure` hands `cargo bench`: every one not skipped. A base tree (`full`
/// false) may predate a bench the head carries: a bench whose file the tree lacks is named
/// `ABSENT` and not run, since `cargo bench --bench` refuses a target its manifest does not
/// declare, and the head's rows of it are printed `NEW` by the A/B, not compared.
fn bench_targets(repo: &Path, skip: &[String], full: bool) -> Result<Vec<&'static str>> {
    let mut targets = Vec::new();
    for bench in BENCHES {
        if skip.iter().any(|b| b == bench) {
            println!("SKIPPED {bench}: not run (--skip)");
        } else if !full && !repo.join("benches").join(format!("{bench}.rs")).is_file() {
            println!(
                "ABSENT {bench}: the base tree has no such bench; the head's rows of it are NEW, not compared"
            );
        } else {
            targets.push(bench);
        }
    }
    if targets.is_empty() {
        return Err("no bench to run in this tree".into());
    }
    // The 1 MiB rows of `numbers` run with it: a base tree that has no such file holds them in
    // `numbers` itself, under the same ids.
    let mib = repo.join("benches").join(format!("{NUMBERS_MIB_BENCH}.rs"));
    if targets.contains(&"numbers") && (full || mib.is_file()) {
        targets.push(NUMBERS_MIB_BENCH);
    }
    let memory = repo.join("benches").join(format!("{MEMORY_BENCH}.rs"));
    if targets.contains(&"beef_stream") && (full || memory.is_file()) {
        targets.push(MEMORY_BENCH);
    }
    Ok(targets)
}

/// A whole fresh run of this tree holds every row of both number benches but where it skipped
/// one (#514): a bench that printed nothing is refused, never read as an older entry.
fn require_number_rows(run: &Run) -> Result<()> {
    for bench in NUMBER_BENCHES.into_iter().filter(|b| !run.skips(b)) {
        if let Some(id) = number_ids(bench)
            .into_iter()
            .find(|id| !run.benchmarks.contains_key(id))
        {
            return Err(format!("{bench} did not report {id}").into());
        }
    }
    Ok(())
}

/// A whole run that measured `beef_stream` holds the memory line's rows (#91): a bench that
/// printed none is refused, never read as a run recorded before the families. Its rows carry
/// the reader's count of retained outputs too: a bench that printed none is refused, never
/// read as a run recorded before the count, whose rows no factor is held to.
fn require_memory_rows(run: &Run) -> Result<()> {
    if run.skips("beef_stream") {
        return Ok(());
    }
    if memory::rows(&run.memory).is_empty() {
        return Err(format!("{MEMORY_BENCH} printed no memory row").into());
    }
    if memory::before_the_count(&run.memory) {
        return Err(format!(
            "{MEMORY_BENCH} printed no {} on any memory row",
            memory::RETAINED
        )
        .into());
    }
    Ok(())
}

/// The settings a `--measure` run writes into `run.json`: the defaults, the extra feature it
/// was built with and the link layout it timed (#1346).
fn measured_settings(extra_features: Option<&str>, layout: Option<u32>) -> Settings {
    Settings {
        extra_features: extra_features.unwrap_or_default().to_owned(),
        layout,
        ..Settings::default()
    }
}

/// Whether a `--measure` run writes its own entry in the baseline's shape beside `run.json`
/// (the scoreboard's input): a whole run of this checkout as cargo builds it, never an A/B's
/// base, a run narrowed by `--only` or a run of a link layout.
fn proposes_baseline(full: bool, only: &[String], layout: Option<u32>) -> bool {
    full && only.is_empty() && layout.is_none()
}

fn fresh_run(
    repo: &Path,
    output: &Path,
    skip: &[String],
    full: bool,
    only: &[String],
    extra_features: Option<&str>,
    layout: Option<u32>,
) -> Result<Run> {
    let corpus_named = only.iter().any(|id| only::candidates(id) == [CORPUS_BENCH]);
    if std::env::var_os("BSV_SCRIPT_CORPUS").is_none()
        && (corpus_named || (only.is_empty() && !skip.iter().any(|b| b == "script_spend")))
    {
        return Err(if only.is_empty() {
            "BSV_SCRIPT_CORPUS is required for the gate unless --skip script_spend"
        } else {
            "BSV_SCRIPT_CORPUS is required for a script_spend row named by --only"
        }
        .into());
    }
    let target = PathBuf::from(
        std::env::var_os("CARGO_TARGET_DIR").ok_or("set CARGO_TARGET_DIR outside the checkout")?,
    );
    outside_checkout(&target, repo)?;
    outside_checkout(output, repo)?;
    fs::create_dir_all(&target)?;
    let target = target.canonicalize()?;
    if target.starts_with(repo) {
        return Err("CARGO_TARGET_DIR must be outside the checkout".into());
    }
    if output.exists() {
        return Err("--output must name a fresh directory (stale samples are never reused)".into());
    }
    fs::create_dir_all(output)?;
    let output = output.canonicalize()?;
    if output.starts_with(repo) {
        return Err("benchmark output must be outside the checkout".into());
    }
    let settings = measured_settings(extra_features, layout);
    let targets = if only.is_empty() {
        bench_targets(repo, skip, full)?
    } else {
        let inventory = only::inventory(repo, &target, &output, only, &settings)?;
        let benches = only::benches_for(only, &inventory)?;
        println!(
            "ONLY {} rows (--only) from {}: {}",
            only.len(),
            benches.join(", "),
            only.join(", ")
        );
        benches
    };
    let args = only::bench_args(&targets, &settings, only);
    only::record_args(&output, &args)?;
    let mut command = Command::new("cargo");
    command.current_dir(repo).args(&args);
    command
        .env("CARGO_TARGET_DIR", &target)
        .env("CRITERION_HOME", output.join("criterion"))
        .env("BSV_BENCH_ARTIFACT_DIR", &output)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = command.spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or("benchmark stdout was not captured")?;
    let mut log = fs::File::create(output.join("bench.log"))?;
    let mut corpus = Value::Null;
    let mut memory = Vec::new();
    for line in BufReader::new(stdout).lines() {
        let line = line?;
        writeln!(log, "{line}")?;
        println!("{line}");
        if let Some(json) = line.strip_prefix("BSV_BENCH_CORPUS ") {
            if !corpus.is_null() {
                return Err("duplicate script provenance record".into());
            }
            corpus = serde_json::from_str(json)?;
        }
        if let Some(json) = line.strip_prefix("BSV_BENCH_MEMORY ") {
            memory.push(serde_json::from_str(json)?);
        }
    }
    if !child.wait()?.success() {
        return Err("a benchmark failed; baseline unchanged".into());
    }
    let mut benchmarks = BTreeMap::new();
    measurements(&output.join("criterion"), &mut benchmarks)?;
    let run = Run {
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        machine: machine()?,
        rustc: command_output(Command::new("rustc").current_dir(repo).arg("--version"))?,
        source_commit: command_output(
            Command::new("git")
                .arg("-C")
                .arg(repo)
                .args(["rev-parse", "HEAD"]),
        )?,
        recorded_unix_seconds: timestamp()?,
        settings,
        corpus,
        // A narrowed run judges times alone: the memory line is a whole run's (#91, #1183).
        memory: if only.is_empty() { memory } else { Vec::new() },
        benchmarks,
        skipped: skip.to_vec(),
        only: only.to_vec(),
    };
    if !only.is_empty() {
        validate_measured(&run)?;
    } else if full {
        validate_run(&run)?;
        require_memory_rows(&run)?;
        require_number_rows(&run)?;
    } else {
        validate_measured(&run)?;
    }
    fs::write(output.join("run.json"), serde_json::to_vec_pretty(&run)?)?;
    // This run alone, in the baseline's shape: the scoreboard's input (#84),
    // never written over benches/baseline.json. An A/B's base (another tree) writes none,
    // nor does a run narrowed by --only (#1183) or a run of a link layout (#1346).
    if !proposes_baseline(full, only, layout) {
        println!("Evidence: {}", output.join("run.json").display());
        return Ok(run);
    }
    let proposed = Baseline {
        schema_version: 1,
        platforms: BTreeMap::from([(machine_key(&run), run.clone())]),
    };
    fs::write(
        output.join("baseline.json"),
        serde_json::to_vec_pretty(&proposed)?,
    )?;
    println!("Evidence: {}", output.join("run.json").display());
    Ok(run)
}

fn compare(base: &Run, run: &Run) -> Result<bool> {
    validate_run(base)?;
    validate_run(run)?;
    if base.skipped.iter().any(|b| b != HOSTED_SKIP) {
        return Err(format!("a baseline entry must measure every bench but {HOSTED_SKIP}").into());
    }
    if base.platform != run.platform || base.machine != run.machine {
        return Err("CPU model/core count differs from baseline; record on matching hardware in a baseline PR".into());
    }
    if base.settings != run.settings || (!run.skips("script_spend") && base.corpus != run.corpus) {
        return Err("benchmark settings or script corpus differ from baseline".into());
    }
    let expected = base.benchmarks.keys().filter(|id| !run.skips_id(id));
    let actual = run.benchmarks.keys().filter(|id| !base.skips_id(id));
    if !expected.eq(actual) {
        return Err("benchmark inventory changed; baseline update needs a PR that says so".into());
    }
    println!("| benchmark | p50 ns | baseline p99 ns | p99 ns | change | status |\n|---|---:|---:|---:|---:|---|");
    let mut passed = true;
    for (id, actual) in run.benchmarks.iter().filter(|(id, _)| !base.skips_id(id)) {
        let expected = &base.benchmarks[id];
        let delta = actual.p99_ns / expected.p99_ns - 1.0;
        let ok = actual.p99_ns <= expected.p99_ns * (1.0 + MARGIN);
        passed &= ok;
        println!(
            "| {id} | {:.2} | {:.2} | {:.2} | {:+.2}% | {} |",
            actual.p50_ns,
            expected.p99_ns,
            actual.p99_ns,
            delta * 100.0,
            if ok { "PASS" } else { "REGRESSION" }
        );
    }
    Ok(passed)
}

/// The verdict's last lines: the measured benches' pass or fail, then each
/// skipped bench by name, which is neither.
fn summary(passed: bool, run: &Run) -> String {
    let absent = absent_benches(run);
    let mut text = format!(
        "{} ({} of {} benches measured): p99 threshold is +{:.0}%",
        if passed { "PASS" } else { "FAIL" },
        BENCHES.len() - run.skipped.len() - absent.len(),
        BENCHES.len(),
        MARGIN * 100.0
    );
    for bench in absent {
        text.push_str(&format!(
            "\nNOT IN THE RUN {bench}: recorded before the bench, its rows neither a pass nor a regression"
        ));
    }
    if before_count_rows(run) {
        text.push_str(&format!(
            "\nNOT IN THE RUN {COUNT_ROWS}: recorded before the rows, neither a pass nor a regression"
        ));
    }
    for bench in &run.skipped {
        text.push_str(&format!(
            "\nSKIPPED {bench}: not measured, neither a pass nor a regression"
        ));
    }
    text
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Pass,
    Regression,
    /// No entry for this platform, CPU model and core count: exit 3. Nothing was
    /// compared, so it is never a pass: CI shows the baseline comparison skipped,
    /// with the CPU model in its name (#1107).
    NoBaseline,
    /// An A/B attempt with a row over the threshold and no second attempt yet: exit 4,
    /// measure again; a row fails only when two attempts both put it over (#1107).
    Again,
    /// Two A/B attempts with no regression and a row over `+MARGIN` in both whose change is
    /// not over [`FLOOR_NS`] in both: exit 5. The runner cannot tell such a row's change from
    /// two builds' layout, so it is named with its numbers and never shown as a pass (#1107).
    /// A row its counts judge is none of these ([`counts::judges`], #1346).
    Unresolved,
}

impl Outcome {
    fn code(&self) -> i32 {
        match self {
            Outcome::Pass => 0,
            Outcome::Regression => 1,
            Outcome::NoBaseline => 3,
            Outcome::Again => 4,
            Outcome::Unresolved => 5,
        }
    }
}

/// The rows of an A/B attempt that both runs measured and that are not comparable, because
/// their input differs (#1247): the rows of [`CORPUS_BENCH`] where the base's run reports
/// another script corpus than the head's. A run that measured no such row read no corpus (a
/// base tree older than the bench, a skip), so it sets nothing apart: the other side's rows of
/// the bench are then `NEW` or `GONE`, as any row on one side alone.
fn input_differs(base: &Run, head: &Run) -> Vec<String> {
    if base.corpus == head.corpus {
        return Vec::new();
    }
    head.benchmarks
        .keys()
        .filter(|id| {
            base.benchmarks.contains_key(*id)
                && id
                    .strip_prefix(CORPUS_BENCH)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
        .cloned()
        .collect()
}

/// One A/B attempt: the head's median (`p50_ns`) of every row both runs measured against the
/// base's, on one machine. Returns the rows over `+MARGIN`, each with its relative change and
/// its change in nanoseconds; the status `OVER` is a row over [`FLOOR_NS`] too, `OVER <50 ns`
/// one that is not. A row in one run alone is named and not compared (a bench added or removed
/// by the change is neither a pass nor a regression), and so is a row whose input differs
/// ([`input_differs`]). An attempt with no row left to compare is an error, never a pass.
fn ab_compare(attempt: usize, base: &Run, head: &Run) -> Result<BTreeMap<String, Change>> {
    validate_measured(base)?;
    if head.only.is_empty() {
        validate_run(head)?;
    } else {
        validate_measured(head)?;
    }
    if base.platform != head.platform || base.machine != head.machine {
        return Err("an A/B's base and head must be measured on one runner".into());
    }
    if base.settings.without_extra() != head.settings.without_extra() {
        return Err("an A/B's base and head were measured with other settings".into());
    }
    if base.settings.extra_features != head.settings.extra_features {
        let name = |s: &Settings| {
            if s.extra_features.is_empty() {
                "no extra feature".to_owned()
            } else {
                format!("--extra-features {}", s.extra_features)
            }
        };
        println!(
            "FEATURES DIFFER in attempt {attempt}: the base built with {}, the head with {}; the A/B judges that feature",
            name(&base.settings),
            name(&head.settings)
        );
    }
    let apart = input_differs(base, head);
    if !head
        .benchmarks
        .keys()
        .any(|id| base.benchmarks.contains_key(id) && !apart.contains(id))
    {
        return Err(
            "an A/B's base and head share no row whose input is the same in both: nothing to compare"
                .into(),
        );
    }
    println!("A/B attempt {attempt} on {}", machine_key(head));
    println!(
        "| benchmark | base p50 ns | head p50 ns | change | status |\n|---|---:|---:|---:|---|"
    );
    let mut over = BTreeMap::new();
    for (id, actual) in &head.benchmarks {
        let Some(expected) = base.benchmarks.get(id) else {
            println!("| {id} | | {:.2} | | NEW (not compared) |", actual.p50_ns);
            continue;
        };
        if apart.contains(id) {
            println!(
                "| {id} | {:.2} | {:.2} | | NOT COMPARABLE (the input differs) |",
                expected.p50_ns, actual.p50_ns
            );
            continue;
        }
        let change = Change {
            relative: actual.p50_ns / expected.p50_ns - 1.0,
            ns: actual.p50_ns - expected.p50_ns,
            greatest: actual.p50_ns.max(expected.p50_ns),
        };
        let ok = actual.p50_ns <= expected.p50_ns * (1.0 + MARGIN);
        let status = if ok {
            "PASS".to_string()
        } else if change.over_floor() {
            "OVER".to_string()
        } else {
            format!("OVER <{FLOOR_NS:.0} ns")
        };
        if !ok {
            over.insert(id.clone(), change);
        }
        println!(
            "| {id} | {:.2} | {:.2} | {:+.2}% | {status} |",
            expected.p50_ns,
            actual.p50_ns,
            change.relative * 100.0,
        );
    }
    for id in base
        .benchmarks
        .keys()
        .filter(|id| !head.benchmarks.contains_key(*id))
    {
        if !head.skips_id(id) {
            println!(
                "| {id} | {:.2} | | | GONE (not compared) |",
                base.benchmarks[id].p50_ns
            );
        }
    }
    Ok(over)
}

/// One row's change in an A/B attempt: the head's median over the base's.
#[derive(Clone, Copy, Debug, PartialEq)]
struct Change {
    relative: f64,
    ns: f64,
    /// The greater of the two medians, in nanoseconds.
    greatest: f64,
}

impl Change {
    /// Over the floor of absolute change; at exactly [`FLOOR_NS`] it is not.
    fn over_floor(&self) -> bool {
        self.ns > FLOOR_NS
    }
}

/// Each row set apart because its input differs, named after the verdict: neither a pass nor
/// a regression (#1247).
fn apart_lines(apart: &[String]) {
    for id in apart {
        println!(
            "NOT COMPARABLE {id}: the input differs (the base and the head report other script \
             corpora); neither a pass nor a regression"
        );
    }
}

/// Each bench the head's run skipped, named after the verdict as the record summary names it.
fn skipped_lines(head: &Run) {
    for bench in &head.skipped {
        println!("SKIPPED {bench}: not measured, neither a pass nor a regression");
    }
}

/// A narrowed A/B names, after its verdict, the rows it judged and that no other was (#1183).
fn narrowed_lines(head: &Run) {
    if !head.only.is_empty() {
        println!("{}", only::narrowed_line(&head.only));
    }
}

/// The A/B verdict over one or two attempts: no row over in attempt 1 is a pass; attempt 1
/// alone with rows over asks for a second ([`Outcome::Again`]); with two, a row fails
/// only when it is over `+MARGIN` and over [`FLOOR_NS`] in both, a row over `+MARGIN` in both
/// and not over the floor in both is [`Outcome::Unresolved`], but one its counts judge
/// ([`counts::judges`]: named `READ BY ITS COUNTS` and counted in the verdict's line, no part
/// of the verdict, #1346), and a row over in one alone is named as noise. The rows whose input differs in either attempt are judged in neither and
/// named after the verdict, with their count in its line (#1247).
fn ab_gate(attempts: &[(Run, Run)]) -> Result<Outcome> {
    let (Some(one), two) = (attempts.first(), attempts.get(1)) else {
        return Err("--ab needs an attempt".into());
    };
    let runs = attempts.iter().flat_map(|(base, head)| [base, head]);
    if runs.clone().any(|run| run.only != one.1.only) {
        return Err(
            "an A/B's runs were narrowed to other rows (--only): measure every run with the same ids"
                .into(),
        );
    }
    let mut over_one = ab_compare(1, &one.0, &one.1)?;
    let mut apart = input_differs(&one.0, &one.1);
    let Some(two) = two else {
        let verdict = if over_one.is_empty() {
            Outcome::Pass
        } else {
            Outcome::Again
        };
        println!(
            "{} (A/B attempt 1): median threshold is +{:.0}%; {} rows over; {} rows not comparable (the input differs)",
            if over_one.is_empty() { "PASS" } else { "AGAIN" },
            MARGIN * 100.0,
            over_one.len(),
            apart.len()
        );
        apart_lines(&apart);
        skipped_lines(&one.1);
        narrowed_lines(&one.1);
        return Ok(verdict);
    };
    if machine_key(&two.1) != machine_key(&one.1) {
        return Err("both A/B attempts must run on one runner".into());
    }
    let mut over_two = ab_compare(2, &two.0, &two.1)?;
    for id in input_differs(&two.0, &two.1) {
        if !apart.contains(&id) {
            apart.push(id);
        }
    }
    apart.sort();
    over_one.retain(|id, _| !apart.contains(id));
    over_two.retain(|id, _| !apart.contains(id));
    let both: Vec<&String> = over_one
        .keys()
        .filter(|id| over_two.contains_key(*id))
        .collect();
    for id in over_one.keys().chain(over_two.keys()) {
        if !both.contains(&id) {
            println!("NOISE {id}: over the threshold in one attempt alone");
        }
    }
    let (failed, rest): (Vec<&String>, Vec<&String>) = both
        .iter()
        .partition(|id| over_one[**id].over_floor() && over_two[**id].over_floor());
    let (by_counts, unresolved): (Vec<&String>, Vec<&String>) = rest
        .into_iter()
        .partition(|id| counts::judges(id, &over_one[*id], &over_two[*id]));
    let line = |id: &String| {
        let (one, two) = (over_one[id], over_two[id]);
        format!(
            "{:+.2}% ({:+.1} ns) then {:+.2}% ({:+.1} ns)",
            one.relative * 100.0,
            one.ns,
            two.relative * 100.0,
            two.ns
        )
    };
    for id in &failed {
        println!("REGRESSION {id}: {}", line(id));
    }
    for id in &unresolved {
        println!(
            "UNRESOLVED {id}: {}; over +{:.0}% in both attempts, not over {FLOOR_NS:.0} ns in both: \
             two builds of one source move a row this small by that much on a hosted runner, \
             so this runner cannot tell a change from noise here; measure it on a quiet host",
            line(id),
            MARGIN * 100.0
        );
    }
    for id in &by_counts {
        println!("{}", counts::line(id, &line(id)));
    }
    let verdict = if !failed.is_empty() {
        Outcome::Regression
    } else if !unresolved.is_empty() {
        Outcome::Unresolved
    } else {
        Outcome::Pass
    };
    println!(
        "{} (A/B, two attempts): median threshold is +{:.0}% and +{FLOOR_NS:.0} ns; {} rows over in both; {} rows unresolved; {} rows read by their counts; {} rows not comparable (the input differs)",
        match verdict {
            Outcome::Regression => "FAIL",
            Outcome::Unresolved => "UNRESOLVED",
            _ => "PASS",
        },
        MARGIN * 100.0,
        failed.len(),
        unresolved.len(),
        by_counts.len(),
        apart.len()
    );
    apart_lines(&apart);
    skipped_lines(&one.1);
    narrowed_lines(&one.1);
    Ok(verdict)
}

/// Compare a validated run with its machine's entry in the baseline.
fn gate(baseline: &Baseline, measured: &Run) -> Result<Outcome> {
    let platform = machine_key(measured);
    let Some(base) = baseline.platforms.get(&platform) else {
        let recorded: Vec<_> = baseline.platforms.keys().map(String::as_str).collect();
        println!("Recorded baseline entries: {recorded:?}");
        println!("NO BASELINE ENTRY: {platform}");
        return Ok(Outcome::NoBaseline);
    };
    let passed = compare(base, measured)?;
    println!("{}", summary(passed, measured));
    Ok(if passed {
        Outcome::Pass
    } else {
        Outcome::Regression
    })
}

/// One baseline entry per platform, CPU model and core count: hosted runners
/// draw from several CPUs, and a p99 is only compared on the hardware it came from.
fn machine_key(run: &Run) -> String {
    format!(
        "{} / {} / {} cores",
        run.platform, run.machine.model, run.machine.cores
    )
}

fn read_run(path: &Path) -> Result<Run> {
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

/// The explicit `--record`: the run written as its machine's entry, unless its memory line is
/// not flat (#91), which records nothing and fails.
fn record(
    baseline: &mut Baseline,
    platform: String,
    measured: Run,
    path: &Path,
    not_flat: bool,
) -> Result<Outcome> {
    if not_flat {
        println!("NOT RECORDED: the memory line is not flat");
        return Ok(Outcome::Regression);
    }
    for (id, value) in &measured.benchmarks {
        println!(
            "| {id} | p50 {:.2} ns | p99 {:.2} ns |",
            value.p50_ns, value.p99_ns
        );
    }
    baseline.platforms.insert(platform, measured);
    // Write only after the complete run validates. No scratch file in the checkout.
    fs::write(path, serde_json::to_vec_pretty(baseline)?)?;
    println!("RECORDED {} (explicit --record)", path.display());
    Ok(Outcome::Pass)
}

fn run() -> Result<Outcome> {
    let repo = repository()?;
    let opts = options(&repo)?;
    if !opts.ab.is_empty() {
        let attempts = opts
            .ab
            .iter()
            .map(|(base, head)| Ok((read_run(base)?, read_run(head)?)))
            .collect::<Result<Vec<_>>>()?;
        let attempts = match opts.layouts {
            Some(n) => layouts::attempts(&attempts, n)?,
            None => attempts,
        };
        let outcome = ab_gate(&attempts)?;
        // The head's memory line, of the last attempt given: an allocator's count, which
        // repeats, so one reading decides. A head that is not flat fails the A/B.
        let head = attempts.last().map(|(_, head)| head.memory.as_slice());
        return Ok(if memory::fails(head.unwrap_or_default())? {
            Outcome::Regression
        } else {
            outcome
        });
    }
    if opts.measure {
        let tree = match &opts.bench_repo {
            Some(dir) => dir.canonicalize()?,
            None => repo.clone(),
        };
        // The head (this checkout) is held to the whole inventory; a base tree to sound rows.
        fresh_run(
            &tree,
            &opts.output,
            &opts.skip,
            opts.bench_repo.is_none(),
            &opts.only,
            opts.extra_features.as_deref(),
            opts.layout,
        )?;
        return Ok(Outcome::Pass);
    }
    let measured: Run = if let Some(path) = &opts.from_run {
        read_run(path)?
    } else {
        fresh_run(&repo, &opts.output, &opts.skip, true, &[], None, None)?
    };
    validate_run(&measured)?;
    if !measured.settings.extra_features.is_empty() {
        return Err(
            "a run built with --extra-features enters no record and no p99 comparison".into(),
        );
    }
    if measured.settings.layout.is_some() {
        return Err(
            "a run measured with --layout enters no record and no p99 comparison: --layouts judges it in an A/B".into(),
        );
    }
    let platform = machine_key(&measured);
    let mut baseline: Baseline = if opts.baseline.is_file() {
        serde_json::from_slice(&fs::read(&opts.baseline)?)?
    } else if opts.record {
        Baseline {
            schema_version: 1,
            ..Baseline::default()
        }
    } else {
        return Err("baseline is absent; a baseline PR must record it".into());
    };
    if baseline.schema_version != 1 {
        return Err("unsupported baseline schema".into());
    }
    println!(
        "Machine: {}, {} cores ({})",
        measured.machine.model, measured.machine.cores, measured.platform
    );
    for memory in &measured.memory {
        let kind = if memory.get("family").is_some() {
            "MEMORY"
        } else {
            "RSS"
        };
        println!("{kind}: {memory}");
    }
    for mode in ["structure", "scripts"]
        .into_iter()
        .filter(|_| !measured.skips("beef_stream"))
    {
        let peak = |bytes: u64| -> Result<f64> {
            measured
                .memory
                .iter()
                .find(|m| m.get("family").is_none() && m["mode"] == mode && m["bytes"] == bytes)
                .and_then(|m| m["peak_rss_bytes"].as_u64())
                .map(|n| n as f64)
                .ok_or_else(|| "missing RSS observation".into())
        };
        let slope = (peak(10_000_000)? - peak(1_000_000)?) / 9_000_000.0;
        println!("BEEF sampled RSS slope ({mode}): {slope:.6} bytes RSS / byte BEEF");
    }
    // The memory line is a rule of the run itself, whatever it is compared with (#91).
    let not_flat = memory::fails(&measured.memory)?;
    if opts.record {
        record(&mut baseline, platform, measured, &opts.baseline, not_flat)
    } else {
        let outcome = gate(&baseline, &measured)?;
        Ok(if not_flat {
            Outcome::Regression
        } else {
            outcome
        })
    }
}

fn main() {
    match run() {
        Ok(outcome) => std::process::exit(outcome.code()),
        Err(error) => {
            eprintln!("bench-compare: {error}");
            std::process::exit(2);
        }
    }
}

mod counts;
#[cfg(test)]
mod counts_tests;
mod layouts;
#[cfg(test)]
mod layouts_tests;
mod memory;
#[cfg(test)]
mod numbers_tests;
mod only;
#[cfg(test)]
mod only_tests;
#[cfg(test)]
mod tests;
