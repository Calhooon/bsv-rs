//! The interpreter's memory under a caller's budget, on the two inputs the
//! nightly fuzz job found in `fuzz_script_spend` at `5f3fa1ab` (run
//! 40474836749): bsv-rs#348 held 4,815,906 bytes live and bsv-rs#349 made one
//! allocation of 3,978,066 bytes under `memory_limit: Some(1_048_576)`. The
//! node's count was never crossed by either: the bytes were ones the budget
//! does not see. A number pushed by an arithmetic opcode held twice the bytes
//! it was charged (`ScriptNum::to_bytes` grew its buffer for the sign byte),
//! and the number's decode and encode copied it twice more (a negated and an
//! absolute copy) while the popped operands were still held: #331's guard
//! (bsv-rs#374, landed first) closed those, so #348's input reads the same on
//! beta as on this tip, and this file pins them against a return (a mutation
//! RED: red only with the encoder's buffer doubled again). `OP_NUM2BIN`'s
//! refusal of an 825,905-byte size wrote that size in decimal into its text
//! (about five times the number's bytes in scratch): #349's, fixed here.
//!
//! Each input is evaluated as the fuzz target evaluates it, with a counting
//! allocator armed on this thread alone, and held to the target's two
//! bounds: one allocation at most `2 * MEMORY_LIMIT + slack`, the live peak
//! at most `4 * MEMORY_LIMIT + slack`, `slack = 256 * input + 64 KiB`.
//! A reservation, the interpreter's step probe (`arithmetic_room.rs`'s
//! `reserve`: `try_reserve_exact` of a step's room, given back at once,
//! bsv-rs#374), is left out as the target leaves it out (bsv-rs#331): its
//! sites are out of the single-site read, and the live bound adds the largest
//! one, since dhat's peak cannot leave out a reservation held at that moment.
//! The target finds a reservation by its rule (an allocation freed before the
//! allocator's next call) in an allocator of its own; this file cannot have
//! one (`unsafe_code` is forbidden in every target of the crate), so it finds
//! one by two witnesses in dhat's record. The sizes: each test names the
//! reservations its input makes (dhat's total bytes, blocks and largest block
//! of each reservation site), computed from the step's operands where the
//! test builds them and recorded from a build that names the probe for the
//! two fuzz inputs; a site of exactly those figures is a reservation, which
//! needs no symbol. The name: where the build names frames, a site under the
//! probe's frame is a reservation (`reserve` is kept out of line in every
//! profile, so the symbol table names it with no debug info; bsv-rs#401: the
//! frame inlined away under `--release` read the reservation as a site), and
//! the bytes, blocks and largest block of those sites together must be the
//! sizes' (the second witness agrees with the first). A build whose
//! backtraces do not name the probe is read by the sizes (a matrix cell has
//! built one: Windows on the beta toolchain, a day after the same toolchain
//! named it); a build that names the interpreter's frames but shows neither
//! the probe nor the sizes fails; a build that names none and matches no size
//! writes a line to its error output saying so, which the test harness shows
//! on a failure or under `--nocapture` and hides on a pass, and holds the
//! bounds that need no witness.
//! A site is an allocation's call path as dhat records it, to
//! `BACKTRACE_FRAMES` frames: deep enough that a buffer the number engine
//! asks for through its one reserving helper is named
//! by the code that asked (an operand's limbs, a product, a scratch), not
//! summed with every other buffer of the engine live at that moment; a
//! record that ends at that helper fails the test.
//! A site is the engine's where a frame of it names a function under the
//! engine's module, in a build that names functions truly. A build that
//! cannot name every function gives an address in one with no symbol of its
//! own the name of a neighbouring symbol, which may lie under the engine's
//! module, so each measured run finds out which build it is by a calibration
//! of its own: one allocation, of a size no other site has, made by a private
//! function of this file called through another, both kept out of line so an
//! optimised build cannot fold them into their caller, whose record names the
//! two in their order where names are true. Where they are not, a site is the
//! engine's only where its record holds one of the engine's reserving
//! helpers, the engine's judgement writes a line to its error output saying
//! so, and a run whose steps make the engine ask for a buffer fails where no
//! site holds one of them: the engine's bytes cannot be told in that build.
//! The #348 input is also held to one site under the budget itself, which
//! the target's live bound no longer separates from the base: that bound
//! carries ten budgets for an arithmetic opcode's working set since this
//! change (the keeper's word: the working set is not charged).
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
use bsv_rs::primitives::bsv::sighash::TxOutput;
use bsv_rs::primitives::from_hex;
use bsv_rs::script::{
    LockingScript, ProtocolEra, ScriptChunk, ScriptEvaluationError, ScriptFlags, Spend,
    SpendParams, UnlockingScript,
};
use std::sync::{Mutex, MutexGuard};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The one dhat profiler of this process, whose heap figures are the whole
/// process's: EVERY test of this binary takes this guard as its opening
/// statement and holds it for its whole body, its setup included, so no
/// neighbour allocates or frees while another measures (under `cargo test` the
/// tests are threads of one process; a second profiler panics).
static PROFILER: Mutex<()> = Mutex::new(());

/// Waits for the profiler; a poisoned lock still serializes the next test.
fn serial() -> MutexGuard<'static, ()> {
    PROFILER
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The guard as its holder lends it: a measuring helper asks for it, so it
/// cannot be called by a test that does not hold it.
type Held<'a> = &'a MutexGuard<'static, ()>;

/// The fuzz target's local memory budget.
const MEMORY_LIMIT: usize = 1 << 20;

/// bsv-rs#348 (`crash-01e75c4ffed76db3bc7f55c7a83bccef523d2772`, 449 bytes):
/// mode 6 (the block word, post-Chronicle, version 2), an `OP_3DUP` and
/// `OP_MUL` chain whose products reach 685 KB.
const ISSUE_348: &[&str] = &[
    "06026300000061aa54556f6f6f6f0b000000000000006f756f6f6f6f6f6f6f6f6f0602637200000095959595956f9595",
    "53959595956f9595546f2f6f6f6f6f6f6f6fef6f6f6f9595959595959595951a0195959595959595959595159595956f",
    "956f06959595959595959595959595959595616f6f6f6f6f6f6f6f6f6f6f6f6f6f0602630000009595959595546f6f6f",
    "6f6f959595959595959595959595616f6f6f6f6f6f6f6f6f0602630000009595959595959595959595959595954c4c4c",
    "4c4c0000000000000000a4a070ace4fc746e6e6e6e0a0a0a0a0a0a0000012f6e906e6e6e6e6e6e6e6e6e5b5b007fa400",
    "009393939393939393939393939395959595959595959595959595959595959595959595616f6f6f6f6f6f6f6f6f6f6f",
    "6f6f6f06026300000095959595956f918b2f6f6f6fb06f6f0602630000009595959595546f6f6f6f6f6f6f6f6f6f6f95",
    "956f6e6e6e5b5b007fa4000093933d93939393939393939393959595959595959595959595959595959595959595956f",
    "959595959595951a01959595959595959595951595959595959595959595959595959595959595959595959595959595",
    "ebebebebebebeb95959495959595959595",
];

/// bsv-rs#349 (`crash-53ee39e8a744bb4bc824ceb7dea3622d6d1c43be`, 525 bytes):
/// mode 6, an `OP_MUL` chain to an 825,905-byte number, then `OP_NUM2BIN`
/// with it as the size.
const ISSUE_349: &[&str] = &[
    "06026300000061aa54556f6f6f6f6f756f6f6f6f6f6f6f6f5a06fd950000009595959595959595959595959595959595",
    "95959595956f6f6f6f6f6f239595616f6f6f6f6f55aa5400000008000001e66f6f6f6f6f6f236f6f6f6f6f6f6f6f6f6f",
    "6f6f6f313031303130313031303130333133303331333033313330333133303331333033316f6f6f6f6f6f9595959595",
    "95800095959595959595959595959595959595959595959595616f6f9595959595953331333033316f6f6f6f6f959595",
    "959595959595959595959595959595959595959595616f6f6f6f6f55aa543f6f6f6f6f6f6f6f6f6f6f6f6f6f95959595",
    "959595959595959595959595959595956f6f6f6f6f6f239595616f6f6f6f6f55aa5400000008000001e66f6f6f6f6f6f",
    "236f6f6f6f6f6f6f6f6f6f6f6f6f31303130313031303130313033313330333133303331333033313330333133303331",
    "6f6f6f6f6f6f959595959595800095959595959595959595959595959595959595959595616f6f959595959595800095",
    "959595959595959595959595959595959595959595616f6f6f6f6f55aa546f6f6f000095959595959595959595959595",
    "9595954195959595616f6f6f6f01000501210001000001210000146f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f6f",
    "6f6f6f6f6f6f6f6f6f6f6f6f908b2f6f6f06026300000061aa54556f6f6f6f6f6f6f6f6f6f6f6f6f6f6f060263",
];

/// What one evaluation allocated, as dhat counts the blocks allocated while
/// it ran: the peak of their live bytes (the fuzz target's peak, with any
/// reservation held at that moment) and, where a witness told the
/// reservations from the sites, their [`Split`].
struct Measured {
    verdict: Result<bool, ScriptEvaluationError>,
    peak: usize,
    split: Option<Split>,
    /// Whether the run's build names functions truly, by the run's own
    /// calibration ([`names_are_true`]): how a site is read as the engine's
    /// ([`is_engine_site`]).
    names_true: bool,
    /// The bytes the number engine's buffers held at
    /// the run's peak, summed over their sites.
    engine: usize,
    /// Each site summed into `engine`: its bytes at the peak and its first
    /// frames.
    engine_sites: Vec<(usize, Vec<String>)>,
    /// Each site the witness took for a reservation: its figures and its
    /// first frames.
    reservation_sites: Vec<(Site, Vec<String>)>,
}

/// The most bytes live at once from any one allocation site but a
/// reservation's, which no single request exceeds (the target's largest
/// request is at most this), and the largest reservation.
struct Split {
    largest_site: usize,
    largest_reservation: usize,
}

/// One allocation site as dhat's record gives it: its total bytes, its
/// blocks and the most bytes it held live at once. A reservation is freed
/// before the allocator's next call, so a reservation site's live figure is
/// its largest block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Site {
    bytes: u64,
    blocks: u64,
    largest: u64,
}

impl Site {
    /// A site of `blocks` reservations of `each` bytes.
    const fn of(blocks: u64, each: u64) -> Self {
        Self {
            bytes: blocks * each,
            blocks,
            largest: each,
        }
    }
}

/// The figures of several sites together: their bytes and blocks summed and
/// the largest of their live figures, which do not depend on how the build
/// groups the probe's calls into sites.
fn together(sites: &[Site]) -> (u64, u64, u64) {
    sites.iter().fold((0, 0, 0), |(bytes, blocks, largest), s| {
        (bytes + s.bytes, blocks + s.blocks, largest.max(s.largest))
    })
}

/// The function of the interpreter's step probe, read by name from dhat's
/// backtraces (`#[inline(never)]`, so the symbol table names it in a build
/// without debug info, bsv-rs#401): an allocation under it is a reservation,
/// given back before the allocator's next call.
const RESERVATION_FRAME: &str = "bsv_rs::script::spend::arithmetic_room::reserve";

/// The interpreter's module: a build that names a function of it names its
/// frames, so the probe's absence there is a finding, not the build's.
const INTERPRETER_FRAME: &str = "bsv_rs::script::spend";

/// The number engine's module: a site with a frame of a function under it
/// is one of the engine's buffers.
const ENGINE_FRAME: &str = "bsv_rs::primitives::number::large";

/// Whether the function a frame of dhat's record names lies under `path` (a
/// module or a function, written in full from the crate's name): the
/// function is read by its path, never by its type arguments, so a frame is
/// the same frame in every system's spelling of a generic's name.
fn frame_is_under(frame: &str, path: &str) -> bool {
    let (name, file) = frame_parts(frame);
    let function = function_path(name);
    let want: Vec<&str> = path.split("::").collect();
    if function.len() < want.len() || function.iter().zip(&want).any(|(a, b)| a != b) {
        return false;
    }
    // Where the record carries the function's source file, the file is the
    // function's own: its folders (dhat keeps the file's last three parts,
    // written with either separator) run through the function's path, so a
    // name that took a neighbour's is not read. The stem is not read: an
    // impl's methods are named by their type's path, wherever the impl is.
    file.is_none_or(|file| {
        let mut parts: Vec<&str> = file
            .split(['/', '\\'])
            .filter(|p| !p.is_empty() && *p != "src")
            .collect();
        parts.pop();
        parts.is_empty() || function.windows(parts.len()).any(|w| w.iter().eq(&parts))
    })
}

/// A frame's text as dhat writes it, `{address:?}: {name:#} ({file}:{line}:{column})`,
/// cut into the function's name and its source file, `None` where the record
/// carries none (`???`, a build without debug info). A text without the
/// address or the file (the witness's own test writes bare names) is a name.
fn frame_parts(frame: &str) -> (&str, Option<&str>) {
    let text = match frame.split_once(": ") {
        Some((address, rest)) if address.starts_with("0x") => rest,
        _ => frame,
    };
    let Some(open) = text.rfind(" (").filter(|_| text.ends_with(')')) else {
        return (text, None);
    };
    let place = &text[open + 2..text.len() - 1];
    // the line and the column are the last two `:` fields; a drive's colon
    // stays in the file
    let file = place
        .rsplitn(3, ':')
        .nth(2)
        .filter(|f| *f != "???" && !f.is_empty());
    (&text[..open], file)
}

/// The path of the function a symbol's name names, with every `<...>` group
/// (nested ones too) removed: a qualified self type, `<T>` or `<T as Trait>`,
/// stands for its type's path (a wrapper of a debugger's spelling,
/// `enum2$<T>`, likewise for `T`), and the type arguments of the function or
/// of its type are not read, so an interpreter function generic over the
/// engine's type is the interpreter's.
fn function_path(name: &str) -> Vec<String> {
    let name = name.trim();
    let mut path = Vec::new();
    let mut rest = name;
    if let Some(inner) = leading_group(rest) {
        // `<Self as Trait>`: the self type's path, its own arguments dropped
        let self_type = inner.split(" as ").next().unwrap_or(inner);
        path.extend(function_path(self_type));
        rest = &rest[inner.len() + 2..];
    } else if let Some(open) = rest.find('<') {
        if rest[..open].ends_with('$') && !rest[..open].contains("::") {
            let Some(inner) = leading_group(&rest[open..]) else {
                return vec![rest.to_owned()];
            };
            let first = inner.split(',').next().unwrap_or(inner);
            path.extend(function_path(first));
            rest = &rest[open + inner.len() + 2..];
        }
    }
    let mut depth = 0_usize;
    let mut plain = String::new();
    for c in rest.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => plain.push(c),
            _ => {}
        }
    }
    path.extend(
        plain
            .split("::")
            .filter(|p| !p.is_empty())
            .map(str::to_owned),
    );
    path
}

/// The text inside a group that opens `text` at its first byte, up to its
/// matching `>`, or `None` where `text` opens no group.
fn leading_group(text: &str) -> Option<&str> {
    if !text.starts_with('<') {
        return None;
    }
    let mut depth = 0_usize;
    for (i, c) in text.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[1..i]);
                }
            }
            _ => {}
        }
    }
    None
}

/// The frames of the number engine's one reserving helper (`large.rs`'s
/// `with_room` over `reserve`), which every buffer of the engine is asked
/// through: an operand's limbs, a product, a scratch, a copy back from the
/// bridge; and the helpers over it that zero a buffer or open a text (the
/// multiply's and each transform's `zeroed`, `text_with_room`), each called
/// for buffers of several kinds. A site whose record ends at one of them has
/// not reached the code that asked, and would add every such buffer live at
/// once into one site. The copy `Large::try_clone` is not listed: the one run
/// here that reaches it reaches it from the decimal text, where
/// `text_with_room` asks the same helper at the same depth, so a record cut
/// at the copy is cut at `text_with_room` too (with the record cut to nine
/// frames the same four tests fail with the copy listed or not), and a copy
/// that skips the reserving helper changes no record this file reads; that
/// copy is held by `every_engine_reservation_refused_is_an_err_514`
/// (`src/primitives/number/large_tests.rs`).
const ENGINE_HELPER_FRAMES: &[&str] = &[
    "bsv_rs::primitives::number::large::with_room",
    "bsv_rs::primitives::number::large::reserve",
    "bsv_rs::primitives::number::large::text_with_room",
    "bsv_rs::primitives::number::large::mul::zeroed",
    "bsv_rs::primitives::number::large::ntt::zeroed",
    "bsv_rs::primitives::number::large::ntt32::zeroed",
];

/// Whether a site of record `path` is one of the number engine's buffers.
/// Where names are true ([`names_are_true`]), a frame of a function under
/// [`ENGINE_FRAME`]. Where they are not, a name under the engine's module may
/// be a neighbour's given to an address of the interpreter, so a frame of one
/// of [`ENGINE_HELPER_FRAMES`]: every buffer of the engine is asked through
/// them (`every_engine_reservation_refused_is_an_err_514`,
/// `src/primitives/number/large_tests.rs`).
fn is_engine_site(path: &[&str], names_true: bool) -> bool {
    if names_true {
        path.iter().any(|f| frame_is_under(f, ENGINE_FRAME))
    } else {
        path.iter()
            .any(|f| ENGINE_HELPER_FRAMES.iter().any(|h| frame_is_under(f, h)))
    }
}

/// The bytes of the calibration's one allocation: a size no other site of a
/// run here has, below every run's peak (the least is the `705` test's, 274
/// bytes on 64-bit pointers), and given back before the evaluation, so it
/// moves no figure the file reads.
const CALIBRATION_BYTES: u64 = 233;

/// The calibration's two functions, as a frame names them where names are
/// true: [`calibration_alloc`] under [`calibration_call`].
const CALIBRATION_FRAMES: [&str; 2] = [
    concat!(module_path!(), "::calibration_alloc"),
    concat!(module_path!(), "::calibration_call"),
];

/// The calibration's call: a private function of this file, kept out of
/// line as its allocation is, so a release build that inlines small
/// functions still gives each a frame, and the two are named only where the
/// build names a private function by its own symbol.
#[inline(never)]
fn calibration_call() {
    std::hint::black_box(calibration_alloc());
}

/// The calibration's allocation of [`CALIBRATION_BYTES`], given back at once.
#[inline(never)]
fn calibration_alloc() -> usize {
    let buffer: Vec<u8> = Vec::with_capacity(CALIBRATION_BYTES as usize);
    std::hint::black_box(&buffer).capacity()
}

/// Whether the build names functions truly, read from the calibration site's
/// record: its first two frames past the allocator's name
/// [`CALIBRATION_FRAMES`] in their order.
fn names_are_true(path: &[&str]) -> bool {
    let mut past = past_the_allocator(path).map(|f| function_path(frame_parts(f).0));
    CALIBRATION_FRAMES.iter().all(|want| {
        past.next()
            .is_some_and(|function| function.iter().eq(want.split("::")))
    })
}

/// The frames dhat records for each allocation. Its default of 10 stops a
/// buffer the number engine asks for at the engine's reserving helper (six
/// of the ten are the allocator's and the vector's own), so an operand's limbs, the product and the scratch of one step
/// read as one site; 16 reaches the engine's caller with room to spare. A
/// deeper record costs time at every allocation (32 takes minutes here).
const BACKTRACE_FRAMES: usize = 16;

/// Runs `unlocking` then `locking` as the fuzz target does, under `word`
/// and the target's two budgets, under a dhat profiler; `reservations` are
/// the reservation sites the run makes, by their figures.
fn measure(
    _held: Held<'_>,
    word: ScriptFlags,
    version: i32,
    unlocking: &[u8],
    locking: &[u8],
    reservations: &[Site],
    memory_limit: usize,
) -> Measured {
    let mut spend = Spend::new(SpendParams {
        source_txid: [0x11; 32],
        source_output_index: 0,
        source_satoshis: 1_000,
        locking_script: LockingScript::from_binary(locking).unwrap(),
        transaction_version: version,
        other_inputs: Vec::new(),
        outputs: vec![TxOutput {
            satoshis: 900,
            script: vec![0x51],
        }],
        input_index: 0,
        unlocking_script: UnlockingScript::from_binary(unlocking).unwrap(),
        input_sequence: 0xffff_ffff,
        lock_time: 0,
        memory_limit: Some(memory_limit),
        // No work budget here: this file measures the memory reservations a step
        // asks of the allocator before it writes. Since #1807 charges the work
        // budget the bytes of every element written onto either stack, a budget
        // would decline these deliberately large operands before they reach the
        // reservation the test observes. The fuzz door of bsv-rs#1807 keeps its
        // work budget, which is what bounds the running cost there.
        work_limit: None,
    });
    spend.set_flags(word);
    let file = std::env::temp_dir().join(format!(
        "bsv-rs-348-dhat-{}-{}.json",
        std::process::id(),
        unlocking.len() + locking.len()
    ));
    let profiler = dhat::Profiler::builder()
        .file_name(&file)
        .trim_backtraces(Some(BACKTRACE_FRAMES))
        .build();
    calibration_call();
    let verdict = spend.validate();
    drop(spend);
    let peak = dhat::HeapStats::get().max_bytes;
    drop(profiler);
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    std::fs::remove_file(&file).unwrap();
    let frames: Vec<&str> = json["ftbl"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f.as_str().unwrap())
        .collect();
    let (calibration, pps): (Vec<_>, Vec<_>) =
        json["pps"].as_array().unwrap().iter().partition(|pp| {
            [&pp["tb"], &pp["tbk"], &pp["mb"]].map(serde_json::Value::as_u64)
                == [Some(CALIBRATION_BYTES), Some(1), Some(CALIBRATION_BYTES)]
        });
    let [calibration] = &calibration[..] else {
        panic!(
            "{} site(s) of the calibration's one block of {CALIBRATION_BYTES} bytes: \
             its size is to be one no other site of the run has",
            calibration.len()
        );
    };
    let path_of = |pp: &serde_json::Value| -> Vec<&str> {
        pp["fs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| frames[f.as_u64().unwrap() as usize])
            .collect()
    };
    let names_true = names_are_true(&path_of(calibration));
    let mut sites = Vec::new();
    let mut named = Vec::new();
    let mut engine = 0;
    let mut engine_sites = Vec::new();
    let mut texts = Vec::new();
    for pp in pps {
        let path = path_of(pp);
        let deepest = path.last();
        assert!(
            !deepest.is_some_and(|f| ENGINE_HELPER_FRAMES.iter().any(|h| frame_is_under(f, h))),
            "a site's record ends at the number engine's reserving helper ({deepest:?}): \
             its buffers are not told apart by the code that asked"
        );
        let live = pp["gb"].as_u64().unwrap() as usize;
        if is_engine_site(&path, names_true) {
            engine += live;
            engine_sites.push((live, frame_texts(&path)));
        }
        sites.push(Site {
            bytes: pp["tb"].as_u64().unwrap(),
            blocks: pp["tbk"].as_u64().unwrap(),
            largest: pp["mb"].as_u64().unwrap(),
        });
        named.push(path.iter().any(|f| frame_is_under(f, RESERVATION_FRAME)));
        texts.push(frame_texts(&path));
    }
    let reservation = witness(&frames, &sites, &named, reservations);
    let reservation_sites = reservation.as_ref().map_or_else(Vec::new, |reservation| {
        sites
            .iter()
            .zip(&texts)
            .zip(reservation)
            .filter(|(_, &reserved)| reserved)
            .map(|((site, texts), _)| (*site, texts.clone()))
            .collect()
    });
    let split = reservation.map(|reservation| {
        let (mut largest_site, mut largest_reservation) = (0, 0);
        for (site, reserved) in sites.iter().zip(reservation) {
            let largest = if reserved {
                &mut largest_reservation
            } else {
                &mut largest_site
            };
            *largest = (*largest).max(site.largest as usize);
        }
        Split {
            largest_site,
            largest_reservation,
        }
    });
    Measured {
        verdict,
        peak,
        split,
        names_true,
        engine,
        engine_sites,
        reservation_sites,
    }
}

/// The frames of a site past the allocator's own (dhat's, the allocator
/// shim's, `alloc`'s), as dhat's record writes them.
fn past_the_allocator<'a>(path: &'a [&'a str]) -> impl Iterator<Item = &'a str> {
    path.iter().copied().skip_while(|f| {
        let function = function_path(frame_parts(f).0);
        function
            .first()
            .is_some_and(|c| ["dhat", "__rustc", "alloc"].contains(&c.as_str()))
    })
}

/// The first [`EXPLAINED_FRAMES`] frames of a site past the allocator's own.
fn frame_texts(path: &[&str]) -> Vec<String> {
    past_the_allocator(path)
        .take(EXPLAINED_FRAMES)
        .map(str::to_owned)
        .collect()
}

/// The frames of each site a failure's message shows.
const EXPLAINED_FRAMES: usize = 12;

impl Measured {
    /// What a failure of a split's judgement shows (each site the engine's
    /// bytes were summed from, with its bytes at the peak and its frames, and
    /// each site the witness took for a reservation, with its figures and its
    /// frames), so a red on a system nobody here runs is read from its own
    /// log. Written only into a failed assertion's message.
    fn explain(&self) -> String {
        let live: Vec<_> = self.engine_sites.iter().filter(|(l, _)| *l > 0).collect();
        let mut text = format!(
            "\npeak {} bytes; {} site(s) counted as the number engine's (read by {}), {} of \
             them holding the {} bytes at the peak:",
            self.peak,
            self.engine_sites.len(),
            if self.names_true {
                "the engine's module"
            } else {
                "the engine's reserving helpers"
            },
            live.len(),
            self.engine
        );
        for (live, frames) in live {
            text.push_str(&format!("\n  engine site, {live} bytes at the peak:"));
            for frame in frames {
                text.push_str(&format!("\n    {frame}"));
            }
        }
        text.push_str(&format!(
            "\n{} site(s) the witness took for reservations:",
            self.reservation_sites.len()
        ));
        for (site, frames) in &self.reservation_sites {
            text.push_str(&format!("\n  reservation site {site:?}:"));
            for frame in frames {
                text.push_str(&format!("\n    {frame}"));
            }
        }
        text
    }
}

/// Which of `sites` are reservations. Where a site names the probe's frame,
/// the named ones, whose figures together must be `expected`'s (the sizes,
/// the second witness). Where none does, the sites whose figures are
/// `expected`'s, each matched once (the sizes alone). Where neither finds
/// them: a failure when the build names the interpreter's frames (the probe
/// was named before and is not now), else `None`, and the test writes a line
/// to its error output saying so, which the test harness shows on a failure
/// or under `--nocapture` and hides on a pass (the three are held on figures
/// the test writes, `the_witness_tells_reservations_by_name_by_size_or_not_at_all`).
fn witness(
    frames: &[&str],
    sites: &[Site],
    named: &[bool],
    expected: &[Site],
) -> Option<Vec<bool>> {
    if named.contains(&true) {
        let by_name: Vec<Site> = sites
            .iter()
            .zip(named)
            .filter(|(_, &n)| n)
            .map(|(s, _)| *s)
            .collect();
        assert_eq!(
            together(&by_name),
            together(expected),
            "the sites under `{RESERVATION_FRAME}` (bytes, blocks, largest) are not the \
             reservations the steps ask for: {by_name:?} against {expected:?}"
        );
        return Some(named.to_vec());
    }
    let mut by_size = vec![false; sites.len()];
    let matched = expected.iter().all(|want| {
        let found = sites
            .iter()
            .zip(by_size.iter_mut())
            .find(|(site, taken)| !**taken && *site == want);
        found.map(|(_, taken)| *taken = true).is_some()
    });
    if matched {
        if !expected.is_empty() {
            eprintln!(
                "the backtraces name no frame `{RESERVATION_FRAME}`: the reservations are \
                 found by their sizes alone"
            );
        }
        return Some(by_size);
    }
    assert!(
        !frames.iter().any(|f| frame_is_under(f, INTERPRETER_FRAME)),
        "no site under `{RESERVATION_FRAME}` and no site of the reservations' figures \
         {expected:?}, in a build that names the interpreter's frames"
    );
    eprintln!(
        "the backtraces name no frame of the interpreter and no site has the reservations' \
         figures: no witness tells a reservation from a site, so the bound on one site \
         is not judged here and the live peak is judged beside the largest reservation"
    );
    None
}

/// A fuzz input split as the target splits it: byte 0 the word, the era and
/// the version, bytes 1 and 2 the unlocking script's length.
fn measure_fuzz_input(
    held: Held<'_>,
    hex: &[&str],
    reservations: &[Site],
    memory_limit: usize,
) -> (Measured, usize) {
    let data = from_hex(&hex.concat()).unwrap();
    let [mode, low, high, rest @ ..] = &data[..] else {
        panic!("a fuzz input has three header bytes");
    };
    let era = if mode & 2 == 0 {
        ProtocolEra::PostGenesis
    } else {
        ProtocolEra::PostChronicle
    };
    let word = if mode & 1 == 0 {
        ScriptFlags::block(era)
    } else {
        ScriptFlags::standard(era)
    };
    let version = if mode & 4 == 0 { 1 } else { 2 };
    let split = (u16::from_le_bytes([*low, *high]) as usize).min(rest.len());
    let (unlocking, locking) = rest.split_at(split);
    (
        measure(
            held,
            word,
            version,
            unlocking,
            locking,
            reservations,
            memory_limit,
        ),
        unlocking.len() + locking.len(),
    )
}

/// The fuzz target's two bounds on an input of `input` script bytes, a
/// reservation out of both: the live bound holds with the largest
/// reservation added whenever the target's read holds. Every input here
/// takes a step past the probe's 64 KiB floor, so a witness that found the
/// reservations found one. With no witness the bound on one site is not
/// judged, and [`witness`] writes a line to its error output saying so, which
/// the test harness shows on a failure or under `--nocapture` and hides on a
/// pass; the live bound is judged with the largest of `reservations` added,
/// the most a reservation held at the peak can be.
fn assert_within_the_fuzz_bounds(measured: &Measured, input: usize, reservations: &[Site]) {
    let slack = 256 * input + (64 << 10);
    let Some(split) = &measured.split else {
        let largest = together(reservations).2 as usize;
        assert!(
            measured.peak <= 4 * MEMORY_LIMIT + slack + largest,
            "{} bytes live under a budget of {MEMORY_LIMIT}, with no witness, beside \
             reservations of at most {largest}",
            measured.peak
        );
        return;
    };
    assert!(
        split.largest_reservation > 0,
        "no reservation found for an input whose steps pass the probe's floor{}",
        measured.explain()
    );
    assert!(
        split.largest_site <= 2 * MEMORY_LIMIT + slack,
        "{} bytes live from one site under a budget of {MEMORY_LIMIT}{}",
        split.largest_site,
        measured.explain()
    );
    assert!(
        measured.peak <= 4 * MEMORY_LIMIT + slack + split.largest_reservation,
        "{} bytes live under a budget of {MEMORY_LIMIT}, a reservation of {} among them{}",
        measured.peak,
        split.largest_reservation,
        measured.explain()
    );
}

/// The number engine's buffers live at the run's peak are within the step's reservation: the
/// largest the witness found, or where none did, the largest the sizes name.
/// A step's charge covers its operands' working set and the transform's
/// tables, so a buffer of the engine past it is one the budget does not see.
/// Called only for a run whose steps make the engine ask for a buffer (the
/// two fuzz inputs'), so where the run's build does not name functions
/// truly ([`assert_the_engine_is_seen`]) a record with no site under the
/// engine's reserving helpers fails. A Windows build is the one exception:
/// its records can name neither, by the link's layout and not by the run, so
/// there the bound is left to the builds that name functions, and a line to
/// the error output says so.
fn assert_engine_within_the_reservation(measured: &Measured, reservations: &[Site]) {
    let reserved = measured.split.as_ref().map_or_else(
        || together(reservations).2 as usize,
        |split| split.largest_reservation,
    );
    if cfg!(windows) && !measured.names_true && measured.engine_sites.is_empty() {
        eprintln!(
            "this Windows build names neither ordinary functions nor the engine's reserving \
             helpers, so the engine's bytes cannot be told here: the engine's bound is not \
             judged on this build (a build that names functions judges it)"
        );
        return;
    }
    assert_the_engine_is_seen(measured);
    assert!(
        measured.engine <= reserved,
        "{} bytes of the number engine live at the peak, past a reservation of {reserved}{}",
        measured.engine,
        measured.explain()
    );
}

/// Where the run's build does not name functions truly, a line to the error
/// output says the sites are read by the engine's reserving helpers, and a
/// record with no site under one of them fails: in such a build the helpers
/// are the only reading of the engine, so a run whose steps make the engine
/// ask for a buffer and shows none of them names neither ordinary functions
/// nor the helpers, and its engine bytes would read as 0. A run where the
/// engine asks for nothing does not call this.
fn assert_the_engine_is_seen(measured: &Measured) {
    if !measured.names_true {
        eprintln!(
            "this build names a function by a neighbouring symbol (the calibration's record \
             does not name its two functions in their order): a site is read as the number \
             engine's only where its record holds one of the engine's reserving helpers"
        );
        assert!(
            !measured.engine_sites.is_empty(),
            "no site of the run holds one of the engine's reserving helpers, so this build \
             names neither ordinary functions nor the engine's helpers and the engine's \
             bytes cannot be told here{}",
            measured.explain()
        );
    }
}

/// The largest site but a reservation's is below `bound`, where a witness
/// told them apart. The transform's twiddle tables are sites beside the
/// step's (#514, the design's steps L3 and L4, section 2.2): a cache of the
/// thread, built once and kept, bounded by their own cap ([`TABLES`]) and
/// charged beside the step's multiple, so the bound admits the largest one
/// of them ([`TABLE_SITE`]).
fn assert_largest_site_below(measured: &Measured, bound: usize, what: &str) {
    let bound = bound.max(TABLE_SITE as usize + 1);
    if let Some(split) = &measured.split {
        assert!(
            split.largest_site < bound,
            "{} bytes live from one site {what}{}",
            split.largest_site,
            measured.explain()
        );
    }
}

/// bsv-rs#348's reservation sites (#514, the design's steps L3 and L4),
/// recorded from a build that names the probe (each step's request is a
/// multiple of its operands' bytes, which only the run knows): an `OP_MUL`
/// step is charged five times its operands' bytes where its shorter operand
/// cannot reach the transform, and where it can (fifteen steps here;
/// twenty-three on 32-bit pointers, whose threshold is a quarter as many
/// bytes) seven times them and the twiddle tables' bytes beside them, the
/// budget being unbounded under the block word (#1520). The 32-bit figures
/// are those charges summed over the same steps.
const ISSUE_348_RESERVATIONS: &[Site] = &[
    Site {
        bytes: 112_594,
        blocks: 1,
        largest: 112_594,
    },
    #[cfg(target_pointer_width = "64")]
    Site {
        bytes: 93_525_069 + 15 * TABLES,
        blocks: 66,
        largest: 4_773_524 + TABLES,
    },
    #[cfg(target_pointer_width = "32")]
    Site {
        bytes: 95_217_097 + 23 * TABLES,
        blocks: 68,
        largest: 4_798_395 + TABLES,
    },
    Site {
        bytes: 24_073_146,
        blocks: 50,
        largest: 1_028_234,
    },
];

/// bsv-rs#349's reservation sites, recorded as #348's are: eight steps can reach the transform on 64-bit
/// pointers (its threshold 1,024 limbs) and fourteen on 32-bit ones (512).
const ISSUE_349_RESERVATIONS: &[Site] = &[
    Site {
        bytes: STEPS_349.0 + REACHING_349 * TABLES,
        blocks: STEPS_349.1,
        largest: 5_781_342 + TABLES,
    },
    Site {
        bytes: 9_315_467,
        blocks: 24,
        largest: 1_238_865,
    },
];

/// The bytes and blocks of bsv-rs#349's `OP_MUL` reservations without the
/// tables, by pointer width: the steps that cannot reach the transform are
/// charged five times their operands' bytes, so the widths part (#1520).
const STEPS_349: (u64, u64) = if cfg!(target_pointer_width = "64") {
    (35_668_398, 39)
} else {
    (36_026_898, 40)
};

/// The steps of bsv-rs#349's input whose shorter operand reaches the
/// transform's threshold, by pointer width.
const REACHING_349: u64 = if cfg!(target_pointer_width = "64") {
    8
} else {
    14
};

/// The transform's twiddle tables, the cap of
/// each pointer width (`NTT_TABLE_BYTES`).
const TABLES: u64 = if cfg!(target_pointer_width = "64") {
    1_572_864
} else {
    786_432
};

/// The largest of the tables' sites: on 64-bit pointers the three primes'
/// forward tables, or their inverse ones, each half the cap (786,432 bytes,
/// read by `a_pushed_product_holds_the_bytes_it_is_charged` on aarch64), so
/// the bound of #348's input, a budget of 1 MiB, still sees a site past it;
/// on 32-bit pointers, where the sites have not been read, the cap.
const TABLE_SITE: u64 = if cfg!(target_pointer_width = "64") {
    TABLES / 2
} else {
    TABLES
};

/// The charge of an `OP_MUL` step on operands of `n` bytes each under an
/// unbounded budget: seven times their bytes and the twiddle tables' bytes
/// where the transform can be reached (#514, the design's steps L3 and L4),
/// five times them where it cannot (#1520).
fn mul_charge(n: u64) -> u64 {
    // `MUL_NTT_THRESHOLD`: 1024 limbs on 64-bit pointers, 512 on 32-bit
    let limb = size_of::<usize>() as u64;
    let at = if cfg!(target_pointer_width = "64") {
        1024
    } else {
        512
    };
    if n + limb > at * limb {
        7 * (n + n) + TABLES
    } else {
        5 * (n + n)
    }
}

#[test]
fn issue_348_a_multiplication_chain_stays_within_the_budgets_bounds() {
    let serial = serial();
    let (measured, input) =
        measure_fuzz_input(&serial, ISSUE_348, ISSUE_348_RESERVATIONS, usize::MAX);
    assert_eq!(input, 446);
    let err = measured.verdict.as_ref().unwrap_err();
    // No budget, and the node's count is never crossed: the chain runs to the undefined
    // opcode 0xeb, a verdict, not a decline.
    assert_eq!(err.message, "Invalid opcode 235 (pc=197).");
    assert_eq!(err.resource_limit, None);
    assert_within_the_fuzz_bounds(&measured, input, ISSUE_348_RESERVATIONS);
    assert_engine_within_the_reservation(&measured, ISSUE_348_RESERVATIONS);
    // Before #331's guard (bsv-rs#374) one site held 2,061,735 bytes (an
    // encoder's buffer doubled for the sign byte), within the target's
    // single-request bound and its live bound of ten budgets; #331 closed it
    // on beta, and this assertion pins it against a return: with the buffer
    // doubled again it reads 1,380,138 bytes (a mutation RED; the same figure
    // at sixteen frames as at ten), 695,285 without it (the error's stack
    // snapshot). The bound admits the largest site of the transform's tables
    // (786,432 bytes on 64-bit pointers, `TABLE_SITE`), under the budget, so
    // the doubled buffer is still seen there.
    let what = format!("under a budget of {MEMORY_LIMIT}");
    assert_largest_site_below(&measured, MEMORY_LIMIT, &what);
}

#[test]
fn issue_349_num2bin_refuses_a_huge_size_without_writing_it_in_decimal() {
    let serial = serial();
    let (measured, input) =
        measure_fuzz_input(&serial, ISSUE_349, ISSUE_349_RESERVATIONS, usize::MAX);
    assert_eq!(input, 522);
    let err = measured.verdict.as_ref().unwrap_err();
    // SCRIPT_ERR_PUSH_SIZE (`interpreter.cpp:1747-1749`), its size named by
    // its length: the decimal text alone was a 3,978,066-byte allocation.
    assert_eq!(
        err.message,
        "OP_NUM2BIN requires a size from 0 to 2147483647, found a 825905-byte number."
    );
    assert_eq!(err.resource_limit, None);
    assert_within_the_fuzz_bounds(&measured, input, ISSUE_349_RESERVATIONS);
    assert_engine_within_the_reservation(&measured, ISSUE_349_RESERVATIONS);
    assert_largest_site_below(&measured, MEMORY_LIMIT, "for a refused size");
}

/// The two inputs under the fuzz target's own 1 MiB: each is declined at the
/// step that would pass it, and the heap never holds more than the budget and
/// [`BESIDE`] (GHSA-752g-c73c-cpq3), where the runs above hold several times it.
#[test]
fn the_two_inputs_under_the_budget_are_declined_within_it_752g() {
    /// What the budget does not count: the transform's tables, a cache of the
    /// thread, and the 64 KiB floor under which a step asks no reservation.
    const BESIDE: usize = TABLES as usize + (64 << 10);
    let _serial = serial();
    for hex in [ISSUE_348, ISSUE_349] {
        let data = from_hex(&hex.concat()).unwrap();
        let split = u16::from_le_bytes([data[1], data[2]]) as usize;
        let (unlocking, locking) = data[3..].split_at(split.min(data.len() - 3));
        let mut spend = Spend::new(SpendParams {
            source_txid: [0x11; 32],
            source_output_index: 0,
            source_satoshis: 1_000,
            locking_script: LockingScript::from_binary(locking).unwrap(),
            transaction_version: 2,
            other_inputs: Vec::new(),
            outputs: Vec::new(),
            input_index: 0,
            unlocking_script: UnlockingScript::from_binary(unlocking).unwrap(),
            input_sequence: 0xffff_ffff,
            lock_time: 0,
            memory_limit: Some(MEMORY_LIMIT),
            work_limit: None,
        });
        spend.set_flags(ScriptFlags::block(ProtocolEra::PostChronicle));
        let profiler = dhat::Profiler::builder().testing().build();
        let error = spend.validate().unwrap_err();
        let peak = dhat::HeapStats::get().max_bytes;
        drop(profiler);
        println!("{} bytes of heap at most: {}", peak, error.message);
        assert!(error.is_resource_limit(), "{}", error.message);
        assert!(peak <= MEMORY_LIMIT + BESIDE, "{peak} bytes");
    }
}

/// `<n bytes> OP_DUP OP_MUL OP_DROP OP_1`: a 100,000-byte magnitude whose high
/// bit is set takes a sign byte. Before #331's guard the encoder grew its
/// buffer for that byte by doubling it (a 200,000-byte request) and the element
/// pushed held twice the bytes the budget charged; #331 closed it on beta, and
/// this test pins it (red with the buffer doubled again).
#[test]
fn a_pushed_product_holds_the_bytes_it_is_charged() {
    let serial = serial();
    let mut operand = vec![0xff; 50_000];
    operand.push(0x00);
    let mut unlocking = vec![0x4e];
    unlocking.extend_from_slice(&(operand.len() as u32).to_le_bytes());
    unlocking.extend_from_slice(&operand);
    let locking = [0x76, 0x95, 0x75, 0x51];
    // The reservations, from the operands' bytes: each operand's read under
    // the word asks its length and half again and 8 (two blocks from one
    // site), and the product's step asks its charge of the two operands' bytes.
    let n = operand.len() as u64;
    let reservations = [Site::of(1, mul_charge(n)), Site::of(2, n + n / 2 + 8)];
    let measured = measure(
        &serial,
        ScriptFlags::block(ProtocolEra::PostChronicle),
        2,
        &unlocking,
        &locking,
        &reservations,
        usize::MAX,
    );
    assert!(measured.verdict.as_ref().unwrap());
    if let Some(split) = &measured.split {
        assert_eq!(split.largest_reservation as u64, mul_charge(n));
    }
    // The product's own digits (num-bigint's 100,000 bytes and its word's
    // rounding) are the largest; the encoder's buffer is 100,001 bytes.
    assert_largest_site_below(&measured, 150_000, "for a 100,001-byte product");
}

/// A number named in a refusal's text: in decimal up to 64 bytes of
/// magnitude, by its length above.
#[test]
fn a_refusals_number_is_named_by_its_length_above_sixty_four_bytes() {
    let serial = serial();
    let word = ScriptFlags::block(ProtocolEra::PostChronicle);
    let size_text = |size: &[u8]| {
        let mut unlocking = vec![0x51, 0x4c, size.len() as u8];
        unlocking.extend_from_slice(size);
        let measured = measure(&serial, word, 2, &unlocking, &[0x80], &[], MEMORY_LIMIT);
        measured.verdict.unwrap_err().message
    };
    let mut at_64 = vec![0x00; 63];
    at_64.push(0x01);
    assert_eq!(
        size_text(&at_64),
        format!(
            "OP_NUM2BIN requires a size from 0 to 2147483647, found {}.",
            bsv_rs::primitives::BigNumber::from_bytes_le(&at_64).to_dec_string()
        )
    );
    let mut at_65 = vec![0x00; 64];
    at_65.push(0x01);
    assert_eq!(
        size_text(&at_65),
        "OP_NUM2BIN requires a size from 0 to 2147483647, found a 65-byte number."
    );
}

/// `OP_1 <2,000,000> OP_NUM2BIN` under a word and a local budget of 1 MiB:
/// the growth is tested on the node's count before the element is resized
/// (`LimitedVector::padRight`, `limitedstack.cpp:60-71`: the charge at `:66`,
/// the resize at `:68`), so the decline holds no allocation of the size asked
/// (the complete mutation run of 2026-12-02, #705: `splice.rs:99:50`, whose
/// two mutants pad the element and decline at its push, 2,000,000 bytes live
/// from one site).
#[test]
fn a_num2bin_past_the_budget_under_a_word_is_declined_before_it_is_padded_705() {
    let serial = serial();
    let locking = [0x51, 0x03, 0x80, 0x84, 0x1e, 0x80];
    for word in [
        ScriptFlags::block(ProtocolEra::PostChronicle),
        ScriptFlags::standard(ProtocolEra::PostChronicle),
    ] {
        // no step reaches the probe's floor: no reservation
        let measured = measure(&serial, word, 2, &[], &locking, &[], MEMORY_LIMIT);
        let err = measured.verdict.as_ref().unwrap_err();
        let limit = err.resource_limit.expect("a decline, never a verdict");
        // the element's 2,000,000 bytes and its 32 of overhead, the byte it
        // pads and the headers of the three chunks
        let headers = 3 * size_of::<ScriptChunk>() as u64;
        assert_eq!(limit.limit, MEMORY_LIMIT as u64);
        assert_eq!(limit.attempted, 2_000_033 + headers);
        assert_largest_site_below(&measured, MEMORY_LIMIT, "for a size the budget refused");
    }
}

/// The three answers of [`witness`] on sites the test writes: the named
/// sites where one is named (and a failure where their figures are not the
/// reservations'), the sites of the reservations' figures where none is,
/// and `None` where neither finds them in a build that names no frame of the
/// interpreter (a failure in one that does).
#[test]
fn the_witness_tells_reservations_by_name_by_size_or_not_at_all() {
    let _serial = serial();
    let reservation = Site::of(2, 70_000);
    let site = Site::of(3, 1_000);
    let expected = [reservation];
    let frames = ["main", "bsv_rs::script::spend::run"];
    let unnamed = ["main", "std::rt::lang_start"];
    // by name: the named site, whatever its neighbours' figures
    assert_eq!(
        witness(&frames, &[site, reservation], &[false, true], &expected),
        Some(vec![false, true])
    );
    let wrong = std::panic::catch_unwind(|| {
        witness(&frames, &[reservation, site], &[false, true], &expected)
    });
    assert!(wrong.is_err(), "a named site of other figures is refused");
    // by size: the site of the reservation's figures, matched once
    assert_eq!(
        witness(
            &frames,
            &[site, reservation, reservation],
            &[false; 3],
            &expected
        ),
        Some(vec![false, true, false])
    );
    // by neither: no answer where the build names no frame of the interpreter
    assert_eq!(witness(&unnamed, &[site], &[false], &expected), None);
    let lost = std::panic::catch_unwind(|| witness(&frames, &[site], &[false], &expected));
    assert!(
        lost.is_err(),
        "the probe unnamed where the interpreter is named"
    );
}

/// With no witness the live peak is still held to the target's bound, the
/// largest reservation the sizes name added: one byte past it fails.
#[test]
fn the_live_peak_is_judged_with_no_witness() {
    let _serial = serial();
    let input = 446;
    let reservations = [Site::of(1, 112_594), Site::of(66, 4_117_104)];
    let bound = 4 * MEMORY_LIMIT + 256 * input + (64 << 10) + 4_117_104;
    let at = |peak| Measured {
        verdict: Ok(true),
        peak,
        split: None,
        names_true: true,
        engine: 0,
        engine_sites: Vec::new(),
        reservation_sites: Vec::new(),
    };
    assert_within_the_fuzz_bounds(&at(bound), input, &reservations);
    let past = std::panic::catch_unwind(|| {
        assert_within_the_fuzz_bounds(&at(bound + 1), input, &reservations);
    });
    assert!(
        past.is_err(),
        "a peak past the bound with no witness passes"
    );
}

/// A frame of the number engine as this crate's build records it with debug
/// info (a symbol's name in the demangler's short form, its file):
/// the transform's table, the site of the tables a step reads.
const ENGINE_SHORT: &str = "0x104c3cffc: bsv_rs::primitives::number::large::ntt::build_table \
     (number/large/ntt.rs:121:31)";
/// An engine function generic over its own types, with no file (a build
/// without debug info), its type arguments written in full.
const ENGINE_LONG: &str = "0x7ff6a1b2c3d4: bsv_rs::primitives::number::large::ntt::with_tables\
     <tuple$<>,bsv_rs::primitives::number::large::ntt::whole::closure_env$0> (???:0:0)";
/// A trait method of an engine type, short and long, with a file written
/// with either separator.
const ENGINE_TRAIT_SHORT: &str = "0x104cb0d7c: <bsv_rs::primitives::number::large::Large as \
     core::ops::arith::Mul>::mul (number/large/mul.rs:40:9)";
const ENGINE_TRAIT_LONG: &str = "0x7ff6a1b2c3d4: <bsv_rs::primitives::number::large::Large as \
     core::ops::arith::Mul<&bsv_rs::primitives::number::large::Large>>::mul \
     (number\\large\\mul.rs:40:9)";
/// An interpreter function generic over the engine's type, its arguments
/// written in full: the interpreter's, and not the probe's.
const INTERPRETER_GENERIC_LONG: &str = "0x7ff6a1b2c3d4: \
     bsv_rs::script::spend::arithmetic_room::reserve_step<bsv_rs::primitives::number::large::Large> \
     (???:0:0)";
/// The same function's frame in a debugger's spelling of an inherent method
/// and a closure: `impl$0`, `closure_env$2`, a wrapper `enum2$<..>` around
/// the result of the engine.
const INTERPRETER_CLOSURE_LONG: &str = "0x7ff6a1b2c3d4: \
     bsv_rs::script::spend::impl$0::arithmetic_room::closure$2<2,\
     enum2$<core::result::Result<bsv_rs::primitives::number::large::Large,bsv_rs::error::Error> > > \
     (???:0:0)";
/// A function of `core` generic over the engine's type: `core`'s.
const CORE_GENERIC_LONG: &str = "0x7ff6a1b2c3d4: \
     enum2$<core::result::Result<bsv_rs::primitives::number::large::Large,bsv_rs::error::Error> >\
     ::map<bsv_rs::primitives::number::large::Large> (???:0:0)";
/// The probe's own frame, short (this build's file) and long (no file; a
/// file written with `\`).
const PROBE_SHORT: &str = "0x104c4abf0: bsv_rs::script::spend::arithmetic_room::reserve \
     (script/spend/arithmetic_room.rs:446:22)";
const PROBE_LONG: &str =
    "0x7ff6a1b2c3d4: bsv_rs::script::spend::arithmetic_room::reserve (???:0:0)";
const PROBE_BACKSLASH: &str = "0x7ff6a1b2c3d4: bsv_rs::script::spend::arithmetic_room::reserve \
     (script\\spend\\arithmetic_room.rs:446:22)";

/// A frame is read by the function it names, never by its type arguments:
/// an interpreter function generic over the engine's type is neither the
/// engine's nor the probe's (red on reading a frame by the text it
/// contains), an engine function and an engine type's trait method are the
/// engine's in either spelling, and the probe's frame is the probe's.
#[test]
fn a_frame_is_read_by_its_function_never_by_its_type_arguments() {
    let _serial = serial();
    for frame in [
        ENGINE_SHORT,
        ENGINE_LONG,
        ENGINE_TRAIT_SHORT,
        ENGINE_TRAIT_LONG,
    ] {
        assert!(frame_is_under(frame, ENGINE_FRAME), "{frame}");
        assert!(!frame_is_under(frame, RESERVATION_FRAME), "{frame}");
        assert!(!frame_is_under(frame, INTERPRETER_FRAME), "{frame}");
    }
    for frame in [INTERPRETER_GENERIC_LONG, INTERPRETER_CLOSURE_LONG] {
        assert!(!frame_is_under(frame, ENGINE_FRAME), "{frame}");
        assert!(!frame_is_under(frame, RESERVATION_FRAME), "{frame}");
        assert!(frame_is_under(frame, INTERPRETER_FRAME), "{frame}");
    }
    assert!(!frame_is_under(CORE_GENERIC_LONG, ENGINE_FRAME));
    assert!(!frame_is_under(CORE_GENERIC_LONG, INTERPRETER_FRAME));
    for frame in [PROBE_SHORT, PROBE_LONG, PROBE_BACKSLASH] {
        assert!(frame_is_under(frame, RESERVATION_FRAME), "{frame}");
        assert!(frame_is_under(frame, INTERPRETER_FRAME), "{frame}");
        assert!(!frame_is_under(frame, ENGINE_FRAME), "{frame}");
    }
    // a name its file does not hold (a neighbour's symbol) is not read
    assert!(!frame_is_under(
        "0x1: bsv_rs::primitives::number::large::with_room (script/spend/arithmetic.rs:42:26)",
        ENGINE_FRAME
    ));
    assert!(!frame_is_under(
        "0x1: bsv_rs::primitives::number::large::with_room (script\\spend\\arithmetic.rs:42:26)",
        ENGINE_FRAME
    ));
    // the helper the engine's buffers are asked through, at the record's end
    assert!(frame_is_under(
        "0x104c85414: bsv_rs::primitives::number::large::with_room::<[u64; 2]> \
         (primitives/number/large.rs:267:5)",
        ENGINE_HELPER_FRAMES[0]
    ));
    // the witness's own test writes bare names
    assert!(frame_is_under(
        "bsv_rs::script::spend::run",
        INTERPRETER_FRAME
    ));
    assert!(!frame_is_under("std::rt::lang_start", INTERPRETER_FRAME));
    // a wrapper left open is read as a name, never sliced past its end
    assert!(!frame_is_under("0x1: enum2$< (???:0:0)", ENGINE_FRAME));
    // a debugger's wrapper of an engine type stands for the type
    assert!(frame_is_under(
        "0x7ff6a1b2c3d4: enum2$<bsv_rs::primitives::number::large::plan::Plan>::choose (???:0:0)",
        ENGINE_FRAME
    ));
}

/// The calibration's record as this crate's build on aarch64 macOS writes it
/// with debug info (the checkout's folder written `bsv-rs`): the allocator's
/// frames, then the calibration's two functions in their order.
const CALIBRATION_WITH_DEBUG_INFO: &[&str] = &[
    "0x100194b20: <dhat::Alloc as core::alloc::global::GlobalAlloc>::alloc (dhat-0.3.3/src/lib.rs:1176:9)",
    "0x100175cd0: __rustc::__rust_alloc (bsv-rs/tests/script_budget_before_allocation_348.rs:78:15)",
    "0x1003b0150: <alloc::raw_vec::RawVecInner>::try_allocate_in (???:0:0)",
    "0x100375750: <alloc::raw_vec::RawVecInner>::with_capacity_in (src/raw_vec/mod.rs:453:15)",
    "0x100375670: <alloc::raw_vec::RawVec<u8>>::with_capacity_in (src/raw_vec/mod.rs:187:20)",
    "0x100375670: <alloc::vec::Vec<u8>>::with_capacity_in (src/vec/mod.rs:936:20)",
    "0x100375670: <alloc::vec::Vec<u8>>::with_capacity (src/vec/mod.rs:532:9)",
    "0x100170ba4: script_budget_before_allocation_348::calibration_alloc \
     (bsv-rs/tests/script_budget_before_allocation_348.rs:387:27)",
    "0x100170b78: script_budget_before_allocation_348::calibration_call \
     (bsv-rs/tests/script_budget_before_allocation_348.rs:382:26)",
    "0x100172138: script_budget_before_allocation_348::measure \
     (bsv-rs/tests/script_budget_before_allocation_348.rs:448:5)",
];
/// The same record without debug info (`CARGO_PROFILE_TEST_DEBUG=0`): no
/// file, the same names.
const CALIBRATION_WITHOUT_DEBUG_INFO: &[&str] = &[
    "0x10284fe40: <dhat::Alloc as core::alloc::global::GlobalAlloc>::alloc (???:0:0)",
    "0x102840dec: __rustc::__rust_alloc (???:0:0)",
    "0x102958980: <alloc::raw_vec::RawVecInner>::try_allocate_in (???:0:0)",
    "0x102904af8: <alloc::raw_vec::RawVecInner>::with_capacity_in (???:0:0)",
    "0x102930880: <alloc::vec::Vec<u8>>::with_capacity (???:0:0)",
    "0x102841cc8: script_budget_before_allocation_348::calibration_alloc (???:0:0)",
    "0x102841c9c: script_budget_before_allocation_348::calibration_call (???:0:0)",
    "0x1028430fc: script_budget_before_allocation_348::measure (???:0:0)",
];
/// Two frames of a build that names a function by a neighbouring symbol,
/// cut from that build's record of this file's runs: a function of `core`
/// where a frame of the vector's allocation lies, and this file's `main`
/// where its measuring function lies.
const NEIGHBOUR_ALLOCATOR: &str = "0x7ff6ea4cd7e8: \
     core::str::validations::next_code_point_reverse::<core::slice::iter::Iter<u8>> (???:0:0)";
const NEIGHBOUR_MEASURE: &str =
    "0x7ff6ea420492: script_budget_before_allocation_348::main (???:0:0)";

/// The calibration's two verdicts: names are true where the record names
/// its two functions in their order past the allocator's frames, in either
/// build of this host, and not where the build gives their addresses its
/// neighbours' names, where the two stand in the other order, or where one
/// stands alone.
#[test]
fn the_calibration_tells_a_build_that_names_functions_truly_from_one_that_does_not() {
    let _serial = serial();
    assert!(names_are_true(CALIBRATION_WITH_DEBUG_INFO));
    assert!(names_are_true(CALIBRATION_WITHOUT_DEBUG_INFO));
    let allocator = &CALIBRATION_WITHOUT_DEBUG_INFO[..5];
    let [alloc, call] = [5, 6].map(|i| CALIBRATION_WITHOUT_DEBUG_INFO[i]);
    let neighbours = [allocator, &[NEIGHBOUR_ALLOCATOR, NEIGHBOUR_MEASURE]].concat();
    assert!(!names_are_true(&neighbours));
    assert!(!names_are_true(&[NEIGHBOUR_ALLOCATOR, alloc, call]));
    assert!(!names_are_true(&[allocator, &[call, alloc]].concat()));
    assert!(!names_are_true(
        &[allocator, &[alloc, NEIGHBOUR_MEASURE]].concat()
    ));
}

/// The first frames past the allocator's of three sites of #348's input in
/// a build that names a function by a neighbouring symbol, cut from that
/// build's record: the step probe's reservation and the pushed result's
/// encoding, each with a neighbour's name under the engine's module, and
/// the transform's tables, asked through the engine's reserving helper.
const NEIGHBOUR_RESERVATION: &[&str] = &[
    "0x7ff6ea4c05f0: bsv_rs::script::spend::arithmetic_room::reserve (???:0:0)",
    "0x7ff6ea4cc83b: <bsv_rs::primitives::number::Int as core::cmp::PartialEq>::ne (???:0:0)",
    "0x7ff6ea4d0131: <bsv_rs::primitives::number::large::Large>::try_clone (???:0:0)",
    "0x7ff6ea4e740c: <bsv_rs::script::spend::Spend>::allocation_declined_holding (???:0:0)",
];
const NEIGHBOUR_PUSHED: &[&str] = &[
    "0x7ff6ea4c4eea: <bsv_rs::primitives::number::Int>::from_script_bytes (???:0:0)",
    "0x7ff6ea4d3197: <bsv_rs::script::spend::Spend>::room_refused (???:0:0)",
    "0x7ff6ea4d0706: <bsv_rs::primitives::number::large::Large>::try_clone (???:0:0)",
];
const NEIGHBOUR_TABLES: &[&str] = &[
    NEIGHBOUR_ALLOCATOR,
    "0x7ff6ea4cda9e: bsv_rs::primitives::number::large::with_room::<[u64; 2]> (???:0:0)",
    "0x7ff6ea50d1ff: bsv_rs::script::spend::num_int::truth (???:0:0)",
    "0x7ff6ea50df97: bsv_rs::primitives::number::large::ntt::mag_mul_ntt (???:0:0)",
];

/// Where names are true a site is the engine's by a frame under the
/// engine's module; where they are not, only by a frame of the engine's
/// reserving helpers, so the reservation and the pushed result, each named
/// under the engine's module by a neighbour, are not the engine's there,
/// and the tables are in both readings.
#[test]
fn where_names_are_not_true_the_engine_is_read_by_its_reserving_helpers() {
    let _serial = serial();
    for record in [NEIGHBOUR_RESERVATION, NEIGHBOUR_PUSHED, NEIGHBOUR_TABLES] {
        assert!(is_engine_site(record, true), "{record:?}");
    }
    assert!(!is_engine_site(NEIGHBOUR_RESERVATION, false));
    assert!(!is_engine_site(NEIGHBOUR_PUSHED, false));
    assert!(is_engine_site(NEIGHBOUR_TABLES, false));
    assert!(is_engine_site(&[ENGINE_SHORT], true));
    assert!(!is_engine_site(&[ENGINE_SHORT], false));
}

/// A run whose sites are the
/// recorded ones of `records`, read as [`measure`] reads them.
fn measured_of(records: &[&[&str]], names_true: bool) -> Measured {
    let engine_sites = records
        .iter()
        .filter(|record| is_engine_site(record, names_true))
        .map(|record| (0, frame_texts(record)))
        .collect();
    Measured {
        verdict: Ok(true),
        peak: 0,
        split: None,
        names_true,
        engine: 0,
        engine_sites,
        reservation_sites: Vec::new(),
    }
}

/// Where names are not true, a run whose record holds no site under the
/// engine's reserving helpers fails (the reservation and the pushed result
/// of that build's record, each named under the engine's module by a
/// neighbour, alone), and one that holds the tables' site passes; where
/// names are true, the same record with no engine site is not failed by
/// this reading.
#[test]
fn where_names_are_not_true_a_run_with_no_reserving_helper_fails() {
    let _serial = serial();
    let unseen = measured_of(&[NEIGHBOUR_RESERVATION, NEIGHBOUR_PUSHED], false);
    assert_eq!(unseen.engine_sites, Vec::<(usize, Vec<String>)>::new());
    let failed = std::panic::catch_unwind(|| assert_the_engine_is_seen(&unseen));
    assert!(
        failed.is_err(),
        "a run with no site under the engine's reserving helpers passes where names are not true"
    );
    assert_the_engine_is_seen(&measured_of(
        &[NEIGHBOUR_RESERVATION, NEIGHBOUR_PUSHED, NEIGHBOUR_TABLES],
        false,
    ));
    assert_the_engine_is_seen(&measured_of(&[], true));
}
