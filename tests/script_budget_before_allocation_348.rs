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
//! asks for through its one reserving helper (under `a8-numbers`) is named
//! by the code that asked (an operand's limbs, a product, a scratch), not
//! summed with every other buffer of the engine live at that moment; a
//! record that ends at that helper fails the test.
//! The #348 input is also held to one site under the budget itself, which
//! the target's live bound no longer separates from the base: that bound
//! carries ten budgets for an arithmetic opcode's working set since this
//! change (the keeper's word: the working set is not charged).
#![cfg(feature = "script")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code: a failed unwrap is the test failing
use bsv_rs::primitives::bsv::sighash::TxOutput;
use bsv_rs::primitives::from_hex;
use bsv_rs::script::{
    LockingScript, ProtocolEra, ScriptEvaluationError, ScriptFlags, Spend, SpendParams,
    UnlockingScript,
};
use std::sync::{Mutex, MutexGuard};

#[global_allocator]
static ALLOC: dhat::Alloc = dhat::Alloc;

/// The one dhat profiler of this process, whose heap figures are the whole
/// process's: EVERY test of this binary takes this guard as its opening
/// statement and holds it for its whole body, its setup included, so no
/// neighbour allocates or frees while another measures (under `cargo test` the
/// tests are threads of one process; a second profiler panics).
/// `tests/arch_heap_measuring_tests_take_the_guard.rs` holds the rule.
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
/// The fuzz target's work budget.
const WORK_LIMIT: u64 = 50_000;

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
    /// The bytes the number engine's buffers (under `a8-numbers`) held at
    /// the run's peak, summed over their sites.
    engine: usize,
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

/// The frame of the interpreter's step probe, read by name from dhat's
/// backtraces (`#[inline(never)]`, so the symbol table names it in a build
/// without debug info, bsv-rs#401): an allocation under it is a reservation,
/// given back before the allocator's next call.
const RESERVATION_FRAME: &str = "arithmetic_room::reserve";

/// A frame of the interpreter itself: a build that names one names its
/// frames, so the probe's absence there is a finding, not the build's.
const INTERPRETER_FRAME: &str = "bsv_rs::script::spend::";

/// A frame of the number engine (under `a8-numbers`): a site under it is one
/// of the engine's buffers.
const ENGINE_FRAME: &str = "primitives::number::large";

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
    "primitives::number::large::with_room",
    "primitives::number::large::reserve",
    "primitives::number::large::text_with_room",
    "primitives::number::large::mul::zeroed",
    "primitives::number::large::ntt::zeroed",
    "primitives::number::large::ntt32::zeroed",
];

/// The frames dhat records for each allocation. Its default of 10 stops a
/// buffer the number engine asks for at the engine's reserving helper (six
/// of the ten are the allocator's and the vector's own), so under
/// `a8-numbers` an operand's limbs, the product and the scratch of one step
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
        memory_limit: Some(MEMORY_LIMIT),
        work_limit: Some(WORK_LIMIT),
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
    let mut sites = Vec::new();
    let mut named = Vec::new();
    let mut engine = 0;
    for pp in json["pps"].as_array().unwrap() {
        let deepest = pp["fs"]
            .as_array()
            .unwrap()
            .last()
            .map(|f| frames[f.as_u64().unwrap() as usize]);
        assert!(
            !deepest.is_some_and(|f| ENGINE_HELPER_FRAMES.iter().any(|h| f.contains(h))),
            "a site's record ends at the number engine's reserving helper ({deepest:?}): \
             its buffers are not told apart by the code that asked"
        );
        let in_engine =
            |f: &serde_json::Value| frames[f.as_u64().unwrap() as usize].contains(ENGINE_FRAME);
        if pp["fs"].as_array().unwrap().iter().any(in_engine) {
            engine += pp["gb"].as_u64().unwrap() as usize;
        }
        sites.push(Site {
            bytes: pp["tb"].as_u64().unwrap(),
            blocks: pp["tbk"].as_u64().unwrap(),
            largest: pp["mb"].as_u64().unwrap(),
        });
        named.push(
            pp["fs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| frames[f.as_u64().unwrap() as usize].contains(RESERVATION_FRAME)),
        );
    }
    let reservation = witness(&frames, &sites, &named, reservations);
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
        engine,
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
        !frames.iter().any(|f| f.contains(INTERPRETER_FRAME)),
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
fn measure_fuzz_input(held: Held<'_>, hex: &[&str], reservations: &[Site]) -> (Measured, usize) {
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
        measure(held, word, version, unlocking, locking, reservations),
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
        "no reservation found for an input whose steps pass the probe's floor"
    );
    assert!(
        split.largest_site <= 2 * MEMORY_LIMIT + slack,
        "{} bytes live from one site under a budget of {MEMORY_LIMIT}",
        split.largest_site
    );
    assert!(
        measured.peak <= 4 * MEMORY_LIMIT + slack + split.largest_reservation,
        "{} bytes live under a budget of {MEMORY_LIMIT}, a reservation of {} among them",
        measured.peak,
        split.largest_reservation
    );
}

/// The number engine's buffers live at the run's peak (under `a8-numbers`;
/// none under the default engine) are within the step's reservation: the
/// largest the witness found, or where none did, the largest the sizes name.
/// A step's charge covers its operands' working set and the transform's
/// tables, so a buffer of the engine past it is one the budget does not see.
fn assert_engine_within_the_reservation(measured: &Measured, reservations: &[Site]) {
    let reserved = measured.split.as_ref().map_or_else(
        || together(reservations).2 as usize,
        |split| split.largest_reservation,
    );
    assert!(
        measured.engine <= reserved,
        "{} bytes of the number engine live at the peak, past a reservation of {reserved}",
        measured.engine
    );
}

/// The largest site but a reservation's is below `bound`, where a witness
/// told them apart. Under the unstable `a8-numbers` the transform's twiddle
/// tables are a site beside the step's (#514, the design's steps L3 and L4,
/// section 2.2): a cache of the thread, built once and kept, bounded by their
/// own cap ([`TABLES`]) and charged beside the step's multiple, so the bound
/// admits that cap.
fn assert_largest_site_below(measured: &Measured, bound: usize, what: &str) {
    let bound = if cfg!(feature = "a8-numbers") {
        bound.max(TABLES as usize + 1)
    } else {
        bound
    };
    if let Some(split) = &measured.split {
        assert!(
            split.largest_site < bound,
            "{} bytes live from one site {what}",
            split.largest_site
        );
    }
}

/// bsv-rs#348's reservation sites, recorded from a build that names the probe
/// (each step's request is a multiple of its operands' bytes, which only the
/// run knows): a site of one block, one of 66 and one of 50.
#[cfg(not(feature = "a8-numbers"))]
const ISSUE_348_RESERVATIONS: &[Site] = &[
    Site {
        bytes: 112_594,
        blocks: 1,
        largest: 112_594,
    },
    Site {
        bytes: 99_645_148,
        blocks: 66,
        largest: 4_117_104,
    },
    Site {
        bytes: 24_073_146,
        blocks: 50,
        largest: 1_028_234,
    },
];

/// bsv-rs#348's reservation sites under the unstable `a8-numbers` (#514, the
/// design's steps L3 and L4), recorded the same way: an `OP_MUL` step is
/// charged seven times its operands' bytes and, where its shorter operand can
/// reach the transform (fifteen steps here; twenty-three on 32-bit pointers,
/// whose threshold is a quarter as many bytes under the flag), the twiddle
/// tables' bytes beside them, so three more steps (four on 32-bit pointers)
/// pass the reservation floor.
#[cfg(feature = "a8-numbers")]
const ISSUE_348_RESERVATIONS: &[Site] = &[
    Site {
        bytes: 112_594,
        blocks: 1,
        largest: 112_594,
    },
    #[cfg(target_pointer_width = "64")]
    Site {
        bytes: 116_367_774 + 15 * TABLES,
        blocks: 69,
        largest: 4_773_524 + TABLES,
    },
    #[cfg(target_pointer_width = "32")]
    Site {
        bytes: 116_412_588 + 23 * TABLES,
        blocks: 70,
        largest: 4_798_395 + TABLES,
    },
    Site {
        bytes: 24_073_146,
        blocks: 50,
        largest: 1_028_234,
    },
];

/// bsv-rs#349's reservation sites, recorded as #348's are.
#[cfg(not(feature = "a8-numbers"))]
const ISSUE_349_RESERVATIONS: &[Site] = &[
    Site {
        bytes: 37_155_504,
        blocks: 42,
        largest: 4_955_436,
    },
    Site {
        bytes: 9_315_467,
        blocks: 24,
        largest: 1_238_865,
    },
];

/// bsv-rs#349's reservation sites under the unstable `a8-numbers`, recorded
/// as #348's are there: eight steps can reach the transform on 64-bit
/// pointers (its threshold 1,024 limbs) and fourteen on 32-bit ones (512).
#[cfg(feature = "a8-numbers")]
const ISSUE_349_RESERVATIONS: &[Site] = &[
    Site {
        bytes: 43_348_088 + REACHING_349 * TABLES,
        blocks: 42,
        largest: 5_781_342 + TABLES,
    },
    Site {
        bytes: 9_315_467,
        blocks: 24,
        largest: 1_238_865,
    },
];

/// The steps of bsv-rs#349's input whose shorter operand reaches the
/// transform's threshold, by pointer width.
#[cfg(feature = "a8-numbers")]
const REACHING_349: u64 = if cfg!(target_pointer_width = "64") {
    8
} else {
    14
};

/// The transform's twiddle tables under the unstable `a8-numbers`, the cap of
/// each pointer width (`NTT_TABLE_BYTES`).
const TABLES: u64 = if cfg!(target_pointer_width = "64") {
    1_572_864
} else {
    786_432
};

/// The charge of an `OP_MUL` step on operands of `n` bytes each: six times
/// their bytes, and under the unstable `a8-numbers` seven times them and the
/// twiddle tables' bytes where the transform can be reached (#514, the
/// design's steps L3 and L4).
fn mul_charge(n: u64) -> u64 {
    if cfg!(feature = "a8-numbers") {
        // `MUL_NTT_THRESHOLD`: 1024 limbs on 64-bit pointers, 512 on 32-bit
        let limb = std::mem::size_of::<usize>() as u64;
        let at = if cfg!(target_pointer_width = "64") {
            1024
        } else {
            512
        };
        let tables = if n + limb > at * limb { TABLES } else { 0 };
        7 * (n + n) + tables
    } else {
        6 * (n + n)
    }
}

#[test]
fn issue_348_a_multiplication_chain_stays_within_the_budgets_bounds() {
    let serial = serial();
    let (measured, input) = measure_fuzz_input(&serial, ISSUE_348, ISSUE_348_RESERVATIONS);
    assert_eq!(input, 446);
    let err = measured.verdict.as_ref().unwrap_err();
    // The node's count is never crossed: the chain runs to the undefined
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
    // snapshot). Under `a8-numbers` the bound admits the transform's tables
    // (1,572,864 bytes on 64-bit pointers), so there this assertion does not
    // see the doubled buffer.
    let what = format!("under a budget of {MEMORY_LIMIT}");
    assert_largest_site_below(&measured, MEMORY_LIMIT, &what);
}

#[test]
fn issue_349_num2bin_refuses_a_huge_size_without_writing_it_in_decimal() {
    let serial = serial();
    let (measured, input) = measure_fuzz_input(&serial, ISSUE_349, ISSUE_349_RESERVATIONS);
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
        let measured = measure(&serial, word, 2, &unlocking, &[0x80], &[]);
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
        let measured = measure(&serial, word, 2, &[], &locking, &[]);
        let err = measured.verdict.as_ref().unwrap_err();
        let limit = err.resource_limit.expect("a decline, never a verdict");
        // the element's 2,000,000 bytes and its 32 of overhead, on a count
        // that holds nothing else (both operands popped)
        assert_eq!(limit.limit, MEMORY_LIMIT as u64);
        assert_eq!(limit.attempted, 2_000_032);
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
        engine: 0,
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
