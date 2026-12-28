//! What a `Spend` answers whatever was asked of it before (#1850). After any
//! sequence of its setters, `step`, `validate` and `reset`, the answer and
//! every accessor are those of a new `Spend` with the settings in force: asked
//! `validate` once, or stepped to the same point. A run that has ended executes
//! nothing and repeats its end.
#![cfg(feature = "transaction")]

use std::collections::BTreeMap;
use std::sync::Arc;

use bsv_rs::primitives::bsv::sighash::{
    compute_sighash_for_signing, SighashParams, TxInput, TxOutput, TxSighashCache,
};
use bsv_rs::primitives::{from_hex, hash160, to_hex, PrivateKey};
use bsv_rs::script::{
    flags::STACK_ELEMENT_OVERHEAD, LockingScript, ProtocolEra, Script, ScriptChunk,
    ScriptEvaluationError, ScriptFlags, ScriptResource, Spend, SpendParams, TxSpendParams,
    UnlockingScript,
};

const CLEAN_STACK: &str = "The clean stack rule requires exactly one item to be on the stack after script execution, found 2.";
const PUSH_ONLY: &str = "Unlocking scripts can only contain push operations, and no other opcodes.";

type Answer = Result<bool, Box<ScriptEvaluationError>>;

fn step(spend: &mut Spend) -> Answer {
    spend.step().map_err(Box::new)
}

fn validate(spend: &mut Spend) -> Answer {
    spend.validate().map_err(Box::new)
}

/// The two scripts, the version and the two budgets of a spend.
#[derive(Clone, Debug)]
struct Cell {
    lock: Vec<u8>,
    unlock: Vec<u8>,
    version: i32,
    from_chunks: bool,
    memory: Option<usize>,
    work: Option<u64>,
}

impl Cell {
    fn new(lock: &str, unlock: &str) -> Self {
        Self {
            lock: from_hex(lock).unwrap(),
            unlock: from_hex(unlock).unwrap(),
            version: 1,
            from_chunks: false,
            memory: None,
            work: None,
        }
    }

    /// `redeem` behind its hash, `unlock` under it.
    fn redeem(redeem: &str, unlock: &str) -> Self {
        let bytes = from_hex(redeem).unwrap();
        let lock = format!("a914{}87", to_hex(&hash160(&bytes)));
        Self::new(&lock, &format!("{unlock}{:02x}{redeem}", bytes.len()))
    }

    fn version(mut self, version: i32) -> Self {
        self.version = version;
        self
    }

    fn memory(mut self, bytes: usize) -> Self {
        self.memory = Some(bytes);
        self
    }

    fn work(mut self, units: u64) -> Self {
        self.work = Some(units);
        self
    }

    /// This cell, its scripts read in place and built from chunks.
    fn both_forms(&self) -> [Self; 2] {
        [false, true].map(|from_chunks| Self {
            from_chunks,
            ..self.clone()
        })
    }

    fn spend(&self, settings: &[Setting]) -> Spend {
        let mut spend = Spend::new(SpendParams {
            source_txid: [0x11; 32],
            source_output_index: 0,
            source_satoshis: 1_000,
            locking_script: LockingScript::from_script(script(&self.lock, self.from_chunks)),
            transaction_version: self.version,
            other_inputs: vec![],
            outputs: vec![],
            input_index: 0,
            unlocking_script: UnlockingScript::from_script(script(&self.unlock, self.from_chunks)),
            input_sequence: u32::MAX,
            lock_time: 0,
            memory_limit: self.memory,
            work_limit: self.work,
        });
        for setting in settings {
            setting.make(&mut spend);
        }
        spend
    }
}

/// The script of `bytes`, or one built from the chunks parsed out of them.
fn script(bytes: &[u8], from_chunks: bool) -> Script {
    let script = Script::from_binary(bytes).unwrap();
    if from_chunks {
        Script::from_chunks(script.chunks().to_vec())
    } else {
        script
    }
}

/// One call of a setter of `Spend`: each of the seven.
#[derive(Clone, Copy, Debug)]
enum Setting {
    Flags(ScriptFlags),
    Minimal(bool),
    PushOnly(bool),
    AfterChronicle(bool),
    NumberPolicy(usize),
    StackPolicy(usize),
    StackConsensus(usize),
}

impl Setting {
    fn make(self, spend: &mut Spend) {
        match self {
            Self::Flags(word) => spend.set_flags(word),
            Self::Minimal(require) => spend.set_require_minimal(require),
            Self::PushOnly(require) => spend.set_require_push_only(require),
            Self::AfterChronicle(after) => spend.set_utxo_after_chronicle(after),
            Self::NumberPolicy(bytes) => spend.set_script_num_length_policy(bytes),
            Self::StackPolicy(bytes) => spend.set_stack_memory_policy(bytes),
            Self::StackConsensus(bytes) => spend.set_stack_memory_consensus(bytes),
        }
    }
}

/// `word` as it judges a coin made before Genesis.
fn of_an_old_coin(word: ScriptFlags) -> ScriptFlags {
    word.without(ScriptFlags::UTXO_AFTER_GENESIS | ScriptFlags::UTXO_AFTER_CHRONICLE)
}

/// The block word of a coin made before Genesis, spent after Chronicle.
fn block() -> ScriptFlags {
    of_an_old_coin(ScriptFlags::block(ProtocolEra::PostChronicle))
}

/// The standard word of the same coin.
fn standard() -> ScriptFlags {
    of_an_old_coin(ScriptFlags::standard(ProtocolEra::PostChronicle))
}

/// The default mode, the two words of a coin made after Genesis and the two of
/// one made before it.
fn modes() -> [Vec<Setting>; 5] {
    [
        vec![],
        vec![Setting::Flags(ScriptFlags::block(
            ProtocolEra::PostChronicle,
        ))],
        vec![Setting::Flags(ScriptFlags::standard(
            ProtocolEra::PostChronicle,
        ))],
        vec![Setting::Flags(block())],
        vec![Setting::Flags(standard())],
    ]
}

/// One call, or the same step a number of times.
#[derive(Clone, Copy, Debug)]
enum Call {
    Set(Setting),
    Step(usize),
    Validate,
    Reset,
}

/// What `Spend` answers `call` with, less the state an error carries.
fn verdict(answer: &Answer) -> String {
    match answer {
        Ok(more) => format!("Ok({more})"),
        Err(error) => format!("{}, {:?}", error.message, error.resource_limit),
    }
}

/// All a caller can read beside the verdict: the state an error carries and
/// every accessor of `Spend`, its `Debug` (the program counter, the depth of
/// both stacks, the work) among them.
fn accessors(answer: &Answer, spend: &Spend) -> String {
    let limits = (
        spend.work_spent(),
        spend.memory_limit(),
        spend.max_script_num_length(),
        spend.stack_memory_policy(),
        spend.stack_memory_consensus(),
        spend.flags(),
    );
    format!("{:?} {spend:?} {limits:?}", answer.as_ref().err())
}

/// The new `Spend` a run is held to, brought to the same point.
struct Fresh {
    spend: Spend,
    /// What every later step answers, once the run has ended.
    end: Option<Answer>,
    /// The answer of its one `validate`.
    judged: Option<Answer>,
}

impl Fresh {
    fn new(cell: &Cell, made: &[Setting]) -> Self {
        Self {
            spend: cell.spend(made),
            end: None,
            judged: None,
        }
    }

    fn step(&mut self) -> Answer {
        if let Some(end) = &self.end {
            return end.clone();
        }
        let answer = step(&mut self.spend);
        if !matches!(answer, Ok(true)) {
            self.end = Some(answer.clone());
        }
        answer
    }

    /// Its one `validate`, asked of a `Spend` nothing else was asked of.
    fn validate(&mut self, cell: &Cell, made: &[Setting]) -> Answer {
        if self.judged.is_none() {
            *self = Self::new(cell, made);
            let answer = validate(&mut self.spend);
            self.end = Some(answer.clone().map(|_valid| false));
            self.judged = Some(answer);
        }
        self.judged.clone().unwrap()
    }
}

/// How many answers were compared, how many differ, how many accessors do.
#[derive(Default)]
struct Tally {
    answers: usize,
    answers_differ: usize,
    accessors_differ: usize,
    example: Option<String>,
}

impl Tally {
    fn compare(&mut self, (got, spend): (Answer, &Spend), (want, fresh): (Answer, &Spend)) {
        self.answers += 1;
        let (words, state) = (verdict(&got), accessors(&got, spend));
        let (new_words, new_state) = (verdict(&want), accessors(&want, fresh));
        self.answers_differ += usize::from(words != new_words);
        self.accessors_differ += usize::from(state != new_state);
        if self.example.is_none() && (words != new_words || state != new_state) {
            self.example = Some(format!(
                "{words} {state}\n  a new spend: {new_words} {new_state}"
            ));
        }
    }

    fn assert_none_differs(&self, at: &str) {
        assert_eq!(
            (self.answers_differ, self.accessors_differ),
            (0, 0),
            "of {} answers, {at}: {:?}",
            self.answers,
            self.example
        );
    }
}

/// Makes `calls` of one `Spend` and holds each answer, and every accessor after
/// each call, to a new `Spend`'s. The settings in force at the end.
fn drive(cell: &Cell, start: &[Setting], calls: &[Call], tally: &mut Tally) -> Vec<Setting> {
    let mut made = start.to_vec();
    let mut spend = cell.spend(&made);
    let mut fresh = Fresh::new(cell, &made);
    for call in calls {
        match *call {
            Call::Step(times) => {
                for _ in 0..times {
                    let (got, want) = (step(&mut spend), fresh.step());
                    tally.compare((got, &spend), (want, &fresh.spend));
                }
                continue;
            }
            Call::Validate => {
                let (got, want) = (validate(&mut spend), fresh.validate(cell, &made));
                tally.compare((got, &spend), (want, &fresh.spend));
                continue;
            }
            Call::Reset => spend.reset(),
            Call::Set(setting) => {
                setting.make(&mut spend);
                made.push(setting);
            }
        }
        fresh = Fresh::new(cell, &made);
        tally.compare((Ok(true), &spend), (Ok(true), &fresh.spend));
    }
    made
}

/// The kind of an end by the answer of `validate`, and whether it is the
/// pay-to-script-hash step that gave it.
fn kind(cell: &Cell, made: &[Setting]) -> (&'static str, &'static str) {
    let mut spend = cell.spend(made);
    let answer = spend.validate();
    let without_the_step = spend.flags().is_some_and(|word| {
        let word = word.without(ScriptFlags::P2SH | ScriptFlags::CLEANSTACK);
        let mut spend = cell.spend(made);
        let before = spend.flags();
        spend.set_flags(word);
        // The overrides made after the word, made again.
        let last = made
            .iter()
            .rposition(|made| matches!(made, Setting::Flags(_)));
        for setting in made.iter().skip(last.map_or(0, |at| at + 1)) {
            setting.make(&mut spend);
        }
        let shape = cell.lock.len() == 23 && cell.lock.starts_with(&[0xa9, 0x14]);
        let due = before.is_some_and(|word| {
            word.contains(ScriptFlags::P2SH) && !word.contains(ScriptFlags::UTXO_AFTER_GENESIS)
        });
        due && shape && cell.lock.ends_with(&[0x87]) && spend.validate().is_ok()
    });
    let site = if without_the_step { "redeem" } else { "run" };
    let Err(error) = answer else {
        return (site, "valid");
    };
    if let Some(limit) = error.resource_limit {
        let resource = match limit.resource {
            ScriptResource::Work => "decline: work",
            ScriptResource::ElementSize if error.message.starts_with("Script chunk headers") => {
                "decline: chunk headers"
            }
            ScriptResource::ElementSize => "decline: an element's size",
            _ => "decline: the stacks",
        };
        return (site, resource);
    }
    let kinds = [
        ("Unlocking scripts can only", "not push-only"),
        ("Invalid verification flags", "a word refused"),
        ("The clean stack rule", "not valid: clean stack"),
        (
            "after script evaluation (stack is",
            "not valid: empty stack",
        ),
        ("after script evaluation.", "not valid: false"),
        ("must be terminated", "an open conditional"),
        ("Stack size limit exceeded", "a node's stack memory figure"),
        ("A coin created before Genesis", "a rule of an old coin"),
        ("A push declares more", "a push cut short"),
        ("not minimally-encoded", "a push not minimal"),
        ("disabled", "a disabled opcode"),
        ("nvalid opcode", "a bad opcode"),
        ("VERIFY", "a failed verify"),
    ];
    let found = kinds
        .iter()
        .find(|(words, _)| error.message.contains(words));
    (
        site,
        found.map_or("an opcode's own refusal", |(_, kind)| kind),
    )
}

fn headers(count: usize) -> usize {
    count * size_of::<ScriptChunk>()
}

/// Spends that end a run in each way it can end.
fn ends() -> Vec<Cell> {
    vec![
        // Valid; a false item, no item, two items.
        Cell::new("51", ""),
        Cell::new("5100", ""),
        Cell::new("61", ""),
        Cell::new("5151", ""),
        // `OP_EQUALVERIFY`, `OP_VERIFY`, `OP_NUMEQUALVERIFY`, `OP_CHECKSIGVERIFY`.
        Cell::new("5100525388", ""),
        Cell::new("510069", ""),
        Cell::new("515152539d", ""),
        Cell::new("515100ad", "51"),
        // An opcode with no meaning, a reserved one, a disabled one.
        Cell::new("51ba", ""),
        Cell::new("5150", ""),
        Cell::new("518d", ""),
        // Too few items, an index past the stack, a split past the element.
        Cell::new("5193", ""),
        Cell::new("51515579", ""),
        Cell::new("5151557f", ""),
        // A division by zero, a key count below zero, a signature of one byte.
        Cell::new("51510096", ""),
        Cell::new("51514fae", ""),
        Cell::new("515151ac", ""),
        // A push cut short, a push not minimal, an unlocking script not push-only.
        Cell::new("510501", ""),
        Cell::new("0101", ""),
        Cell::new("51", "61"),
        Cell::new("51", "5161").work(100),
        Cell::new("51", "510069"),
        // A conditional left open in each script, one closed that none opened.
        Cell::new("515163", ""),
        Cell::new("51", "5163"),
        Cell::new("5168", ""),
        // The work budget, at a step and at a hash.
        Cell::new("515151515151", "").work(4),
        Cell::new("51a851", "").work(4),
        // The memory budget: the headers, the stacks, one element's size.
        Cell::new("5151", "").memory(headers(2) - 1),
        Cell::new("515151", "").memory(headers(3) + 70),
        Cell::new("515104ffffff0080", "").memory(1_000),
        // The redeem step: valid, false, no item, two items, a failed verify, an
        // open conditional, its work, its memory, and one not push-only.
        Cell::redeem("51", ""),
        Cell::redeem("00", ""),
        Cell::redeem("75", "51"),
        Cell::redeem("5151", ""),
        Cell::redeem("5100525388", ""),
        Cell::redeem("5163", ""),
        Cell::redeem("515151", "").work(85),
        Cell::redeem("51767676767676767676767676", "").memory(headers(4) + 300),
        Cell::redeem("51", "61"),
    ]
}

/// A verify that fails, locking `OP_1 OP_0 OP_2 OP_3 OP_EQUALVERIFY`: refused
/// in every mode, at both versions, at every ask. The node's verdict is
/// `SCRIPT_ERR_EQUALVERIFY` (`forge-oracle script`, spec@387dab35).
#[test]
fn a_failed_verify_refuses_at_every_ask() {
    for settings in modes() {
        for version in [1, 2] {
            for cell in Cell::new("5100525388", "").version(version).both_forms() {
                let mut spend = cell.spend(&settings);
                for ask in 1..=3 {
                    let error = spend.validate().expect_err("a refusal");
                    assert!(error.message.contains("OP_EQUALVERIFY"), "{ask}: {error}");
                }
            }
        }
    }
}

/// `calls` (`true` a step, `false` a `validate`) of each spend refused before
/// a script runs: an unlocking script that is not push-only, a word this crate
/// does not judge under, and chunk headers past the memory budget. Each call
/// gives the refusal, and nothing is executed.
fn refused_ahead_of_the_scripts(calls: [bool; 3]) {
    let old_block = [Setting::Flags(block())];
    let no_word = [Setting::Flags(ScriptFlags::NONE)];
    let not_push_only = Cell::new("51", "5161").work(100);
    let not_judged = Cell::new("51", "51").work(100);
    let too_long = Cell::new("5151", "").memory(headers(2) - 1).work(100);
    let cases = [
        (&not_push_only, &old_block[..], PUSH_ONLY),
        (&not_push_only, &[], PUSH_ONLY),
        (&not_judged, &no_word[..], "Invalid verification flags: "),
        (&too_long, &old_block[..], "Script chunk headers reach "),
    ];
    for (cell, settings, words) in cases {
        for cell in cell.both_forms() {
            let mut spend = cell.spend(settings);
            for by_step in calls {
                let answer = if by_step {
                    step(&mut spend)
                } else {
                    validate(&mut spend)
                };
                let at = format!("{cell:?}, step {by_step} of {calls:?}: {answer:?}");
                let error = answer.expect_err(&at);
                assert!(error.message.starts_with(words), "{at}");
                let stood = (error.program_counter, error.stack.len(), error.stack_mem);
                assert_eq!((stood, spend.work_spent()), ((0, 0, 0), 0), "{at}");
            }
        }
    }
}

/// `validate`, `step`, `validate`: the step past the refusal repeats it.
#[test]
fn a_step_after_a_refusal_ahead_of_the_scripts_repeats_it() {
    refused_ahead_of_the_scripts([false, true, false]);
}

/// `step`, `validate`, `step`: the opening step refuses as `validate` does.
#[test]
fn an_opening_step_refuses_what_validate_refuses_ahead_of_the_scripts() {
    refused_ahead_of_the_scripts([true, false, true]);
}

/// Each kind of end, reached by `validate`, by steps alone and by steps then
/// `validate`, asked again by both, after a reset and after a setter.
#[test]
fn an_ended_run_repeats_its_end() {
    use Call::{Reset, Set, Step, Validate};
    let again = Set(Setting::Minimal(true));
    let sequences: [&[Call]; 5] = [
        &[Validate, Validate, Step(2), Validate, Reset, Validate],
        &[Step(40), Validate, Step(1), Validate, Validate],
        &[Step(1), Validate, Step(1), Reset, Step(1), Validate],
        &[Step(3), Validate, Validate, again, Step(2), Validate],
        &[Validate, again, Validate, Step(1), again, Step(40)],
    ];
    let figures = [Setting::StackPolicy(40), Setting::StackConsensus(40)];
    let refused_word = vec![Setting::Flags(ScriptFlags::NONE)];
    let settings = modes()
        .into_iter()
        .flat_map(|mode| [mode.clone(), [mode, figures.to_vec()].concat()])
        .chain([refused_word]);
    for made in settings {
        for cell in ends() {
            for cell in [1, 2].map(|version| cell.clone().version(version)) {
                for cell in cell.both_forms() {
                    for calls in sequences {
                        let mut tally = Tally::default();
                        drive(&cell, &made, calls, &mut tally);
                        tally.assert_none_differs(&format!("{cell:?}, {made:?}, {calls:?}"));
                    }
                }
            }
        }
    }
}

/// A refusal of the redeem step carries the stacks that step left, at every
/// call, where the memory budget holds a copy of them beside what the run and
/// its step hold, and none where it does not. The redeem script `OP_0` on
/// `OP_2`, false: the step leaves the two and nothing.
#[test]
fn a_redeem_steps_refusal_carries_the_stacks_it_left() {
    let element = |len: usize| len + STACK_ELEMENT_OVERHEAD;
    let left = element(1) + element(0);
    // The two scripts' end, the redeem script, the step's stack and its copy.
    let held = headers(5) + 2 * element(1) + element(1) + 2 * left;
    for (memory, stack) in [
        (held, vec![vec![2], vec![]]),
        (held - 1, Vec::<Vec<u8>>::new()),
    ] {
        for cell in Cell::redeem("00", "52").memory(memory).both_forms() {
            let mut spend = cell.spend(&[Setting::Flags(block())]);
            for by_step in [false, true, false] {
                let answer = if by_step {
                    step(&mut spend)
                } else {
                    validate(&mut spend)
                };
                let error = answer.expect_err("false");
                assert!(error.message.contains("must be truthy"), "{error}");
                let carried = (&error.stack, error.stack_mem, error.program_counter);
                assert_eq!(carried, (&stack, 1, 1), "{memory} bytes, step {by_step}");
            }
        }
    }
}

/// The word changed after a verdict, or after any number of steps, judges the
/// whole spend: what the unlocking script left is judged under the new word.
/// The node's verdicts on the two (`forge-oracle script`, spec@387dab35): the
/// block word passes, the standard word is `SCRIPT_ERR_CLEANSTACK`
/// (`interpreter.cpp:2422`).
#[test]
fn a_word_changed_after_a_run_began_judges_the_whole_spend() {
    assert_eq!((block().bits(), standard().bits()), (0x15_462f, 0x15_47ff));
    let answers = [
        (block(), "Ok(true)".to_owned()),
        (standard(), format!("{CLEAN_STACK}, None")),
    ];
    for cell in Cell::redeem("51", "52").both_forms() {
        for (first, second) in [(0, 1), (1, 0)] {
            let ((before, was), (word, expected)) = (&answers[first], &answers[second]);
            for steps in 0..=5 {
                let mut spend = cell.spend(&[Setting::Flags(*before)]);
                for _ in 0..steps {
                    assert!(spend.step().is_ok());
                }
                spend.set_flags(*word);
                assert_eq!(
                    &verdict(&validate(&mut spend)),
                    expected,
                    "after {steps} steps"
                );
                spend.set_flags(*before);
                assert_eq!(&verdict(&validate(&mut spend)), was, "after a verdict");
            }
        }
    }
}

/// Each of the seven setters, made after a verdict and after each number of
/// steps, on a spend whose answer it changes: the answer of a new `Spend`.
#[test]
fn every_setter_made_after_a_run_began_starts_it_again() {
    let new_block = ScriptFlags::block(ProtocolEra::PostChronicle);
    let new_standard = ScriptFlags::standard(ProtocolEra::PostChronicle);
    let two = |cell: Cell| cell.version(2);
    let old = Cell::redeem("51", "52");
    // The redeem script pushed by `OP_PUSHDATA1`, not the shortest push of it.
    let long_push = Cell::new(&to_hex(&old.lock), "4c0151");
    let cells = [
        (old, block(), Setting::Flags(standard())),
        (long_push, block(), Setting::Minimal(true)),
        // An `OP_NOP` in the unlocking script.
        (
            two(Cell::new("51", "5161")),
            new_block,
            Setting::PushOnly(true),
        ),
        // `OP_VER OP_DROP OP_1`.
        (
            two(Cell::new("627551", "")),
            new_block,
            Setting::AfterChronicle(false),
        ),
        // A number of five bytes, and `OP_1ADD`.
        (
            Cell::new("8b", "050100000001"),
            new_standard,
            Setting::NumberPolicy(4),
        ),
        (Cell::new("51", ""), new_standard, Setting::StackPolicy(10)),
        (Cell::new("51", ""), new_block, Setting::StackConsensus(10)),
    ];
    for (cell, word, setting) in cells {
        for cell in cell.work(u64::MAX).both_forms() {
            let word = [Setting::Flags(word)];
            let opening = [Call::Validate, Call::Step(1), Call::Step(2), Call::Step(4)];
            assert!(matches!(cell.spend(&word).validate(), Ok(true)));
            for first in opening {
                let mut tally = Tally::default();
                let calls = [first, Call::Set(setting), Call::Validate];
                let made = drive(&cell, &word, &calls, &mut tally);
                tally.assert_none_differs(&format!("{setting:?} after {first:?}"));
                assert!(cell.spend(&made).validate().is_err(), "{setting:?} refuses");
            }
        }
    }
}

/// A budget that holds one ask holds every other: the step's work belongs to
/// one ask, whether the spend is reset between them or not.
#[test]
fn the_redeem_steps_work_is_charged_once_an_ask() {
    for limit in 0..=90 {
        for cell in Cell::redeem("51", "").work(limit).both_forms() {
            let mut spend = cell.spend(&[Setting::Flags(block())]);
            let first = (verdict(&validate(&mut spend)), spend.work_spent());
            // The unlocking script's opcode and its byte, the locking script's
            // three with a hash and what they push, the redeem script's.
            assert_eq!(first.0 == "Ok(true)", limit >= 81, "{limit}: {first:?}");
            for reset in [false, false, true, false, true] {
                if reset {
                    spend.reset();
                }
                let again = (verdict(&validate(&mut spend)), spend.work_spent());
                assert_eq!(again, first, "{limit}, reset {reset}");
            }
        }
    }
}

/// The least memory budget `cell` is judged under `word` in: every smaller one declines.
fn least_memory(cell: &Cell, word: ScriptFlags) -> usize {
    let judges = |memory: &usize| {
        cell.clone()
            .memory(*memory)
            .spend(&[Setting::Flags(word)])
            .validate()
            .map_err(|error| assert!(error.is_resource_limit(), "{error}"))
            .is_ok()
    };
    (0..4_000).find(judges).unwrap()
}

/// The kept stack counts while it is held and no longer: beside the locking
/// script's own, never beside the redeem script it becomes, and not after a
/// run given up part way.
#[test]
fn the_kept_stack_is_charged_while_it_is_held() {
    let element = |len: usize| len + STACK_ELEMENT_OVERHEAD;
    // The peak is in the locking script: two hashes, beside the kept redeem script.
    let small = Cell::redeem("51", "");
    let without_the_step = block().without(ScriptFlags::P2SH);
    // The peak is in the redeem script, `<400 bytes> OP_DUP OP_2DROP OP_1`: its
    // two elements and itself, beside the item under it and the two scripts' end.
    let redeem = format!("4d9001{}766d7551", "07".repeat(400));
    let hash = to_hex(&hash160(&from_hex(&redeem).unwrap()));
    let large = Cell::new(&format!("a914{hash}87"), &format!("524d9701{redeem}")).version(2);
    for (small, large) in small.both_forms().iter().zip(&large.both_forms()) {
        assert_eq!(
            least_memory(small, block()),
            least_memory(small, without_the_step) + element(1)
        );
        let held = headers(5) + 2 * element(1);
        assert_eq!(
            least_memory(large, block()),
            held + element(407) + element(1) + 2 * element(400)
        );
        for (cell, steps) in [(small, 2), (large, 3)] {
            let least = least_memory(cell, block());
            let mut spend = cell.clone().memory(least).spend(&[Setting::Flags(block())]);
            for _ in 0..3 {
                (0..steps).for_each(|_| assert!(spend.step().is_ok()));
                spend.reset();
            }
            assert!(matches!(spend.validate(), Ok(true)), "{least} bytes");
        }
    }
}

/// A signature checked in the redeem script pays for the transaction's shared
/// midstates at every run: they stay in the transaction's cache, which makes
/// them no cheaper to the next.
#[test]
fn the_redeem_steps_midstates_are_charged_at_every_run() {
    let key = PrivateKey::from_hex(&"42".repeat(32)).unwrap();
    let redeem = [&[0x21][..], &key.public_key().to_compressed(), &[0xac]].concat();
    let inputs: Vec<_> = (0..41)
        .map(|n| TxInput {
            txid: [n; 32],
            output_index: 0,
            script: vec![],
            sequence: u32::MAX,
        })
        .collect();
    let outputs = vec![TxOutput {
        satoshis: 1,
        script: vec![0x51; 8_000],
    }];
    let digest = compute_sighash_for_signing(&SighashParams {
        version: 2,
        inputs: &inputs,
        outputs: &outputs,
        locktime: 0,
        input_index: 0,
        subscript: &redeem,
        satoshis: 1_000,
        scope: 0x41,
    });
    let mut signature = key.sign(&digest).unwrap().to_der();
    signature.push(0x41);
    let mut unlock = Script::new();
    unlock.write_bin(&signature).write_bin(&redeem);
    let unlock = unlock.to_binary();
    let lock = [&[0xa9, 0x14][..], &hash160(&redeem), &[0x87]].concat();
    for from_chunks in [false, true] {
        let mut spend = Spend::with_transaction(TxSpendParams {
            transaction: Arc::new(TxSighashCache::new(2, inputs.clone(), outputs.clone(), 0)),
            input_index: 0,
            source_satoshis: 1_000,
            locking_script: LockingScript::from_script(script(&lock, from_chunks)),
            unlocking_script: UnlockingScript::from_script(script(&unlock, from_chunks)),
            memory_limit: None,
            work_limit: Some(u64::MAX),
        })
        .unwrap();
        spend.set_flags(block());
        let first = (verdict(&validate(&mut spend)), spend.work_spent());
        assert_eq!(first.0, "Ok(true)");
        assert!(first.1 > 8_000, "the midstates are charged: {}", first.1);
        for reset in [false, false, true, false, true, true] {
            if reset {
                spend.reset();
            }
            let again = (verdict(&validate(&mut spend)), spend.work_spent());
            assert_eq!(again, first, "{reset}");
        }
    }
}

/// The next number under `below` of a fixed sequence.
fn next(state: &mut u64, below: usize) -> usize {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    usize::try_from((*state >> 33) % below as u64).unwrap()
}

/// A spend of random small scripts, or one of `ends`; some with a budget.
fn random_cell(state: &mut u64, ends: &[Cell]) -> Cell {
    let ops = [
        0x00, 0x51, 0x52, 0x53, 0x4f, 0x61, 0x63, 0x64, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d,
        0x75, 0x76, 0x78, 0x79, 0x7a, 0x7c, 0x7e, 0x7f, 0x80, 0x87, 0x88, 0x8d, 0x93, 0x95, 0x96,
        0x9d, 0xa8, 0xa9, 0xab, 0xac, 0xad, 0xae, 0xb1, 0xba,
    ];
    let script = |state: &mut u64, most: usize, pushes: usize| {
        let mut bytes = vec![0x51; next(state, pushes)];
        bytes.extend((0..next(state, most)).map(|_| ops[next(state, ops.len())]));
        to_hex(&bytes)
    };
    let mut cell = match next(state, 4) {
        0 | 1 => ends[next(state, ends.len())].clone(),
        2 => Cell::redeem(&script(state, 6, 3), &script(state, 2, 3)),
        _ => Cell::new(&script(state, 8, 5), &script(state, 2, 4)),
    };
    cell.version = [1, 2][next(state, 2)];
    cell.from_chunks = next(state, 2) == 0;
    match next(state, 6) {
        0 => cell.memory(next(state, 700)),
        1 => cell.work(next(state, 40) as u64),
        _ => cell,
    }
}

/// A call: a setter with a value of its own or the value in force, `step` 1 to
/// 40 times, `validate` or `reset`.
fn random_call(state: &mut u64, settings: &[Setting], last: Option<Setting>) -> Call {
    match next(state, 8) {
        0 | 1 => Call::Validate,
        2 => Call::Reset,
        3 | 4 => Call::Step(1 + next(state, 4)),
        5 => Call::Step(1 + next(state, 40)),
        6 => Call::Set(last.unwrap_or(Setting::Minimal(true))),
        _ => Call::Set(settings[next(state, settings.len())]),
    }
}

/// Sequences of 2 to 8 calls on one seed: what differs, and how many end in
/// each kind of end.
fn sequences(seed: u64, count: usize) -> (Tally, BTreeMap<(&'static str, &'static str), usize>) {
    let mut settings: Vec<_> = modes().concat();
    settings.extend([
        Setting::Flags(ScriptFlags::NONE),
        Setting::Flags(block().without(ScriptFlags::P2SH)),
        Setting::Minimal(true),
        Setting::Minimal(false),
        Setting::PushOnly(true),
        Setting::PushOnly(false),
        Setting::AfterChronicle(true),
        Setting::AfterChronicle(false),
        Setting::NumberPolicy(1),
        Setting::NumberPolicy(10_000),
        Setting::StackPolicy(70),
        Setting::StackPolicy(100_000_000),
        Setting::StackConsensus(70),
        Setting::StackConsensus(0),
    ]);
    let (ends, modes) = (ends(), modes());
    let mut state = 0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(seed);
    let (mut tally, mut kinds) = (Tally::default(), BTreeMap::new());
    for _ in 0..count {
        let cell = random_cell(&mut state, &ends);
        let start = &modes[next(&mut state, modes.len())];
        let mut last = start.last().copied();
        let calls: Vec<_> = (0..2 + next(&mut state, 7))
            .map(|_| {
                let call = random_call(&mut state, &settings, last);
                if let Call::Set(setting) = call {
                    last = Some(setting);
                }
                call
            })
            .collect();
        let clean = tally.example.is_none();
        let made = drive(&cell, start, &calls, &mut tally);
        if let Some(example) = tally.example.as_mut().filter(|_| clean) {
            *example = format!("{cell:?} from {start:?}, {calls:?}: {example}");
        }
        *kinds.entry(kind(&cell, &made)).or_default() += 1;
    }
    (tally, kinds)
}

/// Any sequence of calls gives, at every call, a new `Spend`'s answer and its
/// accessors: 120,000 sequences, on four seeds side by side.
#[test]
fn any_sequence_of_calls_answers_as_a_new_spend() {
    let runs: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = (1..=4)
            .map(|seed| scope.spawn(move || sequences(seed, 30_000)))
            .collect();
        threads.into_iter().map(|run| run.join().unwrap()).collect()
    });
    let mut kinds = BTreeMap::<_, usize>::new();
    for (tally, ended) in runs {
        println!(
            "{} answers, {} differ, accessors {} differ",
            tally.answers, tally.answers_differ, tally.accessors_differ
        );
        tally.assert_none_differs("any sequence");
        for (kind, count) in ended {
            *kinds.entry(kind).or_default() += count;
        }
    }
    println!("{kinds:#?}");
    let of = |site| kinds.keys().filter(|(at, _)| *at == site).count();
    assert_eq!((of("run"), of("redeem")), (19, 12), "{kinds:?}");
}
