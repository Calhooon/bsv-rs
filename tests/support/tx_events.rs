//! The parts a `TxReader` yields, gathered (#1842): read by `tests/tx_reader_1842.rs` and by the
//! fuzz target `fuzz_tx_reader`, which hold them to this crate's whole-transaction readers.

use bsv_rs::primitives::bsv::sighash::parse_transaction;
use bsv_rs::primitives::Writer;
use bsv_rs::transaction::{
    SpendingTransaction, Transaction, TxEvent, TxReadRefusal, TxReader, TxStep, Txid,
};

/// Every field of a transaction, the pieces of a script joined.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Parts {
    pub(crate) version: Option<u32>,
    pub(crate) input_count: Option<u64>,
    pub(crate) inputs: Vec<Input>,
    pub(crate) output_count: Option<u64>,
    pub(crate) outputs: Vec<Output>,
    pub(crate) lock_time: Option<u32>,
    pub(crate) end: Option<(Txid, u64)>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Input {
    pub(crate) previous_txid: Txid,
    pub(crate) index: u32,
    pub(crate) script_len: u64,
    pub(crate) script: Vec<u8>,
    pub(crate) sequence: Option<u32>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Output {
    pub(crate) satoshis: u64,
    pub(crate) script_len: u64,
    pub(crate) script: Vec<u8>,
}

/// What reading some pieces came to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Reading {
    pub(crate) parts: Parts,
    /// `finish`'s answer once the pieces, or the transaction, had ended.
    pub(crate) verdict: Result<(), TxReadRefusal>,
    /// The bytes taken from the pieces.
    pub(crate) used: usize,
}

impl Parts {
    fn take(&mut self, event: TxEvent<'_>) {
        match event {
            TxEvent::Version(version) => assert!(self.version.replace(version).is_none()),
            TxEvent::InputCount(count) => assert!(self.input_count.replace(count).is_none()),
            TxEvent::Input {
                previous_txid,
                index,
                script_len,
            } => self.inputs.push(Input {
                previous_txid,
                index,
                script_len,
                script: Vec::new(),
                sequence: None,
            }),
            TxEvent::Script(bytes) => {
                assert!(!bytes.is_empty(), "a script event lends at least one byte");
                let script = match (self.outputs.last_mut(), self.inputs.last_mut()) {
                    (Some(output), _) => &mut output.script,
                    (None, Some(input)) => &mut input.script,
                    (None, None) => panic!("a script before any input"),
                };
                script.extend_from_slice(bytes);
            }
            TxEvent::Sequence(sequence) => {
                let input = self.inputs.last_mut().expect("a sequence after its input");
                assert!(input.sequence.replace(sequence).is_none());
            }
            TxEvent::OutputCount(count) => assert!(self.output_count.replace(count).is_none()),
            TxEvent::Output {
                satoshis,
                script_len,
            } => self.outputs.push(Output {
                satoshis,
                script_len,
                script: Vec::new(),
            }),
            TxEvent::LockTime(lock_time) => assert!(self.lock_time.replace(lock_time).is_none()),
            TxEvent::End { txid, len } => assert!(self.end.replace((txid, len)).is_none()),
            other => panic!("an event this test does not know: {other:?}"),
        }
    }

    /// The bytes the parts were read from, the counts and lengths as the events gave them.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.write_u32_le(self.version.expect("a version"));
        writer.write_var_int(self.input_count.expect("an input count"));
        for input in &self.inputs {
            writer.write_bytes(input.previous_txid.as_wire_bytes());
            writer.write_u32_le(input.index);
            writer.write_var_int(input.script_len);
            writer.write_bytes(&input.script);
            writer.write_u32_le(input.sequence.expect("a sequence"));
        }
        writer.write_var_int(self.output_count.expect("an output count"));
        for output in &self.outputs {
            writer.write_u64_le(output.satoshis);
            writer.write_var_int(output.script_len);
            writer.write_bytes(&output.script);
        }
        writer.write_u32_le(self.lock_time.expect("a lock time"));
        writer.into_bytes()
    }
}

/// One transaction read from the front of `pieces`, as a caller reads it.
///
/// Held on the way: a piece is used up before more is asked for, and a refusal is terminal.
pub(crate) fn read<'a>(pieces: impl IntoIterator<Item = &'a [u8]>) -> Reading {
    let mut reader = TxReader::new();
    let mut parts = Parts::default();
    let mut used = 0;
    'pieces: for piece in pieces {
        let mut rest = piece;
        loop {
            let step = reader.next(&mut rest);
            match step {
                Ok(TxStep::Event(event)) => parts.take(event),
                Ok(TxStep::NeedMore) => {
                    assert!(rest.is_empty(), "more is asked for with bytes in hand");
                    used += piece.len();
                    continue 'pieces;
                }
                Ok(TxStep::Done) => {
                    used += piece.len() - rest.len();
                    break 'pieces;
                }
                Ok(other) => panic!("a step this test does not know: {other:?}"),
                Err(refusal) => {
                    used += piece.len() - rest.len();
                    let mut more: &[u8] = &[0; 64];
                    assert_eq!(reader.next(&mut more), Err(refusal), "it is terminal");
                    assert_eq!(more.len(), 64, "a refused reader reads nothing");
                    assert_eq!(reader.finish(), Err(refusal), "finish answers it too");
                    break 'pieces;
                }
            }
        }
    }
    Reading {
        parts,
        verdict: reader.finish(),
        used,
    }
}

/// Holds the reading of `data` to the whole-transaction readers, and answers whether they accept
/// it: they take exactly one transaction with nothing after it, any amount.
pub(crate) fn agrees_with_the_whole_parse(data: &[u8]) -> bool {
    let reading = read([data]);
    let accepted = SpendingTransaction::from_bytes(data).is_ok();
    assert_eq!(
        reading.verdict.is_ok() && reading.used == data.len(),
        accepted,
        "one reader accepts what the other refuses: {:?}, {} of {} bytes",
        reading.verdict,
        reading.used,
        data.len()
    );
    if !accepted {
        // One transaction with bytes after it: the reader stopped at its last byte.
        if reading.verdict.is_ok() {
            assert!(agrees_with_the_whole_parse(&data[..reading.used]));
        }
        return false;
    }
    let parts = &reading.parts;
    assert_eq!(parts.bytes(), data, "the events rebuild the bytes");
    let whole = parse_transaction(data).expect("the bytes are one transaction");
    let inputs: Vec<Input> = whole
        .inputs
        .into_iter()
        .map(|input| Input {
            previous_txid: Txid::from_wire_bytes(input.txid),
            index: input.output_index,
            script_len: input.script.len() as u64,
            script: input.script,
            sequence: Some(input.sequence),
        })
        .collect();
    let outputs: Vec<Output> = whole
        .outputs
        .into_iter()
        .map(|output| Output {
            satoshis: output.satoshis,
            script_len: output.script.len() as u64,
            script: output.script,
        })
        .collect();
    let id = bsv_rs::primitives::sha256d(data);
    let expected = Parts {
        version: Some(whole.version.cast_unsigned()),
        input_count: Some(inputs.len() as u64),
        inputs,
        output_count: Some(outputs.len() as u64),
        outputs,
        lock_time: Some(whole.locktime),
        end: Some((Txid::from_wire_bytes(id), data.len() as u64)),
    };
    assert_eq!(parts, &expected, "each field is the whole parse's");
    // The reader most callers use refuses an amount of 2^53 or more, and that alone.
    match Transaction::from_binary(data) {
        Ok(tx) => same_as(&tx, parts),
        Err(_) => assert!(parts.outputs.iter().any(|o| o.satoshis >= 1 << 53)),
    }
    true
}

/// Each field of `tx` is the event's.
fn same_as(tx: &Transaction, parts: &Parts) {
    assert_eq!(Some(tx.version()), parts.version);
    assert_eq!(Some(tx.lock_time()), parts.lock_time);
    assert_eq!(parts.end.map(|(txid, _)| txid.to_string()), Some(tx.id()));
    assert_eq!(tx.inputs().len(), parts.inputs.len());
    for (input, part) in tx.inputs().iter().zip(&parts.inputs) {
        assert_eq!(input.source_output_index, part.index);
        assert_eq!(Some(input.sequence), part.sequence);
        let script = input.unlocking_script.as_ref().map(|s| s.to_binary());
        assert_eq!(script.unwrap_or_default(), part.script);
        assert_eq!(
            input.source_txid.map(|t| t.to_string()),
            Some(part.previous_txid.to_string())
        );
    }
    assert_eq!(tx.outputs().len(), parts.outputs.len());
    for (output, part) in tx.outputs().iter().zip(&parts.outputs) {
        assert_eq!(output.satoshis, Some(part.satoshis));
        assert_eq!(output.locking_script.to_binary(), part.script);
    }
}
