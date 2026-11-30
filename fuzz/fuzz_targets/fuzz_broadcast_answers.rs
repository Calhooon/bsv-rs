#![no_main]
//! A broadcaster's reading of a service's answer: ARC's verdict on a 2xx
//! body and Teranode's success, on arbitrary bytes (#1065). The answer comes
//! from a loopback listener in this process (hermetic: no route leaves the
//! host), so each broadcaster's whole decoding runs as it runs against its
//! service, through `reqwest`.
//!
//! The input: byte 0's low bit picks the broadcaster (0 ARC, 1 Teranode),
//! byte 1 the status; the rest is the body. The assertions: each call
//! returns; a success's `tx_status` is a status word the reference's
//! `boundedText` admits (1 to 128 bytes, no control character), ARC's the
//! success's `message`; an `arc_status` is a safe integer and comes only with
//! a `tx_status`; Teranode's `message` is the body as answered (none at a 204),
//! and its `competing_txs` comes only with a `tx_status`, each a lower-case
//! transaction id.
use bsv_rs::script::{LockingScript, UnlockingScript};
#[allow(deprecated)] // ARC's wire: the deprecated broadcaster's own reading (#350)
use bsv_rs::transaction::ArcBroadcaster;
use bsv_rs::transaction::{
    BroadcastResponse, Broadcaster, TeranodeBroadcaster, Transaction, TransactionInput,
    TransactionOutput,
};
use libfuzzer_sys::fuzz_target;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, OnceLock};
use std::thread;

const STATUSES: [u16; 6] = [200, 200, 201, 202, 204, 400];

/// The response the listener writes next, whole (status line to body).
static ANSWER: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Harness {
    runtime: tokio::runtime::Runtime,
    url: String,
}

fn serve(stream: TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().expect("a clone of the stream"));
    let mut writer = stream;
    loop {
        let mut length = 0usize;
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            if line == "\r\n" {
                break;
            }
            let lower = line.to_ascii_lowercase();
            if let Some(value) = lower.strip_prefix("content-length:") {
                length = value.trim().parse().unwrap_or(0);
            }
        }
        let mut body = vec![0u8; length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        let answer = ANSWER.lock().expect("the answer's lock").clone();
        if writer.write_all(&answer).is_err() {
            return;
        }
    }
}

/// A transaction with its source linked, so both doors can write it.
fn transaction() -> Transaction {
    let source_script =
        LockingScript::from_hex("76a914000000000000000000000000000000000000000088ac")
            .expect("a P2PKH script");
    let mut source = Transaction::new();
    source
        .add_output(TransactionOutput::new(1_000, source_script.clone()))
        .expect("an output");
    let mut input = TransactionInput::with_source_transaction(source, 0);
    input.unlocking_script = Some(UnlockingScript::from_hex("51").expect("OP_1"));
    let mut tx = Transaction::new();
    tx.add_input(input).expect("an input");
    tx.add_output(TransactionOutput::new(900, source_script))
        .expect("an output");
    tx
}

fn harness() -> &'static Harness {
    static HARNESS: OnceLock<Harness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let port = listener.local_addr().expect("the port").port();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                thread::spawn(move || serve(stream));
            }
        });
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime");
        Harness {
            runtime,
            url: format!("http://127.0.0.1:{port}"),
        }
    })
}

/// The reference's `boundedText(value, 128, false)`.
fn bounded_word(word: &str) -> bool {
    !word.is_empty()
        && word.len() <= 128
        && !word
            .chars()
            .any(|c| matches!(c as u32, 0x00..=0x1f | 0x7f..=0x9f))
}

fn check_fields(response: &BroadcastResponse) {
    match &response.tx_status {
        Some(word) => assert!(bounded_word(word), "an unbounded status word {word:?}"),
        None => assert_eq!(response.arc_status, None, "a number without a word"),
    }
    if let Some(status) = response.arc_status {
        assert!(status.unsigned_abs() < 1 << 53, "an unsafe status {status}");
    }
}

fuzz_target!(|data: &[u8]| {
    let [door, status, body @ ..] = data else {
        return;
    };
    let status = STATUSES[*status as usize % STATUSES.len()];
    let mut answer = format!(
        "HTTP/1.1 {status} Fuzz\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    answer.extend_from_slice(body);
    *ANSWER.lock().expect("the answer's lock") = answer;

    let harness = harness();
    // A `Transaction` is not `Sync` (its scripts cache in cells): one per input.
    let tx = transaction();
    harness.runtime.block_on(async {
        if door & 1 == 0 {
            #[allow(deprecated)] // ARC's wire (#350)
            let arc = ArcBroadcaster::new(&harness.url, None);
            if let Ok(response) = arc.broadcast(&tx).await {
                check_fields(&response);
                assert_eq!(
                    response.tx_status.as_deref(),
                    Some(response.message.as_str())
                );
            }
        } else {
            let teranode = TeranodeBroadcaster::new(&harness.url, None);
            if let Ok(response) = teranode.broadcast(&tx).await {
                check_fields(&response);
                if let Some(list) = &response.competing_txs {
                    assert!(response.tx_status.is_some(), "a list without a word");
                    assert!(list.iter().all(|id| id.len() == 64
                        && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))));
                }
                // A 204 carries no body (RFC 9110 15.3.5): the client reads none.
                if let (false, Ok(text)) = (status == 204, std::str::from_utf8(body)) {
                    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
                    let expected = if text.is_empty() { "Success" } else { text };
                    assert_eq!(response.message, expected);
                }
            }
        }
    });
});
