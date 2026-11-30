#![no_main]
//! The lookup answer's reading in the HTTPS lookup facilitator
//! (`HttpsOverlayLookupFacilitator::lookup_bounded`): the content type, the
//! whole-BEEF refusal of a binary answer (#1070), the bounded body, and the
//! JSON and binary answers, on arbitrary bytes. The answer comes from a
//! loopback listener in this process (hermetic: no route leaves the host), so
//! the facilitator's whole reading runs as it runs against a host, through
//! `reqwest`.
//!
//! The input: byte 0's low bit `LookupRequestOptions::whole_beef`, its next
//! bit a response bound of 64 bytes in place of the default; byte 1 picks the
//! content type from `TYPES`, its last entry the input's own header text (the
//! rest's bytes up to the leading newline, each a visible ASCII character or
//! `?`); the rest is the body. The assertions: each lookup returns, and under
//! the flag with an `application/octet-stream` type of `TYPES` the answer is
//! `Error::OverlayLookupRejected` with no byte charged to the request's
//! budget (the refusal comes before the body is read).
use bsv_rs::overlay::{
    HttpsOverlayLookupFacilitator, LookupByteBudget, LookupQuestion, LookupRequestOptions,
    OverlayLookupFacilitator,
};
use bsv_rs::Error;
use libfuzzer_sys::fuzz_target;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Mutex, OnceLock};
use std::thread;

/// The content types byte 1 picks from; the binary ones are those the
/// reference's `isOctetStream` reads as binary. `None`: the input's own text.
const TYPES: [Option<&str>; 4] = [
    Some("application/json"),
    Some("application/octet-stream"),
    Some("Application/Octet-Stream; x=1"),
    None,
];

/// The response the listener writes next, whole (status line to body).
static ANSWER: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Harness {
    runtime: tokio::runtime::Runtime,
    facilitator: HttpsOverlayLookupFacilitator,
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
            // `http://` to its own loopback, which `allow_http` admits
            facilitator: HttpsOverlayLookupFacilitator::new(true),
            url: format!("http://127.0.0.1:{port}"),
        }
    })
}

/// A header value the framing carries: visible ASCII and spaces only.
fn header_value(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '?'
            }
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let [flags, pick, rest @ ..] = data else {
        return;
    };
    let whole_beef = flags & 1 == 1;
    let chosen = TYPES[*pick as usize % TYPES.len()];
    let (content_type, body) = match chosen {
        Some(text) => (text.to_string(), rest),
        None => match rest.iter().position(|&b| b == b'\n') {
            Some(at) => (header_value(&rest[..at]), &rest[at + 1..]),
            None => (header_value(rest), &[][..]),
        },
    };

    let mut answer = format!(
        "HTTP/1.1 200 Fuzz\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    answer.extend_from_slice(body);
    *ANSWER.lock().expect("the answer's lock") = answer;

    let budget = LookupByteBudget::new(usize::MAX);
    let mut options = LookupRequestOptions::default().with_whole_beef(whole_beef);
    options.budget = Some(budget.clone());
    if flags & 2 == 2 {
        options.max_response_bytes = 64;
    }

    let harness = harness();
    let question = LookupQuestion::new("ls_fuzz", serde_json::json!({}));
    let answer = harness.runtime.block_on(harness.facilitator.lookup_bounded(
        &harness.url,
        &question,
        None,
        Some(5000),
        &options,
    ));
    let binary = matches!(chosen, Some(text) if text.to_ascii_lowercase().starts_with("application/octet-stream"));
    if whole_beef && binary {
        assert!(
            matches!(answer, Err(Error::OverlayLookupRejected(_))),
            "a binary answer to a whole-BEEF lookup is a rejection: {answer:?}"
        );
        assert_eq!(budget.received(), 0, "no byte of the body read");
    }
});
