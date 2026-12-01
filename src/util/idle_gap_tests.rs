#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
use super::*;
use std::io::{Read, Write};

/// Reads one request's head and, when it names a length, its body, at
/// `pace` (bytes per read, pause between reads); answers the head's text
/// lower-cased.
fn read_request(s: &mut std::net::TcpStream, pace: Option<(usize, u64)>) -> (String, usize) {
    let mut seen = Vec::new();
    let mut buf = [0u8; 4096];
    let head_end = loop {
        let n = s.read(&mut buf).unwrap_or(0);
        if n == 0 {
            return (String::from_utf8_lossy(&seen).to_lowercase(), 0);
        }
        seen.extend_from_slice(&buf[..n]);
        if let Some(i) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&seen[..head_end]).to_lowercase();
    let length = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length:"))
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut got = seen.len() - head_end;
    let (step, pause) = pace.unwrap_or((64 * 1024, 0));
    let mut slow = vec![0u8; step];
    while got < length {
        if pause > 0 {
            std::thread::sleep(std::time::Duration::from_millis(pause));
        }
        let n = s.read(&mut slow).unwrap_or(0);
        if n == 0 {
            break;
        }
        got += n;
    }
    (head, got)
}

/// A loopback server for one exchange (hermetic: an ephemeral port).
fn serve(f: impl FnOnce(std::net::TcpStream) + Send + 'static) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    std::thread::spawn(move || {
        if let Ok((s, _)) = listener.accept() {
            f(s);
        }
    });
    format!("http://{addr}/x")
}

async fn exchange(
    url: &str,
    body: Option<Vec<u8>>,
    idle_ms: u64,
) -> Option<Result<Vec<u8>, Option<reqwest::Error>>> {
    let client = reqwest::Client::new();
    let activity = Activity::new();
    let request = match body {
        Some(bytes) => with_body(client.put(url), bytes, &activity, false),
        None => client.get(url),
    };
    within_idle_gap(&activity, Some(Duration::from_millis(idle_ms)), async {
        let response = request.send().await.map_err(Some)?;
        read_body(response, &activity, usize::MAX).await
    })
    .await
}

// An answer whose body arrives a byte every 100 ms for 1.5 s, five times the
// 300 ms gap: steady progress, read whole.
#[tokio::test]
async fn a_steady_slow_answer_is_read_past_the_idle_gap_1162() {
    let url = serve(|mut s| {
        let _ = read_request(&mut s, None);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n");
        for _ in 0..15 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            let _ = s.write_all(b"a");
            let _ = s.flush();
        }
    });
    let started = std::time::Instant::now();
    let answer = tokio::time::timeout(Duration::from_secs(10), exchange(&url, None, 300))
        .await
        .expect("the ceiling");
    assert_eq!(
        answer.expect("no gap ran out").expect("read"),
        b"aaaaaaaaaaaaaaa"
    );
    assert!(started.elapsed() >= Duration::from_millis(1_400));
}

// A server that answers nothing: the exchange ends at the gap.
#[tokio::test]
async fn a_stalled_answer_ends_at_the_idle_gap_1162() {
    let url = serve(|mut s| {
        let _ = read_request(&mut s, None);
        std::thread::sleep(std::time::Duration::from_secs(30));
    });
    let started = std::time::Instant::now();
    let answer = tokio::time::timeout(Duration::from_secs(10), exchange(&url, None, 300))
        .await
        .expect("the gap must end the exchange before the ceiling");
    assert!(answer.is_none(), "a stalled answer must end at the gap");
    assert!(
        started.elapsed() >= Duration::from_millis(290),
        "ended early"
    );
}

// A head and then a body that stops half way: the gap ends it.
#[tokio::test]
async fn an_answer_that_stops_mid_body_ends_at_the_idle_gap_1162() {
    let url = serve(|mut s| {
        let _ = read_request(&mut s, None);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc");
        let _ = s.flush();
        std::thread::sleep(std::time::Duration::from_secs(30));
    });
    let answer = tokio::time::timeout(Duration::from_secs(10), exchange(&url, None, 300))
        .await
        .expect("the ceiling");
    assert!(answer.is_none());
}

// An 8 MiB upload the server reads at 64 KiB every 20 ms (about 2.6 s in
// all, past the 1.5 s gap) is sent whole with its Content-Length and
// answered: the body moving out keeps the exchange, which a bound from the
// request's start (`reqwest`'s `read_timeout` or `timeout`) would cut. The
// gap is wide enough for the last bytes' drain out of the send buffers,
// which the clock does not see.
#[tokio::test]
async fn a_steady_slow_upload_is_sent_past_the_idle_gap_1162() {
    const SIZE: usize = 8 * 1024 * 1024;
    let (tx, rx) = std::sync::mpsc::channel();
    let url = serve(move |mut s| {
        let (head, got) = read_request(&mut s, Some((64 * 1024, 20)));
        let _ = tx.send((head, got));
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let _ = s.flush();
    });
    let started = std::time::Instant::now();
    let answer = tokio::time::timeout(
        Duration::from_secs(30),
        exchange(&url, Some(vec![7u8; SIZE]), 1_500),
    )
    .await
    .expect("the ceiling");
    assert_eq!(answer.expect("no gap ran out").expect("answered"), b"ok");
    assert!(
        started.elapsed() > Duration::from_millis(1_500),
        "the upload was not slower than the gap, so it proves nothing"
    );
    let (head, got) = rx.recv().expect("the server saw the request");
    assert!(head.contains(&format!("content-length: {SIZE}")), "{head}");
    assert_eq!(got, SIZE);
}

// The same server under `reqwest`'s `read_timeout` of the same figure cuts
// the upload: the reason this bound is not that one.
#[tokio::test]
async fn reqwest_read_timeout_would_cut_the_same_upload_1162() {
    const SIZE: usize = 8 * 1024 * 1024;
    let url = serve(move |mut s| {
        let _ = read_request(&mut s, Some((64 * 1024, 20)));
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        let _ = s.flush();
    });
    let client = reqwest::Client::builder()
        .read_timeout(Duration::from_millis(1_500))
        .build()
        .unwrap();
    let sent = tokio::time::timeout(
        Duration::from_secs(30),
        client.put(&url).body(vec![7u8; SIZE]).send(),
    )
    .await
    .expect("the ceiling");
    assert!(
        sent.is_err(),
        "reqwest's read_timeout let the upload finish"
    );
}

// No gap is no bound; a gap of zero ends at the next tick nothing moves.
#[tokio::test]
async fn no_gap_is_no_bound_and_a_zero_gap_ends_at_once_1162() {
    let activity = Activity::new();
    assert_eq!(
        within_idle_gap(&activity, None, async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            7
        })
        .await,
        Some(7)
    );
    assert_eq!(
        within_idle_gap(
            &activity,
            Some(Duration::ZERO),
            std::future::pending::<u8>()
        )
        .await,
        None
    );
    // A bound past the clock's range is no bound either (checked_add).
    assert_eq!(
        within_idle_gap(&activity, Some(Duration::MAX), async { 9 }).await,
        Some(9)
    );
}

// A body longer than the limit is refused; the empty body is written plain.
#[tokio::test]
async fn the_reader_keeps_its_limit_and_the_empty_body_is_plain_1162() {
    let url = serve(|mut s| {
        let _ = read_request(&mut s, None);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd");
    });
    let activity = Activity::new();
    let response = reqwest::get(&url).await.unwrap();
    assert!(matches!(read_body(response, &activity, 3).await, Err(None)));
    let body = request_body(Vec::new(), &activity);
    assert_eq!(body.as_bytes(), Some(&b""[..]));
}

// The body is handed over in 16 KiB chunks, and `with_body` names one
// Content-Length: its own, or none when the caller's headers name one; the
// empty body none.
#[tokio::test]
async fn the_body_is_handed_over_in_16_kib_chunks_with_one_length_1162() {
    use http_body_util::BodyExt;
    let mut body = request_body(vec![0u8; 40_000], &Activity::new());
    let mut sizes = Vec::new();
    while let Some(frame) = body.frame().await {
        sizes.push(frame.expect("frame").into_data().expect("data").len());
    }
    assert_eq!(sizes, [16_384, 16_384, 7_232]);
    let client = reqwest::Client::new();
    let own = with_body(
        client.put("http://127.0.0.1:9/x"),
        b"hello".to_vec(),
        &Activity::new(),
        false,
    )
    .build()
    .expect("request");
    let lengths: Vec<_> = own.headers().get_all("content-length").iter().collect();
    assert_eq!(lengths, ["5"]);
    let named = with_body(
        client
            .put("http://127.0.0.1:9/x")
            .header("content-length", "5"),
        b"hello".to_vec(),
        &Activity::new(),
        true,
    )
    .build()
    .expect("request");
    assert_eq!(named.headers().get_all("content-length").iter().count(), 1);
    let empty = with_body(
        client.put("http://127.0.0.1:9/x"),
        Vec::new(),
        &Activity::new(),
        false,
    )
    .build()
    .expect("request");
    assert_eq!(empty.headers().get_all("content-length").iter().count(), 0);
}
