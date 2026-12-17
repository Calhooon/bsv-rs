#![cfg(test)]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
use super::*;
use crate::util::wall_paced_clock_tests::{
    hold_to_wall_pace, read_head, serve_on_runtime as serve_runtime, with_the_clock_held,
};
use std::io::{Read, Write};
use tokio::io::AsyncWriteExt;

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

/// [`read_request`] on the test's runtime, paced by `tokio::time`.
async fn read_request_on_runtime(
    s: &mut tokio::net::TcpStream,
    pace: Option<(usize, u64)>,
) -> (String, usize) {
    use tokio::io::AsyncReadExt;
    let Some((head, length, mut got)) = read_head(s).await else {
        return (String::new(), 0);
    };
    let (step, pause) = pace.unwrap_or((64 * 1024, 0));
    let mut slow = vec![0u8; step];
    while got < length {
        let n = if pause > 0 {
            // A paced read waits with the clock held (#1187).
            tokio::time::sleep(Duration::from_millis(pause)).await;
            with_the_clock_held(s.read(&mut slow)).await
        } else {
            s.read(&mut slow).await
        }
        .unwrap_or(0);
        if n == 0 {
            break;
        }
        got += n;
    }
    (head, got)
}

/// A loopback server for one exchange on the test's runtime.
async fn serve_on_runtime<F, Fut>(f: F) -> String
where
    F: FnOnce(tokio::net::TcpStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    format!("http://{}/x", serve_runtime(f).await)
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
// 300 ms gap: steady progress, read whole. Its host writes, and a writing host
// cannot see when the client has read, so it cannot hold the clock
// (`crate::util::wall_paced_clock_tests`): a runner slow enough to keep a
// write in the kernel past 200 ms can still cross the bound.
#[tokio::test(start_paused = true)]
async fn a_steady_slow_answer_is_read_past_the_idle_gap_1162() {
    hold_to_wall_pace();
    let url = serve_on_runtime(|mut s| async move {
        let _ = read_request_on_runtime(&mut s, None).await;
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n")
            .await;
        for _ in 0..15 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _ = s.write_all(b"a").await;
            let _ = s.flush().await;
        }
    })
    .await;
    let started = tokio::time::Instant::now();
    let answer = tokio::time::timeout(Duration::from_secs(10), exchange(&url, None, 300))
        .await
        .expect("the ceiling");
    assert_eq!(
        answer.expect("no gap ran out").expect("read"),
        b"aaaaaaaaaaaaaaa"
    );
    assert!(started.elapsed() >= Duration::from_millis(1_500));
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
// server's reads are paced by its sleeps on the test's clock and the gap by
// the same clock, and the clock stands still while the server waits on a
// read, so the kernel's carriage of the body costs the gap nothing however
// slow the host (#1187).
#[tokio::test(start_paused = true)]
async fn a_steady_slow_upload_is_sent_past_the_idle_gap_1162() {
    const SIZE: usize = 8 * 1024 * 1024;
    hold_to_wall_pace();
    let (tx, rx) = tokio::sync::oneshot::channel();
    let url = serve_on_runtime(move |mut s| async move {
        let seen = read_request_on_runtime(&mut s, Some((64 * 1024, 20))).await;
        let _ = tx.send(seen);
        let _ = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await;
        let _ = s.flush().await;
    })
    .await;
    let started = tokio::time::Instant::now();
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
    let (head, got) = rx.await.expect("the server saw the request");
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

// The drain of a request body's buffered bytes, on Tokio's
// paused clock: the connection is played by taking the body's frames, as
// hyper takes them, then waiting for the answer.

const MIB: usize = 1024 * 1024;
const GAP: Duration = Duration::from_secs(30);

/// Takes every frame of a body of `size` bytes built by [`request_body`],
/// as a connection takes them.
async fn take_body(size: usize, activity: &Activity) {
    use http_body_util::BodyExt;
    let mut body = request_body(vec![1u8; size], activity);
    while let Some(frame) = body.frame().await {
        frame.expect("frame");
    }
}

/// How long after the body's last chunk an exchange that never answers is
/// cut, on the paused clock.
async fn cut_after_body(size: usize, gap: Duration) -> Duration {
    let activity = Activity::new();
    let mut taken_at = None;
    let ended = within_idle_gap(&activity, Some(gap), async {
        take_body(size, &activity).await;
        taken_at = Some(tokio::time::Instant::now());
        std::future::pending::<()>().await;
    })
    .await;
    assert!(ended.is_none(), "an exchange that never answers is cut");
    tokio::time::Instant::now() - taken_at.expect("the body was taken")
}

// A 1 MiB body whose answer's first byte comes 100 s after its last chunk
// (its buffered bytes draining over a slow link) is answered: the gap alone
// (30 s) cut it on the prereleases.
#[tokio::test(start_paused = true)]
async fn an_answer_after_a_large_body_drains_is_not_cut_at_the_plain_gap_idle_drain() {
    let activity = Activity::new();
    let answered = within_idle_gap(&activity, Some(GAP), async {
        take_body(MIB, &activity).await;
        tokio::time::sleep(Duration::from_secs(100)).await;
        activity.touch();
        "answered"
    })
    .await;
    assert_eq!(answered, Some("answered"));
}

// With no answer, a 1 MiB body is cut at exactly the gap plus 1 MiB at
// 8,000 bytes a second (131.072 s), and not a millisecond before.
#[tokio::test(start_paused = true)]
async fn a_body_with_no_answer_is_cut_at_the_gap_plus_its_drain_allowance_idle_drain() {
    assert_eq!(
        cut_after_body(MIB, GAP).await,
        Duration::from_millis(30_000 + 131_072)
    );
    let activity = Activity::new();
    let answered = within_idle_gap(&activity, Some(GAP), async {
        take_body(MIB, &activity).await;
        tokio::time::sleep(Duration::from_millis(30_000 + 131_071)).await;
        7
    })
    .await;
    assert_eq!(answered, Some(7), "cut before the allowance ran out");
}

// A 64 MiB body is allowed 16 MiB's drain (2,097.152 s), no more.
#[tokio::test(start_paused = true)]
async fn a_body_past_the_window_takes_the_windows_allowance_idle_drain() {
    assert_eq!(
        cut_after_body(64 * MIB, GAP).await,
        Duration::from_millis(30_000 + 2_097_152)
    );
}

// A request with no body is cut at the plain gap.
#[tokio::test(start_paused = true)]
async fn a_request_with_no_body_is_cut_at_the_plain_gap_idle_drain() {
    let activity = Activity::new();
    let started = tokio::time::Instant::now();
    let ended = within_idle_gap(&activity, Some(GAP), async {
        take_body(0, &activity).await;
        std::future::pending::<()>().await;
    })
    .await;
    assert!(ended.is_none());
    assert_eq!(tokio::time::Instant::now() - started, GAP);
}

// An answer whose first byte came and then stalls is cut at the plain gap
// after its last byte: any byte of the answer ends the allowance.
#[tokio::test(start_paused = true)]
async fn an_answer_that_stalls_after_its_first_byte_is_cut_at_the_plain_gap_idle_drain() {
    let activity = Activity::new();
    let mut last_byte = None;
    let ended = within_idle_gap(&activity, Some(GAP), async {
        take_body(MIB, &activity).await;
        tokio::time::sleep(Duration::from_secs(100)).await;
        activity.touch();
        last_byte = Some(tokio::time::Instant::now());
        std::future::pending::<()>().await;
    })
    .await;
    assert!(ended.is_none());
    assert_eq!(
        tokio::time::Instant::now() - last_byte.expect("a byte came"),
        GAP
    );
}

// A caller's gap is the sum's base: 5 s gives 5 s plus the allowance.
#[tokio::test(start_paused = true)]
async fn a_callers_gap_is_the_base_of_the_allowance_idle_drain() {
    assert_eq!(
        cut_after_body(MIB, Duration::from_secs(5)).await,
        Duration::from_millis(5_000 + 131_072)
    );
}

// The arithmetic saturates: a body length of `usize::MAX` takes the window's
// allowance, a gap of `Duration::MAX` plus any allowance is no bound, and
// neither panics.
#[tokio::test(start_paused = true)]
async fn the_allowance_saturates_and_never_panics_idle_drain() {
    assert_eq!(
        drain_allowance(usize::MAX),
        Duration::from_millis(2_097_152)
    );
    assert_eq!(drain_allowance(0), Duration::ZERO);
    let now = tokio::time::Instant::now();
    assert_eq!(
        deadline(now, Duration::MAX, drain_allowance(usize::MAX)),
        None
    );
    assert_eq!(
        deadline(now, GAP, drain_allowance(MIB)),
        Some(now + Duration::from_millis(161_072))
    );
    let activity = Activity::new();
    activity.body_taken(usize::MAX);
    let answered = within_idle_gap(&activity, Some(Duration::MAX), async {
        tokio::time::sleep(Duration::from_secs(3_600)).await;
        9
    })
    .await;
    assert_eq!(answered, Some(9));
}

// An answer whose first byte comes before the connection takes the body's
// last chunk (a host that answers early), then silence: the last chunk, taken
// 1 s after that byte, arms no allowance, and the exchange is cut at the plain
// gap after it, the last movement.
#[tokio::test(start_paused = true)]
async fn a_last_chunk_taken_after_the_answers_first_byte_arms_no_allowance_idle_drain() {
    use http_body_util::BodyExt;
    let activity = Activity::new();
    let mut last_chunk = None;
    let ended = within_idle_gap_timed(&activity, Some(GAP), async {
        let mut body = request_body(vec![1u8; MIB], &activity);
        for _ in 0..MIB / CHUNK_BYTES - 1 {
            body.frame().await.expect("a frame").expect("frame");
        }
        activity.touch();
        tokio::time::sleep(Duration::from_secs(1)).await;
        body.frame().await.expect("the last frame").expect("frame");
        assert!(body.frame().await.is_none(), "the body is taken whole");
        last_chunk = Some(tokio::time::Instant::now());
        std::future::pending::<()>().await;
    })
    .await;
    assert_eq!(ended, Err(GAP), "the cut names the plain gap");
    assert_eq!(
        tokio::time::Instant::now() - last_chunk.expect("the last chunk was taken"),
        GAP
    );
}

// An answer before the body keeps the plain gap after the body: no allowance
// is armed once a byte of the answer has come.
#[tokio::test(start_paused = true)]
async fn an_answer_before_the_bodys_last_chunk_keeps_the_plain_gap_idle_drain() {
    let activity = Activity::new();
    let mut at = None;
    let ended = within_idle_gap(&activity, Some(GAP), async {
        activity.touch();
        take_body(MIB, &activity).await;
        at = Some(tokio::time::Instant::now());
        std::future::pending::<()>().await;
    })
    .await;
    assert!(ended.is_none());
    assert_eq!(
        tokio::time::Instant::now() - at.expect("the body was taken"),
        GAP
    );
}

// A cut answers the time that passed with no byte: the gap plus the
// allowance after a body, the plain gap with no body and after a byte of the
// answer.
#[tokio::test(start_paused = true)]
async fn a_cut_answers_the_time_that_passed_with_no_byte_idle_drain() {
    let activity = Activity::new();
    let after_body = within_idle_gap_timed(&activity, Some(GAP), async {
        take_body(MIB, &activity).await;
        std::future::pending::<()>().await;
    })
    .await;
    assert_eq!(after_body, Err(Duration::from_millis(30_000 + 131_072)));
    let activity = Activity::new();
    let no_body = within_idle_gap_timed(&activity, Some(GAP), std::future::pending::<()>()).await;
    assert_eq!(no_body, Err(GAP));
    let activity = Activity::new();
    let answered = within_idle_gap_timed(&activity, Some(GAP), async {
        take_body(MIB, &activity).await;
        activity.touch();
        std::future::pending::<()>().await;
    })
    .await;
    assert_eq!(answered, Err(GAP));
    let unbounded = within_idle_gap_timed(&activity, None, async { 3 }).await;
    assert_eq!(unbounded, Ok(3));
}

// An exchange's `Debug` prints the answer's body as its length and an HTTP
// client error with its request URL redacted (#1671).
#[cfg(feature = "storage")]
#[tokio::test]
async fn an_exchange_prints_its_body_as_a_length_and_its_url_redacted_1671() {
    let answer = Answer {
        status: reqwest::StatusCode::OK,
        url: reqwest::Url::parse("http://127.0.0.1:1/x?key=SECRET").unwrap(),
        retry_after: None,
        body: Ok(b"MARKER".to_vec()),
    };
    let out = format!("{:?}", Exchanged::Answered(answer));
    assert!(!out.contains("MARKER") && !out.contains("77, 65"), "{out}");
    assert!(out.contains("body: Ok(<6 bytes>)"), "{out}");
    let error = reqwest::Client::new()
        .get("http://user:SECRET@127.0.0.1:1/x?key=SECRET")
        .send()
        .await
        .unwrap_err();
    let out = format!(
        "{:?}{:?}",
        BodyFailure::Read(
            reqwest::Client::new()
                .get("http://127.0.0.1:1/y?key=SECRET")
                .send()
                .await
                .unwrap_err()
        ),
        Exchanged::NotSent(error)
    );
    assert!(!out.contains("SECRET"), "{out}");
    assert!(out.contains("127.0.0.1:1/x?<redacted>"), "{out}");
}
