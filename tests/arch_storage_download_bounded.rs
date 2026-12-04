//! Architecture: the storage downloader reads a UHRP host's file
//! body at one place (`try_download`), under the `max_download_bytes` cap, so a
//! new download path cannot forget the size bound. A lexical pin, claiming only
//! what it enumerates.

#![cfg(feature = "storage")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // #134: test code

const DOWNLOADER: &str = include_str!("../src/storage/downloader.rs");

/// The body of `try_download` (and the impl close after it): from its `fn`
/// header to the nearest column-0 `}` after it (the `impl` block's close; no
/// column-0 `}` lies inside the method).
fn try_download_region() -> &'static str {
    let start = DOWNLOADER
        .find("async fn try_download(")
        .expect("try_download must exist in downloader.rs");
    let rest = &DOWNLOADER[start..];
    let end = start
        + rest
            .find("\n}\n")
            .expect("the impl block must close after try_download");
    &DOWNLOADER[start..end]
}

#[test]
fn the_host_body_read_is_cap_guarded_1179() {
    let region = try_download_region();

    // The declared-length pre-check: an over-declared body is refused before any
    // read.
    assert!(
        region.contains(".content_length()"),
        "try_download must pre-check the declared Content-Length against the cap"
    );

    // The per-chunk guard: a chunk that would carry the payload past the cap is
    // refused BEFORE it is appended.
    assert!(
        region.contains("if chunk.len() > max - data.len()"),
        "try_download must refuse a chunk that passes the cap before extending the buffer"
    );

    // The buffer is only ever extended inside that guarded loop (the one host
    // body read), and only one streamed read exists in the whole file.
    assert_eq!(
        region.matches("data.extend_from_slice(&chunk)").count(),
        1,
        "try_download must extend the buffer exactly once, under the guard"
    );
    assert_eq!(
        DOWNLOADER.matches(".chunk()").count(),
        1,
        "`.chunk()` must appear exactly once in downloader.rs, inside the guarded try_download loop"
    );

    // ...and never a whole-body buffer that would read before the bound applies.
    for forbidden in ["response.bytes()", "response.text()", "response.json()"] {
        assert!(
            !region.contains(forbidden),
            "try_download must not read the whole body at once (`{forbidden}`); \
             read it chunk by chunk under the cap"
        );
    }

    // The cap is bound to the field (not a hard-coded literal at the read), and
    // nothing a host or its advertisement declares raises it, as the reference
    // reads every download under its flat bound (`StorageDownloader.ts:9`).
    assert!(
        region.contains("let max = self.max_download_bytes;"),
        "the cap applied in try_download must be the configurable max_download_bytes field"
    );
}
