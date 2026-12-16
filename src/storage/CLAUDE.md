# Rules

Reference: the TypeScript SDK's storage folder at the pin (`StorageDownloader.ts`, `StorageUploader.ts`, `UHRPAdvertisementValidation.ts`) decides.

## Download

1. A host's file body is bounded under `max_download_bytes` whatever its advertisement declares: a declared
   `Content-Length` past the bound is refused before any read, a body past it at the crossing chunk
   (`tests/arch_storage_download_bounded.rs`, `src/storage/downloader_bounded_read_tests.rs`).
2. Each advertisement is read as the reference's `decodeAndVerifyUHRPAdvertisement` reads it, each refusal in
   its words, then bound to the file the URL names, unexpired, one host per location
   (`tests/storage_advertisement_envelope_544.rs`).
3. An advertisement is decoded lock-before alone; a lock-after one names no host
   (`tests/storage_lock_position_537.rs`).
4. The downloaded content's SHA-256 matches the hash the URL names, or that host's answer is refused
   (`src/storage/downloader_tests.rs`).

## Upload

5. Each storage service answer is bounded before it is buffered (default 1 MiB, the reference's
   `MAX_PROVIDER_RESPONSE_BYTES`), refused in its words (`src/storage/uploader_response_bound_1179_tests.rs`).
6. The upload route's `requiredHeaders` are validated as the reference's uploader validates them before any
   is sent, and the file's content type is sent only when no required header is named `content-type`
   (`src/storage/upload_headers_tests.rs`, `src/storage/uploader_required_headers_tests.rs`,
   `src/storage/uploader_content_type_1068_tests.rs`).
7. `StorageUploader::new` takes a public https: origin alone, held as its origin
   (`tests/storage_host_table_1066.rs`).
8. `UploadInfo`'s `Debug` redacts its presigned URL's query and its header values, and a failed
   upload's error names that URL with its query and fragment `<redacted>`, as each download
   error names its host; `DownloadResult`'s and `UploadableFile`'s `data` print as `<N bytes>`
   (`src/storage/downloader_tests.rs`, `tests/secret_debug_content_1671.rs`;
   `src/storage/types.rs`, `an_upload_info_debug_prints_no_signature_and_no_header_value`; its derive refused
   by `tests/arch_secret_debug.rs`).

## Both

9. The file `GET` and every uploader exchange run under the idle gap, with no total unless the caller sets
   one; a fault of the way is `Error::TransportFault` at every uploader door and at `download`, through the
   one classifier (`src/storage/downloader_tests.rs`, `src/storage/uploader_timeout_1162_tests.rs`,
   `src/storage/uploader_drain_tests.rs`).
