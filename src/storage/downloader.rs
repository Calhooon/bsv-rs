//! UHRP file downloader.
//!
//! Downloads files from UHRP URLs by resolving storage hosts via the overlay
//! network lookup service and fetching content with hash verification.

use crate::overlay::{LookupAnswer, LookupQuestion, LookupResolver, NetworkPreset};
use crate::transaction::{BeefParseBudget, Transaction};
use crate::{Error, Result};
use std::{fmt, sync::Arc};

use super::types::DownloadResult;
use super::utils::is_valid_url;

#[cfg(feature = "http")]
use super::utils::get_hash_from_url;
#[cfg(feature = "http")]
use crate::transaction::broadcasters::transport_fault as fault;
#[cfg(feature = "http")]
use crate::util::debug_redact::Url;

/// The default cap on a UHRP host's file body before the downloader buffers it
/// (`StorageDownloader::try_download`). A host is named by a signed advertisement
/// the `ls_uhrp` lookup returns; the body is read with a size bound, so the
/// client holds no more than the bound whatever the host returns (`http` is
/// native-only here; no wasm32). The default is 256 MiB, the reference's own
/// default for this read (`DEFAULT_STORAGE_DOWNLOAD_MAX_BYTES`,
/// `ts-stack@edf6e03` `StorageDownloader.ts:9`), applied to every download
/// whatever its advertisement declares, as the reference applies it; a caller
/// raises it with [`StorageDownloader::with_max_download_bytes`].
/// Crate-internal: a caller sets an absolute value through the setter, so neither
/// the bound nor a caller needs the default exposed.
#[cfg(feature = "http")]
const DEFAULT_MAX_DOWNLOAD_BYTES: usize = 256 * 1024 * 1024;

/// The reference's upper bound on a caller's `maxDownloadBytes`
/// (`StorageDownloader.ts:54`, `!Number.isSafeInteger(maximum)`): JavaScript's
/// maximum safe integer, 2^53 - 1. A larger value, or zero, is refused by the
/// setter, as the reference's constructor throws `RangeError`.
#[cfg(feature = "http")]
const MAX_SAFE_DOWNLOAD_BYTES: u64 = 9_007_199_254_740_991;

/// Configuration for `StorageDownloader`.
///
/// `#[non_exhaustive]` (#843d8c): no struct expression builds one outside the
/// crate, a functional update that names no field included:
///
/// ```compile_fail,E0639
/// fn rebuilt(value: bsv_rs::storage::StorageDownloaderConfig) -> bsv_rs::storage::StorageDownloaderConfig {
///     bsv_rs::storage::StorageDownloaderConfig { ..value }
/// }
/// ```
///
/// ```
/// fn kept(value: bsv_rs::storage::StorageDownloaderConfig) -> bsv_rs::storage::StorageDownloaderConfig {
///     value
/// }
/// ```
#[derive(Clone)]
#[non_exhaustive]
pub struct StorageDownloaderConfig {
    /// Network preset (mainnet, testnet, local).
    pub network_preset: NetworkPreset,
    /// Custom lookup resolver (uses default if None).
    pub resolver: Option<Arc<LookupResolver>>,
    /// A total bound, in milliseconds, on the lookup and on each file `GET`,
    /// its whole body read: `None` by default, so a large file read steadily
    /// over a slow link is read whole (the `GET` bounded by its connect phase
    /// and its idle gap, [`DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS`]); the
    /// lookup reads `None` as 30 s. A caller who sets one chooses to cut a
    /// download still in progress, as the reference's `timeoutMs` does
    /// (`ts-stack@39c431636` `packages/sdk/src/storage/StorageDownloader.ts:108-117,219-220`).
    pub timeout_ms: Option<u64>,
    /// Reach a host on an internal network: with this set, the downloader uses
    /// the plain outward client and makes no fetch-time public-address check,
    /// the storage analog of the overlay doors' `allow_http` escape (the escape
    /// the reference selects through a caller-supplied fetch client,
    /// `ts-stack@edf6e03` `StorageDownloader.ts:57`; bsv-rs#1244). Off by
    /// default, so a discovered host that is, or resolves to, a non-public
    /// address is refused before the request. The `local` network preset
    /// carries the escape too (`NetworkPreset::allow_http`).
    pub allow_http: bool,
    /// The in-memory parse budget applied when a lookup output's BEEF is
    /// read (bsv-rs#1244): [`BeefParseBudget::unbounded`] by default, so a
    /// read is unchanged unless a caller sets a budget.
    pub beef_parse_budget: BeefParseBudget,
}

crate::util::non_exhaustive::assert_no_drop!(
    StorageDownloaderConfig,
    bsv_rs::storage::StorageDownloaderConfig
);

// The settings; the resolver is not printed.
impl fmt::Debug for StorageDownloaderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageDownloaderConfig")
            .field("network_preset", &self.network_preset)
            .field("timeout_ms", &self.timeout_ms)
            .field("allow_http", &self.allow_http)
            .field("beef_parse_budget", &self.beef_parse_budget)
            .finish_non_exhaustive()
    }
}

/// Default idle bound for every storage-download HTTP request, in milliseconds
/// (30 s): the downloader's client bounds its connect phase by it, and each
/// file `GET` ends once no byte has been sent or received for it. Nothing
/// bounds the total by default, so a large file read steadily over a slow link
/// is read whole, as the reference's downloader reads it on Node (its `GET`
/// through `createPublicHTTPSFetch`, a 30 s socket inactivity timeout, and no
/// total unless `timeoutMs` is given, `ts-stack@39c431636`
/// `packages/sdk/src/storage/StorageDownloader.ts:108-117,219-220`,
/// `PublicHTTPSFetch.ts:47,361`). Change it with
/// [`StorageDownloader::with_idle_timeout_ms`]; a total bound is
/// [`StorageDownloaderConfig::timeout_ms`].
pub const DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS: u64 = 30_000;

/// The lookup's bound when the caller sets no total (the downloader's figure
/// before #1162).
const DEFAULT_LOOKUP_TIMEOUT_MS: u64 = 30_000;

impl Default for StorageDownloaderConfig {
    fn default() -> Self {
        Self {
            network_preset: NetworkPreset::Mainnet,
            resolver: None,
            timeout_ms: None,
            allow_http: false,
            beef_parse_budget: BeefParseBudget::unbounded(),
        }
    }
}

impl StorageDownloaderConfig {
    /// Sets `network_preset`.
    #[must_use]
    pub fn with_network_preset(mut self, network_preset: NetworkPreset) -> Self {
        self.network_preset = network_preset;
        self
    }

    /// Sets `resolver`.
    #[must_use]
    pub fn with_resolver(mut self, resolver: Option<Arc<LookupResolver>>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Sets `timeout_ms`.
    #[must_use]
    pub fn with_timeout_ms(mut self, timeout_ms: Option<u64>) -> Self {
        self.timeout_ms = timeout_ms;
        self
    }

    /// Sets `allow_http`.
    #[must_use]
    pub fn with_allow_http(mut self, allow_http: bool) -> Self {
        self.allow_http = allow_http;
        self
    }

    /// Sets the in-memory parse budget for a lookup output's BEEF.
    #[must_use]
    pub fn with_beef_parse_budget(mut self, value: BeefParseBudget) -> Self {
        self.beef_parse_budget = value;
        self
    }
}

/// Downloads files from UHRP URLs via the overlay network.
///
/// The downloader resolves storage hosts by querying the `ls_uhrp` lookup service,
/// then downloads the file from available hosts with content verification.
///
/// # Example
///
/// ```rust,ignore
/// use bsv_rs::storage::{StorageDownloader, StorageDownloaderConfig};
///
/// let downloader = StorageDownloader::new(StorageDownloaderConfig::default());
/// let result = downloader.download("uhrp://...").await?;
/// println!("Downloaded {} bytes", result.data.len());
/// ```
pub struct StorageDownloader {
    resolver: Arc<LookupResolver>,
    timeout_ms: Option<u64>,
    idle_timeout_ms: u64,
    /// The cap applied to a host's file body before it is buffered
    /// (default 256 MiB); changed with [`Self::with_max_download_bytes`].
    #[cfg(feature = "http")]
    max_download_bytes: usize,
    /// Whether this downloader reaches a host on an internal network (the
    /// `allow_http` escape, or the `local` network preset): with it set the
    /// fetch-time public-address check is skipped (bsv-rs#1244).
    #[allow(dead_code)]
    allow_http: bool,
    /// The in-memory parse budget applied to a lookup output's BEEF
    /// (bsv-rs#1244), the configuration's; `unbounded` by default.
    beef_parse_budget: BeefParseBudget,
}

// The settings; the resolver is not printed.
impl fmt::Debug for StorageDownloader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageDownloader")
            .field("timeout_ms", &self.timeout_ms)
            .field("idle_timeout_ms", &self.idle_timeout_ms)
            .field("allow_http", &self.allow_http)
            .finish_non_exhaustive()
    }
}

impl StorageDownloader {
    /// Create a new `StorageDownloader` with the given configuration.
    ///
    /// Each file `GET`'s connect phase and idle gap are bounded by
    /// [`DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS`] (change it with
    /// [`StorageDownloader::with_idle_timeout_ms`]); no total bound unless
    /// [`StorageDownloaderConfig::timeout_ms`] sets one.
    #[must_use]
    pub fn new(config: StorageDownloaderConfig) -> Self {
        let allow_http = config.allow_http || config.network_preset.allow_http();
        let resolver = config.resolver.unwrap_or_else(|| {
            Arc::new(LookupResolver::for_preset(
                config.network_preset,
                config.beef_parse_budget.clone(),
            ))
        });

        Self {
            resolver,
            timeout_ms: config.timeout_ms,
            idle_timeout_ms: DEFAULT_STORAGE_DOWNLOADER_IDLE_TIMEOUT_MS,
            #[cfg(feature = "http")]
            max_download_bytes: DEFAULT_MAX_DOWNLOAD_BYTES,
            allow_http,
            beef_parse_budget: config.beef_parse_budget,
        }
    }

    /// Sets the idle bound, in milliseconds: the connect phase of each file
    /// `GET`, and the longest it waits with no byte sent or received.
    ///
    /// `0` is the timer's next tick (never "no bound"); `u64::MAX` is in effect
    /// unbounded.
    #[must_use]
    pub fn with_idle_timeout_ms(mut self, idle_timeout_ms: u64) -> Self {
        self.idle_timeout_ms = idle_timeout_ms;
        self
    }

    /// Returns the idle bound in milliseconds.
    #[must_use]
    pub fn idle_timeout_ms(&self) -> u64 {
        self.idle_timeout_ms
    }

    /// Returns the total bound in milliseconds, `None` when none was set.
    #[must_use]
    pub fn timeout_ms(&self) -> Option<u64> {
        self.timeout_ms
    }

    /// Set the cap on a host's file body before it is buffered.
    ///
    /// The default is 256 MiB (the reference's `DEFAULT_STORAGE_DOWNLOAD_MAX_BYTES`),
    /// applied on every download whether or not it is set. Raise it to accept a
    /// larger honest file, or lower it to protect a smaller host; the body is
    /// read chunk by chunk and a response past the bound is refused with
    /// [`Error::OverlayError`] before the allocation it would need.
    ///
    /// Zero, and a value above JavaScript's maximum safe integer (2^53 - 1), are
    /// refused, as the reference's constructor throws `RangeError`
    /// (`StorageDownloader.ts:52-56`): a zero cap would refuse every non-empty
    /// download.
    ///
    /// # Errors
    ///
    /// `Error::OverlayError` for a cap of zero or above 2^53 - 1.
    #[cfg(feature = "http")]
    pub fn with_max_download_bytes(mut self, max_download_bytes: usize) -> Result<Self> {
        if max_download_bytes == 0 || max_download_bytes as u64 > MAX_SAFE_DOWNLOAD_BYTES {
            return Err(Error::OverlayError(
                "maxDownloadBytes must be a positive safe integer".to_string(),
            ));
        }
        self.max_download_bytes = max_download_bytes;
        Ok(self)
    }

    /// Resolve a UHRP URL to find storage hosts.
    ///
    /// Queries the `ls_uhrp` lookup service to find hosts that have the file.
    ///
    /// # Arguments
    ///
    /// * `uhrp_url` - The UHRP URL to resolve
    ///
    /// # Returns
    ///
    /// A list of host URLs that have the file.
    ///
    /// # Errors
    ///
    /// `Error::InvalidBase58` when `uhrp_url` is not a valid UHRP URL, before
    /// any host is asked; then the errors of [`LookupResolver::query`]. An
    /// advertisement that does not read, authenticate, name the requested file
    /// or stand unexpired is left out, never an error.
    pub async fn resolve(&self, uhrp_url: &str) -> Result<Vec<String>> {
        if !is_valid_url(uhrp_url) {
            return Err(Error::InvalidBase58("Invalid UHRP URL".to_string()));
        }

        // The URL without its scheme, as `StorageDownloader.ts:132` asks it.
        let question = LookupQuestion::new(
            "ls_uhrp",
            serde_json::json!({ "uhrpUrl": super::utils::normalize_url(uhrp_url) }),
        );

        let answer = self
            .resolver
            .query(
                &question,
                Some(self.timeout_ms.unwrap_or(DEFAULT_LOOKUP_TIMEOUT_MS)),
            )
            .await?;

        let LookupAnswer::OutputList { outputs } = answer else {
            return Ok(Vec::new());
        };

        // The file the URL names: an advertisement for another is dropped
        // (`StorageDownloader.ts:66`, `:117`; #544).
        let requested_hash = super::utils::get_hash_from_url(uhrp_url)?;
        let current_time = crate::util::time::current_time_secs();

        let mut hosts: Vec<String> = Vec::new();

        self.push_hosts(outputs, requested_hash, current_time, &mut hosts);

        Ok(hosts)
    }

    /// The location of every advertisement in a lookup's output list that
    /// authenticates, names the requested file and has not expired, each
    /// location once, in the answer's order.
    fn push_hosts(
        &self,
        outputs: Vec<crate::overlay::OutputListItem>,
        requested_hash: [u8; 32],
        current_time: u64,
        hosts: &mut Vec<String>,
    ) {
        for output in outputs {
            // Only this output's own locking script is read below; the input
            // ancestry is never used, so link nothing (#749 fold2, point 1).
            let Some(tx) = Error::read_or_skip(Transaction::from_beef_subject_with_budget(
                &output.beef,
                None,
                &self.beef_parse_budget,
            )) else {
                continue;
            };

            // Get the output
            let Some(tx_output) = tx.outputs().get(output.output_index as usize) else {
                continue;
            };

            // The reference's reader (`UHRPAdvertisementValidation.ts:37-115`),
            // then the hash binding, the expiry and one host per location
            // (`StorageDownloader.ts:116-121`); a refused output is skipped (#544).
            let Ok(token) = super::advertisement::decode_and_verify(&tx_output.locking_script)
            else {
                continue;
            };
            if token.hash != requested_hash || token.expiry_time < current_time {
                continue;
            }
            if !hosts.contains(&token.hosted_file_location) {
                hosts.push(token.hosted_file_location);
            }
        }
    }

    /// Download a file from a UHRP URL.
    ///
    /// Resolves storage hosts and downloads the file, verifying the content
    /// hash matches the URL.
    ///
    /// # Arguments
    ///
    /// * `uhrp_url` - The UHRP URL to download
    ///
    /// # Returns
    ///
    /// The file content and MIME type.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The UHRP URL is invalid
    /// - No hosts are found
    /// - All download attempts fail
    /// - Content hash verification fails
    ///
    /// When every host fails, the error is the last host's: a fault of the
    /// way there (a refused connection, a timeout or an idle gap, a body
    /// cut, an answer 429, 502, 503 or 504) is [`Error::TransportFault`] in
    /// the one classifier's class (#98), and its class is that host's alone;
    /// a host's own refusal (any other status) and a content hash that does
    /// not match stay [`Error::OverlayError`]. The class says nothing of the
    /// other hosts; a host that never answers the connect inside the idle
    /// gap is read `MayHaveBeenReceived`, the gap's watcher starting before
    /// the connect bound.
    #[cfg(feature = "http")]
    pub async fn download(&self, uhrp_url: &str) -> Result<DownloadResult> {
        if !is_valid_url(uhrp_url) {
            return Err(Error::InvalidBase58("Invalid UHRP URL".to_string()));
        }

        let expected_hash = get_hash_from_url(uhrp_url)?;
        let hosts = self.resolve(uhrp_url).await?;

        if hosts.is_empty() {
            return Err(Error::OverlayError(
                "No one currently hosts this file".to_string(),
            ));
        }

        let client =
            build_downloader_client(self.allow_http, self.idle_timeout_ms, self.timeout_ms)?;
        self.try_hosts(&client, uhrp_url, &hosts, &expected_hash)
            .await
    }

    /// Try each discovered host in turn, the reference's download loop
    /// (`StorageDownloader.ts:139-150`). On the secure default each host is
    /// checked by [`super::storage_host::refuse_insecure_host`] before the
    /// request (a non-https scheme, a credential or a non-public IP literal
    /// refused as the reference's `checkedTarget` refuses it); a refused host
    /// is skipped, as a host that fails to answer is, and the next host is
    /// tried.
    #[cfg(feature = "http")]
    async fn try_hosts(
        &self,
        client: &reqwest::Client,
        uhrp_url: &str,
        hosts: &[String],
        expected_hash: &[u8; 32],
    ) -> Result<DownloadResult> {
        let mut last_error = None;

        for host in hosts {
            if !self.allow_http {
                if let Err(e) = super::storage_host::refuse_insecure_host(host) {
                    last_error = Some(e);
                    continue;
                }
            }
            match self.try_download(client, host, expected_hash).await {
                Ok(result) => return Ok(result),
                Err(e) => {
                    last_error = Some(e);
                }
            }
        }

        Err(last_error.unwrap_or_else(|| {
            Error::OverlayError(format!("Unable to download content from {uhrp_url}"))
        }))
    }

    /// Download without http feature (returns error).
    ///
    /// # Errors
    ///
    /// Always `Error::OverlayError`: this build has no `http` feature, so no
    /// request is made.
    #[cfg(not(feature = "http"))]
    #[allow(
        clippy::unused_async,
        reason = "the `http` build of `download` awaits, and its signature is the same under every feature (#1368)"
    )]
    pub async fn download(&self, _uhrp_url: &str) -> Result<DownloadResult> {
        Err(Error::OverlayError(
            "HTTP feature not enabled. Enable the 'http' feature to use download functionality."
                .to_string(),
        ))
    }

    #[cfg(feature = "http")]
    async fn try_download(
        &self,
        client: &reqwest::Client,
        host: &str,
        expected_hash: &[u8; 32],
    ) -> Result<DownloadResult> {
        let activity = crate::util::idle_gap::Activity::new();
        let idle = Some(std::time::Duration::from_millis(self.idle_timeout_ms));
        let read = crate::util::idle_gap::within_idle_gap(&activity, idle, async {
            let mut response = client
                .get(host)
                .send()
                .await
                .map_err(|e| fault::overlay_error(&e, "HTTP request failed"))?;
            activity.touch();

            if !response.status().is_success() {
                let detail = format!("HTTP {} from {}", response.status(), Url(host));
                return Err(fault::overlay_status_error(&response, detail));
            }

            let mime_type = response
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("application/octet-stream")
                .to_string();

            // Bound the host's body before buffering it: an over-declared
            // or over-streamed body is refused before the allocation it
            // would need (the one host-body read;
            // `tests/arch_storage_download_bounded.rs`), under the flat
            // cap whatever the file's advertisement declares, as the
            // reference reads every download (`StorageDownloader.ts:9`).
            let max = self.max_download_bytes;
            let over = || over_the_cap(host, max);
            if response
                .content_length()
                .is_some_and(|length| length > max as u64)
            {
                return Err(over());
            }
            // Stream chunks, each chunk moving the idle clock; a body cut
            // on the way is read by the one classifier (#98).
            let mut data: Vec<u8> = Vec::new();
            while let Some(chunk) = response
                .chunk()
                .await
                .map_err(|e| fault::overlay_error(&e, "Failed to read response chunk"))?
            {
                activity.touch();
                if chunk.len() > max - data.len() {
                    return Err(over());
                }
                data.extend_from_slice(&chunk);
            }
            Ok((data, mime_type))
        })
        .await;
        self.checked_download(read, host, expected_hash)
    }

    /// The file a host's read gave, once its content hash is the URL's: the
    /// fault of a gap with no byte past the idle bound when the read gave
    /// nothing, the read's own error, or the hash refusal.
    #[cfg(feature = "http")]
    fn checked_download(
        &self,
        read: Option<Result<(Vec<u8>, String)>>,
        host: &str,
        expected_hash: &[u8; 32],
    ) -> Result<DownloadResult> {
        let (data, mime_type) = read.unwrap_or_else(|| {
            Err(Error::TransportFault {
                fault: crate::TransportFault::MayHaveBeenReceived,
                status: None,
                detail: format!(
                    "HTTP request to {} sent or received no byte for {} ms",
                    Url(host),
                    self.idle_timeout_ms
                ),
            })
        })?;

        verify_content_hash(&data, expected_hash, host)?;
        Ok(DownloadResult::new(data, mime_type))
    }
}

/// The downloader's client: the secure address-checking client by default, or
/// the plain client when the escape is on (`allow_http`); each follows no
/// redirect and bounds its connect phase by the idle bound, with a total only
/// when the caller set one (bsv-rs#1244, #1162).
#[cfg(feature = "http")]
fn build_downloader_client(
    allow_http: bool,
    idle_timeout_ms: u64,
    timeout_ms: Option<u64>,
) -> Result<reqwest::Client> {
    let builder = if allow_http {
        crate::outward_client::outward_client_builder()
    } else {
        crate::outward_client::public_outward_client_builder()
    }
    .connect_timeout(std::time::Duration::from_millis(idle_timeout_ms));
    let builder = match timeout_ms {
        Some(total) => builder.timeout(std::time::Duration::from_millis(total)),
        None => builder,
    };
    builder.build().map_err(|e| {
        Error::OverlayError(format!(
            "Failed to create HTTP client: {}",
            crate::transaction::broadcasters::transport_fault::HttpError(&e)
        ))
    })
}

/// The refusal of a host's body over the cap, the host named redacted.
#[cfg(feature = "http")]
fn over_the_cap(host: &str, max: usize) -> Error {
    Error::OverlayError(format!(
        "Response from {} exceeds the {max}-byte download limit",
        Url(host)
    ))
}

/// Verify the downloaded bytes hash to the content the UHRP URL names, in the
/// reference's words on a miss. Non-`reqwest`, so the one host-body read stays
/// the bounded chunk loop above (`tests/arch_storage_download_bounded.rs`).
#[cfg(feature = "http")]
fn verify_content_hash(data: &[u8], expected_hash: &[u8; 32], host: &str) -> Result<()> {
    use sha2::{Digest, Sha256};
    let content_hash: [u8; 32] = Sha256::digest(data).into();
    if &content_hash != expected_hash {
        return Err(Error::OverlayError(format!(
            "Content hash mismatch from {}",
            Url(host)
        )));
    }
    Ok(())
}

impl Default for StorageDownloader {
    fn default() -> Self {
        Self::new(StorageDownloaderConfig::default())
    }
}

#[cfg(test)]
#[path = "downloader_unit_tests.rs"]
mod tests;

#[cfg(all(test, feature = "http"))]
#[path = "downloader_tests.rs"]
mod idle_gap_tests_1162;

/// The downloader bounds a host's file body before buffering it, so a large
/// answer is refused before the allocation it would need. Hermetic: a
/// raw HTTP server on an ephemeral `127.0.0.1:0` port serving exactly the bytes
/// chosen (a declared `Content-Length`) the body honours or not. The over-bound
/// cases never allocate what they refuse (a lying length, or a modest body over
/// a small configured cap). Drives the private `try_download` directly; the
/// public `download` adds only overlay host resolution ahead of it.
#[cfg(all(test, feature = "http"))]
#[path = "downloader_bounded_read_tests.rs"]
mod bounded_read_tests;
