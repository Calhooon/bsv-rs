//! Error types for the BSV SDK.

use thiserror::Error;

mod decline;

#[cfg(feature = "wallet")]
mod wallet_fault;
#[cfg(feature = "wallet")]
pub use wallet_fault::{AbortAcceptance, AbortKind, WalletFault, WalletFaultFamily};

#[cfg(feature = "auth")]
mod unresolved_payment;
#[cfg(feature = "auth")]
pub use unresolved_payment::UnresolvedPayment;

#[cfg(feature = "wallet")]
mod wallet_refusal;
#[cfg(feature = "wallet")]
pub use wallet_refusal::WalletRefusalClass;

/// Main error type for the BSV SDK.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    // ===================
    // Primitives errors
    // ===================
    /// Invalid key length for cryptographic operations.
    #[error("invalid key length: expected {expected}, got {actual}")]
    InvalidKeyLength {
        /// The length the operation requires, in bytes.
        expected: usize,
        /// The length supplied, in bytes.
        actual: usize,
    },

    /// Invalid data length for cryptographic operations.
    #[error("invalid data length: expected {expected}, got {actual}")]
    InvalidDataLength {
        /// The length the operation requires, in bytes.
        expected: usize,
        /// The length supplied, in bytes.
        actual: usize,
    },

    /// Invalid hex string.
    #[error("invalid hex string: {0}")]
    InvalidHex(String),

    /// Invalid base58 string.
    #[error("invalid base58 string: {0}")]
    InvalidBase58(String),

    /// Invalid base64 string.
    #[error("invalid base64 string: {0}")]
    InvalidBase64(String),

    /// Cryptographic operation failed.
    #[error("cryptographic operation failed: {0}")]
    CryptoError(String),

    /// Invalid signature.
    #[error("invalid signature: {0}")]
    InvalidSignature(String),

    /// Invalid public key.
    #[error("invalid public key: {0}")]
    InvalidPublicKey(String),

    /// Invalid private key.
    #[error("invalid private key: {0}")]
    InvalidPrivateKey(String),

    /// Point at infinity (invalid for most operations).
    #[error("point at infinity")]
    PointAtInfinity,

    /// Decryption failed.
    #[error("decryption failed")]
    DecryptionFailed,

    /// Invalid nonce.
    #[error("invalid nonce: {0}")]
    InvalidNonce(String),

    /// Invalid tag (for authenticated encryption).
    #[error("invalid authentication tag")]
    InvalidTag,

    /// Invalid UTF-8 sequence.
    #[error("invalid UTF-8 sequence: {0}")]
    InvalidUtf8(String),

    /// Reader underflow (not enough bytes to read).
    #[error("reader underflow: need {needed} bytes, only {available} available")]
    ReaderUnderflow {
        /// The bytes the read asked for. A length read from the bytes that
        /// is above `u32::MAX` is named here as `usize::MAX` on a 32-bit
        /// target, the largest figure it holds; the variant is the same on
        /// every target.
        needed: usize,
        /// The bytes left in the reader.
        available: usize,
    },

    /// A varint using more bytes than its value requires. Width includes the marker.
    #[error("non-canonical varint: {value} encoded in {width} bytes")]
    NonCanonicalVarInt {
        /// The encoded width in bytes, the marker included.
        width: u8,
        /// The value the varint carries.
        value: u64,
    },

    /// A node CompactSize above `MAX_COMPACT_SIZE`.
    #[error("compact size too large: {0}")]
    CompactSizeTooLarge(u64),

    /// A base-128 number of the node's (`Reader::read_var_int_base128`) above `u64::MAX`.
    #[error("base-128 number exceeds u64::MAX")]
    VarIntBase128Overflow,

    /// Invalid checksum.
    #[error("invalid checksum")]
    InvalidChecksum,

    // ===================
    // Script errors (Phase S1+)
    // ===================
    /// Script parse error.
    #[cfg(feature = "script")]
    #[error("script parse error: {0}")]
    ScriptParseError(String),

    /// A `Script` chunk walker or a template/token decoder refused to
    /// materialise more chunk-header memory than the budget in force allows,
    /// BEFORE the allocation it would need. One `ScriptChunk` per opcode is
    /// several times an opcode's own byte, so a many-opcode script's chunk
    /// headers are larger than its bytes; the budget bounds that header memory.
    /// This is a RESOURCE decline of its own class (the interpreter's `ScriptResource`):
    /// the script was NOT judged, and a caller that judges validity must never
    /// read it as an invalid or malformed script.
    #[cfg(feature = "script")]
    #[error(
        "script chunk materialisation declined: {} budget {} bytes, attempted {} bytes",
        .0.resource, .0.limit, .0.attempted
    )]
    ScriptResourceLimit(crate::script::ScriptResourceLimit),

    /// Script execution error.
    #[cfg(feature = "script")]
    #[error("script execution error: {0}")]
    ScriptExecutionError(String),

    /// Invalid opcode.
    #[cfg(feature = "script")]
    #[error("invalid opcode: 0x{0:02x}")]
    InvalidOpcode(u8),

    /// Disabled opcode.
    #[cfg(feature = "script")]
    #[error("disabled opcode: 0x{0:02x}")]
    DisabledOpcode(u8),

    /// Stack underflow.
    #[cfg(feature = "script")]
    #[error("stack underflow")]
    StackUnderflow,

    /// Stack overflow.
    #[cfg(feature = "script")]
    #[error("stack overflow")]
    StackOverflow,

    /// BIP-276 encoding/decoding error.
    #[cfg(feature = "script")]
    #[error("BIP-276 error: {0}")]
    Bip276Error(String),

    /// Invalid address.
    #[cfg(feature = "script")]
    #[error("invalid address: {0}")]
    InvalidAddress(String),

    /// Invalid address length.
    #[cfg(feature = "script")]
    #[error("invalid address length for {0}")]
    InvalidAddressLength(String),

    /// Unsupported address type.
    #[cfg(feature = "script")]
    #[error("address not supported: {0}")]
    UnsupportedAddress(String),

    // ===================
    // Transaction errors
    // ===================
    /// Transaction error.
    #[cfg(feature = "transaction")]
    #[error("transaction error: {0}")]
    TransactionError(String),

    /// `Transaction::verify` stopped an input's evaluation at a local budget:
    /// the script was not judged, valid or not (the reference's `ScriptResourceLimitError`; bsv-rs#38).
    #[cfg(feature = "transaction")]
    #[error("script evaluation declined for input {input_index}: {limit}")]
    ScriptEvaluationDeclined {
        /// The index of the input whose evaluation stopped.
        input_index: usize,
        /// The resource, its budget and the attempted usage.
        limit: crate::script::ScriptResourceLimit,
    },

    /// `MerklePath` error.
    #[cfg(feature = "transaction")]
    #[error("merkle path error: {0}")]
    MerklePathError(String),

    /// BEEF format error.
    #[cfg(feature = "transaction")]
    #[error("BEEF error: {0}")]
    BeefError(String),

    /// BEEF linking would re-materialize more heap than the configured budget
    /// allows — a shared parent spent by many inputs (bsv-rs #749). A RESOURCE
    /// decline of its own class, never read as an invalid or an absent BEEF: a
    /// door that returns `Result` surfaces this, so a caller tells a refusal
    /// apart from a malformed answer (`BeefError`) and from a missing txid. The
    /// bound is lifted with [`BeefLinkLimits::unbounded`](crate::transaction::BeefLinkLimits::unbounded).
    ///
    /// This variant is also the refusal of the opt-in parse budget's fixed and
    /// shared forms (`per_parse_bytes` and `shared` of
    /// [`BeefParseBudget`](crate::transaction::BeefParseBudget)), the absolute
    /// bounds, at every door that takes one. The parse budget's PROPORTIONAL
    /// form (`per_element_overhead_multiple`) refuses with its own variant,
    /// [`BeefElementResourceLimit`](Self::BeefElementResourceLimit), so a caller
    /// tells a proportional parse refusal from a link or absolute-budget refusal
    /// by the variant. Both are declines ([`Error::is_decline`]).
    #[cfg(feature = "transaction")]
    #[error("BEEF link resource limit: {0}")]
    BeefResourceLimit(String),

    /// Reading one element of a BEEF, BUMP or raw transaction in memory would
    /// add more per-element struct overhead than its own wire bytes allow under
    /// the opt-in parse budget's PROPORTIONAL form (`per_element_overhead_multiple`
    /// of [`BeefParseBudget`](crate::transaction::BeefParseBudget)), at a door
    /// that takes one (bsv-rs #1293). A RESOURCE decline of its own class, never
    /// read as an invalid or an absent BEEF: the reader refuses before the
    /// allocation that would cross the budget, so a caller tells this refusal
    /// apart from a malformed answer ([`BeefError`](Self::BeefError)), from a
    /// missing txid, and from the link and absolute-budget bound
    /// ([`BeefResourceLimit`](Self::BeefResourceLimit)). The budget is off by
    /// default; a caller reads the class by the variant or by
    /// [`Error::is_decline`].
    #[cfg(feature = "transaction")]
    #[error("BEEF element resource limit: {0}")]
    BeefElementResourceLimit(String),

    /// Fee model error.
    #[cfg(feature = "transaction")]
    #[error("fee model error: {0}")]
    FeeModelError(String),

    /// A header window refused a header ([`crate::transaction::HeaderRefusal`], #93).
    #[cfg(feature = "transaction")]
    #[error("header refused: {0}")]
    HeaderRefused(crate::transaction::HeaderRefusal),

    // ===================
    // Wallet errors
    // ===================
    /// General wallet error.
    #[cfg(feature = "wallet")]
    #[error("wallet error: {0}")]
    WalletError(String),

    /// The port's typed fault extension; displays exactly as `WalletError`.
    /// This crate emits no such variant; see [`WalletFault`].
    #[cfg(feature = "wallet")]
    #[error("wallet error: {0}")]
    WalletFault(WalletFault),

    /// The port's extension for an abort guard's refusal, not a successful abort.
    /// Preserves the guard's class and complete string; see [`AbortAcceptance`].
    #[cfg(feature = "wallet")]
    #[error("{0}")]
    AbortAccepted(Box<AbortAcceptance>),

    /// A wallet's refusal with its class: the reference's classed wallet error.
    ///
    /// The reference's `WalletError` carries a code beside its message: the
    /// SDK's a number (`ts-stack@edf6e03` `packages/sdk/src/wallet/WalletError.ts:3`,
    /// the table at `:71-80`), the wallet-toolbox's its `WERR_*` name
    /// (`packages/wallet/wallet-toolbox/src/sdk/WERR_errors.ts`); this is that
    /// error, the class the code and the words the message. A wallet raises
    /// it where the caller should learn why (a bad argument, too few funds, a
    /// refused abort, an unauthorized call); every other failure stays
    /// [`Error::WalletError`], the reference's `unknownError`. The wire
    /// processor frames a class with an SDK code ([`WalletRefusalClass::wire_code`])
    /// with that code and its words, and every other class as
    /// `Wallet operation failed`, code 1 (`WalletWireProcessor.ts:2402-2418`);
    /// the transceiver reads a frame coded 2 to 8 back as this variant
    /// (`WalletWireTransceiver.ts:153`); the HTTP JSON substrate reads an
    /// error body's class by its name or its code (#137). `Display` is the message alone: the class is the typed field.
    #[cfg(feature = "wallet")]
    #[error("{message}")]
    WalletRefusal {
        /// The reference's class of the refusal, and its code.
        class: WalletRefusalClass,
        /// The refusal in the wallet's words, as the frame carries them.
        message: String,
    },

    /// `WERR_REVIEW_ACTIONS` with its review results ([`crate::wallet::ReviewActionsRefusal`], #327).
    #[cfg(feature = "wallet")]
    #[error("{}", .0.message)]
    WalletReviewActions(Box<crate::wallet::ReviewActionsRefusal>),

    /// The wallet is busy: a refusal before acting, in the wallet's word.
    ///
    /// The wallet answered that it refused the call before acting (a
    /// contended store, a lock not acquired) and promised that nothing was
    /// written, built or locked, so the caller may repeat the same call
    /// unchanged after `retry_after_ms`, or after a moment when it is `None`.
    /// The SDK reports the server's promise; it cannot check it.
    /// `HttpWalletJson` reads it from the body's code (`STORE_BUSY`,
    /// `ERR_SERVER_BUSY`), never from the HTTP status; a 503 without that
    /// code is [`Error::WalletTransport`]. Its wait, the gateway answer's
    /// and a 429's are read from `Retry-After` by one reader.
    #[cfg(feature = "wallet")]
    #[error("wallet busy: {detail}")]
    WalletBusy {
        /// What was busy, in the wallet's words.
        detail: String,
        /// How long the wallet asks the caller to wait before repeating the
        /// call, in milliseconds, read from `Retry-After` as a 429's wait is
        /// (delta seconds, or an HTTP date from now by the crate's clock, a
        /// date passed 0); `None` when it did not say or said it unreadably.
        /// Unbounded: the server's word, not checked (a huge `Retry-After`
        /// saturates to `u64::MAX`), so a caller caps its own wait.
        retry_after_ms: Option<u64>,
    },

    /// The way to the wallet failed: no answer in the wallet's word.
    ///
    /// A caller may retry it; it carries no promise about what the wallet
    /// did (the request may or may not have reached it), which is the one
    /// way it differs from [`Error::WalletBusy`]. `HttpWalletJson` answers it
    /// for a 502, 503 or 504 whose body carries no busy code and no numeric
    /// wallet code, a connection error (refused, reset, DNS) and a timeout;
    /// every other failure, and every refusal, stays [`Error::WalletError`];
    /// `HttpWalletWire` answers it for a 502, 503 or 504 and the same
    /// connection errors and timeout. A 502, 503 or 504 whose `Retry-After`
    /// names a wait is answered here on both substrates with that wait in
    /// `retry_after_ms` (a 429's wait is carried by
    /// [`Error::TransportFault`]). The crate never waits or retries by
    /// itself: a wallet call is not idempotent.
    #[cfg(feature = "wallet")]
    #[error("wallet transport fault: {detail}")]
    WalletTransport {
        /// The HTTP status of the answer, when one arrived (502, 503 or
        /// 504); `None` when no answer arrived (a connection error, a
        /// timeout).
        status: Option<u16>,
        /// What failed, in the transport's words.
        detail: String,
        /// The wait the answer's `Retry-After` names, in milliseconds, read
        /// as a 429's wait is (delta seconds, or an HTTP date from now by
        /// the crate's clock, a date passed 0); `None` when no answer
        /// arrived, it named none or one unreadable. Unbounded: the
        /// server's word, not checked (a huge wait saturates to
        /// `u64::MAX`), so a caller caps its own wait.
        retry_after_ms: Option<u64>,
    },

    /// A wallet call was cut at a deadline the caller set: its outcome is unknown.
    ///
    /// The HTTP wallet substrates ([`crate::wallet::substrates::HttpWalletJson`],
    /// [`crate::wallet::substrates::HttpWalletWire`]) take no total bound by
    /// default (a wallet call waits on its user). A caller that wants a hard
    /// ceiling sets one with the substrate's `with_deadline`; a call that
    /// passes it is cut and answers this, in milliseconds. It differs from
    /// [`Error::WalletTransport`] (the way to the wallet failed, no answer
    /// arrived) and from [`Error::WalletRefusal`] (the wallet answered a
    /// refusal): the request may have been sent and was not answered in time,
    /// so the wallet may still carry out the call. The crate does not repeat the
    /// call; a caller that repeats it may act twice.
    #[cfg(feature = "wallet")]
    #[error(
        "{call} was cut at its {deadline_ms} ms deadline; the wallet may still carry out the call"
    )]
    WalletDeadlineExceeded {
        /// The wallet call that was cut, by its method name.
        call: String,
        /// The deadline the caller set, in milliseconds.
        deadline_ms: u64,
    },

    /// A transport fault with its class: no answer in the far side's word.
    ///
    /// The auth transports answer it for a connection error, a timeout and
    /// a handshake answered 429, 502, 503 or 504; the overlay's HTTPS
    /// facilitators, the storage uploader and downloader, `AuthFetch`'s
    /// unauthenticated fallback and the live fee policy for a connection
    /// error, a timeout, a body cut and an answer 429, 502, 503 or 504; the
    /// WebSocket transport for a failed connect and a failed frame write
    /// (#98); a chain tracker's fault carried into this type; the wallet
    /// substrates for a 429 without a busy code (their other faults stay
    /// `Error::WalletTransport`). A caller may retry it after the wait of
    /// [`TransportFault::RateLimited`]; the crate never retries by itself.
    /// [`Error::transport_fault`] reads the class of either variant.
    /// Built under `transaction`, the gate of [`TransportFault`] (`wallet`
    /// until #98).
    #[cfg(feature = "transaction")]
    #[error("transport fault {fault}: {detail}")]
    TransportFault {
        /// What the caller may assume about the far side.
        fault: TransportFault,
        /// The HTTP status of the answer, when one arrived; `None` when no
        /// answer arrived (a connection error, a timeout).
        status: Option<u16>,
        /// What failed, in the transport's words.
        detail: String,
    },

    /// Strict refusal of a pre-amendment 32-byte-key tag (#379).
    #[cfg(feature = "wallet")]
    #[error("HMAC is not valid: legacy 32-byte key ({leading_zero_bytes} leading zero byte(s))")]
    HmacLegacyKey {
        /// The leading zero octets retained by the legacy key.
        leading_zero_bytes: usize,
    },

    /// Key derivation error.
    #[cfg(feature = "wallet")]
    #[error("key derivation error: {0}")]
    KeyDerivationError(String),

    /// Protocol validation error.
    #[cfg(feature = "wallet")]
    #[error("protocol validation error: {0}")]
    ProtocolValidationError(String),

    /// Invalid counterparty.
    #[cfg(feature = "wallet")]
    #[error("invalid counterparty: {0}")]
    InvalidCounterparty(String),

    // ===================
    // Messages errors
    // ===================
    /// Message version mismatch.
    #[cfg(feature = "messages")]
    #[error("message version mismatch: expected {expected}, got {actual}")]
    MessageVersionMismatch {
        /// The version prefix this crate reads, as hex.
        expected: String,
        /// The version prefix the message carries, as hex.
        actual: String,
    },

    /// General message error.
    #[cfg(feature = "messages")]
    #[error("message error: {0}")]
    MessageError(String),

    /// Message recipient mismatch.
    #[cfg(feature = "messages")]
    #[error("message recipient mismatch: expected {expected}, got {actual}")]
    MessageRecipientMismatch {
        /// The recipient public key the message names, compressed, as hex.
        expected: String,
        /// The public key of the private key supplied to read it, compressed, as hex.
        actual: String,
    },

    // ===================
    // Compat errors
    // ===================
    /// Invalid mnemonic phrase.
    #[cfg(feature = "compat")]
    #[error("invalid mnemonic: {0}")]
    InvalidMnemonic(String),

    /// Invalid entropy length for mnemonic generation.
    #[cfg(feature = "compat")]
    #[error("invalid entropy length: expected {expected}, got {actual}")]
    InvalidEntropyLength {
        /// The entropy lengths accepted, in bits.
        expected: String,
        /// The entropy length supplied, in bits.
        actual: usize,
    },

    /// Invalid word in mnemonic phrase: its position and the wordlist, never
    /// the word (a mistyped word of a phrase is most of a secret word).
    #[cfg(feature = "compat")]
    #[error("invalid word in mnemonic: {0}")]
    InvalidMnemonicWord(String),

    /// Invalid extended key.
    #[cfg(feature = "compat")]
    #[error("invalid extended key: {0}")]
    InvalidExtendedKey(String),

    /// Cannot derive hardened child from public key.
    #[cfg(feature = "compat")]
    #[error("cannot derive hardened child from public key")]
    HardenedFromPublic,

    /// Invalid derivation path.
    #[cfg(feature = "compat")]
    #[error("invalid derivation path: {0}")]
    InvalidDerivationPath(String),

    /// ECIES plaintext failed input validation before encryption.
    #[cfg(feature = "compat")]
    #[error("{0}")]
    EciesInvalidPlaintext(String),

    /// ECIES decryption failed.
    #[cfg(feature = "compat")]
    #[error("ECIES decryption failed: {0}")]
    EciesDecryptionFailed(String),

    /// ECIES HMAC verification failed.
    #[cfg(feature = "compat")]
    #[error("ECIES HMAC verification failed")]
    EciesHmacMismatch,

    // ===================
    // TOTP errors
    // ===================
    /// A TOTP option (digit count, period or skew window) is outside its
    /// accepted range.
    #[cfg(feature = "totp")]
    #[error("{0}")]
    TotpError(String),

    // ===================
    // Auth errors
    // ===================
    /// General authentication error.
    #[cfg(feature = "auth")]
    #[error("authentication error: {0}")]
    AuthError(String),

    /// A paid request gave up after its one payment action: the payment is
    /// handed back to the caller ([`UnresolvedPayment`], #1060).
    ///
    /// The paid client stopped before an answer settled the payment: its
    /// attempts spent, the server's payment requirements changed, (with
    /// `AuthFetchOptions::payment_wait_ceiling_ms` set) a signed 503 naming
    /// a wait above that ceiling, a wallet failure after the action, or,
    /// with the opt-in `AuthFetchOptions::payment_transport` (#1488), a
    /// submission the wallet did not confirm or an abort of a refused
    /// preparation the wallet did not confirm. The record holds the payment's id and the `x-bsv-payment` header's text,
    /// which the caller may present again. Its display text is the one an
    /// [`Error::AuthError`] of the same words gives; the record is boxed to
    /// keep the unified error compact.
    #[cfg(feature = "auth")]
    #[error("authentication error: {}", .0.message)]
    PaymentUnresolved(Box<UnresolvedPayment>),

    /// Session not found.
    #[cfg(feature = "auth")]
    #[error("session not found: {0}")]
    SessionNotFound(String),

    /// Certificate validation failed.
    #[cfg(feature = "auth")]
    #[error("certificate validation failed: {0}")]
    CertificateValidationError(String),

    /// Transport error.
    #[cfg(feature = "auth")]
    #[error("transport error: {0}")]
    TransportError(String),

    // ===================
    // Overlay errors
    // ===================
    /// General overlay error.
    #[cfg(feature = "overlay")]
    #[error("overlay error: {0}")]
    OverlayError(String),

    /// A lookup client limit was reached, the reference's
    /// `LookupResourceLimitError` in its words (`ts-stack@edf6e03`
    /// `packages/sdk/src/overlay-tools/LookupResources.ts:29-34`), the
    /// limit named as the reference names it (`maxResponseBytes`,
    /// `maxOutputs`, `maxTotalBytes`). Neutral for host reputation: no
    /// failure is recorded for the host that answered (#775).
    #[cfg(feature = "overlay")]
    #[error("Lookup resource limit reached: {0}")]
    OverlayResourceLimit(String),

    /// A host refused the form of this lookup request without showing it is
    /// unavailable, the reference's `LookupHTTPError` of kind `semantic` in
    /// its words (`ts-stack@57c5f130`
    /// `packages/sdk/src/overlay-tools/LookupResolver.ts:296-308`): the
    /// HTTPS facilitator's answer when a whole-BEEF lookup is answered with
    /// the aggregated binary form (`:875-893`). Neutral for host reputation,
    /// as [`Error::OverlayResourceLimit`] is: the resolver records no
    /// failure for the host (#1070).
    #[cfg(feature = "overlay")]
    #[error("{0}")]
    OverlayLookupRejected(String),

    /// No hosts found for service.
    #[cfg(feature = "overlay")]
    #[error("no hosts found for service: {0}")]
    NoHostsFound(String),

    /// Broadcast to overlay failed.
    #[cfg(feature = "overlay")]
    #[error("overlay broadcast failed: {0}")]
    OverlayBroadcastFailed(String),

    // ===================
    // Registry errors
    // ===================
    /// General registry error.
    #[cfg(feature = "registry")]
    #[error("registry error: {0}")]
    RegistryError(String),

    /// Definition not found in registry.
    #[cfg(feature = "registry")]
    #[error("definition not found: {0}")]
    DefinitionNotFound(String),

    /// Invalid definition data.
    #[cfg(feature = "registry")]
    #[error("invalid definition data: {0}")]
    InvalidDefinitionData(String),

    // ===================
    // KVStore errors
    // ===================
    /// General kvstore error.
    #[cfg(feature = "kvstore")]
    #[error("kvstore error: {0}")]
    KvStoreError(String),

    /// Local `KVStore` failure, including action context and inconsistent page refusals.
    #[cfg(feature = "kvstore")]
    #[error("{0}")]
    KvStoreLocalError(String),

    /// Key not found in kvstore.
    #[cfg(feature = "kvstore")]
    #[error("kvstore key not found: {0}")]
    KvStoreKeyNotFound(String),

    /// Corrupted kvstore state.
    #[cfg(feature = "kvstore")]
    #[error("corrupted kvstore state: {0}")]
    KvStoreCorruptedState(String),

    /// Empty context (`protocol_id`) provided to kvstore.
    #[cfg(feature = "kvstore")]
    #[error("context cannot be empty")]
    KvStoreEmptyContext,

    /// Invalid key provided to kvstore (empty).
    #[cfg(feature = "kvstore")]
    #[error("invalid key")]
    KvStoreInvalidKey,

    /// Invalid value provided to kvstore (empty).
    #[cfg(feature = "kvstore")]
    #[error("invalid value")]
    KvStoreInvalidValue,

    // ===================
    // Identity errors
    // ===================
    /// General identity error.
    #[cfg(feature = "identity")]
    #[error("identity error: {0}")]
    IdentityError(String),

    /// Identity not found.
    #[cfg(feature = "identity")]
    #[error("identity not found: {0}")]
    IdentityNotFound(String),

    /// Contact not found.
    #[cfg(feature = "identity")]
    #[error("contact not found: {0}")]
    ContactNotFound(String),

    /// The input was not judged within the verifier's scope or local work budget.
    #[cfg(feature = "transaction")]
    #[error("transaction {txid} input {input_index} not judged: {cause}")]
    TransactionNotJudged {
        /// The id of the unproven transaction being checked, the verifier's
        /// own (`Transaction::txid()`), never a peer's: a boxed
        /// [`Txid`](crate::transaction::Txid) since #843, so the unified
        /// `Error` keeps its pinned 56 bytes (its display text until then;
        /// the message reads the same 64 lower-case hex digits).
        txid: Box<crate::transaction::Txid>,
        /// The index of the input whose verification stopped.
        input_index: usize,
        /// The typed scope, configuration or resource refusal.
        cause: crate::script::NotJudgedCause,
    },
}

#[cfg(feature = "transaction")]
crate::util::non_exhaustive::non_exhaustive_enum! {
    path = bsv_rs::TransportFault;
/// The class of a transport fault: what a caller may assume about the far
/// side when no answer arrived in its word (Calhooon/bsv-rs#87).
///
/// Busy is the body's word, never the HTTP status: a 502, 503 or 504 without
/// it, a connection error or a timeout is a fault, retryable, promising
/// nothing about what the far side did. A broadcaster's failure names the
/// class in its `code` ([`TransportFault::code`]).
#[cfg(feature = "transaction")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportFault {
    /// No byte of the request left: the connection was never made, or the
    /// request could not be built. A spender may release its inputs.
    NeverSent,
    /// The request may have reached the far side: a timeout or a connection
    /// lost after it was written, or a 502, 503 or 504 without the far
    /// side's word. A spender holds its inputs.
    MayHaveBeenReceived,
    /// The far side answered 429, or 503 with `Retry-After`: a rate limit,
    /// never a verdict on the request.
    RateLimited {
        /// The wait `Retry-After` asked for, in milliseconds (delta seconds
        /// or an HTTP date, saturating; a date passed is 0); `None` when it
        /// was absent or unreadable. The server's word: a caller caps it.
        retry_after_ms: Option<u64>,
    },
}
}

#[cfg(feature = "transaction")]
impl TransportFault {
    /// The class's code word: `NEVER_SENT`, `MAY_HAVE_BEEN_RECEIVED` or
    /// `RATE_LIMITED`, as a broadcaster's failure carries it.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::NeverSent => "NEVER_SENT",
            Self::MayHaveBeenReceived => "MAY_HAVE_BEEN_RECEIVED",
            Self::RateLimited { .. } => "RATE_LIMITED",
        }
    }
}

#[cfg(feature = "transaction")]
impl std::fmt::Display for TransportFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

#[cfg(feature = "transaction")]
impl Error {
    /// The transport fault this error reports, if it is one:
    /// [`Error::TransportFault`]'s class, and
    /// [`TransportFault::MayHaveBeenReceived`] for `Error::WalletTransport`
    /// (under `wallet`; it promises nothing about what the wallet did). Busy, a refusal and
    /// every other error are `None`.
    #[must_use]
    pub fn transport_fault(&self) -> Option<TransportFault> {
        match self {
            Self::TransportFault { fault, .. } => Some(*fault),
            #[cfg(feature = "wallet")]
            Self::WalletTransport { .. } => Some(TransportFault::MayHaveBeenReceived),
            _ => None,
        }
    }
}

/// Result type alias for BSV SDK operations.
pub type Result<T> = std::result::Result<T, Error>;
