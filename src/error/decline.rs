//! Whether an error is a decline: the door stopped at a local budget or
//! outside its scope, so nothing was judged (a child module of `error`).

use super::Error;

/// One `match` over `$value` naming every listed variant, each group under its
/// own `cfg` and answering its literal; no wildcard arm, so an unlisted variant
/// fails the build (E0004).
macro_rules! classed {
    ($value:expr; $($(#[$cfg:meta])? $answer:literal: $($variant:ident)|+;)+) => {
        match $value {
            $($(#[$cfg])? $(Error::$variant { .. })|+ => $answer,)+
        }
    };
}

impl Error {
    /// `true` when this error is a DECLINE: the door stopped at a local
    /// resource budget, or the input fell outside the verifier's scope, so
    /// nothing was judged, valid or invalid. A caller maps it to "not judged
    /// here" (retry elsewhere, with a larger budget, or as the caller's own
    /// policy says) and never to "invalid".
    ///
    /// It answers `true` for six variants, each a decline of its own class:
    /// [`Error::ScriptResourceLimit`] (a script's chunk materialisation past a
    /// budget), [`Error::ScriptEvaluationDeclined`] (an input's evaluation
    /// stopped at the caller's memory or work budget),
    /// [`Error::BeefResourceLimit`] (the BEEF link bound, and the opt-in parse
    /// budget's fixed and shared forms at every door that takes one),
    /// [`Error::BeefElementResourceLimit`] (the opt-in parse budget's proportional
    /// per-element form of
    /// [`BeefParseBudget`](crate::transaction::BeefParseBudget)),
    /// [`Error::OverlayResourceLimit`] (a lookup client limit) and
    /// [`Error::TransactionNotJudged`] (an input left unjudged by a work
    /// budget or by the verifier's scope). Every other variant answers
    /// `false`. The match below names every variant, so a variant added to
    /// [`Error`](enum@Error) does not compile until it is classed here.
    ///
    /// ```
    /// use bsv_rs::Error;
    ///
    /// let e = Error::InvalidHex("zz".into());
    /// assert!(!e.is_decline());
    /// ```
    #[must_use]
    pub fn is_decline(&self) -> bool {
        classed! { self;
            #[cfg(feature = "script")] true: ScriptResourceLimit;
            #[cfg(feature = "transaction")] true: ScriptEvaluationDeclined | BeefResourceLimit
                | BeefElementResourceLimit | TransactionNotJudged;
            #[cfg(feature = "overlay")] true: OverlayResourceLimit;
            false: InvalidKeyLength | InvalidDataLength | InvalidHex | InvalidBase58
                | InvalidBase64 | CryptoError | InvalidSignature | InvalidPublicKey
                | InvalidPrivateKey | PointAtInfinity | DecryptionFailed | InvalidNonce
                | InvalidTag | InvalidUtf8 | ReaderUnderflow | NonCanonicalVarInt
                | CompactSizeTooLarge | InvalidChecksum;
            #[cfg(feature = "script")] false: ScriptParseError | ScriptExecutionError
                | InvalidOpcode | DisabledOpcode | StackUnderflow | StackOverflow | Bip276Error
                | InvalidAddress | InvalidAddressLength | UnsupportedAddress;
            #[cfg(feature = "transaction")] false: TransactionError | MerklePathError | BeefError
                | FeeModelError | TransportFault;
            #[cfg(feature = "wallet")] false: WalletError | WalletFault | AbortAccepted
                | WalletRefusal | WalletReviewActions | WalletBusy | WalletTransport
                | WalletDeadlineExceeded | HmacLegacyKey | KeyDerivationError
                | ProtocolValidationError | InvalidCounterparty;
            #[cfg(feature = "messages")] false: MessageVersionMismatch | MessageError
                | MessageRecipientMismatch;
            #[cfg(feature = "compat")] false: InvalidMnemonic | InvalidEntropyLength
                | InvalidMnemonicWord | InvalidExtendedKey | HardenedFromPublic
                | InvalidDerivationPath | EciesInvalidPlaintext | EciesDecryptionFailed
                | EciesHmacMismatch;
            #[cfg(feature = "totp")] false: TotpError;
            #[cfg(feature = "auth")] false: AuthError | PaymentUnresolved | SessionNotFound
                | CertificateValidationError | TransportError;
            #[cfg(feature = "overlay")] false: OverlayError | OverlayLookupRejected | NoHostsFound
                | OverlayBroadcastFailed;
            #[cfg(feature = "registry")] false: RegistryError | DefinitionNotFound
                | InvalidDefinitionData;
            #[cfg(feature = "kvstore")] false: KvStoreError | KvStoreLocalError
                | KvStoreKeyNotFound | KvStoreCorruptedState | KvStoreEmptyContext
                | KvStoreInvalidKey | KvStoreInvalidValue;
            #[cfg(feature = "identity")] false: IdentityError | IdentityNotFound | ContactNotFound;
        }
    }
}
