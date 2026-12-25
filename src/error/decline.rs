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
                | CompactSizeTooLarge | VarIntBase128Overflow | InvalidChecksum;
            #[cfg(feature = "script")] false: ScriptParseError | ScriptExecutionError
                | InvalidOpcode | DisabledOpcode | StackUnderflow | StackOverflow | Bip276Error
                | InvalidAddress | InvalidAddressLength | UnsupportedAddress;
            #[cfg(feature = "transaction")] false: TransactionError | MerklePathError | BeefError
                | FeeModelError | TransportFault | HeaderRefused;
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

    /// The mapping a door's own refusal is written through where the error
    /// may be a bundle read's: a decline ([`Error::is_decline`], the budget
    /// doors' [`Error::BeefResourceLimit`] and [`Error::BeefElementResourceLimit`]
    /// among them) is kept as it came, its own answer; every other error
    /// becomes `refusal`'s answer, its words unchanged. Keying on
    /// [`Error::is_decline`], the one classifier, so a door's every decline
    /// variant is kept and a variant added to [`Error`](enum@Error) is covered
    /// by construction. Called as `.map_err(Error::decline_or(|_| ..))`;
    /// `tests/arch_bundle_decline_kept_1390.rs` refuses the bare forms.
    #[cfg(feature = "overlay")]
    pub(crate) fn decline_or(refusal: impl FnOnce(Self) -> Self) -> impl FnOnce(Self) -> Self {
        move |error| {
            if error.is_decline() {
                error
            } else {
                refusal(error)
            }
        }
    }

    /// One output of a lookup or listing that a door iterates: the read's
    /// value, or `None` when it refused, a decline among the refusals: the
    /// output is skipped as one the budget cannot read, as an output that
    /// does not read is skipped. The one named form of a skip of a bundle
    /// read, which `tests/arch_bundle_decline_kept_1390.rs` admits.
    #[cfg(feature = "overlay")]
    pub(crate) fn read_or_skip<T>(read: Result<T, Self>) -> Option<T> {
        read.ok()
    }

    /// A whole-answer bundle read, where one read gives the scripts of many
    /// of an answer's items: the value as `Ok(Some)`, a decline kept as the
    /// answer's own error ([`Error::is_decline`], surfaced as `Err`), and
    /// `Ok(None)` when the read refused for a reason that leaves those items
    /// simply unread, as an item that does not read is left out. Unlike the
    /// per-item [`read_or_skip`](Self::read_or_skip), a decline here is never
    /// read as absent: one such read covers many items, so answering with
    /// them missing would silently drop the lot, which a resource decline
    /// never is. Keying on [`Error::is_decline`], so every decline variant is
    /// surfaced and a variant added to [`Error`](enum@Error) is covered by
    /// construction. `tests/arch_bundle_decline_kept_1390.rs` admits it.
    ///
    /// Its callers are the whole-answer listings of `kvstore` and `registry`,
    /// so it is dead in an `overlay` slice that builds neither.
    #[cfg(feature = "overlay")]
    #[cfg_attr(
        not(any(feature = "kvstore", feature = "registry")),
        allow(
            dead_code,
            reason = "its callers are `kvstore` and `registry`, which an `overlay` slice may build without"
        )
    )]
    pub(crate) fn surface_decline<T>(read: Result<T, Self>) -> Result<Option<T>, Self> {
        match read {
            Ok(value) => Ok(Some(value)),
            Err(decline) if decline.is_decline() => Err(decline),
            Err(_unreadable) => Ok(None),
        }
    }
}

/// The two bundle-read doors keep EVERY decline class, the opt-in parse
/// budget's per-element [`Error::BeefElementResourceLimit`] among them: a
/// door that kept only [`Error::BeefResourceLimit`] read a per-element decline
/// as a refusal (`decline_or`) or as an empty answer (`surface_decline`),
/// silently dropping what a resource decline never is. The oracle here is a
/// hand-written truth table over the variants these doors meet, independent of
/// [`Error::is_decline`]'s own match, so the class cannot reopen for one
/// variant. RED on the pre-fix `decline_or`, which keyed on
/// `matches!(error, Self::BeefResourceLimit(_))` and mapped a per-element
/// decline through the refusal (bsv-rs#1606).
#[cfg(all(test, feature = "overlay"))]
mod bundle_doors_keep_every_decline_1606_tests {
    use super::Error;
    use crate::script::{NotJudgedCause, ScriptResource, ScriptResourceLimit};
    use crate::transaction::Txid;

    /// Each error a bundle-read door meets, paired with whether it is a
    /// decline, written here by hand (not from [`Error::is_decline`]): the
    /// resource declines that reach these doors, and the refusals that stand
    /// beside them, the request rejection [`Error::OverlayLookupRejected`] the
    /// reputation arms hold apart. `decline_or` is shared with the key-value
    /// store and contacts reads, so the script parser's chunk-budget decline
    /// [`Error::ScriptResourceLimit`] and the unjudged-input decline
    /// [`Error::TransactionNotJudged`] stand in the table too.
    fn truth_table() -> Vec<(Error, bool)> {
        vec![
            (Error::BeefResourceLimit("parse budget".into()), true),
            (
                Error::BeefElementResourceLimit("per-element budget".into()),
                true,
            ),
            (Error::OverlayResourceLimit("lookup limit".into()), true),
            (
                Error::ScriptResourceLimit(ScriptResourceLimit::new(
                    ScriptResource::ElementSize,
                    32_000_000,
                    32_000_032,
                )),
                true,
            ),
            (
                Error::TransactionNotJudged {
                    txid: Box::new(Txid::from_wire_bytes([0u8; 32])),
                    input_index: 0,
                    cause: NotJudgedCause::WorkBudgetExceeded {
                        input: 0,
                        budget: 1,
                        work_done: 1,
                    },
                },
                true,
            ),
            (Error::BeefError("bad beef".into()), false),
            (Error::OverlayError("overlay".into()), false),
            (
                Error::OverlayLookupRejected("bad request form".into()),
                false,
            ),
        ]
    }

    #[test]
    fn decline_or_keeps_both_budget_variants_1606() {
        let refuse = || Error::decline_or(|_| Error::OverlayError("REFUSED".into()));
        for decline in [
            Error::BeefResourceLimit("parse budget".into()),
            Error::BeefElementResourceLimit("per-element budget".into()),
        ] {
            assert_eq!(
                refuse()(decline.clone()),
                decline,
                "decline_or mapped a budget decline through the refusal: {decline:?}"
            );
        }
    }

    #[test]
    fn surface_decline_surfaces_both_budget_variants_1606() {
        for decline in [
            Error::BeefResourceLimit("parse budget".into()),
            Error::BeefElementResourceLimit("per-element budget".into()),
        ] {
            assert_eq!(
                Error::surface_decline::<()>(Err(decline.clone())),
                Err(decline.clone()),
                "surface_decline read a budget decline as an empty answer: {decline:?}"
            );
        }
    }

    #[test]
    fn the_two_doors_agree_with_the_oracle_1606() {
        let table = truth_table();
        // The table is the oracle, so the walk below pins nothing when the
        // table is empty or short. Its row count and the presence of both a
        // decline row and a refusal row are pinned here, so a table emptied
        // or shortened fails rather than passing on an empty walk.
        assert_eq!(
            table.len(),
            8,
            "the decline truth table gained or lost a row: {table:?}"
        );
        assert!(
            table.iter().any(|&(_, is_decline)| is_decline),
            "the truth table holds no decline row"
        );
        assert!(
            table.iter().any(|&(_, is_decline)| !is_decline),
            "the truth table holds no refusal row"
        );
        for (error, is_decline) in table {
            // The oracle pins `is_decline` itself, variant by variant.
            assert_eq!(
                error.is_decline(),
                is_decline,
                "is_decline disagreed: {error:?}"
            );

            let mapped =
                Error::decline_or(|_| Error::OverlayError("REFUSED".into()))(error.clone());
            let surfaced = Error::surface_decline::<()>(Err(error.clone()));
            if is_decline {
                assert_eq!(mapped, error, "decline_or dropped a decline: {error:?}");
                assert_eq!(
                    surfaced,
                    Err(error.clone()),
                    "surface_decline dropped a decline: {error:?}"
                );
            } else {
                assert_eq!(
                    mapped,
                    Error::OverlayError("REFUSED".into()),
                    "decline_or kept a refusal: {error:?}"
                );
                assert_eq!(
                    surfaced,
                    Ok(None),
                    "surface_decline kept a refusal: {error:?}"
                );
            }
            // The two doors answer the same class the same way.
            assert_eq!(
                mapped == error,
                surfaced == Err(error.clone()),
                "the two bundle-read doors disagreed on {error:?}"
            );
        }
    }

    #[test]
    fn surface_decline_wraps_a_value_1606() {
        assert_eq!(Error::surface_decline(Ok::<u8, Error>(7)), Ok(Some(7)));
    }
}
