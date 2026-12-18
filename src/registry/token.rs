//! The registry's definition token as the reference writes and reads it
//! (#543; `ts-stack@edf6e03` `registryTokenValidation.ts:13-64`,
//! `RegistryClient.ts:308-342`, `PushDrop.ts:146-202`): the data fields (6
//! for a basket or a protocol, 7 for a certificate, the operator's identity
//! key last), then the operator's signature over them, locked with the
//! operator's key linked to `anyone`.
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::overlay::canonical_pushdrop::{wallet_words, CanonicalPushDrop};
use crate::primitives::PublicKey;
use crate::registry::types::DefinitionType;
use crate::registry::REGISTRANT_KEY_ID;
use crate::script::templates::pushdrop_position::key_text_refusal;
use crate::script::templates::{LockPosition, PushDrop};
use crate::script::LockingScript;
use crate::wallet::interface::WalletInterface;
use crate::wallet::validation::validate_public_key;
use crate::wallet::{
    Counterparty, KeyDeriver, ProtoWallet, Protocol, SecurityLevel, VerifySignatureArgs,
};
use crate::{Error, Result};

/// `MAX_REGISTRY_FIELD_BYTES` and `MAX_REGISTRY_TOKEN_BYTES`
/// (`registryTokenValidation.ts:10-11`).
const MAX_FIELD_BYTES: usize = 16 * 1024;
const MAX_TOKEN_BYTES: usize = 64 * 1024;

/// The definition type's data fields and wallet protocol (`tokenShape`,
/// `registryTokenValidation.ts:13-17`).
fn shape(definition_type: DefinitionType) -> (usize, Protocol) {
    let (_, name) = definition_type.wallet_protocol();
    let data_fields = match definition_type {
        DefinitionType::Certificate => 7,
        DefinitionType::Basket | DefinitionType::Protocol => 6,
    };
    (data_fields, Protocol::new(SecurityLevel::App, name))
}

fn refused(words: impl Into<String>) -> Error {
    Error::RegistryError(words.into())
}

/// `decodeAndVerifyRegistryToken` (`registryTokenValidation.ts:57-64`): the
/// token's data fields as text, the operator's identity key last.
///
/// They are answered once the token is the canonical lock-before envelope of the type's field count
/// plus a signature, its key the operator's linked to `anyone`, and its
/// signature the operator's over the data fields; refused otherwise as
/// `Error::RegistryError` in the reference's words. The operator's text is
/// read as a key as `PublicKey.fromString` reads it (`PublicKey::from_hex`,
/// the reference's lenient forms since #498) for the linkage, then judged as
/// the counterparty of the reference's `verifySignature`
/// (`validationHelpers.ts:185-196`, `:522-534`): 66 hex characters (either
/// case, as the reference lowercases them), a compressed key, a valid point.
///
/// # Errors
///
/// `Error::RegistryError`, in the reference's words, for a script that is
/// not the canonical lock-before envelope of the type's field count plus a
/// signature (each field within 16 KiB, all within 64 KiB), a locking key
/// the reference does not read as a point, a data field that is not UTF-8,
/// an operator text that is not a compressed public key in 66 hex
/// characters, a locking key not linked to that operator, or a signature
/// that is not the operator's over the data fields. A script past the
/// interpreter's resource limits is `Error::ScriptResourceLimit`.
pub fn decode_and_verify_registry_token(
    definition_type: DefinitionType,
    locking_script: &LockingScript,
) -> Result<Vec<String>> {
    let (data_fields, protocol) = shape(definition_type);
    let envelope = CanonicalPushDrop {
        counts: &[data_fields + 1],
        field_bytes: MAX_FIELD_BYTES,
        payload_bytes: MAX_TOKEN_BYTES,
        refused: Error::RegistryError,
        unworded: None,
    };
    let token = envelope.read(locking_script)?;
    let (data, signature) = token.fields.split_at(data_fields);
    let decoded = data
        .iter()
        .map(|field| envelope.utf8(field))
        .collect::<Result<Vec<_>>>()?;
    // `PublicKey.fromString(registryOperator)` (`registryTokenValidation.ts:36`):
    // its words first, as k256 reads a `05` prefix as a compact point the
    // reference refuses.
    let Some(operator_text) = decoded.last() else {
        return Err(refused("Unexpected PushDrop token field count"));
    };
    if let Some(words) = key_text_refusal(operator_text) {
        return Err(refused(words));
    }
    let operator = PublicKey::from_hex(operator_text)?;
    let counterparty = Counterparty::Other(operator);
    let expected = KeyDeriver::new(None).derive_public_key(
        &protocol,
        REGISTRANT_KEY_ID,
        &counterparty,
        false,
    )?;
    if expected != token.locking_public_key {
        return Err(refused(
            "Registry token locking key is not linked to its operator",
        ));
    }
    verify_operator_signature(operator_text, data, signature, protocol, counterparty)?;
    Ok(decoded)
}

/// The operator's text judged as `verifySignature`'s counterparty, then the
/// operator's signature over the data fields.
fn verify_operator_signature(
    operator_text: &str,
    data: &[Vec<u8>],
    signature: &[Vec<u8>],
    protocol: Protocol,
    counterparty: Counterparty,
) -> Result<()> {
    // `validateVerifySignatureArgs`' counterparty (`ProtoWallet.ts:359`,
    // `validationHelpers.ts:1797`, `:228`), judged before the signature.
    validate_public_key(operator_text, "counterparty").map_err(|error| match error {
        Error::WalletRefusal { message, .. } => refused(message),
        other => other,
    })?;
    let [signature] = signature else {
        return Err(refused("Unexpected PushDrop token field count"));
    };
    ProtoWallet::anyone()
        .verify_signature(VerifySignatureArgs {
            data: Some(data.concat()),
            signature: signature.clone(),
            protocol_id: protocol,
            key_id: REGISTRANT_KEY_ID.into(),
            counterparty: Some(counterparty),
            ..Default::default()
        })
        // `validateVerifySignatureArgs`' words for a non-DER signature
        // (`ProtoWallet.ts:359`, `validationHelpers.ts:1801`) and the verdict's.
        .map_err(|error| wallet_words(error, Error::RegistryError))?;
    Ok(())
}

/// The definition's data fields as `decode_and_verify_registry_token`
/// reads them, as bytes for `from_pushdrop_fields`.
pub(crate) fn data_fields(
    definition_type: DefinitionType,
    locking_script: &LockingScript,
) -> Result<Vec<Vec<u8>>> {
    Ok(
        decode_and_verify_registry_token(definition_type, locking_script)?
            .into_iter()
            .map(String::into_bytes)
            .collect(),
    )
}

/// `PushDrop.lock(fields, protocol, '1', 'anyone', true)`
/// (`RegistryClient.ts:320`, `:622-628`): the wallet's key for `anyone`
/// (`forSelf`), then its signature over the fields' bytes for `anyone`,
/// appended as the last field.
pub(crate) async fn lock_definition<W: WalletInterface>(
    wallet: &W,
    definition_type: DefinitionType,
    fields: Vec<Vec<u8>>,
    originator: Option<&str>,
) -> Result<LockingScript> {
    let (_, protocol) = shape(definition_type);
    // The one door (#816): the key text judged before the signature is asked.
    PushDrop::lock_with_wallet(
        wallet,
        originator,
        fields,
        protocol,
        REGISTRANT_KEY_ID,
        Counterparty::Anyone,
        true,
        true,
        LockPosition::Before,
    )
    .await
}

#[cfg(test)]
mod envelope_1328_tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Each envelope refusal of the reader, a token at and past each bound and a
    /// script no token, in its words and class: the answers the reader gave
    /// before its envelope checks were written once (#1328), kept since.
    #[test]
    fn the_envelope_answers_are_kept_in_their_words_1328() {
        use crate::overlay::canonical_pushdrop::cases::{answer, envelope_cases};
        let answers: Vec<(&str, String)> = envelope_cases(&[7], MAX_FIELD_BYTES, MAX_TOKEN_BYTES)
            .iter()
            .map(|(name, script)| {
                (
                    *name,
                    answer(decode_and_verify_registry_token(
                        DefinitionType::Basket,
                        script,
                    )),
                )
            })
            .collect();
        let expected: Vec<(&str, String)> = EXPECTED_1328
            .iter()
            .map(|(name, words)| (*name, (*words).to_string()))
            .collect();
        assert_eq!(answers, expected);
    }

    const EXPECTED_1328: &[(&str, &str)] = &[
        (
            "too_few_fields",
            r#"RegistryError("Unexpected PushDrop token field count")"#,
        ),
        (
            "too_many_fields",
            r#"RegistryError("Unexpected PushDrop token field count")"#,
        ),
        (
            "a_field_over_its_bound",
            r#"RegistryError("PushDrop token contains an oversized field")"#,
        ),
        (
            "a_field_at_its_bound",
            r#"RegistryError("Unknown point format")"#,
        ),
        (
            "the_payload_over_its_bound",
            r#"RegistryError("PushDrop token payload is too large")"#,
        ),
        (
            "the_payload_at_its_bound",
            r#"RegistryError("Unknown point format")"#,
        ),
        (
            "a_field_pushed_long",
            r#"RegistryError("PushDrop token must use the canonical PushDrop envelope")"#,
        ),
        (
            "no_checksig_second",
            r#"RegistryError("PushDrop token must use the canonical PushDrop envelope")"#,
        ),
        (
            "no_key_first",
            r#"RegistryError("script.chunks[0].data must have value")"#,
        ),
        (
            "a_hybrid_key",
            r#"InvalidPublicKey("Invalid public key encoding: elliptic curve point encoding error")"#,
        ),
        ("a_tag_05_key", r#"RegistryError("Unknown point format")"#),
        ("many_opcodes", r"ScriptResourceLimit"),
    ];
}
