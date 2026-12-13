//! `decodeCanonicalPushDrop` (`ts-stack@edf6e03` `PushDropValidation.ts:54-79`)
//! and `toUTF8Strict`, as the five readers of a signed PushDrop token call
//! them: the key-value store's (`kvstore/token_validation.rs`), the overlay
//! advertisement's (`admin_token_validation.rs`), the storage
//! advertisement's (`storage/advertisement.rs`), the registry's
//! (`registry/token.rs`) and the local store's (`kvstore/local_lookup.rs`).
//! Each reader keeps its own field counts, bounds, error variant and the
//! words for a decode refusal the reference does not word. Four read through
//! [`CanonicalPushDrop::read`]; the local store decodes in its own words
//! (`kvstore/local_parser_words.rs`) and shares the checks after the decode,
//! [`CanonicalPushDrop::check`].
#![cfg_attr(not(test), deny(clippy::indexing_slicing))]

use crate::script::templates::pushdrop_position::canonical_refusal;
use crate::script::templates::PushDrop;
use crate::script::LockingScript;
use crate::{Error, Result};

/// One reader's canonical envelope: the field counts it takes, the bound on
/// each field and on their sum, and the error variant its refusals carry.
pub(crate) struct CanonicalPushDrop<'a> {
    /// The field counts the reader takes, the signature among them.
    pub(crate) counts: &'a [usize],
    /// The most bytes one field may hold.
    pub(crate) field_bytes: usize,
    /// The most bytes the fields may hold together.
    pub(crate) payload_bytes: usize,
    /// The reader's error variant for words in the reference's form.
    pub(crate) refused: fn(String) -> Error,
    /// The words for a decode refusal the reference reads past (a key this
    /// crate refuses where the reference reads a point); `None` keeps the
    /// decoder's own error.
    pub(crate) unworded: Option<&'static str>,
}

impl CanonicalPushDrop<'_> {
    /// The token, once the script is the canonical lock-before envelope of
    /// one of the counts with every field and the payload in bounds.
    ///
    /// # Errors
    ///
    /// `Error::ScriptResourceLimit` for a script past the decoders' chunk
    /// ceiling, as the decoder declined it. Otherwise the reader's variant in
    /// the reference's words: the decode's refusal (the first chunk no key,
    /// the key no point, the field count, a field or the payload past its
    /// bound, the envelope), `unworded`'s words or the decoder's own error
    /// where the reference words none, then [`Self::check`]'s refusals. The
    /// decode takes a key only as `PublicKey::from_bytes` reads it (a
    /// compressed `02`/`03` or an uncompressed `04` point of the curve), and
    /// `Point.fromDER` reads every such key, so a token the decode reads has
    /// no locking key the reference refuses.
    pub(crate) fn read(&self, script: &LockingScript) -> Result<PushDrop> {
        let token = PushDrop::decode_before(script).map_err(|error| {
            // A resource decline keeps its own class and builds no refusal words,
            // so the declined script is not walked a second time.
            if matches!(error, Error::ScriptResourceLimit(_)) {
                return error;
            }
            canonical_refusal(script, self.counts, self.field_bytes, self.payload_bytes)
                .or(self.unworded)
                .map_or(error, |words| (self.refused)(words.into()))
        })?;
        self.check(token, script)
    }

    /// The checks after a decode that succeeds, in the reference's order: the
    /// field count, each field's bound and the payload's, then the envelope.
    ///
    /// # Errors
    ///
    /// The reader's variant: the field count (`Unexpected PushDrop token field
    /// count`), a field past its bound (`PushDrop token contains an oversized
    /// field`), the payload past its bound (`PushDrop token payload is too
    /// large`) and an envelope that is not the one this crate's writer writes
    /// for the token (`PushDrop token must use the canonical PushDrop
    /// envelope`).
    pub(crate) fn check(&self, token: PushDrop, script: &LockingScript) -> Result<PushDrop> {
        if !self.counts.contains(&token.fields.len()) {
            return Err(self.words("Unexpected PushDrop token field count"));
        }
        let mut payload = 0;
        for field in &token.fields {
            if field.len() > self.field_bytes {
                return Err(self.words("PushDrop token contains an oversized field"));
            }
            payload += field.len();
            if payload > self.payload_bytes {
                return Err(self.words("PushDrop token payload is too large"));
            }
        }
        if token.lock().to_binary() != script.to_binary() {
            return Err(self.words("PushDrop token must use the canonical PushDrop envelope"));
        }
        Ok(token)
    }

    /// `toUTF8Strict`: a fatal `TextDecoder`, which drops one leading BOM.
    ///
    /// # Errors
    ///
    /// The reader's variant, `The encoded data was not valid for encoding
    /// utf-8`, for bytes that are not UTF-8.
    pub(crate) fn utf8(&self, field: &[u8]) -> Result<String> {
        let text = std::str::from_utf8(field)
            .map_err(|_| self.words("The encoded data was not valid for encoding utf-8"))?;
        Ok(text.strip_prefix('\u{feff}').unwrap_or(text).to_string())
    }

    fn words(&self, words: &str) -> Error {
        (self.refused)(words.into())
    }
}

/// A wallet's refusal of a signature check in a reader's variant, its words
/// kept; any other error as it came. The three readers that check a
/// signature through a wallet call it; the overlay advertisement checks its
/// own.
#[cfg(any(feature = "kvstore", feature = "storage", feature = "registry"))]
pub(crate) fn wallet_words(error: Error, refused: fn(String) -> Error) -> Error {
    match error {
        Error::WalletError(words) | Error::WalletRefusal { message: words, .. } => refused(words),
        other => other,
    }
}

#[cfg(test)]
pub(crate) mod cases {
    //! Tokens at and past each edge of a reader's canonical envelope, built by
    //! this crate's PushDrop writer, and a reader's answer to each as one line
    //! of text, so each reader's test pins every refusal's words and class.
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use crate::primitives::PrivateKey;
    use crate::script::templates::PushDrop;
    use crate::script::{op, LockingScript, Script, ScriptChunk};
    use crate::{Error, Result};

    /// The answer as one line: `Ok`, the resource class by its name, or the
    /// refusal's variant and words.
    pub(crate) fn answer<T>(read: Result<T>) -> String {
        match read {
            Ok(_) => "Ok".into(),
            Err(Error::ScriptResourceLimit(_)) => "ScriptResourceLimit".into(),
            Err(error) => format!("{error:?}"),
        }
    }

    fn lock(fields: Vec<Vec<u8>>) -> LockingScript {
        let key = PrivateKey::from_bytes(&[1; 32]).unwrap().public_key();
        PushDrop::new(key, fields).lock()
    }

    fn with_chunk(script: &LockingScript, index: usize, chunk: ScriptChunk) -> LockingScript {
        let mut chunks = script.chunks().to_vec();
        chunks[index] = chunk;
        LockingScript::from_chunks(chunks)
    }

    /// `count` fields of `total` bytes, each at most `field_bytes`, the
    /// first ones full.
    fn filled(count: usize, field_bytes: usize, total: usize) -> Vec<Vec<u8>> {
        let mut left = total;
        (0..count)
            .map(|index| {
                let rest = count - index - 1;
                let take = left.saturating_sub(rest).min(field_bytes).max(1);
                left -= take;
                vec![0x41; take]
            })
            .collect()
    }

    /// The tokens for a reader of `counts` fields, `field_bytes` a field and
    /// `payload_bytes` in all, each named.
    pub(crate) fn envelope_cases(
        counts: &[usize],
        field_bytes: usize,
        payload_bytes: usize,
    ) -> Vec<(&'static str, LockingScript)> {
        let least = counts[0];
        let most = counts[counts.len() - 1];
        let small = |count: usize| lock(vec![vec![0x41]; count]);
        let mut oversized = vec![vec![0x41]; least];
        oversized[0] = vec![0x41; field_bytes + 1];
        let mut at_field = vec![vec![0x41]; least];
        at_field[0] = vec![0x41; field_bytes];
        let reference = small(least);
        let key = reference.chunks()[0].data.clone().unwrap();
        let uncompressed = PrivateKey::from_bytes(&[1; 32])
            .unwrap()
            .public_key()
            .to_uncompressed();
        let mut hybrid = uncompressed.to_vec();
        hybrid[0] = 6 | (uncompressed[64] & 1);
        let mut tag_05 = key;
        tag_05[0] = 5;
        let mut nops = Script::new();
        for _ in 0..2_100_000 {
            nops.write_opcode(op::OP_NOP);
        }
        vec![
            ("too_few_fields", small(least - 1)),
            ("too_many_fields", small(most + 1)),
            ("a_field_over_its_bound", lock(oversized)),
            ("a_field_at_its_bound", lock(at_field)),
            (
                "the_payload_over_its_bound",
                lock(filled(least, field_bytes, payload_bytes + 1)),
            ),
            (
                "the_payload_at_its_bound",
                lock(filled(least, field_bytes, payload_bytes)),
            ),
            (
                "a_field_pushed_long",
                with_chunk(
                    &reference,
                    2,
                    ScriptChunk::new(op::OP_PUSHDATA1, Some(vec![0x41])),
                ),
            ),
            (
                "no_checksig_second",
                with_chunk(&reference, 1, ScriptChunk::new_opcode(op::OP_NOP)),
            ),
            (
                "no_key_first",
                LockingScript::from_binary(&[op::OP_NOP; 3]).unwrap(),
            ),
            (
                "a_hybrid_key",
                with_chunk(&reference, 0, ScriptChunk::new_push(hybrid)),
            ),
            (
                "a_tag_05_key",
                with_chunk(&reference, 0, ScriptChunk::new_push(tag_05)),
            ),
            (
                "many_opcodes",
                LockingScript::from_binary(&nops.to_binary()).unwrap(),
            ),
        ]
    }
}
