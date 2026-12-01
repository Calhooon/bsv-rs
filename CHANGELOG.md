# Changelog

All notable changes to `bsv-rs` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.17] - 2026-12-01

### Security: a number read from outside is judged at full width before it is narrowed (GHSA-r8hf-7x9j-pw25)

- **What was affected.** Five readers took a 64-bit count, index or length from outside and narrowed it to the platform's index before, or instead of, measuring it against its bound. On a 32-bit target (`wasm32`, the production target, where `usize == u32`) such a reader could answer otherwise than on a 64-bit target; a 64-bit target never narrowed and was unaffected. The place that moved a verdict is `OP_CHECKMULTISIG`'s signature count in the default evaluation mode (`src/script/spend.rs`): on a 32-bit target a script that a 64-bit target refuses could be accepted. It is reached only on the default verify path (no feature flag), from a party that hands untrusted script or transaction bytes to a parse-and-evaluate method; under the node's consensus or policy word, or for a pre-Genesis coin, the count is bounded and the place is not reached. The place that moved a reader's answer is the streaming BEEF reader's proof index (`src/transaction/beef_stream.rs`): on a 32-bit target the streaming reader could take an entry as proven where the in-memory reader and a 64-bit target refuse it. Three further places narrowed a value with no verdict change: the numeric shift count of `OP_LSHIFT` / `OP_RSHIFT` (`src/script/spend/fallible.rs`, which also needs an element over a gigabyte), the byte figure named in a script-number overflow refusal (`src/script/spend.rs`, the figure in the text only), and `BigNumber::bit_length` (`src/primitives/bignum.rs`, a length reported past its true value for a number over half a gigabyte).
- **What changed.** Each place measures the value against its bound as a 64-bit value before it is narrowed, and where a narrowing remains it is a checked conversion (`usize::try_from`) that refuses or saturates in the place's own words rather than casting the value down. `OP_CHECKMULTISIG` refuses a signature count that does not fit the platform's index or exceeds the key count, in its existing words. The streaming BEEF reader saturates an index past the platform's range so the proof-index range check refuses it, as the in-memory reader reads it. The shift count is derived from the full-width value before narrowing. `overflow_error` takes a `u64`, so the figure in a script-number overflow refusal is the full one on every target. `BigNumber::bit_length` saturates a length past the platform's index. No public item is added, removed or changed.
- **Verified by.** The change was read on a 32-bit target under the interpreter (`i686-unknown-linux-gnu`), RED before it and green after, and natively; the regression tests that pin each place land on the public line with the follow-up that adds them.
- **Migration.** None. On a 64-bit target no answer and no error text moves; on a 32-bit target each place now answers as a 64-bit target does, which is the answer every reference SDK gives.
- **Notes: cross-SDK parity.** The reference reads each of these as a big integer and bounds it before use, so bringing a narrower target in line with the 64-bit one is parity on every width (bitcoin-sv v1.2.2 `src/script/interpreter.cpp:1519-1552` for the multisig counts, `src/script/script_num.cpp:305-308` for a left shift's result size; `@bsv/sdk` reads the counts and the shift operands as JavaScript numbers, which do not narrow). No row of the divergence list moves.

## [0.8.16] - 2026-11-29

A follow-up security patch closing the residue of 0.8.15's 64-byte merkle-ambiguity fix (GHSA-jjhc-7hvh-c3hm): the first patch skipped the proof claim's consistency check for a 64-byte entry, so a false claim with verifying inputs was no longer refused at the whole-bundle and streaming verifiers; the public words describing an entry's proof still reported a proof for an entry the verifier set aside; the BEEF link door (`from_beef` and its siblings) attached a merkle path to a carrying 64-byte entry and dropped its proven source, so a caller reading the linked `Transaction::merkle_path` took "proven" for an entry the crate set aside; and the identity lookup-evidence walk — which 0.8.15 did not reach — still took a 64-byte ancestor named by a BUMP as confirmed.

**Breaking since 0.8.15.** None. Two public items are added — `BeefTx::proof_vouches` (the predicate was `pub(crate)`) and `BeefTx::bump_index_as_written` — and nothing is removed or changed; a `0.8.15` pin moves to this release on `cargo update`. `cargo-semver-checks` reports no breaking change.

**Behaviour since 0.8.15.** Four things an untrusted bundle could make wrong are closed:
- a 64-byte entry whose named proof does not carry it at its lowest level, or names no bump, is refused again (`TxidNotInBump`/`BumpIndexNamesNoBump`) — the consistency of the claim is judged before the ambiguous-length rule, at the whole-bundle verify (`verify_valid`/`verify_structure`) and the streaming reader, through one shared helper;
- the public proof words answer through the rule: for a set-aside entry `BeefTx::has_proof`, `BeefTx::bump_index`, `Beef::find_bump`, the decoder's `Element::Tx { bump_index }` each answer as for an entry with no proof;
- the BEEF link door — `Transaction::from_beef`, `from_atomic_beef`, `Beef::find_atomic_transaction` and their siblings — attaches no merkle path to a 64-byte entry and links that entry's inputs as it does for an entry with no proof, so after linking `Transaction::merkle_path` is `Some` only where the proof vouches and the proven source is no longer dropped;
- the identity lookup-evidence walk (behind the `identity` feature) no longer stops at a 64-byte ancestor a BUMP names: it requires that ancestor's parents like any unconfirmed transaction's. 0.8.15 patched the SPV/BEEF proof doors but not this walk.

**Migration.** None for an honest caller (an honest payment is never 64 bytes). A caller that reads an entry's own proof words — or the linked `Transaction::merkle_path` — to decide "proven" is now correct; the one predicate to ask is `BeefTx::proof_vouches`, and the index exactly as the bytes carry it is `BeefTx::bump_index_as_written`.

**For dependents.** A wallet or overlay intake that books "confirmed / already mined / do not broadcast" from an entry's own proof words (`has_proof`, `bump_index`, `find_bump`, the decoder element) or from the linked `Transaction::merkle_path` is right with no change, where 0.8.15 could book a 64-byte entry it treated as unproven as confirmed and never broadcast it. A consumer that walks a bundle or the stream itself and judges an entry's claim reads `bump_index_as_written()` for the index exactly as the bytes carry it (for an entry of the ambiguous length `bump_index()` answers none whatever the entry claims).

### Security: the 64-byte merkle-ambiguity residue — the false claim is refused again, the proof words and the link door answer through the rule, and the identity evidence walk is reached (GHSA-jjhc-7hvh-c3hm residue)

- **What was reachable.** 0.8.15 set a 64-byte entry aside (CVE-2017-12842) by skipping the whole bump block for it — including the consistency checks — so the proof doors no longer judged whether the entry's named bump carried it. Four things followed. First, a 64-byte entry whose bump did NOT carry its txid, or whose index named no bump, was no longer refused at `Beef::verify_valid`/`verify_structure` or the streaming reader: it was judged as an unproven transaction, and with its inputs present and verifying it reached a valid verdict, where 0.8.14 and both reference SDKs refuse the false claim. Second, the public words that describe an entry's proof still reported a proof for an entry the verifier had set aside: `BeefTx::has_proof` returned true, `BeefTx::bump_index` returned the index, `Beef::find_bump` returned the bump, the decoder's `Element::Tx { bump_index }` carried the index — while the one function that knew better (`proof_vouches`) was `pub(crate)`. Third, the BEEF link door (`Beef::add_input_proof`, reached through `Transaction::from_beef`, `from_atomic_beef`, `Beef::find_atomic_transaction` and their limited/budget/subject siblings) attached the BEEF's BUMP to a carrying 64-byte entry and did not descend its inputs, so the returned `Transaction::merkle_path` was set and the proven source was dropped: a caller reading that raw field after a valid verdict took "proven" for an entry the crate had set aside. An embedder whose intake reads an entry's own proof words, or the linked `Transaction::merkle_path`, rather than the verify verdict, to decide "confirmed / do not broadcast" could book a 64-byte entry the verifier treated as unproven as confirmed and never broadcast it (CWE-345, an integrity record, not a payment: no ordinary payment is 64 bytes — a 1-in-1-out transaction of 64 bytes has a 4-byte scriptPubKey, no standard template, and an empty scriptSig that carries no signature). Fourth, the identity lookup-evidence walk (`src/identity/evidence.rs`, behind the `identity` feature) stopped requiring an entry's parents as soon as a BUMP of the evidence BEEF named its txid, with no 64-byte guard — so a forged 64-byte ancestor named by a BUMP was taken as confirmed there; 0.8.15's fix reached the SPV/BEEF proof doors but not this walk (the advisory's "whole class closed on the stable line" was too strong for this door). Reachable on the caller's default path with no feature flag (the proof doors and the link door) and behind `identity` (the evidence walk).
- **What changed.** The claim's consistency is judged BEFORE the ambiguous-length rule at every proof door, through one shared helper `transaction::proof_ambiguity::classify_proof_claim` (an arch test asserts the bump-index doors call it): a 64-byte entry whose named bump does not carry its txid, or names no bump, is refused with the existing `Kind::TxidNotInBump`/`BumpIndexNamesNoBump` (and `Reason::` on the stream), whatever the length, and only a consistent claim of the colliding length is set aside — the entry judged as unproven, as 0.8.15 intended. The transaction door (`Transaction::verify`) refuses a 64-byte transaction whose own merkle path does not bind its txid in the `MerklePath::compute_root` words every version used, before setting it aside. The public words answer through the rule: `BeefTx::has_proof` and `BeefTx::bump_index` return as for an entry with no proof for a set-aside entry, `Beef::find_bump` returns `None`, the decoder's `Element::Tx { bump_index }` answers `None` (the crate's own verifiers fold the as-written index through a private `next_raw`); a valid verdict returns every proof's root, exactly as every published version does, and the streaming cursor's bytes are unchanged. The BEEF link door reads the same rule: `Beef::add_input_proof` attaches no merkle path to a 64-byte entry and links its inputs as an unproven entry's, so after `from_beef` (and `from_atomic_beef`, `find_atomic_transaction` and their siblings) the linked `Transaction::merkle_path` is `Some` only where the proof vouches and the proven source is linked rather than dropped; this crate declines the merkle path for the colliding length alone, as it does at the verify doors. `BeefTx::proof_vouches` is made public — the one predicate for "proven" — and `BeefTx::bump_index_as_written` exposes the index exactly as the bytes carry it, so the writers are unchanged and a round trip of a bundle's bytes is identical. The identity lookup-evidence walk now reads the shared rule: a 64-byte entry a BUMP names is judged as unconfirmed there too (`find_bump` returns `None` for it, and the walk's own `&& !is_ambiguous_merkle_leaf(...)` guard — the one the 0.9 prerelease carried — is added), its parents required.
- **Pinned by.** `tests/proof_sixty_four_byte_false_claim_witness.rs` (built by the crate's own codec and a mock tracker; RED on 0.8.15): a 64-byte entry whose named bump does not carry it, or names no bump, is refused at `verify_valid`, `verify_structure`, the streaming reader and `Transaction::verify`; the public proof words of a set-aside entry answer as for an entry with no proof; a valid verdict (in-memory and streaming) returns every proof's root, and a bundle whose set-aside entry names a proof the chain does not carry is refused as every published version refuses it; the decoder element hides the index; a bundle with a set-aside entry round-trips identically. `tests/proof_sixty_four_byte_link_witness.rs` (RED on 0.8.15) pins the link door: a linked 64-byte subject and a depth-two ancestor carry no path and their proven source is linked, a walk of the linked tree yields no 64-byte entry with a path, the stub of a repeat-spent 64-byte parent carries no path, and the writer carries no index for a linked 64-byte entry and writes its source along. `tests/proof_sixty_four_byte_predicate_witness.rs` pins the predicate and `bump_index_as_written`, and `tests/arch_proof_doors_classify.rs` the shared helper, the link-door guard, and a counted allowlist over `src/` of every site that assigns a path from a bundle or reads the as-written index (so a new such door fails until it is named). The identity evidence walk's 64-byte guard is pinned by that module's own tests. The honest cell — a consistent 64-byte entry whose input source is present verifies as unproven — stays as 0.8.15 shipped it.
- **Migration.** See the version summary. No honest answer moves; a 65-byte transaction and every honest bundle are unchanged.
- **Notes: cross-SDK parity.** Both references refuse the false claim (TS `#verifyBumpIndexLeaves` returns `false` → `verifyValid` is invalid; Go `verifyValid` returns `(false, nil)`), and both return every proof's root for a valid bundle, as this crate does. The rule for an entry of the length that collides with a merkle inner node is this crate's at the SPV/verifier layer, where such a transaction is valid at consensus and a merkle proof has no committed transaction count to bind its depth. No row of the divergence list moves.

## [0.8.15] - 2026-11-28

### Security: the script chunk walkers bound an `OP_PUSHDATA4` length against the bytes present, closing a 32-bit `wasm32` abort on a crafted script

- **What was reachable.** `Script`'s two chunk walkers — `parse_chunks` (behind `chunks()`, `len()`, `is_empty()`, `to_asm()`, every template decode, and `Spend::new`/`with_transaction`, so behind `Transaction::verify` for each unproven input) and `truncated_push_index` (behind `truncated_push()`) — read an `OP_PUSHDATA4` length as a full 32-bit value (up to `0xffff_ffff`) and formed `pos + len` before clamping it to the script's length. On a 32-bit target (`wasm32`, the production target, where `usize == u32`) that sum wraps for a length near `u32::MAX`: `parse_chunks` sliced a reversed range and `truncated_push_index` over-read, so a crafted five-byte script aborted the process (a panic is an uncatchable abort on `wasm32`) — `parse_chunks` in release and debug, `truncated_push_index` in debug (release returned a wrong index). Reachable from any party that hands untrusted script or transaction bytes to a parse-requiring method, on the default parse/verify path (no feature flag). A 64-bit target never wrapped and was unaffected.
- **What changed.** Both walkers now bound the declared push length against the bytes remaining through two shared, width-generic helpers (`push_end`, `push_overflows`, `src/script/push_bounds.rs`) that never form `pos + declared`; every push arm and the truncated-push check pass through them, so a new arm cannot reintroduce the sum, and the data slice stays the plain `bytes[pos..end]` that `push_end`'s clamp keeps in bounds. No API or type change.
- **Pinned by.** `src/script/push_bounds.rs` tests: the helpers are driven at `u32` (the production target's index width) on a 64-bit host — a near-`u32::MAX` length clamps and reads as a truncated push rather than wrapping — and the public door parses a crafted five-byte `OP_PUSHDATA4` to one empty-data chunk with `truncated_push() == Some(0)`. RED before the change at `u32` width (the plain forms panic or wrap); reproduced on `wasm32` as a build of the parse-requiring door (an abort before, a clean return after).
- **Migration.** None. For every push that fits the index type the bounded forms equal the plain ones, so no in-range parse moves; an over-declared push clamps to the bytes present on every target, the result a 64-bit target already produced.
- **Notes: cross-SDK parity.** This crate's shared `primitives::encoding::Reader` (every transaction/BEEF/EF/wire parser) and the sighash subscript walker already bounded a length against the bytes remaining; the two hand-rolled script-chunk walkers did not, and now do. No row of the divergence list moves.
### Security: the identity resolve doors show a certifier's vouching badge only for a verified, anchored certifier

- **What was reachable.** The three badged identity resolve doors (`resolve_by_identity_key`, `resolve_by_attributes`, `query` in `src/identity/client.rs`) built a caller's `DisplayableIdentity` with a hardcoded trusted-certifier badge — "certified by SocialCert", an icon and a link to socialcert.net, `CertifierInfo` trust 5 — for ANY record a lookup returned, whatever key actually signed it. `parse_output_to_certificate`'s Step 9 set that `CertifierInfo` as a constant and `parse_identity` wrote the badge from it; `VerifiableCertificate::verify()` confirms only that the key NAMED as certifier signed its own attributes, not that it is a certifier this crate recognizes. An untrusted lookup host (SLAP/SHIP over HTTP, the threat model of the overlay-trust fixes), or any party holding a fresh key, could serve a self-authored record — subject its own key, certifier its own key, fields of its choosing — and have the caller shown it as a SocialCert-vouched identity; through the attribute door a caller searching a name was handed that party's key as the named person, so-badged. Reachable on the default read path (no feature flag beyond `identity`), any wallet including `ProtoWallet::anyone()`. The two `discover_*` doors hand a raw certificate with no badge and were not affected.
- **What changed.** `parse_output_to_certificate` Step 9 names the certifier — the SocialCert `CertifierInfo`, trust 5 — only when the verified certificate's certifier is the one key this crate anchors on (`DEFAULT_SOCIALCERT_CERTIFIER`), the equality checked after `verify()` so an author cannot name it without its signing key; every other record takes the neutral `CertifierInfo::default()` ("Unknown Certifier", trust 0). `parse_identity`, the one builder every badged door's `DisplayableIdentity` flows through, renders a certifier-claiming type's badge (label, icon and click URL) only for an anchored certifier and otherwise the neutral `DefaultIdentityValues` badge, so no part of the badge — including the per-type click URL, a constant `parse_identity` never took from the certifier — points to an authority nothing checked. The anchor decision and the per-type badge override are two pure functions in `src/identity/badge.rs`, the sole site that mints the vouching label; the door file calls them. No public API or type change; the badge is a value inside the existing `DisplayableIdentity`.
- **Pinned by.** `tests/identity_certifier_anchor_1118s.rs` (hermetic, an in-process `ls_identity` resolver on an `.invalid` host, every token built by this crate's own writers): a self-authored record of a non-anchored certifier carries no vouching badge at `resolve_by_identity_key`, `resolve_by_attributes` and `query`; an attribute search for a party-chosen name is answered with that party's key unbadged; a record whose readable field names the authority is still unbadged; a record naming the anchored certifier's KEY without its signature is refused; a record the anchored certifier signed keeps its badge byte for byte (the honest case); the unanchored click URL points to the unknown-identity page; and the vouching `CertifierInfo` is minted at one guarded place. `src/identity/badge.rs` unit tests pin the anchor mapping and the neutralisation of each of the seven certifier-claiming kinds, each red when its kind is dropped. RED on a scratch copy of the tip before the fix (five of the pins), and each added check mutated by hand fails a named pin.
- **Migration.** None for an honest caller on the default doors: a record genuinely certified by SocialCert is shown exactly as before. A record genuinely certified by some OTHER real authority, or a caller that asks the overlay for a different certifier, now shows the neutral "Not verified by anyone you trust." badge (trust 0) in place of the previously fabricated SocialCert badge; such a caller trusts the identity key directly, or names the certifier it recognizes. No API or type change; a `=` pin moves by the version alone.
- **Notes: cross-SDK parity.** The reference SDKs resolve identities through the user's trusted wallet, which labels the certifier from that user's own trust settings; this crate resolves against the overlay and holds no trust settings, so it anchors on its single known certifier and shows no vouching label for any other — a truthful under-claim, recorded as one line in the root `CLAUDE.md` divergence list. No existing row moves.

### Security: the identity resolve-by-key door reads every output and binds the returned record to the asked key

- **What was reachable.** `IdentityClient::resolve_by_identity_key` and the revelation finder in `revoke_certificate_revelation` (`src/identity/client.rs`) read only the first output of a lookup answer. A dishonest `ls_identity` lookup host, discovered and ranked first in the resolver's aggregate, could place at position 0 an output that fails certificate parsing (or, for the revocation finder, a transaction without the configured output) and suppress an honest record at a later index, so the resolve returned `None` and the revocation failed (availability); and the key door returned the first output's record whatever key it was for, so the host could answer a query about one key with a validly subject-signed record of ANOTHER key, returned as the asked identity (query binding). Reachable on the default read path (no feature flag beyond `identity`). A non-verifying output is dropped, so a host cannot forge an accepted identity — this is availability and query binding, not certificate forgery.
- **What changed.** `resolve_by_identity_key` reads every output of the answer and returns the first that parses to a certificate whose subject is the asked key; the revelation finder reads every output and uses the first whose transaction yields the configured revelation outpoint. The return shape is unchanged (`Option`). The 0.9 line closed both by its list-returning resolve (#737, a breaking `Option`→`Vec` change not back-ported here).
- **Pinned by.** `tests/identity_resolve_selection_1118s.rs` (hermetic, an in-process resolver on an `.invalid` host): an honest record behind a non-parsing output at position 0 is still found; a record whose subject is not the asked key is not returned; an honest record of the asked key still resolves; the revelation finder skips an output without the configured index. RED on the tip before the fix (three of the four).
- **Migration.** None for a caller reading an honest host's answer to a by-key query: the asked key's record is returned as before. A caller that relied on `resolve_by_identity_key` returning a record of a different key than it asked for no longer receives one.

### Security: the identity resolve doors authenticate a revelation token and admit its evidence before reading its certificate, and the writer publishes the token the reader reads

- **What was reachable.** `IdentityClient`'s two `ls_identity` parsers (`parse_output_to_certificate`, `parse_output_to_verifiable_certificate` in `src/identity/client.rs`) read the first field of ANY lookup output whose certificate's own certifier self-signed it, then handed the caller a `DisplayableIdentity` badged "certified by SocialCert, trust 5". The certifier field is taken from the overlay's answer and `VerifiableCertificate::verify()` only confirms that THAT certifier signed, with no check that the subject authored the revelation and no transaction-evidence check. An untrusted lookup host (SLAP/SHIP over HTTP, the same threat model as the published overlay-trust advisories) could therefore mint a certificate — subject a target key, certifier its own key, fields of its choosing — and have `resolve_by_identity_key`, `resolve_by_attributes`, `query`, `discover_certificates` and `discover_certificates_by_type` present it to the caller as a vouched-for, trusted-certifier identity. Reachable from an untrusted lookup host on the default read path (no feature flag beyond `identity`), any wallet including `ProtoWallet::anyone()`.
- **What changed.** Both parsers now run the reference's two reader checks before reading the certificate, at one place every resolve door passes:
  - the subject-revelation authentication (`src/identity/client_token.rs`, `token_envelope.rs`): the token must be the subject's signed revelation — a canonical two-field lock-before PushDrop, locked with the subject's key for the anyone wallet under the client's protocol and key ID, its second field the subject's signature over the first (`ts-stack@edf6e03` `IdentityClient.ts:773-815`, `wallet-toolbox/identityUtils.ts:497-559`). A party that does not hold the subject's private key cannot forge the signature, so another key's certificate from an untrusted host is skipped;
  - the transaction-evidence admission (`src/identity/evidence.rs`): the lookup output's BEEF must pass the reference's `parseEvidence` and unconfirmed-graph walk with its resource limits (`TransactionEvidence.ts:93-201`, `identityUtils.ts:600-634`); invalid evidence skips the output, a limit refuses the discovery in the reference's words.
  And `publicly_reveal_attributes` (`src/identity/reveal.rs`) now writes that signed two-field token — the certificate JSON and the subject's signature over it, locked with the subject's key for the anyone wallet with `forSelf` true (`IdentityClient.ts:501-509`) — where it wrote an unsigned one-field token the reference's reader and this reader refuse, so this crate's writer and its reader agree. No public API or type changed.
- **Pinned by.** `tests/identity_token_auth_1118e.rs` (hermetic, an in-process resolver on an `.invalid` host, every token built by this crate's own writers): a forged any-certifier token refused at all five resolve doors; the subject's authenticated revelation read through both parsers and the four one-change tokens (wrong locking key, non-subject signature, one field, three fields) skipped; an honest subject-signed token still read, its non-anchored test certifier now carrying the neutral default badge (where 0.8.13 returned a SocialCert label), the certifier-anchor residual this clause described now closed by this release's identity-badge fix; a well-formed token in an unproven transaction with no inputs refused by the evidence check. `src/identity/reveal.rs` pins that the token the writer builds satisfies every check the reader runs; `src/identity/evidence.rs` pins the evidence walk's bounds (1 MiB, 256 transactions, 4096 inputs, 256 KiB of script) and its graph checks (an absent parent, one outpoint spent twice). RED on a scratch copy of the tip before the fix.
- **Migration.** None for a caller reading honest overlay answers (the reference-format two-field signed revelation real wallets publish is read exactly as on 0.8.13), and none for a caller that both publishes and resolves through this crate (its writer now publishes the token its reader reads). A one-field identity token published by an earlier version of this crate's writer is refused by this release's reader, as it is by the 0.9 line's reader and the reference's; a publisher republishes through this release's writer, or resolves such a record through the trusted wallet's discovery, for it to be read.
- **Notes: cross-SDK parity.** The reader now follows the reference's discovery (the toolbox authenticates and admits a published token; TS/Go delegate the resolve to the trusted wallet, which this crate does not), and the writer publishes the reference's signed two-field token.
### Security: a transaction of the 64-byte length that collides with a merkle inner node is never taken as proven by its path; it is judged as an unproven transaction at every proof door (CVE-2017-12842)

- **What was reachable.** A transaction that serializes to exactly 64 bytes has a txid (double SHA-256) taken the same way a merkle inner node's is — an inner node is two concatenated 32-byte child hashes, also 64 bytes — so such a transaction's id cannot be told from a merkle inner node. The SPV/BEEF proof doors bound a transaction to a block only by its txid appearing as a merkle path's level-0 leaf, then confirmed the path's root against a chain tracker, and no door measured the proven transaction's length (the tracker exposes no block transaction count to bind the path's depth). A 64-byte transaction whose bytes equal a real inner node's two children could therefore be presented with a path shorter than the real tree and accepted as proven. An embedder that trusts a proven entry without re-running its scripts accepted a transaction never in the block as confirmed. Reachable on the caller's default path with no feature flag at `Transaction::verify`, `Beef::verify_valid`/`verify_structure`, and the streaming verifier `verify_stream` (and `verify_stream_structure`/`_two_pass`/`_async`).
- **What changed.** One rule, read at every door that holds a proven transaction's bytes: a transaction of this length is never taken as PROVEN by its merkle path (`transaction::proof_ambiguity::is_ambiguous_merkle_leaf`, `AMBIGUOUS_MERKLE_LEAF_LEN = 64` — the single place the doors share). The path offered for it is simply not used; the entry is judged exactly as an UNPROVEN transaction is, by each door's own rules and with each door's own answers — its inputs' sources must be present and verify. A forged entry of this shape (its serialized input prevout pinned by its own bytes to a value no supplied source can carry without a second preimage) then meets the door's own answer for an unproven transaction whose input names no reachable source: `Transaction::verify` returns `Error::TransactionError` (the input has no source transaction); `Beef::verify_valid`/`verify_structure` return the existing `Kind::InputNamesNoElement`; `verify_stream` returns the existing `InputNamesNoElement`. No new public refusal name is added, so the streaming and structure doors are closed here too — not just the two bytes-holding verdict doors — with no breaking change. A door that holds only a hash (`MerklePath::compute_root`, the chain tracker's `is_valid_root_for_height`) holds no bytes to measure and is unchanged (the hash-only residual, preimage-bounded).
- **Pinned by.** `tests/proof_sixty_four_byte_leaf_unproven_witness.rs`, built by this crate's own codec and a mock chain tracker of the test's own making (no network, no clock, no path dependence): a forged short proof of a 64-byte transaction is refused at `Transaction::verify`, `Beef::verify_valid`, `verify_structure` and `verify_stream`; a genuine 64-byte transaction verifies when its input's source is supplied and proven, and is refused with its proof alone; a transaction one byte longer still verifies and validates at every door (nothing taken from an honest caller of another length); a 64-byte entry carried as raw bytes alone is refused by the same rule read from its raw bytes; and a 64-byte transaction's id is shown to equal the crate's own merkle parent of its two byte-halves. RED on a scratch copy of the tip before the rule.
- **Migration.** A caller that honestly proved a 64-byte transaction — unusual, but valid on this chain — now sees it treated as unproven: supply its input's source to verify it (the way any unproven transaction's is supplied), rather than its merkle proof alone. An honest caller of any other length sees the same values, errors and verdicts.
- **Notes: cross-SDK parity.** The rule is this crate's at the SPV/verifier layer, where a 64-byte transaction is valid at consensus and a merkle proof has no committed transaction count to bind its depth. No row of the divergence list moves.
### Security: PublicKey::from_bytes refuses a SEC 1 tag 05 compact key, as the reference's Point.fromDER does

- **What was reachable.** `PublicKey::from_bytes` handed its bytes straight to k256, which reads a SEC 1 tag `05` as a compact point: `from_bytes(05 || x)` returned the key `02 || x`. A non-canonical key whose first byte is `05` was reinterpreted as a valid compressed key, where the reference's `Point.fromDER` reads only the prefixes `02`, `03`, `04`, `06`, `07` and refuses every other as `Unknown point format` (`ts-stack@edf6e03` `Point.ts:303-325`). `from_bytes` is the crate's single byte-to-key door, so every site that reads an outside-supplied key through it inherited the reinterpretation: `PublicKey::from_hex`, `PushDrop::decode` in both lock positions, `compat::ecies::bitcore_decrypt` and `electrum_decrypt`, and the sibling-module readers (`messages::verify`/`decrypt`, `Certificate::from_binary`, the wallet wire counterparty, the kvstore token controller) where a `05`-tagged key was read as the `02`-key — a key-identity malleability (a recipient match, a signer or a controller attributed to `02 || x` when the bytes presented were `05 || x`). Reachable from outside on the caller's default read path (no feature flag beyond the module's own). The node refuses a `05`-tagged key too (`bitcoin-sv` v1.2.3 `src/pubkey.h:54-58`, `GetLen(0x05) = 0`).
- **What changed.** `src/primitives/ec/public_key.rs`: `from_bytes` refuses a leading `05` byte before k256 reads it, returning `Error::InvalidPublicKey("Invalid public key encoding: unknown point format")`. The guard is at the one root door, so every site above refuses the `05` form through it, in the crate's own `InvalidPublicKey` words. No API, type, signature or default changes. Other tags k256 already refuses (`00`, `01`, `06`, `07`, …) keep k256's words.
- **Pinned by.** `tests/primitives_sec1_tag05_witness.rs` (6 tests, all RED on a scratch copy of the tip before the fix): `from_bytes` refuses `05 || x` and does not return `02 || x`; `from_bytes`/`from_hex`, `PushDrop::decode` in both positions, and `bitcore_decrypt` refuse the recorded `05` inputs; `Certificate::from_binary` (a sibling module) refuses a `05` subject and certifier through the same root; and a crate-written encrypted message whose recipient field is forged to a `05` tag — accepted and decrypted before the guard when the recipient's key is even-Y — is refused at the root after it. Against `tests/vectors/sec1_tag_05_550.json` (14 reference-recorded cases, `tests/support/sec1_tag_05_550.mjs`, Node v22.18.0).
- **Migration.** None for an honest caller: a canonical `02`/`03`/`04` key parses as before, and a `05`-tagged key — which the node and the reference both refuse — is now refused here too (the same `InvalidPublicKey` class, never read as a different error). A dependent that matched on the previous success of a `05` key, if any, receives `InvalidPublicKey`.
- **Notes: cross-SDK parity.** The verdict matches `Point.fromDER` at every site: a `05` key is refused. The per-site error wording and error frame the 0.9 line hands back at the wire counterparty, the kvstore reader and the two message recipient comparisons are not carried on this line; each stable site forwards the primitives-root `Invalid public key encoding: unknown point format`, the words `from_hex` already returned for a byte shape it does not parse. No row of the divergence list moves.

### Security: P256PublicKey::from_bytes refuses a SEC 1 tag 05 compact key, the P-256 sibling of the secp256k1 root door

- **What was reachable.** `P256PublicKey::from_bytes` (`bsv_rs::primitives::p256`) handed its bytes straight to the `p256` SEC 1 reader, which reads a tag `05` as a compact point: `from_bytes(05 || x)` returned the key `02 || x`. A non-canonical P-256 key whose first byte is `05` was reinterpreted as a valid compressed key — the same shape as the secp256k1 `PublicKey::from_bytes` door above (#550). The P-256 key parser is a public item an embedder can hand outside bytes to directly (no path inside the SDK feeds it outside bytes, but it is a reachable public API), so it is closed on both lines. The reference refuses the `05` tag: `Secp256r1.pointFromHex` reads only `02`/`03`/`04` and raises `Invalid point encoding` on every other prefix (`ts-stack` `Secp256r1.ts:91-107`; its own test asserts `pointFromHex('05abcdef')` raises).
- **What changed.** `src/primitives/p256.rs`: `from_bytes` refuses a leading `05` byte before the `p256` reader, returning `Error::InvalidPublicKey("Invalid public key encoding: unknown point format")`, the same words as the secp256k1 root door. `from_hex` reads through `from_bytes`, so it refuses the `05` form too. No API, type, signature or default changes.
- **Pinned by.** `tests/primitives_p256_tag05_witness.rs` (4 tests, 3 RED on a scratch copy with the guard removed): `from_bytes` refuses `05 || x` and does not return `02 || x`; the refusal carries the point-format words; `from_hex` refuses the `05` form; a canonical compressed (`02`/`03`) and uncompressed (`04`) key still parse. Every fixture is built by the crate's own P-256 writer.
- **Migration.** None for an honest caller: a canonical `02`/`03`/`04` P-256 key parses as before, and a `05`-tagged key — which the reference refuses — is refused here too (the same `InvalidPublicKey` class, never read as a different error). A dependent that relied on the previous success of a `05`-tagged P-256 key, if any, receives `InvalidPublicKey`.
- **Notes: cross-SDK parity.** The verdict matches `Secp256r1.pointFromHex`: a `05` key is refused. The wording is the crate's own (`Invalid public key encoding: unknown point format`, uniform with the secp256k1 door), where the P-256 reference raises `Invalid point encoding`. No row of the divergence list moves.
### Security: the auth readers compare a length to the bytes remaining, so a crafted length no longer wraps the bounds check and panics (Calhooon/bsv-rs#108, advisory pending)

- What was wrong. `Certificate::from_binary`'s reader checked `pos + n > len`, and `HttpRequest::from_payload` and `HttpResponse::from_payload` checked `cursor + len > payload.len()`, with the length taken from the input: the sum wrapped (the certificate's length on every target, the HTTP fields' length on a 32-bit target), the check passed and the slice panicked. A panic on input is an abort on `wasm32`, the production target, that nothing catches (`SECURITY.md`, `CLAUDE.md` rule 5). Every published stable version through 0.8.13 reads this way.
- The reach. A certificate is a peer's bytes — `Certificate::from_binary` is the public decoder a caller runs on a received certificate — and the HTTP readers decode the BRC-104 General-message wire. Availability only: a bounded single-call abort, no verdict moves. The crate's own transports decode a received certificate through `serde_json`, not this reader, and no current dependent hands either door untrusted bytes; the HTTP sum wraps only on `wasm32`. The workaround on an affected version is to refuse a length the remaining bytes cannot hold before calling the door.
- The fix. Each reader compares a length to the bytes remaining, never `pos + n`; takes the slice through `get`; and refuses a varint length that does not fit `usize` rather than reading a shorter one. The certificate reader's refusal is `Error::ReaderUnderflow`, as for any short read; the HTTP readers keep their `Error::AuthError` texts. A valid certificate or payload parses as before. This is a backport of the prerelease line's #108.
- The tests. `tests/auth_reader_bounds.rs` (10): the issue's 189-byte input and a constructed `usize::MAX - k` through `Certificate::from_binary` are refused with `ReaderUnderflow`, RED (a panic, debug and release) on the pre-fix tree; the HTTP method, path, search, headers and body refuse a length that wraps or is read shorter on a 32-bit target; the three 32-bit-only length conversions (the certificate length cap, the HTTP field bound, the header-count saturation) are pinned by the same arithmetic at `u32` width, which the pre-fix form wrapped or truncated; and a valid certificate and valid request and response payloads parse unchanged. The certificate reader's three defensive belts (saturating `remaining()`, `get`-guarded `read_bytes` and `read_remaining`) each have a unit test in `certificate.rs` that reaches it with the cursor past the end.
- Migration. None for an honest caller: a valid certificate or payload parses byte for byte as before. A caller that passed a crafted length now gets an `Err` where the call panicked.
## [0.8.14] - 2026-11-28

### Security: the Peer client receive path verifies a message's signature, session and identity before it reaches a caller

- **What was reachable.** `Peer::start` — the documented client-side receive setup — installed a transport callback that handed an incoming `General` message to a `listen_for_general_messages` listener, a `CertificateRequest`/`CertificateResponse` to its listener (the attached certificates not validated), and completed the handshake from an `InitialResponse` (marking the session authenticated with the claimed identity), **without checking the message's signature, its session, the sender's identity or the nonce**. The verifying code existed (`handle_incoming_message`, used by `start_server`), but the documented client path bypassed it, and every transport — `SimplifiedFetchTransport`, the WebSocket and Socket.IO transports — delivers through that callback; the HTTP transport even defaults an unsigned response's identity to the expected server's key. A session's counterparty, or a transport-position attacker, could therefore hand a client forged "authenticated" content attributed to the peer identity the client meant to authenticate — server-identity authentication and message integrity on the receive side were void on this path. Default path, no feature flag; every published stable version through 0.8.13 carries it.
- **What changed.** `Peer::start` now routes every incoming message through `handle_incoming_message`, the one verifying path both roles share (`start_server` calls `start`), as the reference's `Peer` has one. The initial response and general messages are verified in the reference's order and words (`Peer.ts:886-930`, `:1270-1314`): the echoed nonce is this wallet's, its session exists, the responder (or sender) is the pinned (or authenticated) peer, the signature verifies, the message nonce is present; the certificate paths verify as they already did on the server path. `initiate_handshake` pins the identity it is given and drops a failed handshake's session; the callback holds its transport weakly, so a dropped Peer is freed. No public API or type change — only the private fields of `Peer` changed shape.
- **Pinned by.** `tests/auth_peer_start_verifies.rs`: nine forged variations that reached a listener or completed a handshake before — an absent, altered or foreign-key signature, a foreign or absent echoed nonce, a first message with no session, a forged initial response, and forged certificate request and response — are refused; an honest two-peer exchange still delivers a `General` unchanged. RED on a scratch copy of `5c56ac73` before the change (9 of the 11 tests). Three further tests pin the identity and signature checks in isolation on a real authenticated session (so each reaches the check rather than being refused at the echoed-nonce/session stage first): a `General` whose claimed identity is not the session's authenticated peer — though validly signed by the key it claims — never reaches the listener; a handshake asked toward one identity is refused when the honest response proves another, and stores no session; a `General` not signed by the session's peer is refused. Each is RED on `5c56ac73`, and with its own check removed that test fails while the other two stay green.
- **Migration.** None for an honest caller: an honest, correctly-signing peer's handshake, general messages and certificates are delivered unchanged, byte for byte. A caller that used `start()` as a server (relying on it ignoring `InitialRequest`) now has `start()` accept and verify handshakes, the same as `start_server()`. A caller that matches on error text sees new `Error::AuthError` messages on a refused forged message (the same error class the receive path already returned). An operator who deploys servers and clients at different versions is unaffected: an honest server and an honest client interoperate across this change in either order. What the caller still owns: name the identity key you were configured with when you open a session (`to_peer`/`get_authenticated_session`/`request_certificates`) — the key you already trust for this peer, learned out of band; the handshake then completes only if the far end proves it. A session opened with no key named binds to whoever answers (the far end names its own identity), and a key taken from the counterparty's own answer pins nothing. One general-message listener fires for every session; read its `sender` to tell authenticated peers apart.
- **Notes: cross-SDK parity.** This conforms to the reference, which verifies a received message on one path for both roles before it reaches a caller (TypeScript `ts-stack` `packages/sdk/src/auth/Peer.ts`, `#handleIncomingMessage` and `processGeneralMessage`; the other reference SDK the same). The stable client path did not — a defect of this crate alone, already fixed on the 0.9 line as #353. The 0.9 line additionally claims each message nonce once (#445) and exchanges certificates in the handshake (#362-364); those are receive-side behaviour beyond the signature-and-binding checks this patch ports, and the 0.9 change ships them bundled with the certificate-exchange and validation-wait that move an honest handshake's wire and timing, so they are not ported here (porting them would change what an honest peer gets). The consequence is a stated limit of this line, not a silent one: the BRC-103 repeated-message guard is not met — a validly-signed message replayed verbatim is delivered again while its session is live (a replay is refused once the session is replaced or removed, its nonce no longer naming a session), so a listener must be idempotent; and `is_authenticated` does not imply certificates were validated. Both are closed on the 0.9 line (#445, #362-364). This is a higher-bar matter than the class this patch closes (it needs a captured valid message, not a forgery). No divergence row of the reference's is introduced; the reference is correct.

### Security: the default evaluation mode refuses the SIGHASH_CHRONICLE hash-type bit at transaction version 1, as the reference and the node do (#397)

- **What was reachable.** In the default evaluation mode (`Spend` without a flag word — the mode `Transaction::verify`, `verify_stream` and `AsyncStreamVerifier` run on outside input), the signature-encoding check admitted the `SIGHASH_CHRONICLE` (`0x20`) hash-type bit at every transaction version. The reference refuses it below version 2 (`#isRelaxed()` is `transactionVersion > 1`, `ts-stack@edf6e03` `Spend.ts:319-321`, `:338-341`, `:586-591`), and the node refuses it outside the Chronicle era under STRICTENC (`interpreter.cpp:296-303`, `SCRIPT_ERR_ILLEGAL_CHRONICLE`). A version-1 input whose signature carried the Chronicle bit and verified over the original digest was therefore accepted where the network rejects the transaction — a consensus false-valid on the caller's default read path, the same class as the published pre-Genesis advisories. Reachable from an untrusted transaction at the overlay submit door and the payment middlewares (no feature flag).
- **What changed.** `check_signature_encoding` (`src/script/spend.rs`) now returns `The signature format is invalid.` — the reference's caller-visible words, thrown inside its DER-enforcing `try` whose `catch` rethrows the DER wrapper's message — when there is no word, the Chronicle bit is set and the transaction version is 1 or below. The word paths are unchanged: a word carrying CHRONICLE admits the bit, a post-Chronicle word without it refuses it in its own words, at every version. No API or type change.
- **Pinned by.** `tests/script_chronicle_default_version_gate.rs`: at version 1 the default mode refuses the bit; at version 2 it admits it (the v1≠v2 split isolates the version gate); a plain FORKID signature is untouched; the block and standard words admit or refuse the bit as before. RED on a scratch copy of the tip before the fix (the bit was admitted and verification reached).
- **Migration.** None for an honest caller of a valid spend: the refusal only moves a version-1 spend that carries the Chronicle bit — one the network itself rejects — from a reached-verification result to a refusal. A caller that wants the pre-Chronicle word's or a Chronicle word's behaviour sets a flag word.
- **Notes: cross-SDK parity.** This conforms to the reference (`Spend.ts`) and the node (`interpreter.cpp`) at the pins above. The default mode reads the version signed here (0.8.13); the reference's unsigned read of a version at or above 2^31 is the 0.9 line's and is not carried by this patch, so at or above 2^31 this crate refuses the bit where the reference relaxes it — the safe direction. No row of the divergence list moves. The script-conformance census re-pins one fixture between two unsupported buckets (strict-DER 54→55, legacy-signature 36→35; net 0, zero new mismatches): a no-FORKID signature that also carries the Chronicle bit at version 1 is now refused by this gate before the FORKID requirement it used to hit, so its refusal message, not its verdict, moved its bucket.

### Security: a signature check's scriptCode is built from the script's bytes, so a top-level data-carrying OP_RETURN no longer drops the appended locking script (#654)

- **What was reachable.** The scriptCode a CHECKSIG / CHECKMULTISIG commits to was built through the chunk serializer, which stops at a data-carrying `OP_RETURN` chunk (`Script::serialize_chunks_to_bytes` breaks there). So the locking script appended to an unlocking-script check behind a top-level `OP_RETURN` in the unlocking script — and anything after such an `OP_RETURN` in the scriptCode region — was dropped: a check signed `ac6a0100` where bitcoin-sv v1.2.3 signs `ac6a01006951` (`interpreter.cpp:1470-1484`, `1566-1579`). A spend signed over that wrong digest was accepted where the node refuses it (and a node-valid spend was refused). The non-push-only unlocking script this needs is refused by the push-only paths, so the reachable door is a word that runs it: a consensus block word, and the standard word `bsv-wallet-toolbox-rs` runs; a crafted locking script reaches the default path.
- **What changed.** `src/script/spend/script_code.rs` (a new child module of `spend.rs`): a `script_code` method builds the scriptCode from the executing script's bytes (`Script::to_binary`, faithful to the original bytes), from the byte after the last executed `OP_CODESEPARATOR` to the end, appends the locking script's bytes inside the unlocking script under a CHRONICLE word and in the default mode (a pre-Chronicle word signs the unlocking bytes alone, as the node does), and ports `CleanupScriptCode`'s `FindAndDelete` over bytes (`script.h:201-224`); the two CHECKSIG/CHECKMULTISIG call sites in `spend.rs` use it, and it replaces `build_subscript` and the inline CHECKMULTISIG subscript builder. `Script::compute_serialized_length` becomes `pub(crate)` so the interpreter can turn the codeseparator's chunk index into a byte offset. No public API or type change.
- **Pinned by.** `tests/script_scriptcode_op_return_654.rs`: a spend signed over the old folded scriptCode `ac6a0100` is refused (accepted on 0.8.13 — the false-valid, RED there); a spend signed over the node's `ac6a01006951` is accepted, both scopes (refused on 0.8.13 — the false-invalid complement); the same through CHECKMULTISIG; a plain P2PK spend with no data-carrying `OP_RETURN` is unchanged. RED on a scratch copy of the tip before the fix.
- **Migration.** None for an honest caller of a normal script: `Script::to_binary` over a script with no data-carrying `OP_RETURN` in the scriptCode region equals the chunk serializer's bytes, so the digest is unchanged and the whole suite is green with no fixture edited. Only the pathological `OP_RETURN`-fold spend's verdict moves (a wrong-digest spend now refused, a node-valid one now accepted).
- **Notes: cross-SDK parity.** This conforms to the node's scriptCode (`interpreter.cpp`, `script.h` at v1.2.3) in every era and word, and to the reference's default `Spend` appending the locking script (`Spend.ts:1688-1690`). No row of the divergence list moves.

### Security: an arithmetic step asks the allocator for its room before the step, so an out-of-memory is a decline, not a process abort (bsv-rs#374, ported to the stable line)

- **What was reachable.** `Spend` — and so `Transaction::verify` and the streaming readers, which build one per input — ran an arithmetic opcode's result through `BigNumber`, which allocates infallibly (num-bigint has no fallible form). An `OP_MUL`, `OP_DIV`/`OP_MOD` or `OP_ADD`-class step holds a working set several times its operands' combined bytes (the guard reserves a ceiling of 8× for `OP_MUL`, 12× for `OP_DIV`/`OP_MOD` and 6× for the `OP_ADD`/linear kinds — each above the measured worst peak on this line's `BigNumber` arithmetic, `OP_DIV` the tightest at ~11× of ~12×) past the stacks and uncharged, so a real out-of-memory at that step was an uncatchable process abort — on wasm32 one nobody can catch (`SECURITY.md:17`, `CLAUDE.md` rule 5). A locking script of a few dozen bytes builds a ~16–32 MB operand with `OP_NUM2BIN` inside the default 32,000,000-byte per-stack budget and squares it, so the transient reached ~150–300 MB from a tiny input. Reachable from a peer's BEEF on the default read path through `verify_stream`/`StreamVerifier` and `Transaction::verify`, no feature flag; a memory-tight host (a Cloudflare Worker isolate, a capped container) ended the request.
- **What changed.** A new internal `src/script/spend/arithmetic_room.rs` asks the allocator with `try_reserve_exact`, then releases, for the step's declared room (a ceiling multiple of the operands' bytes) before the unary and binary arithmetic arms and `OP_BIN2NUM` decode or compute anything (`src/script/spend.rs`). Its refusal is `ScriptResource::ElementSize` — a decline, never an abort, never a verdict. The multiples (`STEP_PEAK_MUL` 8, `STEP_PEAK_DIV` 12, `STEP_PEAK_LINEAR` 6) are ceilings above the worst peak measured on THIS line's `BigNumber` arithmetic with the probe disabled (`OP_MUL` ~6.1×, `OP_DIV`/`OP_MOD` ~11×, the linear kinds ~4×); the 0.9 line's owned-arithmetic refactor lowers its peaks, so its multiples are not reused. The 0.9 line's reference-read verdict (a magnitude past 536,870,888 bits judged invalid, bsv-rs#331) does NOT travel with the probe: a result this line cannot hold stays a decline where that line reports a verdict.
- **Honest reach.** An honest (node-relay-policy-valid, ≤10 KB-operand) script's heaviest two-operand step reaches a few hundred kilobytes — so the probe may fire, but its reservation is a fraction of a megabyte and is granted on any viable host, so it never declines and no honest answer — value, error or error class — moves. The one behaviour that changes is that a step whose room the allocator refuses now DECLINES where it aborted: a decline replacing an abort. A 300,000-script generated differential against `=0.8.13` on an unconstrained host shows zero verdict or error-class differences (the probe never declines when the allocator has the room).
- **Pinned by.** `src/script/spend/arithmetic_room_tests.rs` (14, the allocator modelled by `with_allocator_ceiling`): each of `OP_MUL`, `OP_DIV`, `OP_MOD`, `OP_ADD`, `OP_1ADD`, `OP_BIN2NUM` declines before its result is allocated, the decline carries the sizes and the budget (not a verdict), and an operand below the floor is never probed; and each `STEP_PEAK_*` ceiling is pinned so a reduction of it turns a test RED by name (the modelled allocator refuses one byte below the room the shipped multiple reserves, so the suite-passing `OP_MUL` 8→2 / `OP_DIV` 12→4 / linear 6→4 that reintroduce the abort are caught). `src/transaction/beef_stream/arithmetic_room_stream_tests.rs` (1): the guard's decline surfaces at `verify_stream` as `Verdict::SpendRefused`/`SpendRefusal::Resource`, not an abort. `tests/memory_profiling.rs` (`test_each_arithmetic_steps_peak_is_within_the_room_its_guard_asks`, behind `dhat-profiling`): each step's measured heap peak (probe disabled, worst-case operands) is within the room its guard asks, so the ceiling is never below the true peak. RED on a scratch copy with the guard removed (the step aborts under a sub-peak allocator cap; exit 134 confirmed against `=0.8.13`).
- **Migration.** None. Additive and internal; no public type, signature, default or error class changes. A step whose transient the allocator cannot provide is now `ScriptResource::ElementSize` (the same resource class, never read as invalid) instead of a process abort.

### Notes: cross-SDK parity (bsv-rs#374, ported)

This guard is a Rust-specific defense, not a reference behaviour: neither the reference nor the node counts the big-number library's working memory, so there is no reference bound to conform to here (the 0.9 line's own #348/#331 entries state this). The reference's only budget check, `#ensureStackMem` (`ts-stack@edf6e03` and head `4d0ea63` `packages/sdk/src/script/Spend.ts:431-433`, including the pre-arithmetic `predictedLen` at `:1562-1573`), uses a `memoryLimit` that is `Number.POSITIVE_INFINITY` in the default mode (`Spend.ts:296`), so it never fires there. The reference's only default-mode bound on a huge arithmetic RESULT is a VERDICT — V8's `Invalid string length` when the result's string form passes its `BigInt`/string cap (a magnitude past 536,870,888 bits) — which this line's #331 reference-read **left out**, so this line declines a result it cannot hold where the 0.9 line reports that verdict. (`Spend.ts:85` is an unsigned-32-bit range check on the verification context, unrelated to arithmetic.) No row of the divergence list moves.

### Security: the interpreter builds every stack element fallibly, so an out-of-memory on a non-arithmetic step is a decline, not a process abort (bsv-rs#331, ported to the stable line)

- **What was reachable.** The arithmetic-room guard (above) covers the amplifying arithmetic steps, but the interpreter also allocates a stack element outright on a push, a copy (`OP_DUP`, `OP_PICK`, the multi-dups, `OP_TUCK`), `OP_CAT`, `OP_SPLIT`, `OP_NUM2BIN`'s padding, the byte shifts and the Chronicle splices — each a plain `Vec` allocation with no fallible form, so a near-budget element the host could not give aborted the process uncatchably on a memory-tight host (on wasm32 one nobody catches, `CLAUDE.md` rule 5). An untrusted peer's BEEF reaches these on the default read path exactly as it reaches the arithmetic steps; the guard did not cover them.
- **What changed.** `src/script/spend.rs`: every one of those allocations now asks the allocator with `try_reserve`/`try_reserve_exact` first (`copy_element`, `zeroed_element`, `element_with_capacity`, the stacks' own growth), and so does the error's snapshot of the stacks; `OP_INVERT`/`OP_AND`/`OP_OR`/`OP_XOR` work in place with no second allocation. The refusal is a decline (`ScriptResource::Stack`, the same resource class, never read as invalid) carrying the bytes both stacks held and the size asked. The default-mode numeric left shift keeps the 1 GiB element bound for an uncapped (`Some(usize::MAX)`) budget, computed in `u64` so a 32-bit target cannot wrap below it.
- **Honest reach.** An honest script's elements are policy-bounded and well within both the budget and any viable host's memory, so `try_reserve` always succeeds and no honest value, error or error class moves; the only behaviour that changes is that a near-budget element the host cannot give now DECLINES where it aborted. On a refusing host the whole working-room class — arithmetic and element alike — now declines cleanly, as the 0.9 line does.
- **Pinned by.** `src/script/spend.rs` tests (2): an allocation the allocator refuses (asked for more than `isize::MAX` bytes, which every allocator refuses) is a `ScriptResource::Stack` decline naming the held bytes and the size, never an abort, and a small copy still succeeds after it; the error snapshot is the stacks' copy, empty when refused. The four non-arithmetic kinds a read exercised (a push, a copy, a three-operand compare over a built operand, a split) decline on a capped-allocator witness where `=0.8.13` aborts (exit 134), the prerelease line declines. RED on a scratch copy without the fallible helpers (the element allocation aborts under a sub-element allocator cap).
- **Migration.** None. Additive and internal; no public type, signature, default or error class changes. This is the 0.9 line's bsv-rs#331 element-fallibility work (commit on that line), probe-only arithmetic apart (above); the 0.9 line's reference-read verdict is still left out.

### Security: `Transaction::verify` takes a caller's memory budget and answers a resource decline as its own class, not as an invalid transaction (bsv-rs#374 budget knob + bsv-rs#38 face, ported to the stable line)

- **What was reachable.** `Transaction::verify` built the interpreter with its budget hardcoded to the 32,000,000-byte default, so the one script-running door a payment or overlay service hands a peer's BEEF could not be given a smaller budget to bound the per-input transient under a memory-tight host; and it folded EVERY script `Err` — a resource decline included — into `Error::TransactionError("Script validation failed for input N: …")`, so a caller could not tell "too expensive / out of memory" from "the peer's data is invalid", erasing the resource class the contract says is never read as invalid. With `src/script/spend/arithmetic_room.rs` (above), a step whose room the allocator refuses is now a decline; this closes the verify door's half of the class: a budget a caller can set, and a decline a caller can see.
- **What changed.** `src/transaction/transaction.rs`: a new additive `Transaction::verify_with_memory_limit(chain_tracker, fee_model, memory_limit)` passes the caller's `Option<usize>` per-stack budget to the inner interpreter (`None`, which `verify` passes, is this line's 32,000,000-byte default, unchanged); `verify`'s signature is untouched. `src/transaction/verify_refusal.rs` (new, internal) maps an input's script `Err` whose `resource_limit` is `Some` to the new `Error::ScriptEvaluationDeclined { input_index, limit }` and leaves a verdict as `Error::TransactionError`, as before. `Error::ScriptEvaluationDeclined` is a new `transaction`-gated variant.
- **Honest reach.** An honest transaction is `Ok(true)` under both `verify` and `verify_with_memory_limit(None)`, the same as `=0.8.13`: no honest value, error or class moves. The one behaviour that changes is that a resource decline at the verify door — which only an input that exceeds the budget or exhausts memory produces, never an honest one — now carries its own class instead of `TransactionError`.
- **Pinned by.** `tests/transaction_verify_memory_decline_m1118b.rs` (2): the duplicating spend is `Ok(true)` under the default budget, and `verify_with_memory_limit(.., Some(1_000))` declines it as `Error::ScriptEvaluationDeclined` naming the input and the resource, not a `TransactionError`. RED on a scratch copy of the tip with the fold reverted (the decline arrives as `TransactionError`).
- **Migration.** Additive: `verify` is unchanged; `verify_with_memory_limit` is new; `Error::ScriptEvaluationDeclined` is a new variant (the `Error` enum is matched non-exhaustively by downstreams, so the added variant is semver-safe on this line). A caller that matched a resource decline as `TransactionError` now sees `ScriptEvaluationDeclined`; a decline is never an honest transaction's answer.

### Notes: cross-SDK parity (bsv-rs#38, ported)

This conforms to the reference, whose `Transaction.verify` lets a `ScriptResourceLimitError` propagate apart from a script `ScriptEvaluationError` (`ts-stack@edf6e03` `packages/sdk/src/transaction/Transaction.ts:1441-1458`); the 0.9 line's #38 entry states this. The 0.9 line's block-path consensus budget (a verdict) and its one-input door are NOT ported — this line has neither — so only the memory-decline arm travels. No row of the divergence list moves.

### Added: the streaming readers take the caller's memory budget for their scripts, `set_memory_limit` beside `set_work_limit` on `AsyncStreamVerifier` and `StreamVerifier`; a reader that never calls it answers as before (#1043)

- What it is. `AsyncStreamVerifier::set_memory_limit(&mut self, Option<usize>)` and `StreamVerifier::set_memory_limit(&mut self, Option<usize>)`, the 0.9 line's names and signature (beta's #373). `Some(n)` is the caller's LOCAL budget of `n` bytes per stack for every input of every transaction the reading runs a script for; an input whose stack would pass it is the existing decline, `Verdict::SpendRefused { txid, input, why: SpendRefusal::Resource(limit) }`, naming the transaction, the input, the bytes asked and the budget, never a verdict on the script. Like the work bound it is not cursor state: set it again after `resume`. The structure-only reader runs no script and spends none.
- The one-line use, as a payment check builds its reader: `let mut reader = AsyncStreamVerifier::new(None); reader.set_work_limit(work); reader.set_memory_limit(Some(bytes)); reader.run(&mut body, &tracker).await`. The same text compiles and answers the same against the 0.9 line (the doc test on `AsyncStreamVerifier::set_memory_limit`).
- What `None` means on this line. `None`, the default, is this line's default-mode budget of 32,000,000 bytes per stack, the figure every reading used before the setter (`SpendParams::memory_limit`); on the 0.9 line `None` is uncapped (beta's #331). This release does not move it: a caller that wants a budget above it passes one.
- The tests. `tests/beef_stream_memory_budget_1043.rs` (11; compile-RED on `a6b7da07`, `no method named set_memory_limit`): the async reader, then the blocking reader, decline a spend needing 1,200 bytes under `Some(1_000)`, accept it at `Some(1_200)` and decline it at `Some(1_199)`; the budget applies to every input of a transaction (the second of two declined) and to every transaction the reader verifies (the second of a chain declined); a budget set after the blocking reader has read the proven parent applies to the spend after it; a reader resumed from an encoded cursor takes a budget set after resumption, and without one has this line's default; the structure-only reader is unaffected.
- What did not move. A reader that never calls the setter answers as 0.8.11 does: `tests/beef_stream_memory_budget_1043_pins.rs` (3, green on `a6b7da07` and after) holds a script needing 33,554,432 bytes on one stack, between this line's default and the 0.9 line's none, declined by both readers and both `verify_stream` functions at 32,000,000 bytes as 0.8.11 declines it, a small script's verdicts both ways, and `set_work_limit`'s decline and acceptance; and every BEEF the suite replays through the readers (`tests/beef_stream*.rs`, `tests/conformance_beef.rs`, `tests/p2sh_redeem_step.rs`, `tests/pre_genesis_coin_rules.rs`, `tests/script_work_budget.rs`) answers as before. The two budgets now travel through the reader as one private value (`src/transaction/beef_stream/budget.rs`, which holds both setters); `set_work_limit` is unchanged.
- Migration. None: additive. No signature, field, error text or answer moved.

### Security: the lookup resolver answers the merged output list in every case, so one host's freeform answer no longer decides or blanks a lookup

- **What was reachable.** `LookupResolver::query` returned the earliest `Freeform` answer from any one queried host over the aggregated output list, so a single untrusted lookup host could either substitute its own freeform JSON as the whole lookup result or suppress the other hosts' honest aggregated `OutputList`. When the result was suppressed a lookup returned nothing and a SHIP discovery through `TopicBroadcaster::find_interested_hosts` found no interested host, so a broadcast failed. Reachable from one host among those queried on the default read path (no feature flag). No memory or code-execution effect; an integrity and availability matter — one host decides every lookup's answer. The kvstore, registry, identity and storage read doors all route through `query` and inherited the result.
- **What changed.** `query` (`src/overlay/lookup_resolver.rs`), the one path every lookup read door shares, now answers the merged output list in every case, empty when no host answered one: a `Freeform` answer contributes nothing to the result and a `Formula` answer is not aggregated, as the reference's `query` answers. No API, type or error-class change; the per-host reputation accounting is unchanged.
- **Pinned by.** `tests/overlay_lookup_freeform_precedence.rs`: a lone freeform host yields the empty output list rather than the freeform; an honest host's output survives a second host's freeform answer; and SHIP discovery keeps an honestly advertising host beside a freeform host. RED on a scratch copy of the tip before the fix. The two existing resolver tests in `tests/overlay_mock_tests.rs` that read a freeform answer through `query` now assert the empty output list.
- **Migration.** A caller that queried a lookup service answering a `Freeform` response and read it back from `query` now receives an (empty) `OutputList` instead; this matches the reference, whose `query` never returns a freeform answer. An honest caller of a service that answers output lists sees the same outputs, values and errors. What the upgrade does not change: a host that answers only a freeform response still records as a reputation success on this line and is not backed off (the 0.9 line's #760, which makes a freeform answer neutral for reputation, is not ported); after the fix such a host can no longer decide or blank a lookup, so the residue affects host ranking alone, never a caller's result.
- **Notes: cross-SDK parity.** This conforms to the authoritative reference at the pin (`ts-stack@edf6e03` `packages/sdk/src/overlay-tools/LookupResolver.ts:1369-1375`, `:1445-1450`), whose `query` answers an output list in every case and counts a freeform host without returning it; this crate returned the earliest freeform over the aggregate. After the fix the stable line conforms to the reference and a row is added to the divergence list below. go-sdk at `2ca481c` returns a freeform answer when the response first in its channel is one (`overlay/lookup/resolver.go:122-124`) and errs `no-successful-responses` with none (`:118-120`). Ported from the 0.9 line's #815.

### Security: sign and verify refuse an input whose source_txid names a transaction other than the one it links (bsv-rs #848, advisory pending)

- **What was reachable.** A `TransactionInput` carries a named outpoint (`source_txid`) and may also link a copy of the source (`source_transaction`). The serializer writes the named outpoint. `Transaction::sign` handed each template the LINKED source's amount and locking script, and `Transaction::verify` resolved each input's source by the NAMED txid among the reachable transactions, neither comparing the two. So `sign` committed a signature to the named outpoint with another transaction's amount and script, and `verify` judged an input whose named txid was another reachable transaction's id against that transaction's output: on a transaction whose input 0 links A and names B, with B linked at input 1, `verify` answered `Ok(true)`, where the reference refuses. The "proven" ancestry a BEEF presents (A) need not be the coin judged (B). Reachable from a peer-supplied BEEF or crafted transaction on the default verify path (feature `transaction`), native and wasm32.
- **What changed.** One crate-private helper, `source_named_otherwise` (`src/transaction/source_link.rs`): the linked source of an input whose `source_txid` is 64 hex digits (of either case) and is not that source's id, `None` for every other input (nothing linked, the text is the source's id, or the text is not 64 hex digits — the serializer then writes the source's hash, so nothing disagrees). `sign`, over every input before any template runs and before any field moves, refuses such an input whose source has an input or a merkle path (`Input N sourceTXID does not reference its supplied source transaction.`); a no-input, no-path EF descriptor is exempt, as the reference exempts it. `verify`, for every unproven transaction it reaches, refuses such an input whatever its source holds (`Verification failed because input N of transaction <txid> does not reference its supplied source transaction.`). No public item, signature or error class changes.
- **Pinned by.** `tests/transaction_source_named_otherwise.rs`: the witness (input 0 links A, names a reachable B) refused at `verify`; a complete source under another txid refused at `sign` with no template run; a mismatch over a proven source refused at `verify`; an EF/descriptor-sourced transaction refused at `verify`; and guards — a matching source still signs and verifies, a descriptor under another txid still signs (exempt), a `source_txid` that is not 64 hex digits (a wrong length or a non-hex character) is resolved by the named-txid map and refused in the stable line's words at `verify` (the comparison never fires — both halves of the 64-hex gate pinned), and an upper-case own-id signs where `verify` refuses it. RED before the fix on a scratch copy of the tip (4 of 11: the witness and the mismatch at `verify` were `Ok(true)`; `sign` was `Ok(())`; the EF case was refused in other words).
- **Migration.** A caller that links a complete or proven source under another 64-hex `source_txid` now gets `Err(Error::TransactionError(..))` from `sign` and from `verify`: link the source the outpoint names, or drop the link. `verify`'s words for a descriptor-sourced transaction (one built by `from_ef`, `add_input_from` or `add_inputs_from_utxos`) change from `Input N has no source transaction` to the sentence above — the VERDICT is unchanged (`Err`; the named-txid map lookup already failed, since a descriptor is keyed by its own fabricated id). No honest caller — one whose `source_txid` is its linked source's id, or absent, or a stub naming a reachable source — sees any change.
- **Notes: cross-SDK parity.** The two refusals and their words are the reference's (`ts-stack@edf6e03` `packages/sdk/src/transaction/Transaction.ts:964-984`, `:1423-1432`). Stated, ours: this crate has no scripts-only verify mode, so a descriptor-sourced transaction is not verifiable — refused at `verify` in the mismatch's words, where the reference's `verify('scripts only')` would skip the comparison (`Transaction.ts:1425`); and the reference's `preimage` door, which refuses a mismatch over any linked source (`:2157-2169`), has no twin here (`SigningContext` reads no linked source). The 0.9 line's #848 fold (output and source amount bounds, a refusal of an input that links no source, and an upper-case named txid read as the bytes it names) does NOT travel to this line — each left-out verdict is shown absent by a stable-line test — because the "links no source" refusal would break this line's linear-BEEF stub inputs, which carry a named txid and link nothing. Added to the root `CLAUDE.md` divergence list.

### Security: an offset-0 proof under 100 blocks deep is refused by `Transaction::verify`, as the reference does (#734)

- **What was reachable.** For a proven transaction (one carrying a `merkle_path`), `Transaction::verify` computed the root and asked the tracker `is_valid_root_for_height(root, block_height)`; if valid it accepted. It never asked `current_height`, so a proof whose txid sits at level-0 offset 0 — a coinbase's place (a transaction alone in its block, the lone leaf, is one case) — was accepted at any depth. The node refuses a coinbase spend before `COINBASE_MATURITY` (100) blocks, and the reference's `MerklePath.verify` refuses an offset-0 proof when `block_height + 100 > current_height` before the root is asked (`ts-stack@edf6e03` `MerklePath.ts:476-500`, `Transaction.ts:1298-1316`). So a counterparty/peer-supplied BEEF proving an immature coinbase at offset 0 within 100 blocks of the tracker's tip was answered valid by `Transaction::verify` where the node and the reference refuse it. Reachable on the default verify path (feature `transaction`, no other flag), on native and `wasm32`; the proof must be real (the tracker root-check holds), the gap being the missing maturity gate, not a forged root.
- **What changed.** New, additive: `MerklePath::verify(txid, tracker)` (`src/transaction/merkle_path_verify.rs`), the reference's method — the root, then the txid's level-0 offset, and at offset 0 alone the tracker's `current_height` (widened to `u64`, so a `u32` block height plus 100 stays in range), answering `Ok(false)` when `block_height + 100 > current_height` before the root is asked, otherwise `is_valid_root_for_height`. `Transaction::verify`'s proven branch (`src/transaction/transaction.rs`) now calls it; the refusal keeps its words (`Invalid merkle path for transaction <txid>`), and a tracker's error keeps the branch's existing class (`Error::TransactionError("Chain tracker error: {e}")`). `MerklePath::index_of` becomes `pub(super)`. `Beef::verify_valid` and the streaming reader do not move (the reference's `Beef.verify`, `Beef.ts:1020-1035`, has no depth rule; the streaming reader keeps its own node-style coinbase-maturity rule, by a null input against the mining tip).
- **Pinned by.** `tests/transaction_coinbase_depth_734.rs` (built by this crate's own writer, no recorded vector): a lone offset-0 proof 0 and 99 blocks deep is refused; a two-leaf offset-0 proof (a multi-leaf coinbase, the common case: the offset, not the lone leaf, decides) is refused 0 and 99 blocks deep and proven 100 deep; a mature offset-0 proof 100 blocks deep is proven; an offset-1 (non-coinbase) proof is proven at any tip; an offset-0 proof at the maximum block height (`u32::MAX`, at and one below the `u32::MAX` tip) is refused, pinning the `u64` widening — a `u32` `block_height + 100` would overflow (a panic in an overflow-checked build, a wrap that wrongly admits the proof in a release build); `MerklePath::verify` is exercised as the depth gate; and a tracker whose `current_height` errors still yields the branch's `Chain tracker error:` text. RED on a clean scratch copy of the published base (`origin/main`) before the fix: the offset-0 proofs returned `Ok(true)`, and the offset-0 branch never asked `current_height`.
- **Migration.** A `ChainTracker` whose `current_height` is a placeholder, or under a proof's block height plus 100, now refuses every proof whose txid sits at level-0 offset 0, with `Err(TransactionError("Invalid merkle path for transaction <txid>"))`; answer the real tip, or set a mock's height 100 above its proofs. `current_height` is now asked by `Transaction::verify` at offset 0 alone. No existing public signature or type changes; `MerklePath::verify` is a new additive method. No honest input any owner dependent builds is affected (no production dependent calls `Transaction::verify` with a tracker; the only org callers are test files).

### Notes: cross-SDK parity (#734)

The rule is the reference's, read from the offset; two cells where it is stricter than the node are followed and stated, not silent. The node refuses a coinbase spend when `nSpendHeight - coinHeight < COINBASE_MATURITY` (100; `bitcoin-sv` `validation.cpp`, `consensus.h`), the spend height the tip plus one, so at a tip of `h + 99` the node admits the spend in the next block where the reference and `Transaction::verify` refuse it; and a proven offset-0 transaction no input spends (the subject itself) is refused under depth, where the node has no rule. The streaming reader keeps the node's reading (a coinbase by its null input against the mining tip), so on one BEEF the two doors can part at `h + 99` for a coinbase and at every tip under `h + 100` for an offset-0 transaction the stream does not read as a coinbase; a block's offset 0 is its coinbase, so no honest tracker carries that root. go-sdk@2ca481c's `MerklePath.Verify` has no depth rule (`transaction/merklepath.go:423-429`) and its `spv.Verify` applies the node's figure to a coinbase source by its inputs (`spv/verify.go:674-714`). An upstream filing is the keeper's. Fixed on the 0.9 line by #734 (`f8f72db6`); this is the stable-line backport of the same rule.

### Security: `messages::verify` refuses a signed message too short for its recipient form, once the recipient field is read (bsv-rs #173, advisory pending)

- **What was reachable.** `messages::verify` (re-exported at the crate root as `verify`) checked only that a signature was at least 78 bytes — the length of the anyone form (version 4, sender 33, marker 1, key ID 32, a DER of at least 8). A signature that names a recipient key carries the recipient's full 33 bytes in place of the 1-byte marker, so it needs 110; given the private key of the key it names, a signature of 78 to 101 bytes passed the 78-byte check and the recipient match, then sliced the 32-byte key ID past the end of the buffer and panicked (`src/messages/signed.rs`, `range end index 102 out of range for slice of length N`). On wasm32 (Cloudflare Workers, the production target) a panic is an abort: the request traps; on native it is a panic. Reachable from outside on the default read path — the `sig` bytes are a counterparty's, the `recipient` is the local key, and a sender addressing a recipient knows that recipient's public key, so the embedded recipient field can be made to match before the buffer is truncated. No feature flag beyond `messages`.
- **What changed.** `src/messages/signed.rs`. Once the recipient field is read, `verify` asks for the key ID and 8 bytes of DER behind it (`offset + 32 + 8`: 78 for the anyone form, 110 for a named recipient) and refuses a shorter signature with the error the anyone form's own check already returns — `Error::MessageError("signature too short: expected at least {min} bytes, got {n}")` — before the slice. A named-recipient signature of 102 to 109 bytes — long enough for the key ID but short of the 8 DER bytes behind it — was already refused before this fix by the DER reader (an `InvalidSignature` error) and is now refused one step earlier by this length check (a `MessageError`); every valid signature verifies as before. No public API or type change: an internal guard returning an existing error variant, semver-patch-safe.
- **Pinned by.** `tests/messages_tests.rs`: `a_signature_too_short_for_its_recipient_form_is_refused` (the issue's 88-byte input, the recipient field made to match), `a_named_recipient_form_short_of_its_key_id_or_der_is_refused` (78, 101, 102, 109 and 110 bytes) and `an_anyone_form_short_of_its_key_id_or_der_is_refused` (70, 77 and 78), each driving the real door under `catch_unwind` so a panic is a test failure; and `a_valid_signature_at_either_form_still_verifies_after_the_length_check`. RED on a scratch copy of the tip before the fix (the two named-recipient tests panicked at the key-ID slice; the anyone-form and valid pins were green already).
- **Migration.** None. An honest caller verifying a well-formed signature sees the same result; only a named-recipient signature too short to hold its key ID — which aborted before — is now a clean `Error::MessageError`. A dependent that matches on `verify`'s errors sees the existing `MessageError(String)` variant, never a new kind.
- **Notes: cross-SDK parity (bsv-rs #173).** This crate refuses the short named-recipient form by an explicit length check before the key-ID slice. The reference TypeScript SDK (`ts-sdk/src/messages/SignedMessage.ts`, `verify`) reads through a `Reader` whose `read` returns the bytes that remain, so a short key ID is read short and the empty DER is refused in `Signature.fromDER` — a refusal reached by a different route. No row of the divergence list moves.

### Security: ECIES inputs are bounded before any cryptographic work (#333)

- **What was reachable.** `electrum_decrypt`, `bitcore_decrypt`, `electrum_encrypt` and `bitcore_encrypt` (and the single/shared/base64 helpers that call them) read, hashed and AES-processed an oversized input before refusing it: a framed envelope over the bound was parsed and failed only on its MAC, and an oversized plaintext was encrypted before any limit applied. Linear CPU and an O(n) output buffer on already-held input (no amplification), reachable from the bytes a caller hands these functions.
- **What changed.** `src/compat/ecies_bounds.rs` refuses, before parsing a key, deriving a secret, hashing or running AES, an ECIES envelope over 16 MiB plus 160 bytes or a plaintext over 16 MiB — the reference's figures (`ts-stack@edf6e03` `packages/sdk/src/compat/ECIES.ts:12,551,589-594,673,704-709` through `CompatValidation.ts:1-15`), in its refusal words (`{Electrum|Bitcore} ECIES {envelope|plaintext} must be a bounded dense byte array`). The four entry points call these guards first and the helpers inherit them. A new `Error::EciesInvalidPlaintext` carries the plaintext words alone before encryption; the envelope guards keep `Error::EciesDecryptionFailed`.
- **Pinned by.** `tests/compat_ecies_bounds_333.rs` (eight tests): one byte over each bound refused before work for Electrum and Bitcore, envelope and plaintext; a framed oversized Electrum envelope refused before its MAC; the exact bounds still read and round-trip. RED on a scratch copy of the tip with the guards removed.
- **Migration.** Additive. `Error` is `#[non_exhaustive]`, so the new `EciesInvalidPlaintext` variant is semver-additive; a dependent that matches ECIES errors by text sees the bounded-array words only for an input past the bound, which no honest caller reaches. An honest encrypt or decrypt within the bounds is unchanged.

### Fixed: short ECIES envelopes refuse in the reference's bounded words (#463)

- **What changed.** The minimum envelope lengths (`4 + 16 + 32 = 52` for Electrum, `33 + 16 + 16 + 32 = 97` for Bitcore) now share the guard in `ecies_bounds.rs`, before parsing a key, deriving a secret or hashing. The separate minimum checks returned `Data too short`, where the reference's same bounded-array check refuses both edges with its bounded words. The minimum lengths and accepted inputs do not change; framing and MAC checks after the guard stay as before.

| Reader | Minimum bytes | Old refusal payload | New refusal payload |
| --- | --- | --- | --- |
| `electrum_decrypt` | 52 | `Data too short` | `Electrum ECIES envelope must be a bounded dense byte array` |
| `bitcore_decrypt` | 97 | `Data too short` | `Bitcore ECIES envelope must be a bounded dense byte array` |

- **Pinned by.** `tests/compat_ecies_short_envelope_463.rs` (four tests): a 51-byte Electrum and a 96-byte Bitcore envelope refuse with the bounded words; the exact minimums (52, 97) still decrypt a writer's envelope and reach the MAC on a flipped byte. RED on a scratch copy of the tip with the minimum folded back to `Data too short`.
- **Migration.** Both refusals stay `Error::EciesDecryptionFailed`; its Display still prefixes `ECIES decryption failed: `. A downstream caller that matched the text `Data too short` (or `ECIES decryption failed: Data too short`) for a short envelope must match the new bounded-array payload instead. No honest in-range input changes.

### Fixed: electrum_decrypt finds an embedded key the reference's way, so a no-key envelope of any length opens (#109)

- **What was reachable.** `electrum_decrypt` decided whether an envelope embedded a sender's public key from the envelope length alone (`data.len() > 69`), and when it judged one present it read the ciphertext from byte 37. An Electrum ECIES envelope sealed with no embedded key (`"BIE1" || ciphertext || mac`) over a plaintext of 32 bytes or more is longer than 69 bytes, so its first 33 ciphertext bytes were taken for a key: the MAC still verified, then AES unpadding failed and a valid envelope would not open. With no expected sender, the 33 bytes after the magic were read as a public key whatever they were. Reachable from the envelope bytes a decrypting caller is handed.
- **What changed.** `src/compat/ecies_envelope.rs` reads the frame as the reference reads it (`ts-stack@edf6e03` `packages/sdk/src/compat/ECIES.ts:607-656`): a key is taken only when the byte after the magic is `02`/`03` with the bytes left over block-aligned for a 33-byte key, or `04` with them block-aligned for a 65-byte key; otherwise the envelope carries no key and a sender must be supplied. An embedded key that does not match a supplied sender, a ciphertext that is not a whole number of AES blocks, and a no-key envelope with no supplied sender are refused before the MAC. `electrum_decrypt` (`src/compat/ecies.rs`) now derives the shared secret from this frame's sender; no public signature changes.
- **Pinned by.** `tests/compat_ecies_envelope_109.rs` against `tests/vectors/compat_ecies_envelope_109.json` (the reference's envelopes and verdicts, recorded by `tests/support/compat_ecies_envelope_109.mjs` under Node v22.18.0): this crate's envelopes equal the reference's byte for byte for eleven plaintexts and open there; a no-key envelope of any length opens with its sender; the refusals read as the reference's. RED on a scratch copy of the tip with the frame reader removed.
- **Migration.** A no-key envelope over a plaintext of 32 bytes or more — which the old `electrum_decrypt` could not open, because it took 33 ciphertext bytes for a key and AES unpadding then failed after the MAC had passed — now opens: a decrypt that returned an error returns the plaintext. No envelope that opened before opens to a different plaintext, and no public signature changes; only the length-alone misread is corrected.

### Fixed: a BIP-39 phrase is read in NFKD, as BIP-39 requires (#163)

- **What was affected.** The private `NfkdNormalize` trait was a pass-through, and `Language::word_index` compared a word against the wordlist by raw bytes. BIP-39 requires NFKD of the mnemonic and passphrase that seed PBKDF2, and NFKD of the wordlist comparison (`bip-0039.mediawiki:86-87,94-96` at `bitcoin/bips@100ba872`). So an NFD phrase was refused, and a non-ASCII mnemonic (French, Japanese, Korean, Spanish) or a non-NFKD passphrase seeded bytes other than every other BIP-39 wallet's — a wrong derived key. Reachability is the caller's own mnemonic and passphrase, not an untrusted party.
- **What changed.** `src/compat/bip39/mnemonic.rs`: `from_phrase_with_language` NFKD-normalizes the phrase before it splits it; `Language::word_index` compares the word's NFKC form with the list (two strings share an NFKD form exactly when they share an NFKC form, and every list word is its own NFKC form), so the lookup is BIP-39's NFKD comparison; `to_seed` hashes the NFKD phrase and passphrase. The words a `Mnemonic` keeps are the wordlist's own (NFC), so `phrase()` is unchanged for a phrase already in that form. The `unicode-normalization` crate joins the `compat` feature (pure Rust, wasm32-clean).
- **Pinned by.** `tests/compat_bip39_nfkd.rs` (eight tests): Latin NFD phrases read as their NFC form; the 24 Japanese vectors of `tests/vectors/bip39_japanese.json` read with the ideographic space or an ASCII space and seed their NFKD passphrases; `every_list_word_is_its_own_nfkc_form` pins the equivalence the lookup rests on. RED on a scratch copy of the tip with the pass-through restored.
- **Migration.** Additive dependency only. An English, ASCII-passphrase caller — the common case — sees no change: seed, phrase and errors are identical. A caller that supplied a non-NFKD mnemonic or passphrase and relied on the old pass-through seed now derives the BIP-39 seed; this is the correct, cross-wallet-interoperable value.

### Security: the standalone BUMP reader refuses the malformed flags, offsets and trailing bytes the streaming/BEEF decoder already refuses, instead of masking them and handing back a root (advisory pending)

- **What was reachable.** `MerklePath::from_binary`, `from_hex`, `from_reader` and, through them, `compute_root` read a BUMP with a looser parser than the crate's own streaming/BEEF decoder: a leaf flag byte outside `00`/`01`/`02` was masked to its low two bits (a `03` or any high bit silently taken as a duplicate or a plain hash), an off-path leaf at an offset the single-txid walk never visited was ignored, a leaf at an offset outside its level was accepted, a duplicate flag at an even offset was paired with its working hash regardless of its parity, and bytes after the BUMP frame were left unread. For these malformed inputs the reader returned `Ok` and `compute_root` computed a (meaningless) root instead of refusing. A caller that fed untrusted bytes to `MerklePath::from_binary(..).compute_root()` and trusted the root **without** a chain-tracker check could be handed a root for bytes no honest block produced. Reachable on the default read path (no feature flag beyond `transaction`), on every target. The security-critical malformations an honest verify path depends on — an empty path, a repeated offset, a missing sibling, roots that disagree — were already refused on this line; `Transaction::verify` and `Beef::verify_valid` check the computed root against the chain tracker, which backstops the verify doors, so the exposure is the direct `from_*`/`compute_root` caller that omits that check. The old non-streaming `Beef::from_binary` read its BUMPs through the same loose reader.
- **What changed.** `MerklePath::from_binary`, `from_hex` and `from_reader` keep this line's reader structure and build the path through `MerklePath::new_unchecked` (whose structural refusals — an empty path, a missing sibling, a repeated offset, roots that disagree — keep this line's own words), in the new private helper `src/transaction/merkle_path_read.rs`, and now add the refusals the 0.8.x reader lacked: a leaf flag byte outside `00`/`01`/`02` (it was masked to its low two bits); a leaf outside its level, an off-path leaf no txid's walk reaches, and an interior node that disagrees with its children, through the crate's existing strict walk `beef_stream::bump_root`; a duplicate at an even offset below a node the walk needs (the 0.9 line's `LeftDuplicateBelow`), where this line's walk pairs a duplicate with its working hash regardless of parity (a duplicate at an even offset used only as a sibling is still accepted, as the 0.9 reader accepts it); and, for `from_binary`/`from_hex`, a byte after the BUMP frame. The reader stays consistent with the constructors — a BUMP read from bytes and a BUMP built from the same leaves refuse alike — and `from_reader` still reads exactly one BUMP and leaves the bytes after it to the caller, so the non-streaming `Beef::from_binary` reads its BUMPs strictly too. The added refusals read as `Error::MerklePathError`; no public API, type, signature, default or error class changes, and `Reason`/`Kind` gain no variant (they are public, non-exhaustive enums on this line, where a new variant would be a semver-minor break).
- **Pinned by.** `tests/merkle_bump_reader_strict.rs`: a flag byte outside its table refused by `from_binary`, `from_hex` and `from_reader`; the contradictory `03` flag refused; an off-path leaf at a higher level, an interior node that disagrees with its children, and a duplicate at an even offset below a needed node all refused; bytes after the frame refused; the finding's exposure (a malformed parse hands no root); and the invariants that do not move — an honest BUMP parses and computes the same root through all three doors and round-trips, a repeated offset is still refused in the same words, an even-offset duplicate used only as a sibling is still accepted, and `from_reader` leaves the bytes after one BUMP for the caller. RED on a scratch copy of the tip before the fix (nine cases), green after. The in-crate reader-equivalence differential in `src/transaction/merkle_path.rs` is updated: `from_binary` refuses a superset of the 0.3.34 lenient rescan and is never looser, agreeing on the intersection.
- **Migration.** None for an honest caller: an honest BUMP parses to the same path, computes the same root and round-trips to the same bytes, and every refusal an honest verify path already made it still makes in the same words. Only a malformed BUMP that the loose reader accepted — a bad flag byte, an off-path or out-of-level leaf, a contradicting interior node, or trailing bytes — is now refused as `Error::MerklePathError` instead of parsing and computing a root.
- **Notes: cross-SDK parity.** The off-path and out-of-level refusals and the one-root walk match the reference's default standalone reader (`ts-stack@edf6e03` `MerklePath.ts`, `legalOffsetsOnly` default true), and the even-offset-duplicate rule matches the 0.9 reader (a duplicate below a node the walk needs refused, a duplicate used only as a sibling accepted). On two shapes the reader is now **stricter than the reference**, the same reader-strictness the 0.9 line records as its #167/#86/#641/#649 reader-unification (`CLAUDE.md`, the standalone BUMP reader row): a leaf flag byte outside `00`/`01`/`02` is refused, where TS's `MerklePath` reads the flag by its bits (`MerklePath.ts:133-140`); and a byte after the BUMP frame is refused by `from_binary`/`from_hex`. These two are a stated divergence (that `Known cross-SDK divergences` row); no other row of the list moves.

### Fixed: the wallet wire's and a certificate's `u32` fields refuse a varint above `u32::MAX` with the field named, where an `as u32` cast once reduced it to another value (ported from the 0.9 line; bsv-rs #120, #122, #255, #258)

- **What was reachable.** Fourteen `u32` fields read from a VarInt on the wallet-wire binary protocol and in the certificate decoder cast the value with `as u32`: an outpoint index, a signAction spend index and its sequence number, an internalize output index, a listActions input sequence number, output index, version and lock time, a getHeaderForHeight height, the listActions / listOutputs / listCertificates / discovery totals, and a certificate's revocation outpoint index. A value above `u32::MAX` was reduced modulo `2^32` — a wrong, non-crashing parse (for example `u32::MAX + 1` read as index `0`). The wire reader parses a counterparty's request (`WalletWireProcessor`) or a wallet server's response (`WalletWireTransceiver`); the certificate decoder, `Certificate::from_binary`, has no in-crate caller on a stranger's bytes and the transports decode a certificate through serde_json, so the certificate door has no demonstrated outside path today. No signature, verdict or amount is affected — each field is an index, a count or a number handed back to the caller — so there is no crash, abort or forgery: a correctness and robustness gap, availability-neutral, that the 0.9 line already closed in public commits.
- **What changed.** `src/wallet/wire/mod.rs` adds `WireReader::read_var_int_u32` and `read_optional_var_int_u32` (with `var_int_u32` and `integer_refusal`), and the thirteen wire sites in `encoding.rs`, `processor.rs` and `transceiver.rs` read through them; `src/auth/certificates/certificate.rs` reads the revocation outpoint index through `BinaryReader::read_varint_index`. Each refuses a value above `u32::MAX` with the field named, in one message form — `Invalid <field>: expected an integer from 0 to 4294967295, received <value>` — never casting it. The wire refusal is `Error::WalletError`, the certificate's `Error::CertificateValidationError`, both already-open `String` variants (a dependent that matches on them sees the existing variant with new text, only for an input above `u32::MAX`). No public type, signature or default changes.
- **Pinned by.** `tests/wire_u32_field_bounds_tests.rs` (one test per wire field: `u32::MAX` reads back where it mattered, `u32::MAX + 1` refused with the field named) and the inline test in `src/auth/certificates/certificate.rs`. Each is RED on a scratch copy of the tip with the fix removed. A guard, `a_header_height_of_zero_is_still_accepted`, pins that the 0.9 line's later lower bound on the height (bsv-rs #216) did NOT travel with this port.
- **Migration.** None. No honest peer sends one of these fields above `u32::MAX` — each is a `u32` by the transaction format or by BRC-100's `PositiveIntegerOrZero` — so no honest exchange moves: the whole suite passes with no fixture or vector edited. Only an input above `u32::MAX`, which the pre-fix code reduced to another value, is now refused with the field named.
- **Notes: cross-SDK parity (bsv-rs #120, #122, #255, #258).** The wire refusal's words follow `#requireInteger` at the reference pin (`ts-stack@edf6e03` `WalletWireTransceiver.ts:2018-2025`). The certificate index bound is this crate's own; its field name is this crate's. No row of the divergence list moves (the 0.9 line already carries these notes).

### Fixed: the overlay lookup answer's output index refuses a value above `u32::MAX` instead of casting it (ported from the 0.9 line; bsv-rs #768, #775, #785)

- **What was reachable.** The overlay lookup facilitator read an output index from a host's answer and narrowed it to `u32` without a bound — the binary response read a VarInt and cast it `as u32` (`src/overlay/facilitators.rs`), and the JSON response read `outputIndex` with `as_u64()` then `as u32`. A value above `u32::MAX` was reduced modulo `2^32` to another index — the same wrong, non-crashing parse as the wallet-wire fields above, here on an overlay host's answer (behind the `http` feature). An output index is a transaction vout and is always within `u32`, so no honest host ever emits such a value; there is no crash, abort or forgery.
- **What changed.** The binary reader refuses the whole answer when the output index is above `u32::MAX` (`Error::OverlayError("Overlay output index is out of range.")`); the JSON reader drops the out-of-range output-list item instead of admitting a wrong index. Both read the value through `u32::try_from`. No public type, signature or default changes. The 0.9 line's wider overlay bounds that landed alongside these casts — the 32 MiB response cap and the 4096-item output-list cap (bsv-rs #775, #785) and the JSON normalizer's whole-answer refusal and byte-field repair (bsv-rs #768) — are NOT brought by this patch; only the output-index bound travels.
- **Pinned by.** Two inline tests in `src/overlay/facilitators.rs`: `a_binary_lookup_output_index_above_u32_max_is_refused_not_truncated` and `an_output_list_item_output_index_above_u32_max_is_dropped_not_truncated` (each checks that `u32::MAX` is read back exactly and that `u32::MAX + 1` is refused or dropped). Each is RED on a scratch copy of the tip with the bound removed.
- **Migration.** None. No honest overlay host sends an output index above `u32::MAX`, so no honest answer moves; only an out-of-range index, which the pre-fix code reduced to another value, is now refused (binary) or dropped (JSON).
- **Notes: cross-SDK parity (bsv-rs #768, #775, #785).** The binary refusal's message is the 0.9 line's. The JSON reader drops the single out-of-range item where the 0.9 line refuses the whole answer; that whole-answer refusal and the normalizer stay on the 0.9 line and are not part of this patch. No row of the divergence list moves.

## [0.8.13] - 2026-11-18

### Security: GlobalKVStore selector queries enforce the query's controller, protocol and tags against the overlay resolver's answer

- **What was reachable.** `GlobalKVStore::query`, `get_by_controller` and `get_by_tags` sent the caller's selector (a controller, a protocol or tags) to the overlay lookup resolver and returned its answer without re-checking the selector on the client side. A token's fields are controller-signed (the token-authentication fixes), so a lookup host cannot forge a token, but it can answer a selector query with any real, validly-signed token of any controller or tags; a caller that trusted `get_by_controller(X)` to return only `X`'s entries was served another controller's token, honestly self-labelled with its true controller. Reachable from an untrusted lookup host on the default read path (no feature flag). The existing-token lookup that `set` and `remove` run reads the same path and did not re-check the controller of each returned entry either, so a host's wrong-controller token could be taken as the caller's existing token; spending such a token still needs the caller's own key, so the caller-facing loss is on the three read doors.
- **What changed.** `query_overlay` (`src/kvstore/global.rs`), the one path every read door and the existing-token lookup share, now drops a decoded entry that does not satisfy the query's key, controller (case-insensitive), protocol or tags before it is returned, through `KVStoreInterpreter::entry_matches_query` (`src/kvstore/interpreter.rs`). No API or type change.
- **Pinned by.** `tests/kvstore_global_selector_filter.rs`: a host-injected other-controller token is dropped by `get_by_controller`, a token missing a queried tag by `get_by_tags` (`all` and `any` modes), and a token of another protocol by `query`; an honest matching token is kept, a key-only `get` is unchanged (equally lenient on both sides), and an existing-token lookup (`remove`) does not adopt a wrong-controller token. RED on a scratch copy of the tip before the fix. The `entry_matches_query` unit tests in `src/kvstore/interpreter.rs` pin each guard directly — the key, the case-insensitive controller, the bare-name and `[1, name]` App-level protocol match, and the `all`/`any` tag mode — because the integration door cannot reach a `pub(crate)` function and the real path leaves four of the guards unexercised.
- **Migration.** None. An honest caller talking to an honest host sees the same entries, values and errors; only a host-injected non-matching entry is now dropped.
- **Notes: cross-SDK parity.** This conforms to the reference at the pin (`ts-stack@edf6e03` `packages/sdk/src/kvstore/GlobalKVStore.ts:601`, `:663-685`), whose `#entryMatchesQuery` already drops such an entry; this crate was lenient. No row of the divergence list moves.

## [0.8.12] - 2026-11-17

### Fixed: a second, heap bound on linking, beside the wire bound, closes the heap-held sibling of GHSA-gvmh-f5gf-5vjj (bsv-rs #749 fold-c)

- **What was red.** `a_many_output_sweep_whose_heap_passes_the_budget_is_refused_under_the_default_749c` (`tests/beef_link_heap_749c.rs`) and `the_default_bounds_the_heap_held_linking_a_wide_fan_in_749c` (`tests/beef_link_heap_budget_749c.rs`, a `dhat::Alloc` heap measure). The #749 bound (and its proof fold) metered the WIRE a shared parent re-materializes — `stub.to_binary().len()`. But a cloned stub holds far more HEAP than its wire bytes: the struct `Vec` backings of its inputs and outputs, and the proof's leaf structs (each BUMP leaf keeps its hash as a 64-character hex `String`). A one-byte-locked output is ~10 wire bytes yet ~150 heap bytes, so a child of a parent of N one-byte outputs spent M ways held ≈M·N·150 of heap while the wire meter saw ≈M·N·10 — the 16 MiB wire default LINKED, or declined only after holding, ~148–248 MB on a ~57 KB answer, past the 128 MB Worker isolate (a wasm32 abort). Reached through the overlay lookup resolver and every door that parses a stranger's BEEF.
- **What changed.** `src/transaction/beef/link.rs` and `src/transaction/beef.rs`. The one wire meter becomes TWO: `max_link_bytes` keeps metering WIRE bytes exactly as 0.8.11 did (so a caller's explicit number keeps its meaning and no honest wire onset moves — see below), and a NEW additive `BeefLinkLimits::max_link_heap_bytes` (default `DEFAULT_MAX_LINK_HEAP_BYTES = 56 MiB`) meters the HEAP each clone holds: `stub_struct_heap` (the `size_of`-sized `Vec` backings) folded into the per-repeat heap charge, and `bump_heap` (each leaf's struct plus its 64-byte hex hash) charged at every BUMP clone — the shared BUMP is one copy in the wire but K copies in memory, so it is a heap amplification. Both refuse BEFORE the clone; a link is refused when EITHER bound is crossed. On this 0.8.x line `Beef::find_transaction_for_signing` clones the found transaction WITHOUT linking its inputs' source transactions (the #603 source linking is the 0.9 line's), so the signing-door sibling is not reachable here and needs no metering — a one-line code comment marks it, where the 0.9 line meters that convenience under the same bounds. The shared `BeefLinkBudget` pool now bounds the TOTAL heap of concurrent links. Compile-time `size_of` assertions, recompiled on the wasm32 slice, keep the charge an upper bound on every target. `BeefLinkLimits` is `#[non_exhaustive]` (its own doc anticipated "a later bound can be added without a break"), so the new field is additive and semver-patch-safe; `BeefLinkLimits::unbounded` lifts both bounds.
- **Honest reach.** Because `max_link_bytes` still meters WIRE exactly, the published per-output-size WIRE onsets are unchanged to the output — 702 / 251 / 127 plain-payment / 256 B / 1 KiB outputs at the 16 MiB default, 993 / 354 / 180 at 32 MiB — pinned by `the_wire_onsets_are_the_published_0811_figures` (which lifts the heap bound to isolate the wire axis). With both default bounds active, the data-carrying onsets (251, 127; 354, 180 at 32 MiB wire) are wire-bound and unchanged, and only the plain-payment onset — the lowest heap density, so the highest wire reach — is capped by the 56 MiB heap bound to **586** outputs (was 702; the memory a 586-output single-parent sweep holds is the 56 MiB envelope). **This supersedes the default plain-payment onset the GHSA-gvmh-f5gf-5vjj / [0.8.11] entry states (702):** that 702 figure is now the WIRE onset, pinned by `the_wire_onsets_are_the_published_0811_figures`, while `the_default_headroom_is_stated_per_output_size` fixes the default at **586** with both bounds active. The largest shared-parent fan any real dependent BEEF carries is 20, far under any onset, so no honest input any dependent builds is newly refused; a caller that set a larger explicit `max_link_bytes` and wants its full reach raises `max_link_heap_bytes` in step.
- **Pinned by.** `tests/beef_link_heap_749c.rs` (a 700-way one-byte sweep the 16 MiB wire meter admits is refused by the 56 MiB heap default; the unbounded opt-out links it), `tests/beef_link_heap_budget_749c.rs` (`dhat::Alloc`: the default holds a declined-late wide fan-in's peak live heap inside the envelope, where the wire-only meter held ~248 MB), `tests/beef_link_bump_749b.rs` (the shared BUMP refused by an explicit heap bound), and `tests/beef_link_bound.rs` (the wire onsets, the default onsets 586 / 251 / 127, and the additive heap field). RED verified on the pre-fold tip with the fold-c removed.
- **Migration.** Additive: the new `max_link_heap_bytes` field defaults to 56 MiB and `unbounded` lifts it. A BEEF whose shared-parent or shared-proof re-materialization would hold more than 56 MiB of heap, linked by default, is now refused with `Error::BeefResourceLimit` (the same resource class, never read as an invalid or absent BEEF); a caller that trusts its source opts out with `BeefLinkLimits::unbounded`, and one that set a larger explicit wire budget raises `max_link_heap_bytes` to match.

### Notes: cross-SDK parity (bsv-rs #749 fold-c)

The references share one proof and one parent object by reference (`merklePath?: MerklePath`; `*MerklePath`; one `Transaction` per txid), so a repeat input or a shared BUMP costs them O(1), not a deep copy — neither carries this amplification, and neither meters a per-clone heap because none is re-materialized. This crate owns both by value, so the linker deep-copies them and the heap bound weighs those copies at the heap they cost, beside the wire bound the published record states. The shared-reference shape (`Option<Arc<MerklePath>>`, shared source objects) that would remove the amplification by construction is the 0.9 cut's own matter, ordered after #915; this patch bounds the heap additively on both published lines without it.

### Fixed: the link bound charges the proof a stub carries, not the transaction bytes alone (bsv-rs #749 fold; the sibling of GHSA-gvmh-f5gf-5vjj)

- **What was red.** `a_shared_bump_cloned_per_proven_parent_is_refused_by_the_byte_bound_749b` (`tests/beef_link_bump_749b.rs`). The #749 bound shipped as the fix for GHSA-gvmh-f5gf-5vjj metered only `stub.to_binary().len()` — the transaction's four serialized fields — and a transaction's `to_binary` never serializes its attached proof (`merkle_path`). So the proof the linker clones into every proven transaction (in `enter`) and every stub (in `bare_stub`, and again at every repeat input's `stub.clone()`) was weighed as nothing. A BEEF of K proven parents sharing one K-leaf BUMP held ~2K deep copies of that O(K) path, uncounted: the default `from_beef` linked it with `Ok`, re-materializing O(K²) heap from a small answer (a counting allocator measured ≈3,080× amplification at K=2048, rising with size), reached through the overlay lookup resolver and every other door that parses a stranger's BEEF — the same out-of-memory kill / wasm32 abort the parent bound was shipped to refuse. The parent fix bounded the re-materialized *output* bytes of a shared parent spent by many inputs; it did not bound the *proof* bytes, which a single shared BUMP amplifies across many distinct parents with no repeat input at all.
- **What changed.** `src/transaction/beef/link.rs` alone. `add_input_proof` charges the BUMP the linker clones at each of its ~2K sites. **The fold-c above supersedes this fold's accounting**: the BUMP is one copy in the wire but K copies in memory, a HEAP amplification, so fold-c charges its heap (`bump_heap`) to the new `max_link_heap_bytes` rather than its wire bytes to `max_link_bytes` — which keeps the published wire onsets unchanged (no one-output shift: 702 / 251 / 127, 993 / 354 / 180 stay, pinned by `the_wire_onsets_are_the_published_0811_figures`). No public type, signature, default or error class of this fold changes; `BeefLinkLimits::unbounded` lifts it as before.
- **Pinned by.** `tests/beef_link_bump_749b.rs` (three cells: K=64 proven parents on one BUMP refused by an explicit 128 KiB budget where the pre-fix meter charged nothing and linked; the same answer linked unbounded; an honest single-proof BEEF unaffected), built by this crate's own writer and reader. The headroom pin `the_default_headroom_is_stated_per_output_size` and the shared-pool pin in `tests/beef_link_bound.rs` carry the new figures. RED verified on scratch copies of both published tips with the fix removed.
- **Migration.** None. A BEEF of hundreds of distinct proven ancestors sharing one BUMP, linked by default, is now refused with `Error::BeefResourceLimit` instead of driving unbounded heap; a caller that trusts its source opts out with `BeefLinkLimits::unbounded` as before. The cross-SDK parity of the two folds is one note above (the references share the proof and the parent by reference, so neither carries this amplification; this crate owns them by value).
## [0.8.11] - 2026-11-16

### Fixed: linking a BEEF holds one shared parent once per spending input, so an untrusted answer within a resolver's byte bound could force multi-gigabyte heap; a default link bound caps the re-materialization (#749)

- What was wrong. `Beef::add_input_proof` (run by `Transaction::from_beef`, `from_atomic_beef` and `Beef::find_atomic_transaction`) links each distinct parent once and hands every **later** input that spends the same parent a clone of its stub — the parent without its ancestry but **with every output**. A child whose M inputs each spend one output of a single parent of N outputs therefore holds M copies of all N outputs: the cost grows with the **product** M×N, not the sum. The lookup resolver parses an overlay host's answer with `Transaction::from_beef` at intake, before its evidence bounds, and the only pre-parse bound is `LookupLimits::max_response_bytes` (32 MiB). Because the cost is quadratic in the answer's size, that byte bound sits far above the point where the heap demand exceeds a host's memory — an out-of-memory kill on a native host, an uncatchable abort on wasm32 (Cloudflare Workers, the production target), taking every in-flight request with it. Reachable through the resolver and every other door that parses a stranger's BEEF (identity, kvstore, registry, storage, topic-broadcaster discovery, `wallet_retry`). This violates rule 5 (every allocation bounded by the input). The 0.3.21 fix made linking *linear in the number of transactions*; it did not address a single parent of many outputs spent by many inputs, which stayed quadratic.
- The fix, three parts. (1) The linker moved to the child module `src/transaction/beef/link.rs` and now meters, in **absolute bytes**, how much a repeat input re-materializes beyond the answer's own bytes — the wire size of each stub clone — and refuses a BEEF whose re-materialization would exceed `BeefLinkLimits`, by default `BeefLinkLimits::DEFAULT_MAX_LINK_BYTES = Some(16 MiB)`, **before** the clone that would allocate past it. A byte budget (not a count of output slots) charges a parent of a few large outputs its true weight, so a sub-megabyte BEEF of few large outputs cannot slip a Worker-OOM re-materialization past the bound. The full links (one per distinct parent) are the BEEF's own bytes and are not counted; only the repeats, the bytes beyond the answer's own, are. `Transaction::from_beef` / `from_atomic_beef` / `Beef::find_atomic_transaction` apply the default (closed); a caller that must link a large ancestry it **trusts** passes `BeefLinkLimits::unbounded` through the new `Transaction::from_beef_with_limits` / `from_atomic_beef_with_limits` / `Beef::find_atomic_transaction_limited`. Forced memory becomes a bounded multiple of the bytes the caller already chose to read (measured: a declined link at the 16 MiB default peaks at ~37 MiB, within a 128 MB Worker with room to spare). A refusal is a resource error of its own class, `Error::BeefResourceLimit`. Which doors surface it: every door that returns `Result` — `Transaction::from_beef` / `from_beef_with_limits` / `from_beef_with_budget`, `from_atomic_beef` / `from_atomic_beef_with_limits`, and `Beef::find_atomic_transaction_limited` / `find_atomic_transaction_with_budget` — answers `Err(BeefResourceLimit)` on a budget trip, never read as an invalid BEEF or an absent txid. The one older convenience that returns an `Option`, `Beef::find_atomic_transaction`, cannot carry the error without a signature break the patch line forbids, so a budget trip there still yields `None` (as an absent txid does); the additive `Beef::find_atomic_transaction_limited` beside it returns the error, to tell the two apart. (2) The overlay lookup resolver, and the three sibling doors that read only one output and never its ancestry — the kvstore overlay query, the storage UHRP downloader and topic-broadcaster discovery — now read the subject alone through the new `Transaction::from_beef_subject` (parse without linking the ancestry they do not use), so they link **nothing** on an untrusted answer: no #749 re-materialization is reachable at any of these doors, and an honest high-fan answer is no longer dropped there for a budget it never had to meet. (On this release the registry definition resolves read no operator-signed definition at all — their output-parse door was removed by this release's authentication refactor, GHSA-w6jf-m9c7-6599 — so there is no linking door to change there.) (3) A caller that links several untrusted answers AT THE SAME TIME (k concurrent `from_beef` calls) got k independent default budgets, so its peak heap grew with k — two near-budget concurrent links could exceed a 128 MB Worker. The new `BeefLinkBudget` (one value, three forms: `per_link` the default, `shared(total_bytes)`, and `unbounded`) passed to the new `Transaction::from_beef_with_budget` caps the TOTAL bytes every link sharing one handle may re-materialize at once, against a single pool; the result is a `LinkedTransaction` that returns its share to the pool when dropped, so the peak is bounded by the pool no matter the concurrency (measured: k = 2/3/5 retained links peak at 41/59/95 MiB with independent budgets, 41/57/57 MiB flat with a 24 MiB shared pool).
- 0 honest refusals. At the 16 MiB default an honest same-parent full-sweep consolidation is refused only beyond **1,294 swept outputs** (8/16/32 MiB: 914 / 1,294 / 1,830); the largest shared-parent fan in any dependent's real BEEF is **20**, so the default leaves generous single-link headroom above anything a wallet or the overlay engine builds. The dependents' real fixtures (overlay-cloudflare JOIN, zanaadu proven-head, the 15- and 58-transaction hop-ledger letters) all link by default; the crate's own BEEF suite (the `diamond_beef(24)` change chain, the deep and wide chains) is green under the default.
- What pins it. `tests/beef_link_bound.rs`: a shared parent of large outputs is refused by the default `from_beef` with `Error::BeefResourceLimit` (RED before this fix, which linked it unbounded), while an honest 200- and 500-output full-sweep consolidation — which a count-of-slots bound refuses — links by default; the default `BeefLinkLimits::DEFAULT_MAX_LINK_BYTES` is pinned to 16 MiB with its single-link headroom (a change to the value or the headroom is RED); the refusal is told apart from an absent txid and a malformed BEEF; the resolver's `from_beef_subject` door links nothing on the same answer; `BeefLinkLimits::unbounded` opts out; `BeefLinkBudget` has three forms and a shared pool caps k concurrent links, refusing the overdraw with the named error before it allocates and refilling on release. `tests/beef_link_doors.rs`: each output-only door (the resolver's SLAP parse, kvstore query, the storage downloader on a signed advertisement, topic discovery) surfaces an answer whose ancestry the linking door refuses — RED if the door reverts to `from_beef` (demonstrated: reverting each door drops the answer); the registry resolve, which reads no operator-signed definition on this release, is pinned to link nothing on that shape. `tests/memory_profiling.rs` (`dhat-profiling`) pins the refuse-before-the-allocation order (the declined link's peak heap is RED if the clone is moved before the budget check) and measures the shared pool holding k = 2/3/5 concurrent links flat where independent budgets grow.
- The fix, three parts. (1) The linker moved to the child module `src/transaction/beef/link.rs` and now meters, in **absolute bytes**, how much a repeat input re-materializes beyond the answer's own bytes — the wire size of each stub clone — and refuses a BEEF whose re-materialization would exceed `BeefLinkLimits`, by default `BeefLinkLimits::DEFAULT_MAX_LINK_BYTES = Some(16 MiB)`, **before** the clone that would allocate past it. A byte budget (not a count of output slots) charges a parent of a few large outputs its true weight, so a sub-megabyte BEEF of few large outputs cannot slip a Worker-OOM re-materialization past the bound. The full links (one per distinct parent) are the BEEF's own bytes and are not counted; only the repeats, the bytes beyond the answer's own, are. `Transaction::from_beef` / `from_atomic_beef` / `Beef::find_atomic_transaction` apply the default (closed); a caller that must link a large ancestry it **trusts** passes `BeefLinkLimits::unbounded` through the new `Transaction::from_beef_with_limits` / `from_atomic_beef_with_limits` / `Beef::find_atomic_transaction_limited`. Forced memory becomes a bounded multiple of the bytes the caller already chose to read (measured: a declined link at the 16 MiB default peaks at ~37 MiB, within a 128 MB Worker with room to spare). A refusal is a resource error of its own class, `Error::BeefResourceLimit`. Which doors surface it: every door that returns `Result` — `Transaction::from_beef` / `from_beef_with_limits` / `from_beef_with_budget`, `from_atomic_beef` / `from_atomic_beef_with_limits`, and `Beef::find_atomic_transaction_limited` / `find_atomic_transaction_with_budget` — answers `Err(BeefResourceLimit)` on a budget trip, never read as an invalid BEEF or an absent txid. The one older convenience that returns an `Option`, `Beef::find_atomic_transaction`, cannot carry the error without a signature break the patch line forbids, so a budget trip there still yields `None` (as an absent txid does); the additive `Beef::find_atomic_transaction_limited` beside it returns the error, to tell the two apart. (2) The overlay lookup resolver, and the four sibling doors that read only one output and never its ancestry — the kvstore overlay query, the storage UHRP downloader, topic-broadcaster discovery and the registry definition parsers — now read the subject alone through the new `Transaction::from_beef_subject` (parse without linking the ancestry they do not use), so they link **nothing** on an untrusted answer: no #749 re-materialization is reachable at any of these doors, and an honest high-fan answer is no longer dropped there for a budget it never had to meet. (3) A caller that links several untrusted answers AT THE SAME TIME (k concurrent `from_beef` calls) got k independent default budgets, so its peak heap grew with k — two near-budget concurrent links could exceed a 128 MB Worker. The new `BeefLinkBudget` (one value, three forms: `per_link` the default, `shared(total_bytes)`, and `unbounded`) passed to the new `Transaction::from_beef_with_budget` caps the TOTAL bytes every link sharing one handle may re-materialize at once, against a single pool; the result is a `LinkedTransaction` that returns its share to the pool when dropped, so the peak is bounded by the pool no matter the concurrency (measured: k = 2/3/5 retained links peak at 41/59/95 MiB with independent budgets, 41/57/57 MiB flat with a 24 MiB shared pool). Size a shared pool so its worst-case peak, `≈ 2 × pool + baseline`, fits the host: a 32 MiB pool peaks at ~94 MiB on a 128 MB Worker (~30 MiB baseline), bounded regardless of concurrency (fold3 ruling 3).
- 0 honest refusals. The default's honest reach is stated by **output size**, not one general figure — the onset of an honest same-parent single-child sweep falls as the output grows, so no single number reads as the general case. At the 16 MiB default an honest child can sweep up to **702 plain-payment (P2PKH) outputs** of one parent, **251** data-carrying outputs of 256 B, or **127** of 1 KiB, before one such sweep is refused (at 32 MiB: 993 / 354 / 180; measured by this crate's own writer, fold3 ruling 4). The largest shared-parent fan in any dependent's real BEEF is **20**, so the default leaves generous single-link headroom above anything a wallet or the overlay engine builds. The dependents' real fixtures (overlay-cloudflare JOIN, zanaadu proven-head, the 15- and 58-transaction hop-ledger letters) all link by default; the crate's own BEEF suite (the `diamond_beef(24)` change chain, the deep and wide chains) is green under the default.
- What pins it. `tests/beef_link_bound.rs`: a shared parent of large outputs is refused by the default `from_beef` with `Error::BeefResourceLimit` (RED before this fix, which linked it unbounded), while an honest 200- and 500-output full-sweep consolidation — which a count-of-slots bound refuses — links by default; the default `BeefLinkLimits::DEFAULT_MAX_LINK_BYTES` is pinned to 16 MiB with its single-link headroom, and `the_default_headroom_is_stated_per_output_size` fixes the per-output-size cells exactly (16 MiB: 702 / 251 / 127; 32 MiB: 993 / 354 / 180), so a change to the value or to any cell is RED; the refusal is told apart from an absent txid and a malformed BEEF; the resolver's `from_beef_subject` door links nothing on the same answer; `BeefLinkLimits::unbounded` opts out; `BeefLinkBudget` has three forms and a shared pool caps k concurrent links, refusing the overdraw with the named error before it allocates and refilling on release. `tests/beef_link_doors.rs`: each output-only door (the resolver's SLAP parse, kvstore query, storage downloader, topic discovery, registry basket) surfaces an answer whose ancestry the linking door refuses — RED if the door reverts to `from_beef` (demonstrated: reverting each door drops the answer); the kvstore query door carries a behavioural guard driving the real door end to end beside its parser-boundary pin (fold3 ruling 1). `tests/beef_link_refuse_order.rs` pins the refuse-before-the-allocation order in the NORMAL gate (a counting allocator, no `dhat-profiling`): a refused link's cumulative allocation is RED if the clone is moved before the budget check. `tests/memory_profiling.rs` (`dhat-profiling`) pins the same order by heap peak and measures the shared pool holding k = 2/3/5 concurrent links flat where independent budgets grow.
- Migration. Additive, a true patch. The new entry points (`from_beef_with_limits` / `from_atomic_beef_with_limits` / `from_beef_subject` / `from_beef_with_budget`, `find_atomic_transaction_limited` / `find_atomic_transaction_with_budget`), the new types `BeefLinkLimits` / `BeefLinkBudget` / `LinkedTransaction`, the `BeefLinkLimits::DEFAULT_MAX_LINK_BYTES` constant, and the new `Error::BeefResourceLimit` variant (behind the non-exhaustive `Error` enum, `transaction`-gated) are all additions; no public struct gains a field, no existing signature changes, no public item is removed or reshaped and no existing error text changes (`cargo semver-checks 0.51.0 --release-type patch`: clean). A caller who links only honest BEEFs sees no change (the 16 MiB default refuses none of them). A caller who deliberately links a huge shared-parent BEEF it trusts opts out with `BeefLinkLimits::unbounded`; a service that links many untrusted answers at once caps its total heap with `BeefLinkBudget::shared` through `from_beef_with_budget`.

### Notes: cross-SDK parity (#749)

The reference `@bsv/sdk` keeps one `Transaction` object per txid and assigns it to every spending input by reference, so it does not amplify a shared parent and has no twin of this bound; go-sdk likewise shares the object. This crate owns `source_transaction` as a `Box` per input, so it cannot share the object and instead caps the re-materialization in absolute bytes. By default this crate therefore **refuses** a pathological shared-parent BEEF that the reference would link (sharing the object cheaply); a caller that trusts such an input restores the reference's behaviour with `BeefLinkLimits::unbounded`. The honest wire is unchanged. Added to the root `CLAUDE.md` divergence list.
### Security: `primitives::bsv::sighash::parse_transaction` read a transaction from the front of a longer buffer and dropped the rest; it now refuses the trailing bytes (bsv-rs #843, advisory pending)

- What was wrong. `parse_transaction(&[u8])` (`src/primitives/bsv/sighash.rs`) read version, inputs, outputs and locktime from the front of the buffer and returned `Ok` without checking that the buffer was consumed: a `transaction || any_suffix` buffer read as the prefix transaction, the suffix silently dropped. Every published version reads this way.
- The reach. In-crate every caller passes exact transaction bytes (`BeefTx::raw_tx`, `Transaction::to_binary`, the spending transaction's raw bytes); the overlay dependent reaches it with spender/refund bytes that can originate from a peer. The sighash is computed over the parsed prefix and the dropped suffix lies outside every signature, so no verdict flips and an attacker gains nothing from the ignored bytes; bounded, no panic — a robustness defect with a benign outside path.
- The fix. After the locktime, the reader refuses a non-empty remainder: `Error::CryptoError("trailing bytes after transaction: N byte(s) remain")`, as the sibling transaction readers refuse trailing bytes. The reference has no twin door — the TypeScript and Go SDKs build the sighash preimage from an already-parsed transaction — so refusing the trailing bytes aligns with it. The module sits at its code-health ceiling, so the guard's lines are recovered from the function's redundant non-compiled doc example, meaning unchanged.
- The tests. `tests/sighash_parse_transaction_trailing_843.rs` (2): an exact transaction (built by the crate's own writer) parses; the same transaction with one trailing byte is refused. RED on the pre-fix door, green on the fix.
- Migration. A caller that passed a buffer with bytes after the transaction now gets an `Err` where it got the prefix transaction. Every in-crate caller passes exact bytes (replayed through the door: refused 0). There is no workaround.

### Security: the auth HTTP transport's wire readers read a request or a response from the front of a longer payload and dropped the rest; both now refuse the trailing bytes, as the reference SDK does (bsv-rs #843, advisory pending)

- What was wrong. `HttpRequest::from_payload` and `HttpResponse::from_payload` (the BRC-104 General-message wire, `src/auth/transports/http.rs`) read their fields from the front of the payload and returned `Ok` without checking that the cursor reached the end: a `message || any_suffix` payload read as `message`, the suffix silently dropped. Every published version reads this way.
- The reach. A peer supplies the request payload on a server built on the crate; a server supplies the response payload on the client (the toolbox dependent calls `HttpResponse::from_payload` on a storage server's response). The BRC-103 signature is verified over the raw payload bytes, not over `from_payload`'s output, so appending trailing bytes to a signed message breaks the signature and is caught; the gap is on field extraction and the unsigned general-message path — a malleability/robustness defect, not a verdict bypass. No panic, no unbounded cost (the reads are already bounded).
- The fix. After the final (body) field, both readers advance the cursor through the body and refuse any remaining bytes: `Error::AuthError("Authenticated request contains trailing bytes")` / `Error::AuthError("Authenticated response contains trailing bytes.")`, matching the reference's `SimplifiedFetchTransport` and `AuthFetch`'s `StrictResponseReader.assertFinished` (ts-stack `b3155fa2`, 2026-09-22). The response reader also refuses a body shorter than its length prefix — an over-claimed body-length prefix once let the lenient short-body branch swallow a suffix and slip the trailing-bytes check — `Error::AuthError("Response payload too short for body")`, as the request reader already did and as the reference's `StrictResponseReader` (`readExact`/`#requireBytes`, `AuthFetch.ts:1289`) does. The module sits at its code-health ceiling, so the guards' lines are recovered from redundant inline field comments and a duplicated format doc, meaning unchanged. No signature moved.
- The tests. `tests/auth_http_trailing_bytes_843.rs` (6): an exact request and an exact response decode; a request, a response and an empty-body response each refuse a trailing byte, driven one byte AND many (a refusal that fired only for a single extra byte is caught by the many case); and a response whose body-length prefix over-claims is refused rather than swallowing the suffix. RED on the pre-fix doors (the extra byte was accepted) and on the pre-fold lenient short-body branch, green on the fix.
- Migration. A caller that passed a payload with bytes after the message now gets an `Err` where it got the prefix message. Every caller in this crate and in the dependents passes an exact serialized payload (replayed through the doors: refused 0). There is no workaround.

## [0.8.10] - 2026-11-15

### Migration: what a caller does for this release, in order

1. Before upgrading, keep your own record of what each `GlobalKVStore` key you control holds (key, value, tags): after it, a token earlier releases' `set` wrote reads no entry, and your record is what you write again (GHSA-4mcm-g5xq-jv3r).
2. After upgrading, write each entry again with `set` from that record, never from a lookup's answer; clear a key with `remove` where you set an empty value; keep keys to 800 bytes; compare `KVStoreEntry::protocol_id` with the JSON text `[1,"<name>"]` (the kvstore entries below).
3. Write overlay advertisements with `create_signed_overlay_admin_token`, and storage advertisements signed by their host: an unsigned one no longer admits or names a host (the discovery and downloader entries below).
4. List your own registry definitions with `list_own_registry_entries`: the resolves return none on this line (GHSA-w6jf-m9c7-6599).
5. Treat a broadcaster's `BroadcastFailure` with code `ERR_TXID_MISMATCH` as a refusal: a 2xx that named another transaction was a success before (GHSA-qhj8-j8mj-9cgc).
6. Read Extended Format bytes from a party you do not trust through `from_ef_bounded` or `from_hex_ef_bounded`, with a figure your memory allows (GHSA-82g9-h6jw-r99f).
7. A caller that bounds the streaming reader's work (`set_work_limit`) and spends coins locked by `OP_HASH160 <20 bytes> OP_EQUAL` sets a bound that covers the first evaluation's work and the pay-to-script-hash step's together (GHSA-fr33-7jw7-mwwh).
8. A caller on a test chain whose coins are proven below mainnet's Genesis height (620,538) names its chain's Genesis height in its tip (`ChainTip::genesis_height`, answered by the tracker's and the headers' `mining_tip`): without it, a spend of such a coin is judged by the rules of a coin created before Genesis as well. A caller of `Spend` with a coin it knows to be from before Genesis declines it where `ProtocolEra::at_height` is `None`. A verifier of a peer's BEEF that must hold every coin to its era acts on a valid verdict only when every input's source transaction carries its own merkle path: a coin whose creating transaction is presented unproven is judged by the post-Genesis rules, at every door, until the 0.9.0 cut (GHSA-h4m7-c6p8-725m).

Entries this release's store writer creates with a repeated tag, an empty tag, or a value larger than one mebibyte read back only on the stable line; the 0.9 prerelease line and the reference refuse those three shapes, as they already refused every entry 0.8.9 wrote.

The fee-policy reader, the text doors and the template classifiers need nothing of a caller who did not rely on an answer their entries name (GHSA-crr5-gh8p-q2h2, GHSA-x3m6-jp5x-236c, GHSA-vmgj-w2jr-c52x).

### Security: a `GlobalKVStore` token's signature did not bind its key; every door that judges a token now reads only the form that binds it, and `set` writes that form (GHSA-4mcm-g5xq-jv3r)

- What was wrong. `GlobalKVStore::set` wrote a token whose protocol field is the protocol's text, signed with the constant key ID `kvstore-token` and locked with the controller's own key. Its signature covers the fields' bytes but does not bind the key, so a door that judged such a token could answer for a key and value its controller never wrote together: `KVStoreInterpreter::verify_signature`, the deprecated `verify_signature_legacy`, `interpret` and `interpret_script`, and through them `GlobalKVStore::get`, `get_by_controller`, `get_by_tags`, `query`, `remove`'s lookup and `get`'s history walk. `verify_signature` also took the protocol it was asked under for the token's own. Published versions: `0.2.0` through `0.8.9`; `0.9.0-beta.1` through `0.9.0-beta.7` (the two checks; the readers through `0.9.0-beta.4`).
- The reach. A caller that reads or judges a token it did not write (an overlay lookup's answer, a transaction output a peer hands it) and acts on the entry or on `true`. It needs a token of the earlier form its controller really signed; the value it can present is made of that controller's own bytes.
- The fix (`src/kvstore/token_derivation.rs`, crate-internal: one derivation for every door that judges a token). A token authenticates only with its protocol field canonical JSON `[level, name]`, its key as the key ID and its lock the controller's key linked to `anyone` under that protocol and key (BRC-35). A door asked under a protocol (`verify_signature`'s argument) refuses a token whose protocol field names another, the names compared as the key derivation reads them (trimmed, lowercase; a plain name is level 1). `set` writes that form: field 0 `[1, <protocol>]` for the protocol it signs under (the `protocol_id` option, else the configuration's; before, it wrote the option and signed under the configuration's), the key as key ID, and the wallet's key for that protocol and key (counterparty `anyone`) as the lock, so every door reads back what `set` writes. The store's keyed read matches its configured protocol name to a token's `[1, name]`, and `verify_signature` reads a five-field token's last field as its signature, not as its tags. No signature moved.
- The tests. `tests/kvstore_key_bound_signature.rs` (6): a token of the earlier form, tagged or not, and its signature carried with a key it was not made for, refused at the check, the deprecated verdict and the interpreter; 40 generated key-bound tokens read at the three, and each refused when its signature is carried with another key; the check asked under the token's protocol in its renderings `true`, under another `false`; the store reads the key-bound form alone; two cells pin the token side's name comparison and the store's refusal of a key-bound token whose signature is carried with another key and of one of another protocol. `tests/kvstore_global_tests.rs`: `what_set_writes_is_the_key_bound_form_and_every_door_reads_it`, and the protocol-option cell (the option now reads under its own protocol). `tests/kvstore_legacy_signature_verdict.rs`: five cells now pin `false` for the earlier form; `tests/kvstore_interpreter_envelope_544.rs`: the earlier form no entry. The kvstore fixtures of the unit and integration tests write the form `set` writes. On a scratch copy of this release without this change, 16 cells RED; green with it.
- Honest input, by run. A differential outside the tree: 20,000 honest tokens of both forms, asked under their own protocol, through the two checks, the interpreter and the store's read, on the published `0.8.9` and on this release: 9,924 answer differently because they are of the earlier form, each now refused where it was read; 10,076 of the key-bound form now read where `0.8.9` refused them (the check, all 10,076; the keyed read under the configured name, 8,478; the store, 1,693); no other answer moves. Twenty thousand default `set` calls: each that writes (18,707; the 1,293 empty values are refused before the wallet is asked) writes the key-bound form, and the check, the deprecated verdict, the interpreter and the store each read back what it wrote: 0 exceptions, where `0.8.9`'s own writes failed at one door or more 10,655 times.
- Migration. No signature moved. A token earlier releases' `set` wrote is now `None` at the readers and `false` at both checks, and `get` finds no entry for it. A controller who holds the identity key writes each entry again with this release's `set`, from its own record of what it set, never from a lookup's answer (a lookup can answer an entry the controller never wrote):

  ```rust
  for (key, value, tags) in my_own_records {
      store.set(&key, &value, Some(KVStoreSetOptions::new().with_tags(tags))).await?;
  }
  ```

  The earlier output stays on chain, an output its controller's wallet can spend; this release's `remove` does not find it. A holder who cannot sign again (the key lost, or a copy of another controller's token) has no door in this crate that authenticates the token: its signature binds no key. A caller of `verify_signature` asks under the protocol the token names, as `[level, name]` or a plain name at level 1. Three more answers change for an honest caller on this line. A key over 800 bytes is now refused by `set`: the key is the signing key ID, whose bound is 800 bytes, and a `ProtoWallet`-backed wallet answers `Error::ProtocolValidationError` before anything is created, where `0.8.9` wrote it (245 of 20,000 honest calls in a read's generator). An entry this release writes reads back with `protocol_id` the JSON text (`[1,"kvstore"]`), where an entry `0.8.9` wrote read the plain configured name: a caller that compares it to its configuration compares against the JSON text. A token of the key-bound form another writer wrote (the `0.9` line, `@bsv/sdk`) now reads at the check, the keyed read and the store, where `0.8.9` refused it there. And `set` still writes a token for a repeated tag, an empty tag or a value over 1 MiB, which the `0.9` line's readers and the reference's refuse: such an entry reads back on this line alone. The deprecation note of `verify_signature_legacy` now reads "A signature verdict alone, for a token in the key-bound form only"; a build that matched the earlier note's text sees the new one, and nothing else changes for its callers.

### Security: the KVStore interpreter returned an entry for a token its controller did not sign; it now returns one only for a token its controller signed and its writer locked (GHSA-89w7-x33x-6m9c; #544's interpreter site)

- What was wrong. `KVStoreInterpreter::interpret` and `interpret_script` built a `KVStoreEntry` from any PushDrop token of five fields or more: they checked neither the controller's signature nor the key the token is locked with. A token whose signature field is junk, or another key's signature, read as the named controller's value. Every published version reads this way (`0.2.0`, the crate's first release, through `0.8.9`, and `0.9.0-beta.1` through `0.9.0-beta.4`; `0.9.0-beta.5` and later carry #544; the fix ships in this release).
- The reach. A caller that reads KVStore outputs it did not write through these two doors: an overlay host's lookup answer, a history walk over a peer's transactions. `GlobalKVStore::get` and its history walk check the controller's signature before the interpreter is reached, and read as before.
- The fix (`src/kvstore/token_validation.rs`, crate-internal). Before either door builds an entry, the controller the token names (field 3, a 33-byte key) must have signed the bytes of the fields before the signature (the last field) as its writer signs them, and the token must be locked with the key its writer locks it with, in the form `GlobalKVStore::set` writes from this release (the protocol ID as JSON `[level, name]`, the entry's key as key ID, locked with the controller's key for `anyone`). A token in any other form is `None`, the form earlier releases wrote among them (the entry GHSA-4mcm-g5xq-jv3r above). The entry an authenticated token reads to is unchanged.
- The tests. `tests/kvstore_interpreter_envelope_544.rs` (7): the canonical form with and without tags read to its entry through both doors, the earlier form no entry; unsigned (three junk signatures), signed by another key, locked with another key (three keys), changed after signing, and naming its controller by the 65-byte form of its key, no entry; the kvstore cases of `tests/vectors/token_envelope_544.json` (from beta, byte for byte) that this port judges. On a scratch copy of `origin/main` 5 RED, 2 green (the honest control, and the 65-byte controller, which `origin/main` already reads as no entry: it reads a controller of another length as UTF-8 text). In `tests/kvstore_global_tests.rs`, the token `GlobalKVStore::set` itself writes, with and without tags, reads to its entry (a control, green on both), and one signed over an empty value (built from the token it writes for one zero byte, its signature made again over no bytes) is no entry (RED on `origin/main`). The interpreter fixtures of the unit tests, `kvstore_global_tests` and `kvstore_integration_tests` now sign as `GlobalKVStore::set` does (a fixture whose protocol name the wallet refuses to sign under stays unsigned).
- Not in this patch. #544's envelope and bound checks (the canonical push form, the field and payload bounds, the strict UTF-8 reading) are beta's. The refusal of the form earlier releases wrote ships in this release with its own entry (GHSA-4mcm-g5xq-jv3r, above).
- Migration. No signature moved. An unsigned token, or one locked with another key than its writer's, is now `None` where it was an entry. A token of the form earlier releases' `GlobalKVStore::set` wrote is `None` (the entry GHSA-4mcm-g5xq-jv3r above, with its migration). Two kinds it wrote no reader could authenticate at all, and `GlobalKVStore::get` and `remove` did not find them before either (by run on `0.8.9`): one written with a `protocol_id` option other than the store's configured protocol ID (its signature is made under the configured one, which the token does not carry), and one written for an empty value (PushDrop writes an empty field as `OP_0`, the push it writes for one zero byte, which every reader reads back as that byte, so the signature over the empty value never verifies; the interpreter read the value as `"\0"`, not as it was written). A caller that reads such tokens through the interpreter reads `None` for them; a caller that wrote an empty value to clear a key removes the key instead, and reads no entry as a cleared key (a token already written so stays an output its controller's wallet can spend):

  ```rust
  // to clear a key: remove it; nothing to remove is already clear
  match store.remove(key, None).await {
      Ok(_) | Err(Error::KvStoreKeyNotFound(_)) => {}
      Err(e) => return Err(e),
  }
  // to read it: no entry is a cleared key
  let value = KVStoreInterpreter::interpret_script(&script, ctx).map(|e| e.value).unwrap_or_default();
  ```

### Fixed: `GlobalKVStore::set` refuses an empty value, which it wrote as a token no reader returns

- What was wrong. `set` refused an empty key and wrote any value. For an empty value it wrote a token whose value field is `OP_0` (the push PushDrop writes for one zero byte, which every reader reads back as that byte) under a signature over no bytes: `GlobalKVStore::get` never returned it, and the interpreter now reads no entry from it either (the Security entry above), so the call spent the token amount on an entry no read of this crate returns. The reference refuses the value at write (`validateKVStoreValue`, `ts-stack@edf6e03` `kvStoreTokenValidation.ts:49-56`, "KVStore value has an invalid length"), as `LocalKVStore::set` does here.
- The fix. `set` (and `batch_set`, through it) answers `Error::KvStoreInvalidValue` for an empty value, beside the empty key's refusal, before the wallet is asked anything. Every other value writes the same token as before.
- Honest calls, by run. 20,000 honest `set` calls (keys and values of a mixed alphabet, tags or none, 1,240 with an empty value, 1,279 with a protocol option), each made with this change and without it: 1,240 answer differently, every one an empty value (the refusal, where the wallet was asked to write a token), and the other 18,760 ask the wallet to write the same bytes and answer the same, one digest.
- The tests. `tests/kvstore_global_tests.rs` `an_empty_value_is_refused_before_the_wallet_is_asked`: `set` with and without tags, and `batch_set`, the refusal; a wallet that refuses its identity key (the first call `set` makes) shows no call was made, and a signing wallet is asked to write nothing. RED without the change (the wallet was asked).
- Migration. No signature moved. `set(key, "", ..)` and `batch_set` with an empty value now return `Err(Error::KvStoreInvalidValue)` where they wrote a token. Where code set an empty value to clear a key, it removes the key, as the interpreter's entry above shows (`remove`, with `KvStoreKeyNotFound` read as already clear).

### Fixed: the SLAP and SHIP discoveries admit a host only from an advertisement its identity's linked key signed and locks, as the reference's do (#544's discovery sites, ported from beta `a21d02ad`)

- What was wrong. `LookupResolver::find_competent_hosts` (SLAP, and every `query` that uses it) and `TopicBroadcaster::find_interested_hosts` (SHIP, and `broadcast_tx`) admitted the host of any SHIP or SLAP advertisement in a discovery answer, decoded by `decode_overlay_admin_token`, which does not establish the author: an advertisement its identity's linked key did not sign, or one locked with another key, admitted the host it names, where the reference skips it. Every published version reads this way (`0.2.0` through `0.8.9`, and `0.9.0-beta.1` through `0.9.0-beta.4`; `0.9.0-beta.5` and later carry #544).
- What it does not change. The doors answer hosts, not identities, and a discovery answer is the answering host's to choose: an advertisement an identity signs for itself admits its host before this change and after it, here as in the reference. `host_overrides` remains the way to name the hosts of a service.
- The fix (`src/overlay/admin_token_validation.rs`, crate-internal). Both discoveries admit a host only from an advertisement of the protocol they ask for, of five fields, the fifth a DER signature over the four data fields by the identity key's linked key (BRC-42 for `anyone`, the protocol's BRC-43 name at security level 2, key ID `1`), locked with that key: `create_signed_overlay_admin_token`'s advertisement. Any other is skipped. `decode_overlay_admin_token` is unchanged.
- The tests. `tests/overlay_admin_token_envelope_544.rs` (5): the signed advertisement admitted by both discoveries; the deprecated unsigned writer's, a junk signature, a signature by another key (locked with the identity's key or the stranger's), a signed one locked with another key or with the identity key, a field changed after signing, and one of six fields signed over its five data fields, skipped; the cross-protocol control; the overlay cases of `tests/vectors/token_envelope_544.json` that this port judges. On a scratch copy of `origin/main` 4 RED, 1 green (the control).
- Not in this patch. #544's decode checks (the canonical envelope, the advertisement URI, the topic or service name, the key's and the signature's encodings) are beta's: an advertisement's form is not its author. The name rule is among them: the check here does not apply the reference's topic and service name rule (`decodeAndVerifyOverlayAdvertisement`; beta's `canonical_name`), so a signed lookup-service advertisement whose bytes are divided into fields otherwise at the domain and name boundary is admitted for a name without the lookup-service prefix. No honest question reaches it: an honest caller asks a prefixed name.
- Migration. No signature moved. An advertisement the deprecated `create_overlay_admin_token` writes (four fields, unsigned) no longer admits its host; write one with `create_signed_overlay_admin_token`.

### Fixed: the storage downloader names a host only from an advertisement its host signed and locks, for the file asked for, as the reference's does (#544's storage site, ported from beta `283e1cf5`)

- What was wrong. `StorageDownloader::resolve` read field 2 of any PushDrop token of four fields or more in the `ls_uhrp` answer as a host of the file and field 3 as its expiry: an advertisement its host did not sign, one locked with another key, or one for another file named its location, where the reference skips it. Every published version reads this way (`0.2.0` through `0.8.9`, and `0.9.0-beta.1` through `0.9.0-beta.4`; `0.9.0-beta.5` and later carry #544).
- What it does not change. `resolve` answers locations, the file is named by the hash in its URL, and the lookup's answer is the answering host's to choose: an advertisement a host signs for itself for the file names its location before this change and after it, here as in the reference.
- The fix (`src/storage/advertisement.rs`, crate-internal). `resolve` names a host only from an advertisement of six fields whose first is the host's 33-byte identity key and second the hash of the file the URL names, the sixth a signature over the five data fields by the host's linked key (the protocol `uhrp advertisement` at security level 2, key ID `1`, for `anyone`), locked with that key. The location, the expiry and the order of the answer are read as before.
- The tests. `tests/storage_advertisement_envelope_544.rs` (3): the host's signed advertisement names its location; unsigned, junk-signed, signed by another key (locked with the host's key or the stranger's), locked with another key or the identity key, changed after signing, and signed for another file, none; one naming its host by the 65-byte form of its key, none; the storage cases of `tests/vectors/token_envelope_544.json` that this port judges. On a scratch copy of `origin/main` 3 RED.
- Not in this patch. #544's location and envelope checks (an `https` location alone, the canonical envelope, the integers' encodings) and its one-host-per-location rule are beta's.
- Migration. No signature moved. An advertisement its host did not sign, or one for another file, no longer names a host.

### Honest input, by run: the KVStore interpreter, the two discoveries and the storage downloader (the three entries of #544's ported sites above)

A differential of 20,000 honest inputs per door kind (the kvstore tokens of both forms, with and without tags, through `interpret_script` with no context, a matching and a missing one, and `interpret`; `create_signed_overlay_admin_token` advertisements through both discoveries; signed UHRP advertisements, some `http`, some expired, through `resolve`), made by each build's own writers from fixed seeds: the inputs' and the answers' digests are equal on the published `0.8.9` (`origin/main`) and on this release without the entry GHSA-4mcm-g5xq-jv3r's change; with it, the discoveries' and the downloader's answers stay equal, and of the kvstore inputs every one of the earlier form (10,008) reads no entry and every canonical one (9,992) reads as before. A second one, of 20,000 honest kvstore inputs (half written by `GlobalKVStore::set` itself, a sixteenth of those with a `protocol_id` option; half in the canonical form; a sixteenth of each written for an empty value), read the same four ways on this release's first three commits: the inputs are byte-equal on both builds, and the answers of 1,872 differ from `0.8.9`'s, every one of the two kinds the kvstore Migration names (629 written with a protocol option, 1,243 for an empty value), each of them now no entry, and no other input's.

### Security: the registry resolves return a definition only when they can authenticate it as its named operator's; the 0.8 line reads no operator-signed definition, so they return none (GHSA-w6jf-m9c7-6599)

- What was wrong. `RegistryClient::resolve_basket`, `resolve_protocol` and `resolve_certificate` returned every definition in the lookup's answer that had the 0.8 line's field layout (six fields for a basket or a protocol, seven for a certificate), with the `registry_operator` its last field named, and checked nothing else: not that the operator had signed it, not that the operator's key locked it, not that it matched the query's operators or ID. A lookup is answered by whichever overlay host the resolver asks, so a definition and the operator it is attributed to were the host's to choose. Every published version reads this way — the doors are as old as the crate's first release (`0.2.0` through `0.8.9`, released without this fix, and `0.9.0-beta.1` through `0.9.0-beta.4`; this release carries the fix).
- The reach. A caller that resolves registry definitions and shows or acts on one as its named operator's. `list_own_registry_entries` reads the caller's own wallet outputs, not a host's answer, and is unchanged; no other door of this crate calls the resolves.
- The fix, in one place. The three resolves reach one private helper (`authenticated` in `src/registry/client.rs`), which asks the lookup service as before and returns only the definitions in its answer that it can authenticate as their named operator's: one the operator signed, locked by the operator's linked key. The 0.8 line reads no operator-signed definition token, so it returns none. A lookup that fails fails as before. The writer (`register_definition`, `update_definition`) and `revoke_own_registry_entry` are unchanged.
- The tests. `tests/registry_resolve_authenticated.rs` (3): a definition of each type written as this line's `register_definition` writes one, locked by its operator's key and by another's, returned by none of the three resolves; an operator-signed definition returned by none, as before; the lookup asked as before (each door's service and the query's JSON), and a failing host's answer the resolver's, as before. On a scratch copy of the base (`ebc9b338`, `origin/main`, the `0.8.9` tree) with the test file alone, 2 of the 3 RED (each resolve returned the definition) and the operator-signed cell green there by design; all three green on the fix. Honest calls: 20,000 generated calls through the three resolves, a quarter each answered with a definition written as this line's writer writes one, an operator-signed definition, no output, and a failing host, against `=0.8.9` and this fix: the 5,001 calls answered with this line's own definitions change (each returned on `0.8.9`, none now); the 14,999 others answer the same, one SHA-256 digest per class. `=0.8.8` answers the 20,000 calls as `=0.8.9` does, call for call.
- Not in this patch. This line does not read an operator-signed definition token; this patch adds no such reader.
- Migration. No signature moved. `resolve_basket`, `resolve_protocol` and `resolve_certificate` now return `Ok(vec![])` for any lookup answer; a caller that relied on them to return its own definitions lists them instead:

  ```rust
  use bsv_rs::registry::DefinitionType;
  // was: client.resolve_basket(BasketQuery::new().with_registry_operators(vec![my_key])).await?
  let mine = client.list_own_registry_entries(DefinitionType::Basket).await?;
  ```

  A caller that needs other operators' definitions has no workaround on this line.

### Security: the fee-policy reader refuses a policy no service could hold, and the kilobyte fee model refuses a fee that does not fit in a `u64` (GHSA-crr5-gh8p-q2h2)

- What was wrong. `LivePolicy::refresh` turned the policy body's `miningFee` (at the top level or under `policy`) into a rate per kilobyte with no bound on either member, and `SatoshisPerKilobyte::compute_fee` multiplied the size by the rate with no bound on the product: some bodies a policy endpoint can serve stopped the call instead of answering it, and an out-of-range rate gave a wrong fee in a release build. Every published version reads this way, the two doors being as old as the crate's first release (`0.2.0` through `0.8.9` and the `0.9.0-beta` line through `0.9.0-beta.7`, released without this fix).
- The reach. The operator of the policy endpoint a caller configures, or whoever answers in its place. The workaround on an affected version is to set the rate by hand (`LivePolicy::set_rate`) from a policy the caller has read and checked itself.
- The fix, in one place. One private function (`policy_rate`, `src/transaction/fee_models/live_policy.rs`) reads both locations' members: a member outside the bounds a policy service can hold (`bytes` outside 1 to 1,000,000,000, `satoshis` above 21 million BSV) is refused as `FeeModelError("Invalid policy response format")`, a rate above 1,000,000,000 sat/kB as `FeeModelError("Invalid policy fee rate")`, the rate judged exactly before it is floored to whole satoshis, and a refused body leaves the cached rate as it was. `SatoshisPerKilobyte::compute_fee` (and `LivePolicy`'s, which calls it) refuses a product past `u64::MAX` as `FeeModelError("fee out of range: …")`.
- The tests. `tests/live_policy_implausible_policy.rs` (10): each refusal through `refresh` at both locations, the cache kept and a later fee taken from it; a rate above the ceiling by less than one satoshi per kilobyte refused, and the ceiling itself read; every satoshi there is over 1,000,000,000 bytes judged by its rate; the fee model's refusal at `u64::MAX` and its answer at the largest rate that fits; the bodies a service holds reading as before (a body with a member absent, a zero `satoshis` and a rate that floors to 0 among them); and the differential, 20,000 honest bodies through `refresh` and 20,000 honest rates through the fee model, one SHA-256 digest equal on the base and on the fix. On a scratch copy of the base (`origin/main`, `0.8.9`) with the test file alone, eight cells were red and the two honest cells green; all ten green on the fix; each check of `policy_rate` weakened on a scratch copy of the fix turns its cell red.
- Migration. No signature moved. A policy body inside the bounds reads as before, to the satoshi; a body outside them is an `Err` where it was a rate or a stopped call. Among them, a body naming more than 1,000,000,000 `bytes` read its rate (1000 sat/kB for 2,000,000,000 satoshis per 2,000,000,000 bytes) and is now refused, as the reference refuses it; no policy service names a fee unit of more than a gigabyte.

### Notes: cross-SDK parity (the fee-policy reader)

The bounds and the words are the reference's (`ts-stack@edf6e03` `packages/sdk/src/transaction/fee-models/LivePolicy.ts:63-83`): `bytes` 1 to 1,000,000,000, `satoshis` up to 21e14 ("Invalid policy response format"), a rate above 1,000,000,000 sat/kB ("Invalid policy fee rate"). Where this crate still reads otherwise, stated and kept, each to keep an answer a caller gets today: the reference reads `policy.miningFee` alone, this crate also the top-level `miningFee`; the reference refuses an absent member, a `satoshis` below 1 and a rate of 0 or less, where this crate takes an absent member as 1 and reads a zero rate; the reference keeps the fraction of a rate, this crate floors it to whole satoshis per kilobyte; on a failed fetch the reference returns its cached rate, this crate returns the `Err` and keeps the cache. `SatoshisPerKilobyte.computeFee` (`SatoshisPerKilobyte.ts:78-81,86-89`) refuses a rate outside 0 to 21e14 and a fee above 21e14 ("Computed transaction fee is outside the valid satoshi range."); this crate refuses a fee past `u64::MAX` alone.

### Security: a public door that reads text answers every string: the BIP-276 decoder refuses a string that is not ASCII where it must be cut, and an identity key that is not ASCII is abbreviated at a character's edge (GHSA-x3m6-jp5x-236c)

- What was wrong. `script::decode_bip276` cut its input at fixed byte offsets (the network, the script type, the checksum), and `DisplayableIdentity::from_key` and `Contact::to_displayable_identity` cut an identity key at its sixth byte and four bytes from its end: a string that is not ASCII at one of those offsets stopped the call instead of answering it. Every published version reads this way, the three doors being as old as the crate's first release (`0.2.0` through `0.8.9` and the `0.9.0-beta` line through `0.9.0-beta.7`, released without this fix).
- The reach. Whoever supplies the text: a BIP-276 string a counterparty sends (a payment request, a QR code, an address field), an identity key a caller is handed. The workaround on an affected version is to refuse a string that is not ASCII (`str::is_ascii`) before calling any of the three doors.
- The fix. `decode_bip276` takes each cut with `str::get` and refuses a cut that falls inside a character as `Bip276Error("invalid encoding: not ASCII")`; one private function (`abbreviate_key`, `src/identity/types.rs`) abbreviates for both identity doors, a cut inside a character moving out to its edge (the head never past 6 bytes, the tail never past 4). A string whose cuts fall on characters' edges, every ASCII string among them, answers as before, words and all.
- The class. Every public door of the crate that takes text and reads it without a wallet or a network (104 on this line with this release's `Transaction::from_hex_ef_bounded`, the rows of the family property) was run on 79,350 strings carrying a multi-byte character at every position after each door's own prefixes, and none stopped on them but these three; every other public function with a `&str` parameter (157 on this line) sends, keys, derives with or stores its text whole, each listed with its reason in `tests/arch_text_doors.rs`; and every site of the crate that cuts a `str` by a byte offset (21 at the base, by `clippy::string_slice`) and every `.split_at(` (4) was read for whether its offset can fall inside a character: the three doors' sites can, and none other.
- The tests. `tests/text_doors_any_string.rs` (11): one cell per cut of the decoder, the two identity doors on keys of 3-byte and 4-byte characters, a key of 10 bytes kept and one of 11 abbreviated, the answers given before (non-ASCII strings among them) unchanged, the differential (20,000 honest texts through the three doors, one SHA-256 digest equal on the base and on the fix, under the default features and under every feature), and the family property: the 104 doors on the 79,350 strings, each answering. `tests/arch_text_doors.rs` (3): the table follows the source, a public function under `src/` with a `&str` parameter that is neither a row of the family table nor listed with its reason fails it, and every `.split_at(` of the crate is counted per file. On a scratch copy of the base (`origin/main`, `0.8.9`) with the test file alone, seven cells were red and four green (the three answer-keeping cells, and the boundary cell, which pins what every version did); all eleven green on the fix; a door planted in `src/` and left out of the table, and a planted `.split_at(`, each turn the census red.
- Migration. No signature moved. A string any earlier version answered is answered the same; a string that stopped the call is now refused (the decoder) or abbreviated (the identity doors).

### Security: the template classifiers match the template's bytes exactly: a push of the hash or key by another opcode is no template (GHSA-vmgj-w2jr-c52x)

- What was wrong. `Script::is_p2pkh`, `is_p2pk`, `is_p2sh` and `is_multisig` read each push the template holds by its data's length alone, so the same 20-byte hash or the same key framed by `OP_PUSHDATA1`, `OP_PUSHDATA2` or `OP_PUSHDATA4` was reported as the template, and the readers built on them (`extract_pubkey_hash`, `get_public_key`, `get_public_key_hex`, `LockingScript::to_address`) answered the same hash, key or address for each of those distinct scripts. A template's writer pushes 1 to 75 bytes by the opcode that is the length. Every published version reads this way, from `0.2.0` through `0.8.9` and `0.9.0-beta.1` through `0.9.0-beta.7`.
- The fix, in one place. `src/script/template_push.rs` holds one check, `template_push` (a push of one of the given lengths by the opcode that is its length), and the four classifiers ask it for every push they read; the three readers and `to_address` ride on them. P2PKH is now its 25 bytes with `0x14` at offset 2, P2SH its 23 with `0x14` at offset 1, a P2PK key and each multisig key a `0x21` or `0x41` push. No public signature moves.
- What does not change. The scripts this crate's writers make (`P2PKH`, `P2PK`, `Multisig`, `Script::write_bin`) classify as before; a key's validity as a curve point is not part of the template's bytes and is not decided here, as before; `is_data` and `is_safe_data_carrier` read no push length and are unchanged, and no reader outside the doors named above moves.
- The tests. `tests/script_template_bytes.rs` (8): the other three framings through every door for each template (P2PKH, P2PK at 33 and 65 bytes, P2SH, a multisig key at each position); a push of every length from 1 to 75 bytes the template does not hold, made by its own opcode, through every door (a P2PKH or P2SH hash, a P2PK key, a multisig key at each position); the writers' forms through every door; 20,000 honest scripts (the writers' templates, data carriers, push-only scripts, arbitrary bytes) through every door, the answers' SHA-256 digest pinned and equal on the base and the fix; the invariant as a property over 4,000 generated scripts (a classifier says yes exactly when the bytes are the writer's), each shape in its writer's form and in another framing with a floor of 300 per cell. On a scratch copy of the base with the file alone, 5 of the 8 were red (the four framing cells and the property), the length cell, the writers' cell and the digest green; the length cell is red under a check that takes a length the template does not hold. The fuzz target `fuzz_script_parser` checks the invariant on every script it parses (each push's opcode and, for a multisig key, its length too) and carries a seed of a framed P2PKH (`fuzz/corpus/fuzz_script_parser/template-framed-p2pkh`), which crashes a build of the base carrying the check; a 60-second run clean (604,504 executions).
- Migration. None for a script any writer of this crate made. A caller that classified a script framing a template's data by `OP_PUSHDATA1`, `OP_PUSHDATA2` or `OP_PUSHDATA4` now reads `false` (`None` from the readers), as for any other script that is no template.

### Security: a broadcaster's success answers the submitted transaction's own id (GHSA-qhj8-j8mj-9cgc)

- What was wrong. On an HTTP 2xx, `WhatsOnChainBroadcaster::broadcast` returned the response body, trimmed, as the success's `txid` (the transaction's own id only when the body was empty), and `ArcBroadcaster`'s verdict on an accepted status returned the body's `txid` field as given, so a success could carry an id that was not the submitted transaction's, or text that was no id at all. Every published version reads this way, from `0.2.0` through `0.8.9` and `0.9.0-beta.1` through `0.9.0-beta.7`.
- The fix, in one place. `src/transaction/broadcasters/acknowledged.rs` holds one rule, `acknowledged_txid`, which both doors ask: a name that is the submitted transaction's id (either case) is answered as the service wrote it, a service that names no id answers the submitted id, and any other name is not a success but `BroadcastFailure { code: "ERR_TXID_MISMATCH", txid: Some(<the submitted id>) }`. `TeranodeBroadcaster` and `TopicBroadcaster` read no name and answer the submitted id, as before. No public signature moves.
- The tests. `tests/broadcaster_acknowledged_txid.rs` (5), every answer from a wiremock server: a WhatsOnChain and an ARC 2xx naming another transaction's id, a page, an error object, a truncated id or one with a byte more, each `ERR_TXID_MISMATCH` with the submitted id; the honest answers (the id bare, quoted, padded, upper-case, or none) succeeding as before; Teranode answering the submitted id whatever its body names; 20,000 honest answers (10,000 transactions through both doors, accepted and refused status words, refusals among them), the responses' SHA-256 digest pinned and equal on the base and the fix. On a scratch copy of the base with the file alone, the two doors' cells were red and the other three green. Two unit tests of `acknowledged.rs` pin the id's length both ways (63 and 65 digits, a non-hex digit: no id, and a name of either is `ERR_TXID_MISMATCH`). Two fixtures of `tests/broadcaster_http_tests.rs` that answered an ARC success with a `txid` of `abc123` now answer the submitted transaction's id.
- Migration. None for a service that names the transaction it accepted. A 2xx that names another transaction, or whose body is no transaction id, is now a `BroadcastFailure` with code `ERR_TXID_MISMATCH` where it was a success.

### Added: `Transaction::from_ef_bounded` and `from_hex_ef_bounded` read an Extended Format transaction under a caller's figure for the outputs its inputs' source transactions hold together; `from_ef` and `from_hex_ef` answer as before (GHSA-82g9-h6jw-r99f)

- What `from_ef` and `from_hex_ef` give. An input spending output `n` of its source is given a source transaction of `n + 1` outputs, the spent output at `n` and a default output before it, so that `source_satoshis`, `source_locking_script` and `to_ef` read the spent output back at its index. Every published version reads the Extended Format this way, and this release does not change it: the two doors' answers over 20,000 transactions this crate's writer wrote are those of the base, by one digest.
- What is added. `from_ef_bounded(ef, max_source_outputs)` and `from_hex_ef_bounded(hex, max_source_outputs)` count those outputs over every input as they read and refuse the bytes, in `TransactionError("EF inputs' source outputs exceed the bound of <figure>")`, before they build the source that would pass the figure; under it, the answer is `from_ef`'s, byte for byte. The four doors read through one reader (`src/transaction/transaction/ef_reader.rs`), in which one function builds an input's source, after the count.
- The tests. `tests/transaction_ef_bounded.rs` (4): the 20,000 through the old doors to the base's digest; 2,000 more through the bounded doors at, above and below the figure; a 400-input consolidation read at its count and refused one below; `from_ef`'s refusals kept. `tests/arch_ef_one_reader.rs` (3): every EF door listed and reading through the one reader, one site building a source's outputs, after the count, and no other run of outputs in the reader or a door in the shapes the scan reads (a repeat `vec![TransactionOutput::..; n]` or a `resize`, an empty output written `TransactionOutput::new(0, LockingScript::new())` among them): a lexical scan of those shapes, not of every way a run can be written. `fuzz_transaction_parser` holds the bounded doors to `from_ef`'s answer and to the figure, from one new seed (`fuzz/corpus/fuzz_transaction_parser/ef-two-sources`, written by this crate's `to_ef`).
- Migration. None: no signature or answer moved. A caller that reads Extended Format bytes from a party it does not trust can read them through `from_ef_bounded` with a figure its memory allows (each output is `size_of::<TransactionOutput>()` bytes), or, before it calls `from_ef`, add `n + 1` over the inputs' spent output indexes in 64-bit arithmetic and refuse the bytes past its figure.

### Security: `Transaction::verify` and the streaming reader run the node's pay-to-script-hash step for a coin locked by `OP_HASH160 <20 bytes> OP_EQUAL`, so a spend the node refuses is no longer answered valid (GHSA-fr33-7jw7-mwwh)

- What was wrong. A coin created before Genesis whose locking script is `OP_HASH160 <20 bytes> OP_EQUAL` is spent, at the node, only when the unlocking script is push-only and its last push, run as a script on the stack the other pushes leave, succeeds (bitcoin-sv v1.2.2 `src/script/interpreter.cpp:2380-2420`). `Transaction::verify` and the streaming reader (`verify_stream`, `verify_stream_two_pass`, `StreamVerifier`, `AsyncStreamVerifier`) ran the locking script alone, so a spend every node refuses was answered valid. Every published version answers this way, through `0.8.9` and `0.9.0-beta.7`; this release carries the fix.
- The reach. A peer's BEEF whose unproven transaction spends a proven coin of that shape: the doors above answered valid for a transaction that can never be mined, so a service that acts on the verdict before a miner accepts the transaction could be paid with a coin the payer does not control.
- The fix, in one place. `src/script/p2sh_redeem.rs`, called by both doors' input loops (`Transaction::verify` in `src/transaction/transaction.rs`, the reader's in `src/transaction/beef_stream.rs`): for a coin whose locking script is exactly `a9 14 <20 bytes> 87`, once the scripts succeed, the node's step runs as a second evaluation of the same input, the last push of the unlocking script as its locking script and the pushes before it as its unlocking script, the unlocking script held push-only and the Chronicle opcodes off (the coin predates Chronicle). The shape stands for the coin's era: once Genesis is active the node refuses a transaction that creates such an output (`src/validation.cpp:611-622`), so these doors, which read no coin's height, run the step for every coin of the shape. The step's work is charged to the reader's work bound per input. `Spend` itself is unchanged.
- What the fix does not do. The step judges the redeem script by the rules these doors judge every script by (the post-Genesis rules, the Chronicle opcodes off); for a coin these doors prove below the chain's Genesis height, the second evaluation of GHSA-h4m7-c6p8-725m (the entry below) judges the input, the step included, by the rules of a coin created before Genesis as well. `Spend` on its own runs no step and judges a coin's script by the post-Genesis rules whatever its era: a caller of it screens a coin from before Genesis by the height of its proof.
- The tests. `tests/p2sh_redeem_step.rs` (4): three spends the node refuses (the redeem script pushed alone at version 1; another key's signature before it at version 2; an unlocking script that is not push-only at version 2), each a coin proven at height 600,000 read at a tip whose next block is 900,100, refused at all five doors (15 cells); three the node accepts (a signed spend of a P2SH of `<key> OP_CHECKSIG`, a P2SH of `OP_1` spent by its push, a P2PKH coin of the same era) valid at all five; the step charged to the reader's work bound, one unit short a decline, the least bound above a coin locked by the redeem script itself (the first evaluation and the step share one bound); a version-2 spend of a P2SH of `OP_VER` pushed alone refused at all five (the step runs without the Chronicle opcodes). On a scratch copy of the `0.8.9` tree with the test file alone, 10 of the 15 cells answered valid (the spend that is not push-only was already refused, this line requiring push-only at every version), the `OP_VER` spend answered valid at all five and the budget cell failed, the controls green; all four green on the fix. `src/script/p2sh_redeem.rs`'s unit tests pin the shape at exactly 23 bytes (the pattern at 3, 22, 24 and 25 bytes is not the shape). Planted on a copy of the fix, the step run with the Chronicle opcodes on turns the `OP_VER` cell red, the step given the whole bound rather than what the first evaluation left turns the budget cell red, and the shape's length left unbounded or read as at least 23 turns the unit test red. Twenty thousand honest spends of eight shapes (P2PKH and P2PK, P2SH of a checksig, of `OP_1` and of a 2-of-3 multisig, versions 1 and 2), each coin proven at a random height, answer the same through `Transaction::verify`, `verify_stream` and `verify_stream_two_pass` on the published `0.8.8`, on the `0.8.9` tree and on the fix, one SHA-256 over every answer. Under a work bound the caller sets they differ: through `StreamVerifier::set_work_limit` at 100, 500 and 2,000 units, 5,000 of the 20,000 change answer, each from valid to the bound's decline (the 2,500 spends of a P2SH of a checksig under 100, the 2,500 of a version-2 P2SH multisig under 500, none under 2,000); every other answer is the base's. `fuzz_beef_parser` now runs the reader with scripts over every BEEF it reads, every root carried, and asserts that a valid verdict spends a coin of that shape only where the step, built by hand, succeeds; its new seed (`p2sh-step-redeem-alone`, written by this crate's writer) crashes the `0.8.8` tree carrying the check.
- Migration. No signature moved. A spend of a coin of that shape that the node refuses is now `Err(TransactionError("Script validation failed for input N: ..."))` or `SpendRefused { why: Script(..) }`; one the node accepts answers as before, save under a work bound the caller sets on the reader (`set_work_limit`), where the step's work now counts and a spend whose step does not fit is the bound's decline (`SpendRefused { why: Resource(..) }`), never an invalid verdict; unbounded, the default, nothing changes. A caller that bounds the reader and wants such spends judged sets a bound that covers the step: `reader.set_work_limit(Some(limit))` with `limit` at least the first evaluation's work and the step's together. Spends of every other coin answer as before.

### Security: `Transaction::verify` and the streaming reader judge a coin proven below the chain's Genesis height by the rules of its era as well, so a spend those rules refuse is no longer answered valid (GHSA-h4m7-c6p8-725m)

- What was wrong. A coin is judged by the era of the block that created it (bitcoin-sv v1.2.3 `src/script/interpreter.cpp:411`). For a coin created before Genesis (mainnet height 620,538) the rules are the post-Genesis ones plus refusals: each script at most 10,000 bytes; a push at most 520 bytes, executed or not; at most 500 opcodes above `OP_16` in one script, executed or not, each `OP_CHECKMULTISIG`'s keys counted; `OP_2MUL` and `OP_2DIV` disabled and `OP_VERIF` and `OP_VERNOTIF` bad opcodes in every branch; `OP_CHECKLOCKTIMEVERIFY` and `OP_CHECKSEQUENCEVERIFY` enforced; an executed `OP_RETURN` fails the script; a number operand at most 4 bytes (`OP_BIN2NUM`'s result too; an arithmetic result is pushed at any length); `OP_CAT`'s result and `OP_NUM2BIN`'s size at most 520 bytes; at most 20 keys; at most 1,000 elements on the main and alt stacks together; the opcodes of a coin from before Chronicle. `Transaction::verify` and the streaming reader (`verify_stream`, `verify_stream_two_pass`, `StreamVerifier`, `AsyncStreamVerifier`) judged every coin by the post-Genesis rules alone, so a spend of such a coin that one of those refusals decides was answered valid. Every published version answers this way. By a run, `0.2.0`, `0.3.0`, `0.3.10`, `0.3.20`, `0.3.30`, `0.4.0`, `0.5.0`, `0.6.0`, `0.7.0` and `0.8.0` answer a time-locked coin spent before its lock valid at `Transaction::verify` (on `0.3.20` and every later version run, a spend carrying a 521-byte push too), and `0.8.9` and `0.9.0-beta.7` answer that and the size and count spends valid at every door above; the fix ships in `VERSION_HERE`.
- The reach. A peer's BEEF whose unproven transaction spends a proven coin from before Genesis: any holder of such a coin (a P2PKH coin of that era is enough) adds to an honest spend what those rules refuse (a push above 520 bytes, more than 1,000 stack elements, an unlocking script above 10,000 bytes), or the holder of a time-locked one spends it before its lock, and the doors answered valid for a transaction no miner accepts. A service that acts on the verdict before a miner accepts the transaction could be paid with a coin the payer keeps.
- The fix. `src/script/spend/pre_genesis.rs`: the rules above as a mode of the interpreter (`Spend::set_pre_genesis`, crate-visible; the table cites the node's sites), and the second evaluation the two doors run (`PreGenesis`). For an input whose coin they prove at a height below the chain's Genesis height (`Transaction::verify` from the source's merkle path; the reader from the BUMP that proves the parent), once the default mode has judged the input valid, the same input is evaluated again in the default mode as a coin of that era, the pay-to-script-hash step included. The answer is valid only when both evaluations are: an answer can move only from valid to refused, and a refusal of the first evaluation keeps its words. The chain's Genesis height is the tip's, `ChainTip::genesis_height` (the tracker's `ChainTracker::mining_tip` for `Transaction::verify` and `AsyncStreamVerifier`, the headers' `Headers::mining_tip` for the others), mainnet's 620,538 without a tip, or when the tracker's `mining_tip` fails; `Transaction::verify` asks it once, and only when a reachable transaction carries a merkle path. The second evaluation charges no work against the reader's bound: the rules it adds bound it. No public item, signature or field changes; the script-number readers move to `src/script/spend/num.rs` and the headers (`ChainTip`, `Headers`, `HeadersFn`, re-exported at their paths) to `src/transaction/beef_stream/headers.rs`, unchanged but for this fix.
- What the fix does not do. `Spend` used directly is given no coin height and judges every coin by the post-Genesis rules, as before: a caller of it that knows the coin's height screens a coin from before Genesis first (`ProtocolEra::at_height(height, genesis, chronicle)` is `None` below the chain's Genesis height). The close reaches a coin whose creating transaction is itself proven: a coin created by a transaction presented unproven (no merkle path of its own, its ancestors proven) carries no height, and every door above judges its spend by the post-Genesis rules alone, as before, whatever block created it; this release leaves those doors so for such a coin, and `Spend`, until the 0.9.0 cut makes the coin's era an input of the doors. A verifier of a peer's BEEF that must hold every coin to its era acts on a valid verdict only when the source transaction of every input carries its own merkle path (in the BEEF, or from its own records), or after a miner has accepted the transaction. The fix only refuses: a spend the default mode refuses where those rules accept it stays refused (an unlocking script that is not push-only, a second `OP_ELSE`, the version-1 rules of the default mode).
- Honest input, by run. The class differential (23,277 inputs, 1,977 of them recorded script vectors), the published `0.8.9` tree's integrated base against the fix at `Transaction::verify` and `verify_stream`: 0 changed in every class of a real network (ordinary coins, coins from before Genesis of every standard shape, time-locked coins spent after their locks, operands of 4 bytes with results of 8, the upgradable NOPs, the recorded vectors); 2 recorded vectors drawn at a height before Genesis moved to a refusal, both spends the rules of that era refuse (an unsatisfied lock time, an executed `OP_RETURN`). The test-chain class (a coin proven below 620,538 that uses a post-Genesis size): 1,903 of 2,500 refused by default, 0 changed with the tip naming the chain's Genesis height. Real mainnet transactions (WhatsOnChain, 28 blocks from 619,000 to 975,350, fetched 2026-11-13): 6,682 transactions, 8,382 inputs, 2,117 spending coins from before Genesis (537 of them spent before the upgrade), each parent given a one-leaf proof at its real height: the answers at both doors byte-identical to `0.8.9`'s; the 3 refusals both give are the default mode's version-1 clean-stack rule.
- The tests. `tests/pre_genesis_coin_rules.rs` (11): 23 spends, each breaking one rule of the table (three through a P2SH redeem step, two at the stack's and the script's bounds exactly: 1,001 elements, an unlocking script of 10,001 bytes), of a coin proven at 600,000 read at a tip whose next block is 900,100, refused at each of the five doors (five cells, one per door); the same spends of a coin at 620,538 valid at all five; twelve the rules accept (P2PKH at versions 1 and 2, a 520-byte push, 1,000 stack elements at the most, P2SH(P2PKH), the time locks after their locks, bare and in a P2SH, an 8-byte product of 4-byte operands, `OP_NOP4` at version 1, `OP_MUL`, an unlocking script of exactly 10,000 bytes) valid at all five, with mainnet's tip and with none; without a tip a coin at 620,537 refused and one at 620,538 valid; a test chain's coin at 800 refused with no tip or mainnet's and valid with a tip naming Genesis at 1 or 800 (refused at 801); a coin created by a transaction presented unproven (its ancestor proven at 600,000) judged by the post-Genesis rules at all five, the same spend of the coin proven refused (the close's stated scope); `ProtocolEra::at_height` the screen for `Spend`, which still answers the spend valid. On a scratch copy of the base with the test file alone (as first written, 21 spends), the five door cells, the no-tip cell and the test-chain cell are RED (20 of the 21 spends valid at each door; the P2SH `OP_2MUL` spend was refused there by the redeem step), the three others green. Planted on a copy of the fix, the stack bound read as 1,001 or the script bound as 10,001 turns the five door cells red (the file without the two boundary cells passes under either), and a coin with no proven height taken as one from before Genesis turns the scope cell red.
- Migration. A caller on mainnet: nothing; a spend of a coin from before Genesis that the rules of its era refuse is now `Err(TransactionError("Script validation failed for input N: A coin created before Genesis: ..."))` or `SpendRefused { why: Script(..) }`. A caller on a test chain (a regtest, a mock tracker at a low height) whose coins are proven below 620,538 names its chain's Genesis height in its tip: the tracker's `mining_tip` and the headers' answer `Some(ChainTip { height, median_time_past, genesis_height, csv_height, next_block_time })` with `genesis_height` the chain's (`1` for a chain where every block is after Genesis), as `tests/pre_genesis_coin_rules.rs`'s `NamedChain` and `Facts` do (compiled there); without it such a coin's spend is judged by the older rules. `MockChainTracker` takes no tip on this line: a caller of it wraps it, as below (the `async-trait` crate, as the trait is declared). A caller of `Spend` with a coin it knows to be from before Genesis declines it where `ProtocolEra::at_height` is `None`. A verifier of a peer's BEEF that must hold every coin to its era acts on a valid verdict only when every input's source transaction carries its own merkle path, or after a miner has accepted the transaction (a coin whose creating transaction is presented unproven is judged by the post-Genesis rules).

```rust
use bsv_rs::transaction::beef_stream::ChainTip;
use bsv_rs::transaction::{ChainTracker, ChainTrackerError, MockChainTracker};

/// A tracker that names its chain: the way out for a caller on a test chain.
struct NamedChain {
    roots: MockChainTracker,
    tip: Option<ChainTip>,
}

#[async_trait::async_trait]
impl ChainTracker for NamedChain {
    async fn is_valid_root_for_height(
        &self,
        root: &str,
        height: u32,
    ) -> Result<bool, ChainTrackerError> {
        self.roots.is_valid_root_for_height(root, height).await
    }
    async fn current_height(&self) -> Result<u32, ChainTrackerError> {
        self.roots.current_height().await
    }
    async fn mining_tip(&self) -> Result<Option<ChainTip>, ChainTrackerError> {
        Ok(self.tip)
    }
}

/// A mock tracker's roots on a chain where every block is after Genesis.
fn test_chain(roots: MockChainTracker, height: u32, median_time_past: u32) -> NamedChain {
    let tip = ChainTip {
        height,
        median_time_past,
        genesis_height: 1,
        csv_height: 1,
        next_block_time: None,
    };
    NamedChain {
        roots,
        tip: Some(tip),
    }
}
```

## [0.8.9] - 2026-11-13

### Security: the deprecated `KVStoreInterpreter::verify_signature_legacy` answered `true` for every token and every key; it now answers `true` only for a token whose controller field is that key and whose last field is that key's signature over the other fields (GHSA-mj2m-jxgv-r446)

- What was wrong. `verify_signature_legacy(&PushDrop, &PublicKey)` read neither argument and answered `true`: a token no controller signed, a signed token checked against a key other than its controller's, and a PushDrop with no fields all passed. Its documentation said it delegated to the `KVStoreFields`-based `verify_signature`; it did not. Every published version answers this way: `0.2.0`, the crate's first release, through `0.8.8`, and the `0.9.0-beta` line; this release carries the fix.
- The reach. A caller that checks, with this function, a KVStore token it did not write (an overlay lookup's answer, a transaction output a peer hands it) and acts on `true`. No door of this crate calls it.
- The fix (`src/kvstore/legacy_signature.rs`, the function's one caller). `true` only for a PushDrop of five or six fields whose controller field is the given key's compressed form and whose last field is that key's signature over the other fields, under the derivation the token's protocol field names: a plain protocol name with the key ID `kvstore-token`, as this line's writer signs, or the `[level, name]` namespace with the key as the key ID and the locking key derived from the controller, as the `0.9.0-beta` line's writer signs. A field read as `OP_0`'s single zero byte is taken as signed either as that byte or as an empty field, the two values `OP_0` pushes. The tags' bounds are not judged here. The signature of the function is unchanged and it stays deprecated; this change leaves `verify_signature`, `GlobalKVStore` and the interpreter's readers as they were.
- The tests. `tests/kvstore_legacy_signature_verdict.rs` (12): a token whose controller field names a stranger and whose signature is junk, in each derivation, tagged and untagged; a PushDrop of no fields; a signed token checked against another key; one-change copies of a signed token; a token of four or seven fields its controller signed; a namespace token whose protocol field, signed as written, is not canonical JSON; a token its controller signed whose controller field names another key; all `false`. Signed tokens with any tags, an empty or zero-byte value, an empty key or tags field, a plain-name token under any locking key, and 100 generated tokens over the four shapes `true` against their controllers and `false` with any one byte changed. On a scratch copy of the base (`2edb403f`, the `0.8.8` release commit) with the test file alone, 10 of 12 RED, the two cells that answer `true` whatever the door (any tags, any locking key) green; green on the fix; each of the five cells added after the fix's reviews RED on a copy of the fix with the one check it pins weakened. Twenty thousand tokens of every shape this crate's writers make (either derivation, tagged or not, empty and zero-byte fields among them) signed by their controllers answer `true` on the base, on the fix and on the published `0.8.8`, their scripts and answers equal by one SHA-256; checked against another token's controller, 19,999 answer `true` on the base and none on the fix. `fuzz_script_parser` now passes every script `PushDrop::decode` reads through the function and asserts that `true` comes only for five or six fields whose controller field is the key checked; with the base's body planted it fails on a committed seed.
- Migration. No signature moved. A caller that relied on `true` for a token whose controller field is another key, or whose last field is not that key's signature over the others, now gets `false`. A token its controller signed, checked against that controller, answers `true` as before. The door is a signature verdict alone: it does not judge the tags' bounds, the push encoding or a plain-name token's locking key. There is no workaround: the fix is in this release.

## [0.8.8] - 2026-11-12

### Security: a transaction's BEEF ends with that transaction: the doors that write one from a transaction's own ancestry no longer sort it, so the read that names no txid takes the transaction back

- What was wrong. `Transaction::to_beef` and `to_beef_v1` collected the transaction's ancestry — each entry's sources above it, the transaction last, BRC-62's own rule for the form ("we must ensure that we end with the tx being evaluated, and its inputs are above, and their inputs are above that") — then handed the assembled `Beef` to `Beef::to_binary`, whose sort writes the dependency order a caller-assembled BEEF takes. A graph whose collected order is not that order — one holding a proven branch beside a branch resting on a missing source — got its subject written before the proven ancestor, and `Transaction::from_beef(&bytes, None)` (its target `txid ?? atomic_txid ?? the last entry`) answered the last entry: a proven root, not the transaction the caller serialized. Every published version reads this way — the doors are as old as the crate's first release (`0.2.0` through `0.8.7`, released without this fix, and the `0.9.0-beta` line; the fix ships in `0.8.8`).
- The reach. A caller that serializes a partial graph holding a proven branch beside a missing source and reads the bytes back without naming the txid: the door answers an ancestor of the transaction it was handed, real and valid, so it is a wrong-identity loss, not a validity loss (1,259 of 2,000 random such graphs misidentify, measured on every published version from `0.2.0` to `0.9.0-beta.7` — the served-without-a-tag `0.2.0` and `0.3.0` and the yanked `0.3.21` included, every one crates.io serves). A read that names the txid always took the transaction; a graph with no proven entry was never misread (the sort leaves its subject last); the atomic word's own read was never misled (it names its subject in the header, and its reader takes it back on every published version), and its BEEF portion, the closure sorted and the subject then moved last, ends with the subject as `0.8.7` writes it, which this fix leaves as it was, while a no-txid `from_beef` of its bytes, which took the header into account only from `0.3.20` on, misread before that the same way. Honest graphs whose collected order is the dependency order — the differential's 20,000 generated single-root trees among them — keep the same bytes: the bytes and the ids every read returns, one SHA-256 digest, are equal on `0.8.7` and on this fix, so whatever a published version writes still reads. A graph whose collected order is not that order — an honest merge of two independent branches among them — takes the Migration's change: 11,263 of 20,000 generated graphs of two or three roots, every root proven, write different bytes at the plain doors, and every read of them is unchanged (the subject, named or not); the atomic door's bytes are equal to `0.8.7`'s on all 60,000 generated graphs (the single-root trees, those, and as many with each root proven at odds of one half).
- The fix, in one place. The collected ancestry is written in the order the walk collects it: `Beef::hold_order` holds a BEEF a transaction door assembles as it stands, and `to_binary` writes it without the sort; the plain transaction doors (`to_beef`, `to_beef_v1`) reach it through one private helper, so every sibling door that shared the behavior is brought under the one piece of code; the atomic door (`to_atomic_beef`) reaches the same helper, and its closure is sorted and the subject then moved last by the atomic writer, as `0.8.7` writes it. The doors that were already safe are pinned by their own cells: a BEEF a caller assembles by hand keeps the documented dependency sort (`Beef::new`/`with_version` then `to_binary`), `merge_beef` then `to_binary` keeps it, and the atomic word's read keeps the subject (the header names it, and the atomic door's closure ends with it). The fix sits exactly at `src/transaction/beef.rs`'s code-health ceiling (3,214 lines, no headroom at the base): the documentation it adds is the short form — the full rule and its reference live at the helper's one caller, `Transaction::ancestry_beef` — and the remaining lines are recovered from three neighboring method docs whose meaning is unchanged.
- The tests. `tests/beef_tx_order.rs` (16): the finding's shape through both transaction doors and the atomic door, the bytes and the reads (the no-txid read, the named read, the parsed last entry, the atomic bytes pinned on the finding's shape, the plain doors' version words asserted, the held order asserted written through `to_writer`); a caller-assembled BEEF, a merged BEEF and a pre-fix version's bytes each keeping their documented order; the invariant as a property over generated graphs, 200 of the finding's population (156 the sort writes differently, 128 of them moving the subject off the last entry; the floors hold the corpus to the measured counts, so the property is never vacuous) and 200 of missing roots only (134 differ, none misread), the counts re-derived and pinned by a census cell in the same file (so a silent generator degradation stays red with the floors gone); and 200 of the differential's honest trees, pinned as the boundary cell; the committed fuzz seed replayed through the no-txid read (the shape checked, so an emptied or vacuous seed is red); a witness of two proven roots under one BUMP (a level-0 multi-leaf path, a shape no cell had built: the BUMP-combine path and the closure's renumbered-index sharing), read back through every door; and the atomic door's order on 605 graphs (the four witnesses, two proven branches fully linked, the 400 property graphs, the 200 honest trees): the Beef-level door's sorted closure of the same graph with the subject moved last, never the collected order where the two differ (280 of them, counted, so the cell cannot go vacuous). `tests/vectors/beef_tx_order.json` (4 witnesses), recorded by `tests/support/beef_tx_order.mjs` by a run at the pin (`ts-stack@edf6e03`, Node v22.18.0): each witness's V1 bytes beside the dependency sort's bytes and the validity verdict. On a scratch copy of the base (`2bfe9db1`, `origin/main`, the `0.8.7` tree) with the test file, the vector and the seed alone, seven of the sixteen cells were red — the no-txid read answered an ancestor, the door's bytes differed from the recorded bytes, both property floors and the census of their counts, the held order through `to_writer`, the replayed seed — and the nine boundary cells green (the atomic cells among them: this line's atomic door already ended its closure with the subject; they are red on a tree whose atomic door drops the move or writes the collected closure); all sixteen green on the fix; the honest-tree cell is green on the base by design (the sort leaves a single root's tree alone), which is what the differential measures. The fuzz target `fuzz_beef_parser` now checks the round trip at both doors (a transaction read from a BEEF, re-serialized through the plain door and the atomic door, reads back as itself, and the atomic closure's last entry is it) and carries a seed for the shape (`fuzz/corpus/fuzz_beef_parser/tx-door-order`, which crashes a build of the base carrying the check and passes on the fix); two 60-second runs clean (121,551 and 143,474 executions). The recursive reference of the 0.3.35 iterative equivalence (`beef.rs`'s `iterative_equivalence_tests`) carries the order hold alike, so the iterative doors and it still write the same bytes.
- Not in this patch. The Beef-level doors keep their documented dependency sort: a BEEF a caller assembles by hand, and one built by `merge_beef`, still write it, and a subject that sits before a proven ancestor in that order is still the last entry's to claim at a no-txid read — the documented behavior of those doors, unchanged since they landed, pinned here by its own cells.
- Migration. No signature moved. The bytes a transaction door writes change for graphs whose collected order is not the dependency order — the entries are the same, each entry's sources above it, the subject last — so a consumer that takes the last entry now takes the subject; a consumer that names the txid sees no change; a consumer of the atomic word sees no change. A BEEF any earlier version wrote still reads, at every door.

## [0.8.7] - 2026-11-12

### Security: a Shamir backup set that carries a share at x = 0 substituted the recovered key for the holder's; both doors now refuse it before interpolating (#854)

- What was wrong. `KeyShares::from_backup_format` and `recover_private_key` checked only that the shares of a set agreed on their threshold and integrity tag, then interpolated whatever x coordinates the set carried. At an x of zero the interpolation answers that share's y — the secret is the polynomial's value at zero, and a share standing there carries it alone — so a set whose zero-x share holds another key recovers that key, its integrity tag agreeing when the tag is that key's own: the recovered key is the one the set names, not the holder's. A set of more shares than the threshold also passed with one share repeated, and the reader took a coordinate at or above the field prime (the prime itself a second spelling of zero), a non-canonical base58 field (a leading `1`) and a field over 64 characters as the same share. Every published version reads this way (`0.2.0`, the crate's first release, through `0.8.6`, released without this fix, and the `0.9.0-beta` line; the fix ships in `0.8.7`).
- The reach. A caller that reads a backup set it did not write itself: a custodian's medium, a share pasted by hand, a set restored from another writer. A set this crate's own writer produces never trips the new refusals — `split_private_key` evaluates at x = 1..=total, distinct non-zero coordinates — and no door outside `primitives::bsv::shamir` reads a share set.
- The fix, before interpolating, at both doors (`from_backup_format` and `recover_private_key`, one scan of the set each). An x of zero is refused (`Zero x coordinate in share <idx>`); a repeated x is refused (`Duplicate share detected, each must be unique.`); each coordinate field is read only as the canonical base58 of a value below the field prime — 1 to 64 characters, reduced on read, and the field's text the canonical text of the reduced value — refused as `Invalid canonical share data in share <idx>` (the length) or `Finite-field point must use a bounded canonical Base58 representation` (the spelling). The writer (`to_backup_format`, `split_private_key`) is unchanged.
- The tests. `tests/shamir_backup_refusals_854.rs` (25): the finding's set refused at both doors, as backup strings and as hand-built points, the forged share first, second and third of three; the zero-x point first, second and last of four at recovery, one built by `PointInFiniteField::from_string` (the composed seam the backup door does not guard); the non-canonical zero x (the field prime); a repeated share at the backup door and a repeated x past the first `threshold` points at recovery, in three shapes — the same share twice, twins not adjacent, one x under another y — at both doors; the overlong, non-canonical (a leading `1`, its refusal's words pinned) and at-or-above-prime coordinate fields on either coordinate, and a 400,000-character field on either refused in under a second (its length read before the field is decoded, where the base's reader decodes it for minutes before answering); a hand-built point at the field prime, placed by struct literal past `PointInFiniteField::new`'s reduction, refused by the integrity tag alone (the tag is the guard that holds there, pinned); the polynomial's own interpolation pinned on a line through x = 1 and x = p − 1; beside them, honest sets at thresholds (2,3), (3,5), (5,10) and (10,10) round-tripped whole, from the first and the last `threshold` shares, in several orders and from a scattered subset, and the boundary set x = 1 and x = p − 1 round-tripped at both doors. On a scratch copy of the base (`4e6f76d2`, `origin/main` as it stands, the `0.8.6` release commit) with the test file alone, the 20 refusal cells RED (every door answered `Ok`, the two cost cells by the base's minutes-long decode of the 400,000-character field) and the 5 green — the 3 honest controls, the boundary set among them, and the 2 pins; green on the fix. `src/primitives/bsv/shamir.rs`'s inline duplicate-shares test now asserts the door's refusal, where it asserted the recovered key. That fix grows the module past 1,026 lines, the file-size ratchet's bound for it at `origin/main`, so the module's 34 unit tests move to `src/primitives/bsv/shamir_tests.rs` — the same split beta's bsv-rs#180 made for the same ratchet — unchanged save the duplicate-shares test named above and `decode_share`'s new index argument at its call sites (`shamir.rs` 484 lines, `shamir_tests.rs` 604).
- Not in this patch. The backup format's port to the reference's own grammar (its integrity tag and threshold text) is #854's rewrite of this module, which this fix keeps small to sit under. The integrity tag stays 4 characters, as the writer writes it.
- Migration. No signature moved. A caller that fed a set carrying a zero-x share, a repeated share, a non-canonical or overlong coordinate field, or a coordinate at or above the field prime now gets an `Err` where it got a key: take the shares as the writer that made them wrote them, or re-split the key (`split_private_key`). A set this crate wrote reads as before.

## [0.8.6] - 2026-11-11

### Fixed: Transaction::from_json refuses an input txid that is not 64 hex digits and holds a valid one in lower case (the reader half of #845, cherry-picked from beta `29d8c366`, PR #856)

- What was wrong. `Transaction::from_json`, for a document with no `hex` member, stored each input's `txid` member as given, unchecked (`src/transaction/tx_json.rs`), and the writer wrote a text it could not read as 32 zero bytes. On 0.8.5 (`a8186851`) an input `txid` of `"zz"`, `"abcd"` or `""` answered `Ok`, each written with the outpoint txid `00...00` and one transaction id, `490b76e7...`: three documents were one transaction, spending an outpoint none of them named. An upper-case txid was held as given, so one txid could be held as two strings.
- The fix. `from_json` refuses an input `txid` member that is not exactly 64 hex digits as `TransactionError("Invalid txid of input N: expected 64 hex digits")`, naming the input's index and none of the text, and holds one in upper or mixed case in lower case. A document with a `hex` member is read from the hex as before, a top-level `txid` member beside it unread (stated, as go-sdk@2ca481c's `UnmarshalJSON` leaves it, `transaction/txjson.go:49-66`).
- The tests. `tests/transaction_numbers_844.rs` (3, this line's copy of beta's file, which also carries #844's amount cells, not taken here): `a_json_input_txid_that_is_not_64_hex_digits_is_refused_845` (`"zz"`, `"abcd"`, `""`, 63 and 65 digits, a non-hex digit, a leading space), `a_json_input_txid_in_upper_case_is_held_in_lower_case_845` (the same id and bytes as the lower-case document, written back in lower case), `a_json_txid_member_beside_its_hex_is_unread_stated_845`. 2 of 3 RED on `a8186851` (the stated cell green on both).
- Not in this patch. The writer's half of #845 (`TransactionInput::source_txid` a `String` nothing checks, so a hand-built input with a malformed txid is still written as 32 zero bytes) is beta's #843 typed id, a public break; #844 (the 2^53 amount refusals) is beta's.
- Migration. A caller that handed `from_json` a field-built document with an input `txid` that is not 64 hex digits now gets an `Err`; one that read back an upper-case txid from `source_txid` reads it in lower case. No public type or signature changes.

### Fixed: Signature::from_der reads a DER signature as the reference does; bytes after it, a wrong sequence length, a sequence length byte with its high bit set taken as a plain length and an unneeded leading zero were accepted; the interpreter reads a signature as the node does under a word (cherry-picked from beta `01946931`, PR #846, issues #842 and #847)

- What was wrong. `Signature::from_der` checked only that its input was not shorter than the sequence's length byte said, read every length byte as a number whatever its high bit, and dropped a leading zero byte whether or not the next byte needed it. So a DER signature followed by other bytes, one whose sequence length was not its contents' length and one padded with an unneeded zero read as the signature alone. The reference's `Signature.fromDER` (`ts-stack@edf6e03` `packages/sdk/src/primitives/Signature.ts:44-97`) refuses each: `Signature DER invalid`, `Invalid R-length in signature DER`, `Invalid DER entity length`, `Invalid R-value in signature DER`, `Invalid S-value in signature DER`. It reads an input of any length by those checks alone (`30 04 02 00 02 00` is R = S = 0; this crate refused anything under 8 bytes as `DER too short`).
- The reach on this line. Every door that reads a DER signature through this reader: `messages::verify`, `compat::bsm::verify_message_der`, `auth::Certificate::verify`, `auth::validate_certificate_encoding`, `ProtoWallet::verify_signature`, `TransactionSignature::from_checksig_format` (and the templates' checks through it), and the identity client's and contacts' signature reads. On 0.8.5 a signed message, a BSM signature, a certificate signature and a ProtoWallet signature with a byte appended to the DER each verified `true` (the first two pinned by the tests below; the last two by a run on `a8186851` and on this tree, the appended signature `Ok(true)` there and `Err(InvalidSignature("Signature DER invalid"))` here).
- The fix. One reading of the reference's checks, `primitives::ec::signature_der::read` (crate-visible, every byte read with `get`): `Signature::from_der` reads through it and refuses as `Error::InvalidSignature` in the reference's words. `from_checksig_format` takes the last byte as the scope and reads the rest as the reference's `fromChecksigFormat` does: one byte alone is an empty DER, `Signature DER must start with 0x30` (`Checksig format too short` until now); the empty input is the blank signature, unchanged. One cell is this crate's, stated: an integer longer than 32 bytes past its sign byte (a value at or above 2^256) stays `Integer component too large`, where the reference holds a `BigNumber` of any length and its verify answers false; `Signature` holds 32 bytes. `Signature::to_der` writes a zero S as the reference's `toDER` does, `02 00` (it wrote `02 01 00`, which the strict reader refuses as an unneeded zero).
- The interpreter (#847). `Spend` no longer reads a signature through `from_checksig_format`. After the strict BIP 66 encoding check, which runs in every mode as before, one crate-private reading (`src/script/spend/signature_read.rs`, a child file of `spend.rs`) gives the signature to the low-S rule and to the signature check alike. Under a word it is the node's: `ecdsa_signature_parse_der_lax` ported whole (`src/script/spend/der_lax.rs`, bitcoin-sv v1.2.2 `pubkey.cpp:32-175`). Without a word it is the reference's `fromDER`. Two cells pass BIP 66 and are read differently by the node and by the strict reader: an R or S that is a lone `00`, and an R or S longer than 32 bytes. The node reads the lone zero as zero and the long value as the all-zero signature (`pubkey.cpp:139-173`); both are low and both fail the check. So under a word each is a failed check: `<op> requires failing signatures to be empty.` where NULLFAIL applies, and otherwise the false; `<sig> <key> OP_CHECKSIG OP_NOT` is valid under the three post-Chronicle words at version 2. On 0.8.5 the lone zero was already the node's verdict and the long value was refused as a format in every mode (#847): 120 cells under the words, 12 of them a script the node reads valid. #14's order exception (`signature_overflows_the_order`) is subsumed by the lax parse under a word and removed; in the default mode it is kept for the values a 32-byte slot holds.
- The default mode's verdicts that moved. `Transaction::verify` runs every input's scripts in the default mode (no word), so these are its verdicts too. A spend whose signature has a lone-zero R or S under `OP_CHECKSIG OP_NOT` was valid on 0.8.5 and is refused now in the reference's words, `The signature format is invalid.`. A spend whose signature has an R longer than 32 bytes, at either version, or an S longer than 32 bytes at version 2, under `OP_CHECKSIG OP_NOT`, was refused on 0.8.5 and is valid now. An S longer than 32 bytes at version 1 is refused on both, in `The signature must have a low S value.` now. Pinned by `the_default_mode_answers_as_the_reference_recorded_842_847` (`tests/script_signature_der_842.rs`).
- The default mode, toward the reference's `Spend` (recorded, `tests/vectors/script_signature_der_842.json`, `tests/support/script_signature_der_842.mjs`, Node v22.18.0): a lone-zero R or S is refused in `The signature format is invalid.` at both versions (it was valid under `OP_NOT`); an R past 32 bytes at both versions and an S past 32 bytes at version 2 verify false (valid under `OP_NOT`; they were refused as the format); an S past 32 bytes at version 1 stays refused, at the low-S check, in this line's words `The signature must have a low S value.` (the reference's are `The signature format is invalid.`, its wrapper's; this line refuses every high S at version 1 in its low-S words; stated below).
- The tests. `tests/signature_der_842.rs` (12) against `tests/vectors/signature_der_842.json` (42 cells, `tests/support/signature_der_842.mjs`): the shapes on three signatures this crate's signer writes, through `from_der`, `from_checksig_format`, `messages::verify` and `verify_message_der`; the reader's short inputs; 2,000 signatures written and read back byte for byte; the zero-S writer; the `0x7f` and `0x80` length bytes. 10 of 12 RED on `a8186851` (`left: "true"`, `right: "ERR:Signature DER invalid"` for the suffixed signed message; `left: "ok 5e2163c3..."` for the suffixed DER). `tests/script_signature_der_842.rs` (5): every cell under the block and standard words of both eras and each block word with DERSIG, STRICTENC and LOW_S cleared, versions 1 and 2, five locks, against the node's verdict, and the default mode's 64 recorded cells; 2 of 5 RED on `a8186851` (the long value, 120 cells; the default mode, 16 cells). `tests/ec_tests.rs`' `test_malformed_der_trailing_data_accepted` is `test_malformed_der_trailing_data_refused_842`, RED on `a8186851`. Unit cells: `src/primitives/ec/signature_der_tests.rs`, `src/script/spend/der_lax_tests.rs`. A fuzz target, `fuzz_signature_der` (98 seeds).
- Migration. A caller that handed `Signature::from_der` a signature with other bytes after it, a sequence length other than its contents' length (shorter, or longer with bytes after it, a length byte with its high bit set taken as a plain length among them; a long-form length was refused already, with other error texts) or an unneeded leading zero now gets an `Err` (slice the signature; re-encode one written with padding), and so does every door above that reads through it: `messages::verify`, `compat::bsm::verify_message_der`, `auth::Certificate::verify` and `ProtoWallet::verify_signature` answer `Err(InvalidSignature(..))` for such a signature where they answered `Ok(true)`, and `TransactionSignature::from_checksig_format` (and the templates' checks) refuse it. An input under 8 bytes that the reference's checks pass now reads (`30 04 02 00 02 00` is `Ok`, R = S = 0, where it was `DER too short`). `Signature::to_der` of a zero S writes `02 00` (it wrote `02 01 00`): a caller that pinned those bytes re-pins them. `Spend` moves verdicts in the default mode (a lone-zero R or S refused in `The signature format is invalid.` where `OP_CHECKSIG OP_NOT` was valid; an R past 32 bytes, and an S past 32 bytes at version 2, a false check where the format was refused) and under a word (a value past 32 bytes a failed check where the format was refused). The error words changed to the reference's (`DER too short`, `Expected sequence tag 0x30`, `DER length mismatch`, `Expected integer tag 0x02 for R`/`S`, `R length overflow`, `S length missing`, `S length overflow` and `Checksig format too short` are gone). No public type or signature changes.

### Notes: cross-SDK parity (#842)

The reference (`ts-stack@edf6e03`) is followed verdict for verdict and word for word at `Signature.fromDER`, `TransactionSignature.fromChecksigFormat` (`TransactionSignature.ts:460-472`), `SignedMessage.verify` (`SignedMessage.ts:65-105`) and, after `fromDER`, `BSM.verify` (`BSM.ts:71-74`). Stated: R or S past 32 bytes at `from_der` (the row in the root `CLAUDE.md`). The interpreter's judge under a word is bitcoin-sv v1.2.2, its lax parse ported; its default the reference's `Spend`, whose verdicts on the lone zero and the long values it now gives (recorded). Stated, on this line only: two words of the interpreter differ from the recording where the verdict agrees. An S past 32 bytes at version 1 without a word is refused in `The signature must have a low S value.` where the reference's wrapper says `The signature format is invalid.` (beta conforms the version-1 wrapper by #417, not on this line), and under a word the CHECKMULTISIG sites refuse a signature BIP 66 refuses in `<op> requires correct encoding for the public key and signature.` where beta gives the encoding check's own words (#657, not on this line). `ProtoWallet::verify_signature` reads the DER with no argument check ahead of it (the reference's `isCanonicalDERSignature`, `validationHelpers.ts:1795-1801`, is beta's), so a refused shape is `InvalidSignature` in `fromDER`'s words here.

### Fixed: the ratchet tool reads a manifest's name and version by `cargo metadata`, not by a line scanner; `materialize` is pinned by the scratch lock it writes (cherry-picked from beta `f97e94f6`, PR #865)

- The follow-up to 0.8.5's ratchet entry (the cold reads of PR #859 and of PR #865). `package_of` (`tools/ratchet/src/tree.rs`) runs `cargo +1.95.0 metadata --no-deps --offline --format-version 1` on the scratch copy's `Cargo.toml` and takes the package whose `manifest_path` is that manifest; the line scanner of `Cargo.toml`, wrong on some valid manifests, is deleted. No dependency is added and `tools/ratchet/Cargo.lock` does not change. What cargo refuses stops in cargo's words. The tests (28 in the tool on this line; beta's 30 count two `model.rs` tests of another commit) run `materialize` on a Git repository each test builds and read the scratch `Cargo.lock` it writes. Tool and records only; nothing under `src/` moved.

### Fixed: fee(.., ChangeDistribution::Random) over two or more change outputs: a debug panic, and in release every change output but the last written 0 (a change of 2 or more; a change of 1 went to the first change output, save a debug panic over three or more) (#868)

- What was wrong. `Transaction::benford_number` computed `(1.0 + 1.0 / d).log10() / 1_f64.log10()`, a division by zero: the factor infinite, `(range * factor) as u64` saturating to `u64::MAX` for any range above zero, then `min + u64::MAX` with `min` 1. The reference divides by `Math.log10(10)`, one (`ts-stack@edf6e03` `Transaction.ts:894-897`). Every tag from `v0.3.1` to `v0.8.5` carries it. `fee(.., ChangeDistribution::Random)` reaches it with two or more change outputs (with one, `distribute_change` writes the change to it without the call). The reach is a caller's own choice; no peer's bytes reach it.
- What a run showed, on `origin/beta` (`460e6201`, and again at `f97e94f6`) and on the published `bsv-rs = "=0.8.5"` from crates.io (a scratch project, its own target), the same: in a debug build an overflow panic at the add (`attempt to add with overflow`, `src/transaction/transaction.rs:1676:9` on beta, `bsv-rs-0.8.5/src/transaction/transaction.rs:1549:9` published); in a release build the add wraps, `1 + u64::MAX` is 0, so every change output but the last is written 0 and the last takes the whole change (`n 2, change 12345: output 0 holds 0, not a Benford portion of 12345 ([0, 12345])`): no output of `u64::MAX` reaches the transaction, the sum is the change, and the distribution is no distribution. The issue's "u64::MAX" is the cast's value before the wrap.
- The fix, the random arm of the reference's `#distributeChange` (`Transaction.ts:864-897`) line by line (`docs/lanes/fix-868-benford.md` has the table): the divisor `log10(10)`; the minimum 0, where it was 1 (so a change below the output count leaves outputs at 0, as there: change 1 over 3 is `[0, 0, 1]`; with a minimum of 1, `benford_number(1, 0)` would have underflowed at `max - min` once the change ran out); `floor` as `Math.floor`; each change output but the last a portion of what remains, the last what is left. The random digit is drawn by `rand`'s `gen_range(1..=9)` where the reference takes `Random(1)[0] % 9 + 1`, by necessity. The equal arm is unchanged here (its remainder is the parity note's).
- The class (rule 5): `fee`'s and `get_fee`'s input and output totals were unchecked `+=` on a caller's amounts (a debug panic past `u64`; in release a wrap, so `fee` saw a change of 0 and removed the change outputs, `get_fee` answered a wrapped fee); they are refused now as `TransactionError` in the reference's `addSatoshiAmount` words, `Transaction input total exceeds the maximum valid monetary range.` and `Transaction output total exceeds the maximum valid monetary range.` (`Transaction.ts:80-86`; one helper, `transaction::amount::add_amount`). `total_output_satoshis` returns a `u64` and saturates where `.sum()` panicked in a debug build.
- The tests. `tests/transaction_fee_random_change_868.rs` (6): the random distribution over 2, 3 and 5 change outputs, 2,000 runs per cell at changes of 12,345, 2e15, the count, 2, 1 and 0: no panic, every amount within the change, the amounts summing to the change (inputs less the other outputs less the fee), each but the last the reference's `floor(remaining * log10(1 + 1/d))` for some digit, the last what remains, `get_fee` the fee; no change removing the change outputs; a change below the output count fixed at the reference's answer; the four overflow cells. On `origin/beta` (`f97e94f6`) 6 of 6 RED in debug (five tests panic in the crate, `attempt to add with overflow` at four sites, `transaction.rs:1676:9`, `:1591:13`, `:1598:17`, `:1693:13`, and one fails an assertion, `left: [1, 0]`, `right: [0, 1]`) and 5 of 6 in release (the no-panic sum test passes there: the wrap keeps the sum); the published 0.8.5 the same in both.
- Migration. No signature moved. A caller of `Random` gets a distribution (it got a debug panic, or zeros and the whole change last, or with a change of 1 the whole change first); a caller of `fee` or `get_fee` whose input or output total passes `u64` gets `Err(TransactionError)` where it got a debug panic or a wrapped total: keep the amounts within `u64` (no valid transaction comes near it).

### Notes: cross-SDK parity (#868)

`distribute_change`'s random arm is the reference's at the pin, with the random digit's source the one difference (the reference's `Random(1)[0] % 9 + 1` weights the digits 1 to 4 at 29/256 and 5 to 9 at 28/256, `gen_range(1..=9)` uniform). Stated, older than #868 and not changed here (the fix kept to the random arm, for the stable line): the equal arm writes `change / n` to each change output and one satoshi more to each of the first `change % n` (5 over 3 is `[2, 2, 1]`), where the reference gives the remainder to the last (`[1, 1, 3]`, `Transaction.ts:886-892`); the reference's `fee` refuses inputs that cannot pay the outputs and the fee (`Transaction inputs are insufficient for the requested outputs and fee.`, `Transaction.ts:812-814,858-860`) where this crate's saturates the change to 0 and removes the change outputs, so `fee` answers `Ok` on a transaction that pays less than the fee asked or whose other outputs exceed its inputs (`get_fee` then 0), and bounds every amount and total at 21e14 satoshis (`requireSatoshiAmount`, `addSatoshiAmount`, `:68-86`) where this crate refuses a total only past `u64`; its `getFee` answers a negative fee where this crate's saturates to 0. go-sdk at `2ca481c` (`transaction/fees.go:21-63`) answers `not-implemented` for its random distribution, writes `change / n` to every change output with the remainder left to the fee, removes every change output when the change is below their count, and refuses insufficient inputs (`ErrInsufficientInputs`).

## [0.8.5] - 2026-11-10

### Fixed: the ratchet's library lock no longer goes stale when the crate's own version moves; a release commit is Cargo.toml and CHANGELOG.md alone on both lines

- What contradicted what. `RELEASING.md` steps 3 and 11 (3 and 17 on `beta`) and the `beta-born` job (`release_commit()` in `ci.yml`) admit a release commit of `Cargo.toml` and `CHANGELOG.md` alone. The ratchet's compiler counters build a scratch copy of the library with `tools/ratchet/library.Cargo.lock` in place and run cargo `--locked`; that lock records the crate's own version (`0.8.3` on `main`, `0.9.0-beta.7` on `beta`), so the version line of a release made it stale and the `ratchet` step stopped (`cargo clippy (pedantic, cognitive complexity >25) failed (exit status: 101); no measurement was recorded ... the library lock is stale`), and `docs/RATCHETS.md` asked for the lock's refresh in the same pull request, which the release-commit rule forbids. Met on PR #858, the 0.8.4 release commit on `main` (2026-11-10 18:49Z); beta's prerelease commits had touched the lock as a third file for the same reason, where `beta-born` does not run.
- The fix, in the tool. Where the scratch copy receives the lock (`tools/ratchet/src/tree.rs`, `lock_for_manifest`), the root package's `version` line is set to the version the scratch copy's `Cargo.toml` declares: the one `[[package]]` entry whose `name` is the manifest's package name and that carries no `source` line. None, or more than one, and the run stops naming what it found (`... has no root package bsv-rs (a [[package]] named bsv-rs without a source line) ...`; `... has 2 root packages bsv-rs (entries without a source line at lines 3, 7); exactly one is required`). Every other byte is the committed lock's, which this change does not edit; its own-version line is whatever it was at the last dependency refresh and is not read. A dependency added, removed or bumped still makes the lock stale and still stops with the message it did.
- The tests. Six in `tools/ratchet/src/tree.rs`: the own version moved (a patch, a prerelease, a longer string with build metadata) differs from the committed lock in that one line alone; no root entry and two root entries stop in the words above; an entry named `bsv-rs` with a `source` line is left alone (either order); a planted dependency moves no other line; the manifest's version read from its `[package]` table alone. Five RED with the change removed (the committed lock written as is), two RED with the `source` condition dropped. Live, from `git archive` copies: `0.9.0-beta.8` in `Cargo.toml` on the base stops stale and on the tip passes and records what the unedited tip records; a planted `semver = "1"` on the tip still stops stale.
- Nothing under `src/` moved.

### Fixed: Transaction::from_binary and from_hex refuse bytes after the transaction, as the reference does; they were kept and hashed into the txid (cherry-picked from beta `7df16cf6`, PR #841, issue #840)

- What was wrong. `Transaction::from_binary(bytes)` and `Transaction::from_hex(hex)` read one transaction from the front of the input, never checked that the input ended there, and kept the WHOLE input as the cached serialization. For block 170's transaction (275 bytes) followed by four bytes: `Ok`, the inputs and outputs read correctly; `to_binary()` 279 bytes and `to_hex()` 558 digits; `hash()` and `id()` the hash of all 279 bytes (`a10aefc1...` on the issue's probe, where the transaction is `f4184fc5...`; the captain's run on this line's `8729f8a5`, 0.8.3, the same). `from_ef`, `from_hex_ef` and `parse_script_offsets` read a prefix too (no cache: the EF transaction's id was its own; `parse_script_offsets` never read the lock time, so it accepted a transaction without one). The reader's lines are the original implementation's: every published version carries them.
- The reach. Any door handing bytes or hex it did not frame itself to these readers and then using `id()`, `to_binary()` or `to_hex()`, `Transaction::from_json`'s `hex` member among them; no `src/` door outside `transaction` calls them, and the BEEF readers frame each transaction before they parse it (`BeefTx::from_reader` reads through `Transaction::from_reader` and keeps the bytes it consumed). One crate-only state moves: a `BeefTx::from_raw_tx` (or `Beef::merge_raw_tx`) handed raw bytes with a byte after the transaction was parsed, its txid the hash of all the bytes; it is now held unparsed (no `tx()`, no input txids), its txid still the hash of the bytes given, as before. The reference's `BeefTx` does not refuse such bytes at construction either: it keeps them, reads its input txids from the prefix (`BeefTx.ts:24-54`) and hashes all of them into its txid (`:110-113`); only its lazy `tx` getter refuses them (`:118-121`, `fromBinaryView`). This line's `from_raw_tx` returns no `Result`, so it cannot refuse without a break (beta refuses at its doors since #817). Every verdict door refuses such an entry since #852's fold (the next section); `to_binary` writes the bytes as given, the byte after the transaction included, as 0.8.3 did.
- The fix. `from_binary` and `from_hex` refuse a byte after the lock time as `Error::TransactionError("Serialized transaction contains trailing data")`, the reference's words (`ts-stack@edf6e03` `Transaction.ts:532-535`, `fromBinaryView`; `fromHex` through it, `:548-553`); the cached serialization is the transaction's bytes alone, the hex cache its hex. `from_ef` and `from_hex_ef` refuse in `Serialized EF transaction contains trailing data` (`:419`); `parse_script_offsets` reads the lock time and refuses what follows in the transaction words (`:460-462`). `Transaction::from_reader(&mut Reader)` is public, the reference's `fromReader` (`:466-468`): one transaction from the front of the reader, the rest left unread, the transaction holding no copy of the reader's bytes (its serialization and txid computed from its fields). The crate-private `from_reader_internal` is gone; `BeefTx::from_reader` calls `from_reader`. On this line `from_reader`, the two refusal texts and `refuse_trailing` live in `src/transaction/transaction_reader.rs`, a child file, because the ratchet holds `transaction.rs` at its 3,000 lines of 0.8.3 (beta keeps them in `transaction.rs`); its rustdoc gains an `# Errors` section, so the pedantic count holds at 2,722.
- The tests. `tests/transaction_trailing_data_840.rs` (15) against `tests/vectors/transaction_trailing_data_840.json` (30 cells, ten 53-bit cells and two writer cells; `tests/support/transaction_trailing_data_840.mjs`, the reference under Node v22.18.0, two runs byte-identical), taken from beta unchanged: `a_transaction_followed_by_bytes_is_refused_840` and its siblings for hex, EF, JSON and the script offsets; the clean transaction's id, bytes and hex unchanged; the reader form; three cells refused on both sides in other words, stated. On a scratch copy of this line's `8729f8a5` with the test, the vector and a `pub` on `from_reader` overlaid, 5 of 15 RED: `fromBinary plus_one_byte: Ok with id 9529fd4a...`, `fromHex plus_one_byte` the same, `fromJson plus_four_bytes: Ok with id b5f0b327...`, `fromEF plus_one_byte: Ok with id f4184fc5...`, the offsets `Ok`; the five 53-bit pins and the other five green there, as on beta's base. `fuzz_transaction_parser` asserts that a transaction `from_binary` returns serializes to exactly its buffer, its fields to the same bytes and txid, that the reader form's bytes are the prefix it read, that `from_hex` of the buffer's hex in either case agrees with `from_binary`, that a transaction `from_ef` returns writes the buffer back through `to_ef` and its plain bytes read back to its txid, and that `from_hex_ef` agrees with `from_ef`.
- Not in this patch. The stable line keeps its documented `invalidate_caches` contract (#843): a hand edit of a public field (`version`, `inputs`, `outputs`, `lock_time`) of a transaction `from_binary` or `from_hex` returned still answers the parsed bytes from `id()`, `to_binary()` and `to_hex()` until `invalidate_caches()` is called, where the reference checks its cache against the fields at every read; the cache this patch writes is the transaction's bytes alone, so the read is true until such an edit. `Signature::from_der`'s lenient reader (#842) and the input txid text `from_json` takes (#845) are 0.8.5's (#849).
- Migration. A caller that passed a transaction followed by other bytes to `from_binary`, `from_hex`, `from_ef`, `from_hex_ef`, `from_json` or `parse_script_offsets` now gets an `Err` and must pass the transaction alone; to read a transaction from the front of a longer buffer, use `Transaction::from_reader(&mut bsv_rs::primitives::Reader::new(bytes))` and read `reader.remaining()` after it. A caller that tried `from_binary` first and fell back to `from_ef` for EF bytes now reaches the fallback. `from_reader` is an addition (no signature changes).

### Fixed: a BEEF entry whose raw bytes are not exactly one transaction is never answered valid (#852's fold of #840 on the stable line)

- What was wrong, in two parts. Through 0.8.3, an entry built by `Beef::merge_raw_tx` (or `BeefTx::from_raw_tx`) from raw bytes that are not one transaction was answered valid by `sort_txs`, `verify_structure`, `verify_valid` and `is_valid` in two ways. When no transaction could be read from the bytes at all (a transaction cut short, bytes that are no transaction, no bytes), the entry listed no input, so its parents were never asked about. When the bytes began with a transaction, they were read as that prefix under the hash of all the bytes, so the entry was valid whenever the prefix's parents were present and proven, and always when it carried a BUMP index. #840's port as built at `649d746f` held the suffixed bytes unparsed with no input, and so answered them valid with their parents absent too. On `8729f8a5` and `649d746f` the table below answers 50 of its 66 non-exact cells valid.
- The invariant. On this line, an entry of a BEEF built from raw bytes is a transaction only if its bytes are exactly one transaction by the strict parse (`Transaction::from_binary`). An entry held unparsed is never answered valid by `sort_txs`, `verify_structure`, `verify_valid` or `is_valid` (with either argument), whatever its shape and whether or not it carries a BUMP index, nor by anything that stands on them. This is the verdict 0.9.0 gives by refusing such bytes at construction (#817); a patch line cannot change `from_raw_tx`'s signature, so here the refusal is at the verdict.
- The kinds. `verify_structure` names the streaming reader's kind for the same bytes: `Kind::TrailingBytes` for a transaction followed by more; `Kind::BadVarint` when the bytes end inside a varint or hold a non-canonical one; `Kind::Truncated` when they end inside a fixed field or a script (pinned at every cut of block 170's transaction against `verify_stream_structure`, `the_held_kind_is_the_stream_kind_at_every_cut_852`). It is answered in the pass that answers `NoInputs` and `NoOutputs`, in the order `NoInputs`, the held kind, `NoOutputs`: a held entry whose version is followed by an input count of 0 stays `NoInputs`, as 0.8.3 named it. `sort_txs` puts a held entry in `not_valid` before its proof is asked, so one with a BUMP index never enters the valid set, and a child that names it falls to `not_valid` through the existing walk. Under an atomic subject the held kind wins over the atomic rule's refusal (`verify_structure` answers it before the atomic rule's verdict). `merge_beef` carries the held bytes forward, and the merged BEEF is refused alike. On 0.8.3 (`8729f8a5`) `tx()`, `tx_mut()` and `find_atomic_transaction` returned the prefix's transaction in the cells with bytes after a transaction (`tx()` and `find_atomic_transaction` in the 20 of them without the entry's own BUMP, which left the bytes unparsed until `tx_mut()`); since #840's port they return `None`. `Transaction::from_beef`, `from_atomic_beef` and `verify_stream` refused on both trees. Each keeps a cell.
- The tests. `tests/beef_held_entry_852.rs` (6) holds a table of 72 cells: twelve shapes by six states, every door asserted. The shapes are the control (exactly one transaction, whose verdicts equal 0.8.3's in every state), a transaction followed by one byte, four bytes and itself, four cuts, 3 and 40 bytes that are no transaction, no bytes, and a transaction of no input followed by a byte. The states are parent absent, parent present and proven, the entry's own BUMP, the atomic subject, the parent of a child, and merged into another BEEF. The doors are `sort_txs` for the entry and its child, `verify_structure`, `verify_valid`, `is_valid(false)`, `is_valid(true)`, `to_binary` then `Beef::from_binary`, `to_binary` then `Transaction::from_beef`, `verify_stream_structure`, `verify_stream` and `find_atomic_transaction`. The fixtures are block 170's transaction and block 9's coinbase, written by this crate's writer. The table runs against `tests/vectors/beef_held_entry_852.json` (`tests/support/beef_held_entry_852.mjs`, the reference at `ts-stack@edf6e03` under Node v22.23.3, two runs byte-identical): for every cell that is not one transaction, the reference's end-to-end answer is a refusal too (`mergeRawTx` or `mergeBeef` throws, or `fromBinaryStrict` refuses the BEEF it writes), so this crate's structural verdict is the reference's round-trip verdict. On a scratch copy of `649d746f` four of the six tests fail (the table's, the stated cells', the `is_valid` field's and the order's) and 66 of the 72 cells; on `8729f8a5` five of the six tests fail and the same 66 cells; the six controls pass on both. The table's state of the entry's own BUMP index is the witness of a held entry under a BUMP index: on this patch, `verify_structure` made to skip the held kind under a BUMP index turns 10 cells red, every shape of that state that is not one transaction, the transaction of no input aside. Three more pin a held entry's `is_valid` field after `sort_txs` (`Some(false)`), the order and fields `verify_structure` leaves (those of `sort_txs`), and a BUMP whose root does not compute refused ahead of a held entry (`MissingSibling`, as the stream meets the BUMPs before the transactions). A unit test, `the_held_kind_is_exactly_the_strict_parse_refusal_852`, holds the predicate to the strict parse, with and without a BUMP index, and its kind to the stream's, over 676,313 inputs: every single-byte change, cut, one-byte extension, insertion and deletion of the 11 transactions of `tests/transaction/vectors/{tx_valid,bigtx,beef_cross_sdk}.rs` and the recording, and 4,096 strings from a fixed seed. `sort_txs` and `verify_structure` read that one predicate (`BeefTx::strict_read`, crate-private). `fuzz_beef_parser` asserts the same through every door: `verify_structure`, `sort_txs` alone (the entry in `not_valid`, its `is_valid` field false), and `is_valid` and `verify_valid` under a BUMP index over the entry's own hash.
- Cost. One parse per raw entry without a parsed transaction, as before: a `verify_valid` of n proven raw entries makes n parses on `8729f8a5`, on `649d746f` and here (the one predicate is that parse, `NoOutputs` read from it, and `verify_structure` hands the sort the held entries it found); a `sort_txs` called alone now parses each proven raw entry that holds no parsed transaction, and so does `to_binary` through it (a review's run on 2026-11-10, release, the median of five, 2,000 raw entries each carrying a BUMP index: `sort_txs` alone 0.90 ms on `8729f8a5`, 0.91 ms on `649d746f`, 1.24 ms here; `to_binary` 1.38, 1.43, 1.76 ms). Measured in release, five runs each, the median `verify_valid` of 2,000 raw entries each carrying a BUMP index: 3.02 ms on `8729f8a5`, 3.00 ms on `649d746f`, 3.02 ms here; of 2,000 unproven chained entries: 1.16, 1.15, 1.14 ms.
- Migration. A caller merges `tx.to_binary()`; bytes from a stranger are checked with `Transaction::from_binary` before `merge_raw_tx`. A BEEF that held such an entry and was answered valid is now refused by `sort_txs` (the entry and every child that names it in `not_valid`), `verify_structure` (the kind above), `verify_valid` and `is_valid` (`valid: false`); 0.9.0 refuses the same bytes at construction. A caller that matched a kind sees another in two cells that 0.8.3 already refused: a transaction with bytes after it and its parents absent was `InputNamesNoElement` (its prefix's input missing; `sort_txs` listed it in `with_missing_inputs`) and is `TrailingBytes`; an atomic subject from whose bytes no transaction can be read was `UnrelatedTransaction` and is its held kind. No public item, signature or field changes.
- Not in this patch. The writers (`to_binary`, `to_hex`, `to_binary_atomic`) still write held bytes as given: they return no `Result` on this line and cannot refuse, and no verdict door calls such a BEEF valid. #843, #842 and #845, as the entry above says.

### Notes: cross-SDK parity (#852)

The reference keeps the same bytes and its `verifyValid` reads them as their prefix. `mergeRawTx` builds a `BeefTx` from them unchecked (`ts-stack@edf6e03` `Beef.ts:842-846`), against its constructor's own precondition ("If `number[]` must be a valid serialized transaction", `BeefTx.ts:179-180`). The entry's input txids come from a scan of the prefix (`:24-49,52-54`), skipped under a BUMP index (`:200-201`), and its txid is the hash of all the bytes (`:110-113`). `verifyValid` (`Beef.ts:1054-1088`) never asks for the lazy `tx` getter that would refuse them (`BeefTx.ts:118-121`). So it answers valid for a suffixed entry whose prefix's parents are present and proven, and for any bytes under a BUMP index whose BUMP carries their hash; the scan throws at construction for bytes it cannot read without an index. Its own `tx` getter, `fromBinaryStrict` and `Transaction.fromBEEF` refuse the same BEEF, and its `mergeBeef`, which writes and strictly re-reads, throws on it. This crate gives the reference's end-to-end verdict at the structural door; the 23 recorded cells where `verifyValid` alone answers valid are the stated divergence, counted in the test. go-sdk at `2ca481c` never holds unparsed bytes: `MergeRawTx` parses a prefix, keeps that prefix's own txid, and errors on bytes it cannot read, with or without a BUMP index (`transaction/beef.go:820-848`). BRC-62's field table gives the raw field as "RawTx bytes as in standard format BRC-12" with no length field before it and the `Has BUMP` byte after it (`0062.md:67-68`), so the field ends where the transaction's parse ends.

### Notes: cross-SDK parity (#840)

The reference refuses at each door this crate now refuses, in the same words where they are recorded (`fromBinary`, `fromHex`, `fromEF`, `fromHexEF`, `parseScriptOffsets`), and reads a prefix only through `fromReader`, as `from_reader` does. Three cells refuse on both sides in other words, older than #840: a hex text of odd length is `InvalidHex` here (the `hex` crate), where the reference pads it with a leading zero and fails reading the shifted bytes (`Number can only safely store up to 53 bits` for the transaction, `Invalid EF marker` for EF; `utils.ts` `hexToUint8Array`); a BEEF followed by bytes is refused by `from_beef` in the stream's words (`TrailingBytes`, 0.4.2) where the reference says `Serialized BEEF contains trailing data`; a transaction without its lock time is this crate's `ReaderUnderflow` where the reference's readers say `Reader read exceeds available data` over a `number[]` (`fromEF`, `parseScriptOffsets` and a `fromReader` handed a `Reader`; `parseScriptOffsets` on a `number[]` the recorded cell) and `ReaderUint8Array read exceeds available data` over a `Uint8Array`, which `fromBinary`, `fromHex` and `fromHexEF` always read (`ReaderUint8Array.ts:13-19,46`, `Transaction.ts:523-536,562-564`). go-sdk at `2ca481c`: `NewTransactionFromBytes` refuses a byte after the frame (`used != len(b)`, `nLockTime length must be 4 bytes long`, `transaction/transaction.go:56-67`, `errors.go:10`), and reads EF through the same door (`ReadFrom` detects the marker, `:81-140`); `NewTransactionFromHex` decodes then calls it (`:45-53`), an odd-length text refused by `encoding/hex` as here; `NewTransactionFromStream` and `ReadFrom` are its prefix readers (`:72-81`), as `from_reader` is here.

One cell older than #840 is stated (#844 conforms it on beta): an amount of 2^53 satoshis or more. The reference reads an output's amount, and an EF input's source amount, through `readUInt64LEBn().toNumber()` (`Transaction.ts:388,409,497`) and refuses it in `Number can only safely store up to 53 bits` (`BigNumber.ts:628`) at `fromBinary`, `fromHex`, `fromReader` and `fromEF`; this crate reads a `u64` at every reader and answers `Ok`, the id the hash of the bytes, as go-sdk does (`transaction/output.go:29,53`). No such transaction is valid at the node (`MAX_MONEY`, 21,000,000 BSV, bitcoin-sv v1.2.2 `amount.h:130`; `bad-txns-vout-toolarge` in `CheckTransactionCommon`, `validation.cpp:548-551`; its parser reads the amount as an `int64_t`, `amount.h:18,107-112`, so 2^64 - 1 is -1 there, `bad-txns-vout-negative`, `:543-546`). The reference's writer refuses such a number before any byte (`The number is larger than 2 ^ 53 (unsafe)`, `BigNumber.ts:462`, through `writeUInt64LE`, `Transaction.ts:1083`), recorded for #844 (`writer_53`). Pinned by `an_output_of_two_to_the_53_satoshis_is_read_where_the_reference_refuses_840` and its siblings.

Two prefix readers outside `transaction` are not changed here: `Signature::from_der` reads the DER sequence its length byte names and ignores bytes after it, where the reference's `Signature.fromDER` refuses them (`Signature DER invalid`, `primitives/Signature.ts:64-65`), so a signature parsed from a buffer with a suffix verifies as the signature alone where it is parsed without the wallet's canonical-DER check first (`messages::verify`, whose signature is the bytes after the key ID, `src/messages/signed.rs:191-193`; `compat::bsm::verify_message_der`): #842, the stable line's 0.8.5 (#849); `primitives::bsv::sighash::parse_transaction` reads a transaction's fields from the front and ignores what follows (no cache, no txid; no reference twin), so a sighash over such bytes is the prefix transaction's.

### Changed: `Documentation` runs in `ci.yml` on every pull request and push; a tag's call skips the benchmark comparison (cherry-picked from beta `a67ea411`, PR #524, issue #515)

Two CI facts, taken from `beta` by `git cherry-pick -x`, no code. A Release run
on `beta` failed rustdoc on an unresolved intra-doc link that two reviewed pull
requests had let through: `Documentation` lived in `docs.yml`, which no pull
request and no push starts. The job moves back into `ci.yml` with no
condition, so it runs on pull requests, pushes, dispatches and the Release
workflow's call; its command is unchanged (`cargo doc --no-deps --all-features`
under `RUSTDOCFLAGS: -Dwarnings`), and `docs.yml` keeps `actionlint` alone.
`tests/arch_ci_pr_runs_the_required_set.rs` names `Documentation` in
`REQUIRED_ON_MAIN` (13 contexts) and `REQUIRED_ON_BETA` (12), the intended
protection, not the live one: the captain adds the context to `main`'s
protection only after the job has reported green on `main`, reads it back, and
adds it to the sequencer's required-check list.

`bench.yml`'s `Benchmark Regression Check` refuses a caller on a `refs/tags/`
ref (`if: ${{ !startsWith(github.ref, 'refs/tags/') }}`): a reusable workflow
sees its caller's ref, and on a tag's call the comparison measured the runner's
load. A branch dispatch still compares the commit with the last release tag
before it; `Benchmarks Build` and the `scoreboard` still run on every tag.
`documentation_is_a_pr_and_push_gate_with_warnings_denied` and
`benchmark_comparisons_skip_tags_and_allow_branch_dispatches_and_pr_callers`
pin the two.

### Changed: a push runs exactly the required set; the measurements run on dispatch and before every tag, each in its own workflow with its own badge (the owner's word of 2026-10-27)

The owner's word at 20:1xZ, 2026-10-27, through the keeper: "sick of seeing
all these CI failures... why are none of them passing... they are all so
hardcore and slowing us down". The keeper's read: beta's last push run was red
on the Benchmark Regression Check alone, a job that judges the runner's load,
not the commit. The keeper's ruling, the balance: a push to `beta` or `main`
runs exactly the required set, the same contexts as a pull request to that
line, nothing more; every job that judges something other than the commit runs
on `workflow_dispatch` and once before a tag, each in its own workflow with its
own badge, never on the push run; the README badge points at the required-set
workflow on `main`; a cancelled run under the concurrency rule is never a red.
Nothing is lost: the measurements still run before every tag.

`ci.yml` keeps the required set (`Test Suite (ubuntu-latest, stable)`,
`Clippy`, `Rustfmt`, `vectors`, `deny`, `ratchet`, `fixtures`, `secrets`,
`wasm32 (combined)`, `main-in-beta` on beta, `dependents` on main, `semver` and
`beta-born` on a pull request), the context names unchanged. Two of the
required jobs read a pull request and cannot run on a push: `semver` (the
base's last tag) and `beta-born` (the PR's commits). The five other test cells
(macOS, Windows, the beta toolchain) run on a dispatch of `ci.yml` (the
nightly's `ci-full` on each line, the sync's) and on a tag's call. The
dependents jobs stay in `ci.yml`, since `dependents` is required on `main` and
a called workflow's job reports as `<caller> / <name>`; they leave beta's push
and run on a dispatch on either line and on every tag. The new workflows, each
with `workflow_dispatch` and `workflow_call`:

- `bench.yml`: `Benchmark Regression Check`, `Benchmarks Build` and the
  `scoreboard` (its `needs` now the two bench jobs; it reads artifacts, as
  before). On `main` the bench jobs keep main's bodies: main has no
  `tools/bench-compare` and no `benches/baseline.json`, so no record input and
  no corpus secret; `Benchmarks Build` is `cargo bench --no-run`, and the
  critcmp regression check, which compared a pull request's base and head and
  ran on beta's ref alone, compares the commit with the last release tag
  before it (a `-beta.` tag never, a tag never with itself).
- `msrv.yml`: `msrv`.
- `features.yml`: `features` (each feature alone) and the five wasm32 slices
  other than the required `wasm32 (combined)` (`wasm32 (watchtower)`,
  `(monitor)`, `(chaintracks)`, `(overlay)`, `(relay)`).
- `machete.yml`: `unused dependencies` (non-blocking, as before).
- `docs.yml`: `Documentation` (rustdoc) and `actionlint`, the checks of the text.

`release.yml` calls `ci.yml` and the five on every version tag (main's are
plain `vX.Y.Z`). The publish waits for `ci.yml`, `docs.yml`, `msrv.yml`,
`features.yml` and `machete.yml`, as it waited for those jobs inside `ci.yml`.
`bench.yml` runs beside the publish and does not hold it: a red there is the
runner's as often as the commit's, and it shows on the tag's run and the badge.
Before this change a tag's call skipped the regression check. `nightly.yml` is
unchanged: it is dispatch-only (the entry below) and not callable, so
`RELEASING.md` step 3 names its dispatch before a minor tag.

| Job (context) | Pull request | Push to `beta` | Push to `main` | Dispatch | Before a tag |
|---|---|---|---|---|---|
| `Test Suite (ubuntu-latest, stable)`, `Clippy`, `Rustfmt`, `vectors`, `deny`, `ratchet`, `fixtures`, `secrets`, `wasm32 (combined)` | yes | yes | yes | yes (`ci.yml`) | yes |
| the other five `Test Suite` cells | no | no | no | yes (`ci.yml`) | yes |
| `main-in-beta` | into `beta` | yes | no | on `sync/main-into-beta` | no |
| `semver`, `beta-born` | `semver` both; `beta-born` into `main` | no | no | no | `semver` on `main` (against the release before it, #214) |
| `Plan pinned dependents`, `dependent (<id>)`, `dependents` | into `main` | no (was yes) | yes | yes (`ci.yml`) | yes |
| `Benchmark Regression Check` | no | no (was yes) | no | yes (`bench.yml`) | yes, not holding the publish (was skipped) |
| `Benchmarks Build`, `scoreboard` | no | no (was yes) | no (was yes) | yes (`bench.yml`) | yes, not holding the publish |
| `msrv` | no | no (was yes) | no (was yes) | yes (`msrv.yml`) | yes |
| `features`, the other five `wasm32 (...)` | no | no (was yes) | no (was yes) | yes (`features.yml`) | yes |
| `unused dependencies` | no | no (was yes) | no (was yes) | yes (`machete.yml`) | yes |
| `Documentation`, `actionlint` | no | no (was yes) | no (was yes) | yes (`docs.yml`) | yes |

The badges: README carries one per workflow, the required set's first. The
`CI` badge reads `ci.yml` with `?branch=main`, so a beta push in progress or
cancelled never shows there. The five measurement badges read their
workflow's latest run on the default branch. `ci.yml`'s concurrency group
stays per event and ref (`ci-<event>-<ref>`, without the record mark now that
the record input is `bench.yml`'s). A newer push cancels the run it
supersedes, and that cancelled run is never a red: the newer run judges the
same line.

`tests/arch_ci_pr_runs_the_required_set.rs` pins it. A push to each line runs
exactly its required set less `semver` and `beta-born`
(`a_push_to_beta_runs_exactly_betas_required_set`,
`a_push_to_main_runs_exactly_mains_required_set`, both RED on the previous
`ci.yml`, which named every leaving job, the Benchmark Regression Check among
them). A dispatch on each line and a tag's call run every job and the six test
cells. Each measurement workflow is triggered by dispatch and call alone, and
`release.yml` calls it (`the_measurements_run_on_dispatch_and_before_a_tag_never_on_a_push`).
Three edits are refused: the dependents back on beta's push, `semver` on a
push (on `main` the edit removes main's condition, which also admits a tag's
call), an unrequired job on the push run. The evaluator reads `startsWith`.
Nothing under `src/` changes. `CLAUDE.md` (rule 7, the layout),
`RELEASING.md` (steps 2, 3, 5), `README.md`, `docs/NIGHTLY.md`,
`docs/RATCHETS.md` and `benches/CLAUDE.md` say so.

### Changed: the oracles run on demand, the nightly schedule removed (the owner's word of 2026-10-27)

The owner's fleet word of 2026-10-27: the nightly runs were a waste of
resources. The `schedule` trigger is gone from `.github/workflows/nightly.yml`
on both lines (the 03:00 UTC cron of #283 and #284 and its cap are moot);
`workflow_dispatch` stays, so the mutation shards, the fuzz hours, the
scoreboard and `ci.yml`'s full set on each line run when asked: one dispatched
measurement before each minor tag, none for a prerelease. The push matrix on
the protected branches is unchanged (the rule of 2026-10-26). `docs/NIGHTLY.md`
says so. The port of beta's ed1eccb (PR #351).

### Changed: CI's concurrency group carries the event, so a dispatch and a push to one ref never cancel each other

`ci.yml`'s concurrency group was `ci-<ref>`: a `workflow_dispatch` on `beta`
(the bench baseline's record mode, `bench_baseline_record`; the nightly's
dispatch of this workflow) shared the group with every push to `beta`, and
the first record run for #245 (2026-10-27 04:23Z, run 40449439162) was
cancelled by #306's landing twenty minutes in. The group is
`ci-<event>-[record-]<ref>` now: a push to a line cancels the earlier push's
run as before, a pull request's own ref keeps each PR in a group of its own,
a dispatch runs to its end beside a push and a pull request. On `beta` a
record dispatch also runs apart from the nightly's dispatch of the same line
(the group marks it); `main` has no record input and keys the group on the
event alone. The keeper's CI
rule (a pull request runs exactly its line's required
set) is untouched; the `arch_*` guards and `actionlint` pass. The port to
`main` is a `git cherry-pick -x` (RELEASING.md point 11).

### Changed: the nightly's heavy work holds at most six concurrent slots

The mutant shards run six at a time (`max-parallel: 6`, twenty before) and
the fuzz targets six at a time after them (`needs: [source, mutants]`, run
whatever the shards' result), so the night's heavy work never holds more
than six of the account's twenty concurrent slots and a pull request's run
at 03:00 UTC starts within minutes; the shards finish later in the night
and decide the same (the owner's balance rule of 2026-10-26, the keeper's
reading, as the nightly goes live with main's copy of the schedule).

### Changed: the secrets scan covers the commits the event brings (#272)

CI's `secrets` job ran gitleaks over every ref of the checkout (gitleaks's
`git` mode with no range, the checkout fetching every branch), so a
key-looking test literal on any pushed branch failed every pull request's
scan: PR #257 at 2026-10-26 16:46Z, the two findings being the #105
branch's witnesses, with no location printed. On a pull request the scan
now covers the PR's own commits (the base sha to `HEAD`, what decides the
merge; an empty base sha falls back to the line's history), on a push and
on a dispatch the line's full history, and `-v` prints a finding's location
with the value redacted. `tests/arch_secrets_scan_scope.rs` pins the step
(red on the old one). `.gitleaks.toml` judges the two literals by reason:
secp256k1's generator point in compressed form (the public key of the
private key 1, the #105 witnesses' identity key, also in the EC, sighash
and cross-SDK tests and the auth and overlay vectors) and the old revealer
shape's test key of `tests/wallet_http_json_shapes_105.rs` (the Go SDK's
test public key, also across the wallet-wire vectors), beside the BRC-56
vectors and the corpus-gen nonce.

### Changed: a pull request runs exactly its line's required set; the full matrix on a push and nightly

The owner's word of 2026-10-26, through the keeper: CI must pass and must not
put needless load on GitHub. The keeper's count that day: 215 workflow runs on
the account in 24 hours, 99 of them this crate's CI at 32 jobs each, 79
cancelled by concurrency. The merge queue already gives one CI run per PR, so
the jobs per run were what remained.

On a pull request a job of `ci.yml` now runs if and only if its context is
required on the base line's protection (beta's eleven, main's twelve): the
Test Suite matrix produces its `(ubuntu-latest, stable)` cell alone, `wasm32`
its `combined` consumer alone (the six consumers' features moved from
`include` rows to a step's table, so no row can add a cell), `dependents` with
`Plan pinned dependents` and each `dependent (<id>)` (the jobs it needs to
decide) only into `main`; `main-in-beta`, `beta-born` and `semver` as before.
`docs`, `actionlint`, `msrv`, `features`, `unused dependencies`, the other
five test cells, the other four wasm32 slices, `Benchmark Regression Check`,
`Benchmarks Build` and `scoreboard` no longer run on a pull request: a PR into
`beta` runs 11 jobs (32 before), into `main` 13 plus one per consumer the plan
admits. A push to `beta` or `main`, the sync's dispatch and a tag's call run
every job as before; `nightly.yml`'s new `ci-full` job dispatches `ci.yml` on
`beta` and on `main` each night (`nightly.yml` comes to `main` with it, as
`beta` writes it: GitHub fires a schedule from the default branch, `main`, so
its mutation and fuzz jobs start too, on `beta`'s sources), so each line's
own workflow runs its whole matrix at its tip whether or not anything was
pushed (a `workflow_call` from
the nightly would run the caller's ref, `main`'s on a schedule, and share its
concurrency group; a schedule on `ci.yml` fires on `main` alone).
`cancel-in-progress` is unchanged. On `main` the benchmarks job keeps its
body (`critcmp` of a pull request's base and head, which no other event
carries) and runs on `beta`'s ref alone, which `main`'s file never sees;
`beta`'s baseline record input is `beta`'s.

`tests/arch_ci_pr_runs_the_required_set.rs` pins it: the two lines' required
contexts as constants (read by `gh api
repos/Calhooon/bsv-rs/branches/<line>/protection/required_status_checks`), a
string-level reader of each job's `if:`, `needs:` and matrix, and the rule
both ways on each line (every required context proven to run on a PR into
it, no job outside the set and its needs able to run there), plus every job
on a push and on the nightly's dispatch save five named exceptions. A context
added to or dropped from a protection is a change to the test's constants.

### Fixed: a dead function under every slice without `script` (#115)

`after_last_code_separator` (`primitives/bsv/sighash.rs`) has one caller, the
script templates' signing path, but compiled under `primitives`, so a consumer
building `block`, `primitives`, `compat` or `totp` alone with warnings denied
(the Cloudflare workers' CI) could not build the crate. Found by the dependents
check (#83) on its first hosted run, on chaintracks-cloudflare's `block` slice.
The function is gated on `script`; the `clippy` job now checks each published
slice alone with `-D warnings`, which was RED on the pre-fix tree for the four
slices and is the pin.

### Changed: beta carries everything main carries, main nothing beta did not bear, checked by CI (the owner's word, 2026-10-25)

CI only; nothing under `src/` moves. A commit is on a line by sha, by patch
(`git cherry`), or by a cherry-pick link in either direction (a
`(cherry picked from commit <sha>)` line naming a commit of the other line).
`ci.yml` gains `main-in-beta`: on every PR into `beta`, every push to `beta`
and a dispatch on the sync branch it fails naming each commit of `origin/main`
the tree lacks that way; and `beta-born`: on every PR into `main` it fails
naming each commit of the PR `origin/beta` lacks that way, a release commit
(`Cargo.toml`'s version and `CHANGELOG.md`'s headings alone) let through and
said in the log. The new `sync-main-into-beta.yml` opens, on every push to
`main`, one PR from `sync/main-into-beta` into `beta`: each missing commit
`git cherry-pick -x`'d in main's order, landed by rebase merge (both lines
keep linear history; the link lives in the message). A conflicting pick is
aborted, the picks before it kept, the PR labelled `needs-hand` with the
commit and its files; a rerun picks onto a branch that holds beta's tip, so a
hand resolution survives main moving again. `ci.yml` gains `workflow_dispatch`
so the sync starts the suite on its branch. `RELEASING.md` steps 11 to 14
(beta's 17 to 20) write the rule; `tests/arch_ci_lines.rs` pins the three jobs.
On main this is PR #205's three commits by `git cherry-pick -x`: main's
`ci.yml` takes beta's `on:` (`[main, beta]` and `workflow_dispatch`), which
changes nothing a main event runs, since a beta event reads beta's file, and
keeps `main-in-beta`, which runs on nothing here, so the two files and the
test read the same on both lines.

### Changed

- main's gate takes beta's `deny`, `dependents` (plan, one check per consumer, the summary), `semver`, `ratchet` (its baseline measured on main), `fixtures` (skipping with a warning while the recordings are beta's), `features`, `wasm32` slices and `scoreboard` jobs; `semver` checks a PR against the last release tag held to a patch, and a release tag against the release before it (#214).

## [0.8.4] - 2026-11-10

Tagged (`v0.8.4`, commit `9caa38b4`) and never published. Its release run was cancelled before the publish step: this heading then stood over an entry (#258, a certificate's revocation outpoint index) for code this line does not have, brought in by a changelog hunk of a CI cherry-pick (`c014150e`). That entry and its parity note are removed; everything else that stood under this heading ships in 0.8.5, above. The tag stays where it is: a `v*` tag is never moved and never deleted.

## [0.8.3] - 2026-10-25

### Changed: the Test Suite runs every integration binary; vectors, fixtures and corpora check out byte for byte (#146, #147)

CI's Test Suite ran an enumerated 34 of the 73 integration binaries; it now runs
`cargo test --features "full,http,websocket" --tests --no-fail-fast`, every
binary, on the three operating systems, with `tests/arch_ci_runs_every_test.rs`
pinning the command. `.gitattributes` keeps `tests/vectors/**`,
`tests/fixtures/**`, `fuzz/corpus/**` and the BIP-39 wordlists free of
line-ending conversion, so a sha-pinned vector reads the same on Windows
(`hkdf_wycheproof` was red there under the whole suite). The secrets job's
allowlist lets the six published BRC-56 HMAC key vectors through by literal,
never the file (#148, #153). CI only; no library change.

### Security: RUSTSEC-2026-0387, k256 and p256 to the 0.14 line (#125)

RUSTSEC-2026-0387 (timing variability in crypto-bigint's constant-time
operations) reached every dependent through k256 0.13.4 and p256 0.13.2, both
on crypto-bigint 0.5.5, which no 0.5 release fixes. k256 and p256 move to
0.14.0 (elliptic-curve 0.14.1, crypto-bigint 0.7.6); the hashes move with them
to their digest 0.11 releases so the crate signs and hashes on one digest
generation: sha2 0.10 to 0.11, sha1 0.10 to 0.11, hmac 0.12 to 0.13, pbkdf2
0.12 to 0.13, ripemd 0.1 to 0.2. aes-gcm, aes, cbc and subtle stay where they
were (the resolver asks nothing of them). No public type, function signature
or error text of bsv-rs changed. `cargo deny --locked check` is clean on the
three graphs with an empty ignore list.

k256 and p256 are built without their default features: their `std` turns on
`getrandom` 0.4, which has no wasm32-unknown-unknown backend without its own
`wasm_js` feature. `PrivateKey::random` and `P256PrivateKey::random` draw 32
bytes from the OS CSPRNG through this crate's `getrandom` 0.2 and refuse zero
and values at or above n, the rejection sampling the 0.13 `SecretKey::random`
did. `primeorder` is named with only `std` so the curves keep their
precomputed basepoint tables.

### Notes: cross-SDK parity

For a digest at or above n, k256 0.14's deterministic signature is the one
`@bsv/sdk` 2.0.16 (`ECDSA.sign`) and the Go SDK (`signRFC6979`, the clone at
`2ca481c`) produce: derived with both on 2026-10-24 for the pinned key and
digest, `3045022100dd92…cf39`, byte for byte. k256 0.13 signed that regime
differently, which this crate pinned and listed as a divergence; the pin
(`rfc6979_digest_ge_n_der_is_pinned`, `tests/ec_tests.rs`) now holds the
references' bytes and the divergence left the list (the captain's ruling
under rule 1). Every digest below n signs as before. Which step of the nonce
derivation differed between the two k256 lines is not stated here: the
derivation is the evidence, not a reading of the libraries.

## [0.8.2] - 2026-10-23

### Added: the wallet's transport fault (Calhooon/bsv-rs#73)

The owner's ruling of 2026-10-23 (bsv-stack-lean DECISIONS 13.2): busy is the
body word, never the HTTP status, and a 503 without it is a proxy's or an
edge's answer. 0.8.1 put that answer in `Error::WalletError`, the variant of
a refusal, so a caller could not tell "the way failed, ask again" from "the
wallet refused".

- `Error::WalletTransport { status: Option<u16>, detail: String }`: a caller
  may retry it; it carries no promise about what the wallet did (the request
  may or may not have reached it), which is the one way it differs from
  `WalletBusy`. `Error` is `#[non_exhaustive]`, so the variant is additive.
- `HttpWalletJson` answers it for a 502, 503 or 504 whose body carries no
  busy code (`STORE_BUSY`, `ERR_SERVER_BUSY`) and no numeric wallet code
  (`status` the code, `detail` the usual `HTTP <status> for <method>: <body>`
  text), and for a connection error (refused, reset, DNS) or a timeout
  (`status` `None`). A caller that matched the bare 503's `WalletError` text
  matches `WalletTransport` now.
- Unchanged: `WalletBusy` is read from the body's code at any status; a 4xx,
  a 500, and a 5xx with a numeric wallet code stay `WalletError`;
  `HttpWalletWire` keeps `WalletError`. Nothing in the crate retries.
- The docs rows: `src/wallet/CLAUDE.md` (the error table) and
  `src/wallet/substrates/CLAUDE.md` (error handling) carry the transport
  fault beside the busy row.

## [0.8.1] - 2026-10-22

A patch. The atomic BEEF rule is judged on the subject's graph (BRC-95), not
on wire position. Both readers accept more and refuse no BEEF they accepted
before; no public type changes shape. One persisted format moves: a stream
`Cursor` is written BSC3, and a BSC2 cursor still reads (as BSC3 with no
edge), so no reading restarts.

### Fixed: the atomic rule on the subject's graph (BRC-95; the bsv-dd x402 refund, P0-65)

The rule was positional: the subject the last raw transaction, and every
other entry spent by a LATER raw transaction. The stream marked a parent only
when it was in the index when its child was read (`beef_stream.rs`, the
`referenced` mark in the fold), and `Beef::verify_structure` did the same
walk in the order held (`atomic_rule`). BRC-95 (`BRCs transactions/0095.md`)
defines the rule on the graph (every transaction in the subject's dependency
graph, nothing else present) and says nothing about order. The TypeScript
writer (`@bsv/sdk` 2.1.4 `Beef.sortTxs` / `partitionTxs`) writes every proven
transaction first in encounter order, then the unproven ones in dependency
order: a raw unproven ancestor can follow the proven transaction that spends
it. That wire is legal, and bsv-rs refused it `UnrelatedTransaction` (the
bsv-dd x402 refund). This crate's own `to_binary_atomic`, whose sort mirrors
the reference's, wrote BEEFs its own two readers refused.

- The rule, one walk for both readers (`beef_stream::atomic_unreached`,
  called by `BeefIndex::finish` and `Beef::verify_structure`; the Lean's
  `finish`, bsv-stack-lean `lean/BeefOfAnySize.lean` `walk`/`finish`): the
  subject is a raw transaction of the BEEF, else `SubjectMissing`; every
  other entry, raw or txid-only, is reached from the subject by following
  the inputs of raw entries, proven or not (the owner's ruling, 2026-10-22),
  else `UnrelatedTransaction`. Position is not judged.
- The entry a refusal names (the ruled text, 2026-10-22): the earliest, by
  the trie order (the txid's bytes, each byte's bits reversed, least first),
  of the entries the walk does not reach, at its offset in the stream (the
  whole path's verdict is a `Kind`, naming none). The first cut of this
  release read one flag per entry (some raw entry spends it). That gives the
  same verdict, since the refusal set is empty exactly when every entry is
  reachable (a txid is a hash, so no chain of spends returns), but it names
  a different entry. Beside the subject, take a raw `X` that nothing spends
  and its parent `Y` that only `X` spends. Both are unreached; the flag named
  `X` even when `Y` is earlier, and the walk names `Y`. No flag stands in for
  the edges: two BEEFs with the same flags can leave different entries
  unreached.
- The stream keeps the edges: under a subject, each raw transaction's entry
  holds the txids its inputs name (the Lean's `prevs`), and the walk marks
  entries in place. They are kept only when a subject is known (the caller's,
  or the prefix's: the header precedes the first element;
  `BeefIndex::hold_to_subject`, new); without one nothing walks them.
  `entries()` counts them. `spec_size()` is the Lean's `Index.size`, which
  counts one edge per input of every raw transaction read, with or without a
  subject (a counter here, not a table), and `model_work()` adds the Lean's
  atomic end (one pass over the table and the walk's fuel three times). So the
  Lean's deep rows move, as the Lean's own did (bsv-stack-lean@3bb286e
  `lean/BeefOfAnySize/Scenarios.lean:141,148`): 100,000 links, index 100,004
  to 200,005; 10,000 links atomic, work 680,133 to 740,145 and index 10,004
  to 20,005 (`tests/beef_stream_deep.rs`). The deep chain's `entries` under
  its subject is 2n + 2 (one edge per link).
- The bound: per element, plus 32 bytes per input of a raw transaction, only
  under a subject. An input is 41 bytes or more on the wire, so this is
  linear in the bytes read, but it is not per element. Measured
  (`memory_profiling`): the deep chain under its subject peaks at 352, 281
  and 225 B per element at 1,000, 10,000 and 100,000 links (0.8.0: 274, 219,
  175; the test's bound moves from 320 to 400 B, and the flatness check
  holds). The new row
  (`test_beef_stream_memory_on_proven_transactions_with_many_inputs`, 100
  proven transactions of 1,000 inputs, a 4.1 MB BEEF) peaks at 262 KB
  without a subject and adds 32 B per input under one. The cursor after one
  proven transaction of 10,000 inputs is 238 B without a subject (structure
  only; 249 B with scripts) and 320,305 B under one.
- Unchanged: the spend checks, the BRC-62 clause that a transaction without a
  BUMP spends earlier transactions, the offsets, the twenty-four `Kind`s, the
  `Reason` list.
- The words of two refused shapes move. A subject that is a raw transaction
  of the BEEF is no longer missing: the Lean's W4 rows `wrong_subject` and
  `wrong_subject_true` (the second link of three named) refuse
  `UnrelatedTransaction` at the third link (278, 282; `SubjectMissing` at 4
  until 0.8.0), and `example_atomic_parent` (the BRC-62 example behind a
  prefix naming the parent) `UnrelatedTransaction` at the payment (521).
  `unrelated` and `unrelated_true` keep 278 and 282. All five still refuse;
  with scripts, the rows without `OP_TRUE` outputs are a refused spend first,
  as at 0.8.0. `SubjectMissing` is now a subject the BEEF holds only as a
  txid-only entry, or not at all.
- `Cursor` bytes are BSC3. After the transactions come the inputs counted
  and the edges, one list per raw transaction, by txid strictly ascending
  (`Cursor::from_binary` refuses a list out of order, with a repeat, or
  naming a txid the index does not hold raw). A BSC2 cursor (0.5.0 to 0.8.0)
  reads as BSC3 with no edge. That is sound: the walk from it lacks the edges
  of the transactions read before the cursor, reaches less, and only refuses
  more, never accepting wrongly. A stored atomic reading resumed from BSC2
  accepts when the transactions read before the cursor spend nothing the
  walk needs, and otherwise refuses `UnrelatedTransaction`. The precedent for a cursor format change is
  0.5.0 (BSC1 to BSC2, a minor, BSC1 refused); a patch may move to BSC3
  because a BSC2 cursor still reads. One downstream hand-parses the magic:
  bsv-messagebox-cloudflare-public `src/beef_door.rs:665` (`tip_of` checks
  `b"BSC2"` and answers `DoorError::Internal`, a 500 on every at-rest pause).
  It pins `=0.7.0`, so nothing breaks now; when it moves to 0.8.x, `tip_of`
  must accept BSC3 (the layout it reads is unchanged).
- Tests (`tests/beef_atomic_graph.rs`): one atomic BEEF of seven transactions
  (a raw unproven ancestor that only a proven transaction spends, a proven
  parent and child) in each of its 364 orders the BRC-62 clause allows,
  accepted by the stream with and without scripts and by `verify_structure`
  and `verify_valid`
  (`an_atomic_beef_is_accepted_by_both_readers_in_every_order_its_dependencies_allow`,
  `a_raw_unproven_ancestor_after_its_proven_descendant_is_accepted`); an
  unrelated entry (raw proven, raw unproven, txid-only) at every position,
  refused by all four (`an_unrelated_entry_is_refused_by_both_readers_in_every_order`);
  a subject the BEEF does not carry raw, `SubjectMissing` in every order
  (`a_subject_the_beef_does_not_carry_raw_is_missing_in_every_order`);
  `to_binary_atomic`'s output from each merge order, the closure, accepted by
  both readers (`what_this_crates_writer_writes_its_own_two_readers_accept`,
  rewritten with the writer change below); a cursor at
  every `k` (`a_cursor_carries_the_edges_the_walk_needs`); the
  W4 bytes (`the_leans_w4_bytes_are_refused_under_the_graph_rule`). Six of
  the seven were red on 0.8.0. The review's folds add three, red on the
  first cut of this release: the edges kept only under a subject, counted
  by `entries` (`the_edges_are_kept_only_under_a_subject`), a BSC2 cursor
  read at every `k` (`a_bsc2_cursor_reads_as_bsc3_with_no_edges`), a list
  out of order refused (`a_cursor_whose_edges_are_not_strictly_ascending_is_refused`).
  The walk adds the X/Y pair in both trie orders, both readers refusing and
  the stream naming the earliest unreached entry at its offset:
  `an_unreached_parent_earlier_by_the_trie_order_is_the_entry_named` (`Y`,
  at 124; red on the flag predicate, which named `X` at 187) and
  `an_unreached_child_earlier_by_the_trie_order_is_the_entry_named` (`X`, at
  187). `the_xy_vectors_are_the_pair_this_crates_writer_writes` pins the
  vectors' bytes.
  `tests/beef_stream.rs` pins the moved words
  (`a_subject_whose_graph_leaves_a_later_link_out_is_refused`, the example's
  and the W4 test's).
- Vectors: `tests/transaction/vectors/atomic-beef.json`
  (`sdk.transactions.atomic-beef`, the ts-stack corpus's format, eight vectors)
  is staged for the corpus's `vectors/sdk/transactions/`;
  `tests/conformance_beef.rs` runs it (`conformance_atomic_beef`) from the
  corpus when it carries the file, else from the staged copy. The accepted
  bytes are the writers': Go's `AtomicBytes` (dependency order), TypeScript's
  `toBinaryAtomic` (the partition order; the raw ancestor after its proven
  descendant; an unrelated entry, refused), this crate's `to_binary_atomic`
  before the writer change below (the subject not last); the missing subject
  is hand-built (no writer writes
  an atomic BEEF for a txid it does not hold). Two vectors were red on 0.8.0.
  Those two, `raw-unproven-ancestor-after-proven-descendant` and
  `subject-present-not-last`, are `parity_class` `intended` (with a
  `skip_reason`): `@bsv/sdk` 3.x refuses them (below), so the corpus cannot
  hold them as `required`; `reference_impl` says the expected values are this
  crate's ruling. `conformance_atomic_beef` pins which two. The X/Y pair is
  two vectors, `unrelated-pair-parent-named` and `unrelated-pair-child-named`
  (refused, `required` by the file's class: `@bsv/sdk` 3.x refuses them too,
  as its model in the tests does). Each description names the entry each
  reader names: the stream names `Y` at 124 in the first and `X` at 187 in
  the second, and `conformance_atomic_beef` pins both. The whole path and
  TS 3 name none. The first was red on the flag predicate.

### Changed: the atomic writer emits the BRC-95 closure (what TS 3 and Go write)

`Beef::to_binary_atomic` wrote every entry the `Beef` held. A `Beef` that
merged ancestors behind a proof then emitted a raw ancestor of a proven
transaction, which `@bsv/sdk` 3's readers refuse, and an entry outside the
subject's graph, which every reader but 2.1.4's refuses. It now writes the
subject's closure: from the subject, the inputs of raw entries are
followed, stopping at a transaction a BUMP of this BEEF proves (its BUMP
index names a BUMP whose level 0 carries its txid) and at txid-only
entries; every other entry is dropped, with the BUMPs no kept entry needs,
and the kept BUMPs are renumbered (a txid-only entry keeps the first BUMP
that carries it). The order is the reference's sort, the subject last. This
is `@bsv/sdk` 3's `#collectAtomicTransactions` / `#copySelectedTransactions`
(ts-stack `Beef.ts:375-472`) and go-sdk's `selectAtomicBeef`
(`transaction/beef.go:1719-1749`). The output shrinks by what no reader
needs; nothing it writes is refused by a reader of 0.8.0, TS 2, TS 3 or Go
that accepted the subject's graph. `to_binary` (non-atomic) is unchanged.
A raw entry whose BUMP index is out of range is now an error
(`BeefError`), as Go's is; it was written as is before.

- Tests (`tests/beef_atomic_graph.rs`): a `Beef` holding a proven parent
  and child, a raw unproven ancestor of a proven transaction and an
  unrelated branch writes the closure, accepted by both readers and by the
  TS 3 rule modelled in the test, the ancestor behind the proof and the
  branch absent, three BUMPs renumbered
  (`the_atomic_writer_emits_the_brc95_closure_and_drops_the_rest`); every
  accepted vector of `atomic-beef.json` read and written again is accepted by
  both readers and the TS 3 model, which also refuses exactly the two
  `intended` vectors as they stand
  (`every_accepted_vector_round_trips_through_the_atomic_writer`); the 364
  merge orders write one closure (`what_this_crates_writer_writes_its_own_two_readers_accept`).
  All three red before the change.
- Downstreams that call `to_binary_atomic` (bsv-overlay-cloudflare,
  rust-message-box, bsv-messagebox-cloudflare-public, bsv-wallet-toolbox-rs)
  get the smaller BEEF on their next `cargo update -p bsv-rs`.

### Notes: cross-SDK parity

A stated divergence from the current reference. `@bsv/sdk` 3 (ts-stack
`4d0ea63`, sdk 3.0.0; npm 3.2.1) judges the graph but cuts it at each proven
transaction: `Beef.ts:420-434` (`#collectAtomicTransactions` does not follow
the inputs of an entry `#hasMatchingBump` proves), used by `isAtomic`
(`:482-491`), `verifyValid` (`:1064`) and `Transaction.fromAtomicBEEF`
(`Transaction.ts:311`, "Atomic BEEF contains unrelated transaction data"),
as BRC-95's "up to the point where each input can be confirmed with a Merkle
proof" reads. This crate's readers follow the inputs of every raw entry,
proven or not (the owner's ruling of 2026-10-22), so they accept a raw
ancestor behind a proof that TS 3 refuses: the vectors
`raw-unproven-ancestor-after-proven-descendant` (the bsv-dd shape) and
`subject-present-not-last`. They accept everything TS 3 and Go write, and
what `@bsv/sdk` 2.1.4 writes save an entry outside the graph. 2.1.4's reader
sorts and does not judge the graph: `Transaction.fromAtomicBEEF` and
`Beef.verifyValid` accept the vector with an unrelated entry; its
`toBinaryAtomic` writes that entry, and cuts every entry the sort puts after
the subject (`getBeefForAtomic`, `txs.splice(i + 1)`). go-sdk@v1.7.2's reader
asks only that the subject be present (`NewBeefFromAtomicBytes`); its
`AtomicBytes` writes the subject last and cuts the ancestry at each proof.
`Transaction::from_atomic_beef` finds the subject and does not judge the
graph, where TS 3's `fromAtomicBEEF` does (a divergence older than this
release, now listed in `CLAUDE.md`). A reference bug found on the way, not
followed: 2.1.4's `BeefTx` names an entry built from raw bytes by the
unreversed hash (`BeefTx.ts:51-53`, `toHex(hash256(rawTx))`), and a proven
entry is never parsed, so `Beef.mergeRawTx(raw, bumpIndex)` gives a proven
transaction a byte-reversed txid that nothing finds (the vectors' TypeScript
generator uses `mergeTransaction`). The writer emits the cut closure (the
change above), so what this crate writes, TS 3 reads.

## [0.8.0] - 2026-10-21

Breaking: 0.8.0. `Error` is now `#[non_exhaustive]` and gains `WalletBusy`;
a downstream exhaustive `match` adds a wildcard arm. bsv-wallet-toolbox-rs
(which answers the new variant), bsv-tracker and bsv-wallet-cli repin to
`"0.8"`. The stack's precedent (bsv-stack-lean `docs/RULINGS-2026-10-09.md`
section 2, bsv-middleware-rs 0.3.0): a variant added to an exhaustive public
enum makes the enum `#[non_exhaustive]` and the release a minor.

### Added: `Error::WalletBusy`, a typed busy answer (Calhooon/bsv-wallet-cli#44)

A wallet daemon answered a served `createAction` with 400 `database is locked
(code 517)`. The store's fix lands in bsv-wallet-toolbox-rs (one writer
connection, `BEGIN IMMEDIATE`, a typed `StoreBusy`), but the toolbox's
`WalletInterface` impl could only erase it into `WalletError(String)`, and a
host could only string-match the text. The SDK now has the word, so the path
is typed end to end.

- `Error::WalletBusy { detail: String, retry_after_ms: Option<u64> }`, behind
  `wallet`, Display `wallet busy: {detail}`. The contract (the variant's doc):
  the wallet answered that it refused the call before acting (a contended
  store, a lock not acquired) and promised that nothing was written, built or
  locked, so the caller may repeat the same call unchanged after
  `retry_after_ms`, or after a moment when it is `None`. The SDK reports the
  server's promise; it cannot check it. `retry_after_ms` is unbounded, the
  server's word.
- `HttpWalletJson` reads the body's code `STORE_BUSY` or `ERR_SERVER_BUSY`,
  at any status, as `WalletBusy`: the detail is the body's `message`, else
  its `description`, else the code; `Retry-After` in delta-seconds becomes
  `retry_after_ms` (saturating; the first header when there are two), and an
  HTTP-date, or anything else, reads as `None`. A 503 without it keeps its
  `WalletError` text, as does every other answer, byte for byte. The stack's
  rule (bsv-stack-lean `docs/BSV-NORTH-STAR.md` section 5): the SDK reads the
  status word, never the HTTP code; a proxy's HTML 503 promises nothing.
- Tests: `tests/wallet_http_json_busy_tests.rs` (wiremock; RED on the code
  without the busy branch for the four busy cases):
  `the_producers_store_busy_body_is_wallet_busy_with_the_delay`,
  `store_busy_on_a_500_is_wallet_busy`,
  `the_ts_toolbox_err_server_busy_body_is_wallet_busy_with_its_description`,
  `the_first_of_two_retry_after_headers_wins`,
  `an_html_503_from_a_proxy_stays_wallet_error`,
  `a_503_with_a_message_and_no_code_stays_wallet_error`,
  `a_503_with_a_numeric_code_keeps_the_coded_wallet_error`,
  `a_busy_body_with_an_http_date_retry_after_has_no_delay`,
  `every_other_status_keeps_the_wallet_error_mapping`,
  `wallet_busy_displays_its_detail_and_compares_on_both_fields`; the
  `Retry-After` reader and the body reader in `http_json`'s unit tests.

### Notes: cross-SDK parity

Neither reference SDK's wallet substrate, nor the BRC-100 wire, has a busy
word. ts-stack@edf6e03 `packages/sdk/src/wallet/substrates/HTTPWalletJSON.ts:335-340`
deserializes a wallet error only from a 400 carrying `isError` (codes 5, 6, 7:
`WERR_REVIEW_ACTIONS`, `WERR_INVALID_PARAMETER`, `WERR_INSUFFICIENT_FUNDS`) and
throws `HTTPWalletJSON <call> failed with HTTP status <status>` for every other
failure, the body unread; go-sdk@v1.7.1 `wallet/substrates/http_wallet_json.go:62-64`
(read at the tag; v1.7.2 holds the same lines) reads every non-200 as
`HTTP request failed with status <status>: <body>`. A TS or Go client reading
a busy answer gets that generic error, not this crate's detail. The busy codes
are servers' words: bsv-wallet-cli answers `STORE_BUSY` (503,
`Retry-After: 1`), and the TS wallet toolbox's edge answers capacity with 503
`{code: 'ERR_SERVER_BUSY'}` and `Retry-After: 1`
(`packages/wallet/wallet-toolbox/src/storage/remoting/edgePolicy.ts:668-672`;
overlay-express the same, `packages/overlays/overlay-express/src/security/edgePolicy.ts:671`); this crate's client reads them.
The BRC-100 wire is unchanged: its result frame carries one error byte, the
references define codes 5, 6 and 7 on it (TS's `WERR_*`; Go's
`wallet.Error.Code` names none) and none for busy, so `WalletWireTransceiver`
keeps reading every non-zero byte as `WalletError`.

## [0.7.2] - 2026-10-19

Additive, no migration, as 0.7.1 was: new public API in `block`, nothing existing
changes shape (the stack's keeper on the owner's word of 2026-10-19; a 0.8.0 if the
crate's captain prefers it before the tag).

### Added: the node's difficulty rule (`block`)

0.7.0 left difficulty adjustment to the host. The rule moves here from
chaintracks-cloudflare@74cc110 `src/consensus.rs`, where it was ported from
bitcoin-sv v1.2.3 (`6504a3aff65ba97c0f6c80962b033e35ecbfed4b`); each
function's doc names the node function and the lines it ports. Behind the
existing `block` feature; no new dependency.

- `ChainParams::{main, test, regtest}`: `powLimit`, `nPowTargetSpacing`,
  `nPowTargetTimespan`, `fPowAllowMinDifficultyBlocks`, `fPowNoRetargeting`
  and `daaHeight` (`src/chainparams.cpp:1047-1068`, `:1343-1364`,
  `:1471-1490`), with `difficulty_adjustment_interval`, `pow_limit_bits` and
  `window_depth` (how many ancestors the rule may read). Checkpoints and the
  genesis hash stay the host's. `#[non_exhaustive]`: start from a constructor.
- `next_work_required(params, chain, prev_height, new_time) -> Result<u32,
  DifficultyError>`: `GetNextWorkRequired` (`src/pow.cpp:95-117`) with its
  three regimes: regtest's no-retarget, the legacy retarget with the
  emergency adjustment and testnet's minimum-difficulty rule (`:22-93`,
  `:119-148`), and the DAA (`:177-297`). Also public, as the node exports
  them: `calculate_next_work_required` and `next_cash_work_required`.
- `HeaderAncestry`, the smallest view of the chain the rule reads
  (`link_at(height) -> Option<HeaderLink>`, `HeaderLink { height, time, bits
  }`), implemented for `[HeaderLink]`; its `work_between` defaults to
  `chain_work_between`, the `GetBlockProof` sum the node's `nChainWork`
  difference is (`src/block_index.h:661-666`), and a host that stores chain
  work may override it. `median_time_past` is `GetMedianTimePast`
  (`src/block_index.h:720-737`).
- `DifficultyError` (`#[non_exhaustive]`): `MissingAncestor` (the host does
  not hold a header the rule reads), `ChainTooShort` and `ZeroWork` (where the
  node asserts or throws), `InvalidParams` (a host's parameters with no
  adjustment interval). Nothing panics, on any chain or parameters.
- Tests (`tests/chain_difficulty.rs`, in CI's chain vector step): the node's
  `pow_tests.cpp` tables (`get_next_work` and its three bounds,
  `retargeting_test`, `cash_difficulty_test`) carried over from chaintracks
  with their citations, the regimes' edges, and the real testnet run
  1602530..=1602710 (Teranode v0.16.0's file, sha256 pinned): the 34 headers
  with a full DAA window carry the rule's bits, 8 of them under the
  20-minute rule, and a header mined 600 s after 1602682 at the minimum
  difficulty does not.

### Notes: cross-SDK parity

Neither `@bsv/sdk` (ts-sdk `src/`) nor go-sdk carries a difficulty rule;
there is no SDK function to conform to, so the node decides.

## [0.7.1] - 2026-10-19

### Added: HKDF (RFC 5869), SHA-256 and SHA-512

`primitives::hash` gains HKDF beside PBKDF2: `hkdf_sha256` and
`hkdf_sha512` (extract then expand into a caller's buffer),
`hkdf_sha256_extract` / `hkdf_sha512_extract` (the pseudorandom key) and
`hkdf_sha256_expand` / `hkdf_sha512_expand`, with `HKDF_SHA256_MAX_OKM`
and `HKDF_SHA512_MAX_OKM` (`255 * HashLen`). An empty salt is the RFC's
"not provided" (HashLen zero bytes, the same HMAC key). Expand refuses an
output over `255 * HashLen` (`Error::InvalidDataLength`) and a PRK shorter
than HashLen (`Error::InvalidKeyLength`) without writing the output. No new
dependency: the construction runs on the crate's `hmac` 0.12 and `sha2`
0.10. Additive, no migration.

- RFC 5869 Appendix A, all seven cases: A.1 to A.3 through the public
  HKDF-SHA256 functions (PRK and OKM), A.4 to A.7 (HKDF-SHA1, A.7 with the
  salt not provided) through the same private extract and expand
  (`src/primitives/hash.rs` tests).
- Project Wycheproof `hkdf_sha256_test.json` (86 tests: 83 valid, 3
  `SizeTooLarge` refused) and `hkdf_sha512_test.json` (83 tests: 80 valid, 3
  refused), C2SP/wycheproof at `e0df04e0`, copied under
  `tests/vectors/wycheproof/` with their sha256 pinned
  (`tests/hkdf_wycheproof.rs`).
- HKDF-SHA512 on A.1's and A.3's inputs against OpenSSL's `openssl kdf ...
  HKDF`.

### Notes: cross-SDK parity

Neither `@bsv/sdk` nor go-sdk exposes HKDF; there is no reference function
to conform to, so RFC 5869 and the vectors above decide.

## [0.7.0] - 2026-10-17

### The default signing digest is the node's

`SigningContext::compute_sighash`, the digest every template's `unlock`
(`P2PKH`, `P2PK`, `Multisig`, `RPuzzle`, `PushDrop`) and `Transaction::sign`
sign, disagreed with bitcoin-sv v1.2.3 in three places; each produced a
signature the node refuses.

- The dispatch. The context computed the BIP143 digest for every hash type.
  The node's `SignatureHash` computes BIP143 only for a type that carries
  `SIGHASH_FORKID` and not `SIGHASH_CHRONICLE` (0x20), and the original
  digest for every other type (`src/script/interpreter.cpp:2112-2124`). The
  context now computes through `compute_sighash_dispatched_for_signing`, the
  dispatch the interpreter's verdicts already use
  (`TxSighashCache::sighash_dispatched_for_signing`, pinned equal to it): one
  rule for the signer and the verifier.
- The SINGLE sentinel. Under the original digest, `SIGHASH_SINGLE` with the
  input index at or beyond the outputs signs the constant `one` (`0x01` then
  31 zero bytes in signing order; `interpreter.cpp:2089`, `:2095-2100`). The
  context built a BIP143 preimage with a zero hashOutputs instead. It now
  returns the constant, as the dispatcher does.
- The scriptCode. The context always signed over the source output's locking
  script. Post-Chronicle, a CHECKSIG executing inside the unlocking script
  signs the unlocking script from its last executed `OP_CODESEPARATOR` to
  its end, followed by the locking script (`interpreter.cpp:1471-1481`,
  CHECKMULTISIG `:1569-1576`, gated on `IsChronicle(flags)`; `VerifyScript`
  passes the scriptPubKey as `checksigData`, `:2336-2342`). The context
  cannot know where the CHECKSIG executes, so the scriptCode is now an
  explicit input: the new field `SigningContext::script_code:
  Option<&Script>` and the builder `SigningContext::with_script_code(self,
  &Script) -> Self` set it, and the new function
  `script::chronicle_unlocking_script_code(unlocking: &Script, locking:
  &Script) -> Script` forms the Chronicle one. The default (`None`) stays the
  locking script, which is right for a CHECKSIG in the lock that no executed
  separator precedes. The type's documentation says when it is wrong and what
  to pass.
- An input index the transaction does not have is now an `Err`
  (`Error::CryptoError`) from `compute_sighash`; before, it panicked in the
  preimage builder.

The templates sign `FORKID` types without `CHRONICLE`, so their digests and
signatures are byte-identical to 0.6.1's; what changes is the digest of a
custom template that calls `compute_sighash` with a type without FORKID or
with CHRONICLE.

Pinned in `tests/sighash_tests.rs` (in the CI's sighash step):
`the_default_signing_digest_is_the_dispatchers_for_every_hash_type` (the 18
types of {ALL, NONE, SINGLE} x {with, without ANYONECANPAY} x {FORKID,
FORKID|CHRONICLE, no FORKID}, over every input of generated transactions,
SINGLE beyond the outputs included, and two locks, one with a separator;
2,880 of 4,320 digests differed on 0.6.1),
`a_single_beyond_the_outputs_under_the_original_digest_signs_the_constant_one`,
`a_chronicle_hash_type_signed_through_the_context_verifies_under_the_node_word`
(P2PK spends signed through the context and run under the Chronicle block
word; 0.6.1's 0x61 signature was a false top),
`a_signing_context_naming_an_absent_input_is_an_error_not_a_panic`,
`the_chronicle_script_code_is_the_unlock_after_its_last_separator_then_the_lock`,
`the_chronicle_script_code_reads_separators_as_the_parser_reads_them`,
`a_check_in_the_unlocking_script_signed_over_the_helpers_script_code_verifies`
(the shape `<utxoSig> <sig> OP_CODESEPARATOR <pub> OP_CHECKSIGVERIFY` over
`<utxoPub> OP_CHECKSIG`: valid with the helper's scriptCode for ALL|FORKID
and ALL|FORKID|CHRONICLE, refused with the locking script alone), and the
guard `the_forkid_digest_of_the_templates_is_unchanged`.

Semver: minor. `SigningContext` gains a public field, so a struct literal of
it no longer compiles. The migration is one line: add `script_code: None`,
or build it with `SigningContext::new`. The digest of a non-FORKID or
CHRONICLE type changes.

### The identity token signatures (the review of 0.7.0)

The review of this release found three signing paths that did not reach the
dispatcher: `IdentityClient::revoke_certificate_revelation`, and the contact
update and removal of `ContactsManager` (`add_contact` over a listed contact,
`remove_contact`). Each built the BIP143 preimage, took ONE SHA-256 of it and
passed that to the wallet as `hash_to_directly_sign`, which the wallet signs
as given; the node verifies against the double SHA-256 (`SignatureHashBIP143`,
`ss.GetHash()`). The reference passes `data: sha256(preimage)` and its wallet
hashes `data` again (`@bsv/sdk` 3.0.0 `src/script/templates/PushDrop.ts:245-248`,
`ProtoWallet.ts:62`). Every signature these paths produced was one the node
refuses; the bug predates this release (since `ee3adff`). They now sign
`compute_sighash_dispatched_for_signing` of the same parameters (scope
ALL|FORKID, so the BIP143 digest, double SHA-256). No public signature
changed.

Pinned in `tests/identity_spend_witness.rs`:
`an_identity_revocation_signature_verifies_under_the_node_word`,
`a_contact_update_signature_verifies_under_the_node_word` and
`a_contact_removal_signature_verifies_under_the_node_word` drive each path
against a wallet that records the unlocking script and run it through `Spend`
under `ScriptFlags::block(ProtocolEra::PostChronicle)`; on the code before
the fix each verdict was the NULLFAIL error ("OP_CHECKSIG requires failing
signatures to be empty.").

### Notes: cross-SDK parity

- The scriptCode: the go-sdk and `@bsv/sdk` default templates also sign the
  locking script alone (`go-sdk@v1.7.2`
  `transaction/template/p2pkh/p2pkh.go:83-91`,
  `transaction/signaturehash.go:277`; `@bsv/sdk` 3.0.0
  `src/script/templates/P2PKH.ts:92-100`, `SignatureUtils.ts:153`), so they
  share the default's disagreement for a CHECKSIG in a post-Chronicle
  unlocking script. This crate keeps that default and adds the explicit
  override and helper.
- The SINGLE sentinel is shared with @bsv/sdk 3.0.0's original-digest formatter (7 of the same 241 measured transactions); the Chronicle-bit dispatch was this crate's own disagreement.
  go-sdk's signer dispatches on the CHRONICLE bit (`go-sdk@v1.7.2`
  `transaction/signaturehash.go:26-30`).

### The lint bar (bsv-stack-lean #134, #135, #137, #139, #140, #144, #145)

No public signature changed.

- `[lints]` in `Cargo.toml`: `unsafe_code = "forbid"` (the crate has no
  `unsafe`), `missing_docs = "deny"`, and clippy's `unwrap_used`,
  `expect_used`, `panic`, `todo`, `unimplemented` and `dbg_macro` denied.
  `clippy.toml` lets a test function unwrap, expect and panic; each test,
  bench and example file that needs them carries one allow naming #134.
- The library's 115 unwrap, expect and panic sites: the infallible ones
  rewritten without a panic path (slice-to-array conversions, guarded pops
  and lookups, the curve constants built from bytes); the documented
  `# Panics` contracts and infallible public signatures allowed at the site
  with the reason. `Script::write_bin` and `LookupResolver::new` now document
  their panics.
- Behavior: the host reputation tracker and the cached key deriver read a
  lock poisoned by a panic elsewhere instead of panicking again.
- Docs on every public item: the 261 opcode constants of `script::op`, the
  fields of the `Error` struct variants and of `PowError`, and the wallet
  serde helpers.
- `rust-version = "1.88"` (1.87 refuses `slice::as_chunks`); the gate's
  `msrv` job checks the library on 1.88.0, native and wasm32.
- New gate jobs: `secrets` (gitleaks 8.30.1 over the history, built from a
  sha256-pinned source; judged findings in `.gitleaksignore`), `actionlint`
  (1.7.12, the same way, with a check that every `uses:` is pinned by a
  commit sha) and `unused dependencies` (cargo-machete 0.9.2, non-blocking;
  none found).

Correction (2026-10-17): the parity note above first said both the dispatch and the SINGLE sentinel were this crate's own; the sentinel is shared with @bsv/sdk 3.0.0, as the sentence now reads.

## [0.6.1] - 2026-10-15

### Incremental hashing

- New `primitives::hash::Sha256` and `primitives::hash::Sha256d`: `new()`,
  `update(&[u8])` (returns `&mut Self`, so calls chain), `finalize(self) ->
  [u8; 32]`, `Default`, `Clone`, and a `Debug` that prints no state.
  `Sha256d::finalize` is SHA256(SHA256(everything updated)). The types wrap
  `sha2`; none of its types appear in the public API.
- `sha256` and `sha256d` are now defined through the hashers (one
  implementation); their signatures and results are unchanged.
- The site they serve: the relay's `inline_spool_key`
  (`src/beef_door.rs`), which hashes an inline payment 64 KiB at a time and
  kept a direct `sha2` for it while bsv-rs had one-shot hashes only.
- `tests/hash_stream.rs`: every row of bsv-stack-lean's BEEF-of-any-size
  corpus (`tests/vectors/beef_of_any_size/`) hashed whole and in chunks of 1,
  7, 64 KiB, its full length and seeded random boundaries, against the
  corpus's pinned digests; generated buffers of 0 to 300,000 bytes. Run by
  the vectors job.

## [0.6.0] - 2026-10-14

### Chain primitives

The design is `docs/p0/bsv-rs-060-primitives-design.md` in bsv-stack-lean.
Node rules are cited through bsv-script-lean@50d437b
`lean/BsvChain/{Header,Pow,Merkle}.lean` and `lean/BsvScript/Tx.lean`,
which cite bitcoin-sv v1.2.3 at 6504a3af (#63, #64, #65).

- New `block` feature, enabled by `transaction` and listed in `full`:
  `BlockHeader` (exact 80-byte frame, `version: i32`, internal-order hashes,
  `hash`/`id`), `CompactTarget` (`SetCompact`, negative and overflow flags),
  `U256::to_compact` and `to_compact_signed` (`GetCompact`),
  `check_proof_of_work` with network limits and non-exhaustive `PowError`,
  `ChainWork` (`GetBlockProof`, numeric order, strict 1-to-64-digit hex input),
  `merkle_root`, `block_merkle_root` and `merkle_parent`. List roots carry the
  node's `mutated` flag; a caller accepting a list must refuse a mutated result
  (CVE-2012-2459). Difficulty adjustment remains the host's responsibility.
- New `primitives::U256`: four little-endian u64 limbs, modulo-2^256
  arithmetic, checked division, fixed-width bytes and numeric hex.
- `primitives::Hash32` moves from `transaction::beef_stream`, with a
  compatible re-export at the old path.
- `Reader::read_var_int` now refuses non-canonical encodings, as the node's
  `ReadCompactSize` and ts-sdk's `readVarIntNumStrict` do. This also applies
  to transactions, whole and streaming BEEF, and BUMP parsers.
  `read_var_int_lenient` preserves 0.5's reading. Streaming refusals reuse
  `BadVarint` at the field's leading byte, including across chunk boundaries.
- New `read_compact_size`, `write_compact_size` and `MAX_COMPACT_SIZE` apply
  the node's `MAX_SIZE = u32::MAX`; general varints retain the u64 range.
  `var_int_len`, `to_var_int` and `from_var_int` expose the shared encoding.
  New exhaustive `Error` variants `NonCanonicalVarInt { width, value }`
  (width includes the marker) and `CompactSizeTooLarge`: update exhaustive
  matches. Stored non-canonical transaction, BEEF or BUMP bytes must be
  revalidated when a consumer adopts 0.6.0; no stored data is rewritten here.
- Base58Check signatures and behavior stay unchanged. Rust transcriptions
  of the node's 12 raw base58 rows and 50 key rows, compact-target tables,
  varint refusals, merkle properties and three pinned header runs are tested.
- No dependency added, no serde on the new types. wasm32 builds cover
  `block`, `transaction` and the existing application feature combination.

### Notes - cross-SDK parity

Raw `from_base58` retains the TypeScript SDK's refusal of empty input and
surrounding whitespace (`ts-stack@edf6e03`, `utils.ts:288-296`), differing
from the node's `DecodeBase58` (`src/base58.cpp:25-79` at 6504a3af).
Canonical varints agree with the node and TS strict readers; Go v1.7.1
`util/varint.go:71-105` remains lenient. A host wanting the node's size bound
uses the CompactSize methods. The tests are `canonical_varint`,
`chain_encoding` and `chain_primitives`; the vectors CI job runs all three.

## [0.5.0] - 2026-10-12

### Mining checks in the streaming BEEF reader (bsv-stack-lean #68)

The reading is `docs/readings/mining-checks-against-the-reader.md` in
bsv-stack-lean, sections 1-3. Node rules are cited through
bsv-script-lean@87f0461 `lean/BsvScript/TxRules.lean:25,31-38,85-110`
and `docs/BLOCK-CONSENSUS.md:68,83-88`; the latter cites
bitcoin-sv@879fc8b42 `IsFinalTx` and `COINBASE_MATURITY`.

- Four new exhaustive `Kind` and `Reason` variants, in the decoder and
  hand-built fold, also under `structure_only`: `UnprovenCoinbase` at the
  transaction's leading byte (ahead of `NoOutputs`); `NullOutpoint` at
  the input's previous txid; `DuplicateInput` at the repeating input's
  previous txid; `ValueOutOfRange` at the output value field that leaves
  MoneyRange, individually or in running total. The checks use the
  sibling's order: coinbase, no inputs, no outputs, output values, then
  null and duplicate outpoints in input order. Proven coinbases remain
  allowed; the other byte checks apply with a BUMP index too.
- `Kind::ALL` has 24 entries. `OutputRef` gains public `at: u64`, the
  absolute value-field offset. Update exhaustive matches and hand-built
  output literals. These public changes require the minor release 0.5.0.
- New `SpendRefusal::InputValueOutOfRange` at the input leaving MoneyRange,
  replacing the overflow `Script` string. The unreachable output overflow
  branch of `CreatesValue` is removed; a debug assertion records the bound.
- `Headers::mining_tip() -> Option<ChainTip>` defaults to `None`, and the
  object-safe async `ChainTracker::mining_tip()` defaults to `Ok(None)`.
  Existing implementors compile. `ChainTip` carries `height: u32`,
  `median_time_past: u32`, network `genesis_height: u32` and
  `csv_height: u32`, and `next_block_time: Option<u32>` for a candidate
  block before CSV. References forward the synchronous method.
- `SpendRefusal::P2shOutput { vout }` names the output value field of an
  exact 23-byte P2SH template in an unproven transaction when the next
  block is after Genesis. With no tip, the Genesis era defaults to after
  Genesis. Proven transactions and near-shapes are unchanged.
- `SpendRefusal::NonFinal { lock_time }` names an unproven transaction's
  leading byte when the supplied next-block context fails the node's
  `IsFinalTx`. After CSV time locks use tip median time past; before CSV
  they need the candidate block time. Zero lock time or all-final
  sequences need no tip. A caller that never supplies a tip now receives
  `Verdict::Unverifiable { check: MiningCheck::Finality, .. }` for any
  nonzero lock time with a non-final sequence. This is a fail-closed
  decline, never `Invalid` or `NonFinal`; no tip is guessed. The fold
  returns `Stop::Unverifiable` with the same offset and check.
- `SpendRefusal::PrematureCoinbase { height }` names the spending input
  when a verified coinbase is fewer than 100 blocks old at the next
  block. With no tip the reader declines with
  `Unverifiable { check: MiningCheck::CoinbaseMaturity, .. }`.
  Verified coinbase heights survive retention and cursor round trips.
  Cursors now use `BSC2`; `BSC1` lacks maturity evidence and is rejected.
  Restart old cursors from the beginning of their BEEF.
- Contextual spend checks run only in full mode on unproven transactions.
  `ParentIsTxidOnly`, `OutputNotAvailable`, `Script` and `CreatesValue`
  are unchanged otherwise. Cross-transaction respend stays
  `OutputNotAvailable`; a repeat within one transaction is now invalid
  bytes. Script evaluation keeps the TypeScript default mode; spend-era
  flags and confiscation rules remain the sibling's separate work.

### Notes - cross-SDK parity

Intentional differences from ts-stack@edf6e03: the node's output checks
precede duplicate inputs; the reader also checks P2SH, mining finality and
coinbase maturity. Against go-sdk@v1.7.2, a missing tip is an explicit
unverifiable decline, including a GullibleHeadersClient-style absence,
not a guessed height or an invalid transaction. With a tip the SV node's
block path decides finality, including the pre-CSV candidate block time.
The boundary and refusal-offset witnesses are `tests/beef_stream.rs`;
`tests/mining_tip_api.rs` checks default and reference compatibility.

## [0.4.5] - 2026-10-12

Two rules of bsv-stack-lean L2: the lone leaf at offset 0 only (PR #51) and a LOCAL work bound inside one input's script (LOW's R404-H1, bsv-stack-lean #75 B; PR #52). No verdict moves under the defaults.

### Fixed

- `MerklePath` refuses a one-level proof holding one hashed leaf at a
  nonzero offset, with `MissingSibling` and the missing sibling's level
  and offset. Parsing and `compute_root` share the check in `RootWalker`,
  including paths built in memory. Offset 0 remains the one-transaction
  block, its root the txid; `from_coinbase_txid` is unchanged. This closes
  the disagreement with the BEEF reader. The six witnesses in
  `tests/merkle_path_lone_leaf.rs` pin the parse, root, combine and BEEF
  answers on the stack's `lone` and `lone_at_one` bodies.

### Notes - cross-SDK parity

- Intentional divergence: TS returns the txid for a lone leaf at any
  offset (`ts-stack@edf6e03`, `MerklePath.ts:345,390-391`), as does Go
  (`go-sdk@v1.7.1`, `transaction/merklepath.go:354-363`). This crate accepts
  only offset 0: the node requires the leading transaction to be the
  coinbase, so a block of one transaction holds it at index 0 (bitcoin-sv
  v1.2.3, `src/validation.cpp:5823-5824`, `CheckBlock`, calling
  `CheckCoinbase` at `:577-579`, `bad-cb-missing`). BRC-62 reads the level-0
  offset as the transaction's index in the block (`BRCs@ed1b015`,
  `transactions/0062.md:179-180`); BRC-74 defines it as the position from
  the left (`transactions/0074.md:66`), and its illustrative routine
  refuses a lone leaf at a nonzero offset (`:326-335`). Every builder
  writes 0: `MerklePath.fromCoinbaseTxidAndHeight` (`ts-stack@edf6e03`,
  `MerklePath.ts:181-183`), `NewMerklePathFromCoinbaseTxid`
  (`go-sdk@v1.7.1`, `transaction/merklepath.go:156-178`), and go-sdk#348's
  testnet vector (`transaction/merklepath_test.go:325-341`). The same
  refusal is proposed to the TypeScript and Go SDKs. Callers holding a
  nonzero lone-leaf proof must obtain a valid proof; its offset must not
  be rewritten on trust. No public type changes.

### Added: a LOCAL work bound inside one input's script

LOW's R404-H1 on the relay's 0.4.4 (bsv-stack-lean #75 B): the clock of
0.4.4 pauses between inputs, but one input with many original-digest
signature checks hashes its wide transaction repeatedly before that clock
is asked again. `SpendParams` and `TxSpendParams` now take
`work_limit: Option<u64>`. The default `None` preserves every verdict and
runs without calculating hash costs. Under `Some(n)`, each reached opcode
costs one unit plus the bytes hashed: the signature's serialized preimage,
the 32-byte intermediate of a double hash, and BIP-143 midstates only when
the shared cache does not cover them (SINGLE outputs are not cached).
Every charge precedes its work; an exhausted budget is
`ScriptResource::Work`, a LOCAL evaluator decline, never an invalid script.
`ScriptResourceLimit` carries `work_spent: Some(n)` for Work, the budget and
the attempted charge as `u64` on native and wasm32. Memory resources keep
their byte counts, now `u64`, and have `work_spent: None`.

`StreamVerifier::set_work_limit` and `AsyncStreamVerifier::set_work_limit`
set that bound per input. The reader returns
`SpendRefusal::Resource(ScriptResourceLimit)` at the named input, preserving
memory declines too. The cursor's bytes and `step_until`'s between-input
pause are unchanged: reapply the local budget after `resume`. A declined
Spend stays declined until `reset`; no within-script resume is introduced.
This is a work bound, not a wall clock: parsing, allocation, arithmetic and
curve verification are not measured in hash bytes.

The witness is `tests/script_work_budget.rs`: one 1 MB subject input with
10,000 valid original-digest checks, declined within its script under the
budget; the identical body under an ample budget keeps its verdict. It
also pins hash charging, exact boundaries, CHECKMULTISIG propagation, a
wrong digest's unchanged refusal, and the reader's named decline. The
explicit native release control measures 1,000 and 10,000 checks. No
version bump here; the release joins this lane and L2-offset0.

Migration: add `work_limit: None` to spend parameter literals and
`work_spent: None` to memory resource literals; resource byte fields are
`u64`. Match the new `ScriptResource::Work` and `SpendRefusal::Resource`
variants as local declines before interpreting validity.

### Notes: cross-SDK parity

The opt-in work budget is this crate's local evaluator contract, extending
the TS SDK's memory resource distinction (`ts-stack@edf6e03`,
`ScriptResourceLimitError.ts`). It changes no wire format, digest or node
rule. The default evaluation keeps the existing reference verdicts.

## [0.4.4] - 2026-10-10

The spend of an unproven transaction is linear in its inputs, and the reader
can pause between two inputs and resume from the input reached (bsv-low
#591: LOW's R400-H1 and R403-H1, found on the relay's payment door over
0.4.3). LOW's shape: a proven parent with n `OP_TRUE` outputs, a subject
spending all n with empty unlocks. On the relay's door over 0.4.3 they
measured 4,000 inputs in 0.10 s, 16,000 in 1.8 s, 64,000 (3.3 MB) in 18.5 to
24.9 s and 128,000 (6.5 MB) in 186 s.

### Fixed: the spend of a wide transaction grew with its inputs squared

- At 0.4.3 `BeefIndex::check_spends_of` cloned the other inputs and the
  outputs for every input; every `OP_CHECKSIG` rebuilt the input list and
  recomputed hashPrevouts, hashSequence and hashOutputs over it; and spending
  an output walked its parent's whole output table. Now the reader and
  `Transaction::verify` build one input list and one output list per
  transaction, shared by every input's spend with its sighash midstates
  (each computed at most once per transaction and scope class), and an
  output table keeps its unspent count.
- The witness (`tests/beef_stream_linear_spend.rs`, release, `--ignored`),
  `verify_stream` of LOW's shape on the studio (aarch64-apple-darwin):

  | n | 0.4.3 | 0.4.4 |
  |---|---|---|
  | 4,000 | 0.072 s | 0.002 s |
  | 16,000 | 0.804 s | 0.006 s |
  | 64,000 | 11.994 s | 0.022 s |

  Quadruple the inputs: 14.92 times the time at 0.4.3, 3.81 here.
- The digests do not move: 1,000 P2PKH spends signed over 0.4.3's free
  function under six scopes verify, and a signature over another digest is
  refused at its input; `TxSighashCache` equals
  `compute_sighash_dispatched_for_signing` for every scope byte and input.
- The original (pre-fork) digest, for a scope without FORKID or with the
  CHRONICLE bit, still serializes every input per signature, as the
  reference's `SignatureHashOriginal` does: a transaction of n such
  signatures is still n squared bytes hashed. The clock between inputs is
  what bounds a request's share of it.

### Added: a clock between inputs

- `StreamVerifier::step_until(spent)` asks the caller's budget between two
  inputs of an unproven transaction and answers `Timed::Paused` when it is
  spent, at least one input of the step having run; the next call continues
  in place. `step` is `step_until` with a budget never spent.
- The cursor of a paused reading is the state before the transaction
  (`Cursor::offset` its element's first byte, the index unchanged) and names
  the input reached (`Cursor::input_reached`). `StreamVerifier::resume` and
  `AsyncStreamVerifier::resume` re-read that one transaction and run its
  scripts from that input on; the inputs before it never run again. A
  resumed slice re-reads the transaction's bytes and re-resolves its inputs
  (linear in it), never its scripts.
- Cursor bytes: a cursor between two elements has 0.4.3's bytes exactly; a
  paused one appends a presence byte, the offset, the txid and the input.
  0.4.3 refuses a paused cursor's bytes ("bytes after its end").
- The witness (`tests/beef_stream_pause.rs`): a 64,000-input subject read in
  slices of 10,000 inputs pauses at inputs 10,000, 20,000, ..., 60,000 (a
  restart would pause at 10,000 each time), each cursor through its bytes and
  a fresh reader, to the verdict of the whole; a refusal at input 60,000 is
  the same paused or not; the asynchronous reader resumes a paused cursor; a
  reading with no slice never pauses.

### Changed

- **`Spend`** holds the transaction as an `Arc<TxSighashCache>`.
  `Spend::new(SpendParams)` keeps its shape and its verdicts and builds the
  list once per spend. New: `Spend::with_transaction(TxSpendParams)` (the
  shared transaction, the input index, the source satoshis, the two scripts,
  the memory limit), which copies nothing per input, the constructor for a
  caller that checks every input of a transaction (the CLI, the toolbox, the
  relay); `Err` when the index names no input.
- **New public items**, nothing removed: `primitives::bsv::sighash::TxSighashCache`,
  `script::TxSpendParams`, `Spend::with_transaction`,
  `transaction::Timed`, `StreamVerifier::step_until`, `Cursor::input_reached`.
  `Progress` is unchanged, so no caller's `match` breaks.

## [0.4.3] - 2026-10-10

A raw transaction with no output is invalid bytes, as one with no input has
been since 0.4.1, and `Transaction::verify` refuses both (bsv-stack-lean #59,
found by the NL-3b lane while closing #58). The rule is the node's, cited not
restated: bsv-script-lean@87f0461 `lean/BsvScript/TxRules.lean:85-86`
(`checkTransactionCommon`: `vinEmpty`, then `voutEmpty`; the theorems
`checkTransactionCommon_vinEmpty` and `checkTransactionCommon_voutEmpty`). The
posture of 0.4.0 stands: a refusal is for invalid bytes only, never for a
size or a count; `NoOutputs` refuses the one count, zero, that makes the bytes
no transaction, and bounds nothing from above.

### Fixed: a transaction with no output was read as valid

- The streaming reader, `BeefStream`, `verify_stream` (with or without
  scripts, under a subject, in two passes) and `verify_stream_async` refuse a
  raw transaction with at least one input and no output as
  `Invalid { offset, kind: Kind::NoOutputs, reason: Reason::NoOutputs }`, the
  offset its leading byte, with or without a BUMP index. One with neither is
  `NoInputs`, the node's order. The index's fold holds an `Element` built by
  hand to the same rule.
- `Beef::verify_valid`, `is_valid` and `verify_structure` refuse a BEEF that
  carries one (`Kind::NoOutputs`; `BeefTx::has_no_outputs`, new). The kind is
  the first such transaction's in the order held when it is called, the
  reader's order, before the sort.
- One helper answers both counts in the node's order for every path
  (`beef_stream::no_transaction`, crate-private).
- Witnesses, red at 0.4.2 and green here (`tests/beef_stream.rs`):
  `a_transaction_with_no_output_is_invalid_bytes_at_its_offset` (V1 and V2,
  every reader and the whole path), `a_transaction_with_no_output_is_invalid_under_a_bump_too`,
  `the_leans_no_output_rows_have_the_leans_offsets` (the Lean's rows of
  `BeefOfAnySize`: 111, 147 behind the Atomic prefix, 49 under a BUMP, and
  neither at 111 as `NoInputs`), `the_asynchronous_reader_refuses_a_transaction_with_no_output`;
  `a_transaction_with_neither_is_refused_for_its_inputs_first` holds the order.

### Fixed: `Transaction::verify` exempted a root with no input

- Through 0.4.2 the linked walk treated a transaction with no inputs as a
  synthetic root and skipped the value rule for it, and judged a transaction
  with no output like any other. Every transaction the walk reaches (the one
  verified, each popped ancestor, each source it resolves), proven by a
  merkle path or not, is now refused with either:
  `transaction error: invalid transaction <txid>: NoInputs` (or `NoOutputs`),
  the reader's kinds. The value rule's exemption is gone; nothing reaches it.
- Witnesses, red at 0.4.2 (`Ok(true)`) and green here (`tests/beef_stream.rs`):
  `verify_refuses_a_root_with_no_input` (unproven, proven, the transaction
  itself), `verify_refuses_a_transaction_with_no_output` (the subject, a
  proven ancestor, neither; the control `Ok(true)`).

### Changed

- **`Kind` and `Reason` gain the variant `NoOutputs`**, last; `Kind::ALL` is
  `[Kind; 20]`. Neither is `#[non_exhaustive]`, so an exhaustive `match` needs
  the new arm and a binding typed `[Kind; 19]` needs `20`, as at 0.4.1.
- **A root needs an input.** A test or a caller that built a funding
  transaction with outputs and no inputs and verified a spend of it gets the
  refusal. Give the root one input and, so the walk need not descend it, a
  merkle path (for a block of one transaction,
  `MerklePath::from_coinbase_txid`) and a tracker that carries its root.
  `examples/transaction.rs` (and the README block that is its body) and
  `tests/transaction_tests.rs`'s `build_source_tx` moved so.
- Nothing stored changes: a BEEF stored by an earlier version is held to
  these rules on its next read.

### Notes: cross-SDK parity

Read at the pin, not run against the reference:

- The reference's `Beef.verifyValid` has no such check
  (`ts-stack@edf6e03 packages/sdk/src/transaction/Beef.ts:1054-1075`).
- The reference's `Transaction.verify` refuses an unmined transaction with no
  inputs, then one with no outputs (`Transaction.ts:1336-1342`, called for an
  unmined transaction at `:1654`), and does not ask it of a proven one. This
  crate's walk asks it of every transaction it reaches, as its reader does;
  through 0.4.2 its walk exempted what the reference refuses.

## [0.4.2] - 2026-10-10

The whole-BEEF path (`Beef::from_binary` then `Beef::verify_valid`) walks a
BUMP once, in time linear in its leaves, and refuses the bytes the streaming
reader refuses, with the reader's kinds (bsv-stack-lean #61, found by the
replay NL-8, `docs/p0/nl-8.md` W1 to W5). The posture of 0.4.0 stands: a
refusal is for invalid bytes only, never for a size or a count; every refusal
added here is of bytes the reader and the Lean definition `BeefOfAnySize`
already refuse.

### Fixed: the whole path walked a BUMP once per leaf (W1)

- `verify_valid` computed each flagged level-0 leaf's root by
  `MerklePath::compute_root`, and each call built a fresh walker that
  recomputed every node it needed from level 0: quadratic in the leaves. A
  BEEF of one BUMP of 4,096 leaves (146,976 bytes) took 29.8 s in release;
  8,192 leaves (294,433 bytes) gave no answer in 120 s, where the streaming
  reader answers in 0.012 s.
- Each BUMP's root is now the streaming reader's walk (`bump_root`, the one
  walker under both paths), once per BUMP; a transaction's BUMP index is held
  to an index of each BUMP's level 0 built once. The same probe at this
  release: 0.031 s at 4,096 leaves, 0.066 s at 8,192 (release, parse and
  verdict together).
- Witness, red at 0.4.1 and green here: `tests/beef_stream.rs`
  `the_whole_path_walks_a_wide_bump_in_linear_time` (4,096 and 8,192 leaves,
  each under `WHOLE_PATH_BOUND`, 10 s, generous for a debug build).
- `MerklePath::compute_root` and the parse's own root check are unchanged:
  one call is linear, and the parse's check shares its nodes since 0.3.35.

### Fixed: the whole path accepted bytes the reader refuses (W2 to W5)

Each of these is invalid bytes, refused by the streaming reader at its offset
with the kind named, and accepted by 0.4.1's whole path:

- **A lone leaf at an offset other than 0** (`MissingSibling`). The block of
  one transaction is the one leaf at offset 0, and its root is that txid; the
  same leaf at any other offset has no sibling. `MerklePath` alone keeps the
  reference's reading (below).
- **A byte after the frame** (`TrailingBytes`). `Beef::from_binary`,
  `Beef::from_hex`, the deprecated `from_binary_with_limits`, and
  `Transaction::from_beef` and `from_atomic_beef` through them, refuse it with
  the reader's words: `invalid BEEF at byte N: TrailingBytes`.
  `Beef::from_reader` still reads one BEEF out of a longer stream and leaves
  what follows to its caller.
- **An atomic BEEF whose subject is not the last raw transaction**
  (`SubjectMissing`), **or that carries a transaction or txid-only entry no
  later raw transaction spends** (`UnrelatedTransaction`). "Last" and "later"
  are the order the transactions hold when `verify_valid` is called, before
  its sort: the wire's for a BEEF just read.
- **A txid-only entry no BUMP of the BEEF proves** (`StubNotProven`), with
  `allow_txid_only` true. A txid-only entry is now read on its own: valid when
  a BUMP of this BEEF carries its txid at level 0, refused otherwise.
- Witnesses, each red at 0.4.1 and green here, each holding the whole path's
  kind to the reader's on the same bytes (`tests/beef_stream.rs`):
  `the_whole_path_refuses_a_lone_leaf_at_an_offset_other_than_0`,
  `the_whole_path_refuses_a_byte_after_the_frame`,
  `the_whole_path_holds_an_atomic_beef_to_its_subject`,
  `the_whole_path_reads_each_txid_only_entry_as_the_reader_does`.

### Added

- `Beef::verify_structure() -> Result<HashMap<u32, String>, Kind>`: the
  roots, or the reader's `Kind` for what is wrong (the in-memory BEEF has no
  offsets to name). `verify_valid` and `is_valid` are it without the kind.

### Changed

- **`allow_txid_only` decides nothing.** Through 0.4.1, `true` accepted every
  txid-only entry and `false` refused every one; now a proven entry is valid
  and an unproven one is not, under either value. The parameter stays for the
  signature. A caller that passed `true` for txids it holds elsewhere (a
  wallet's known txids) must carry their BUMPs in the BEEF or check those
  txids itself; a caller that passed `false` now accepts a txid-only entry
  this BEEF's own BUMP proves. `tests/transaction_tests.rs`
  `test_beef_txid_only_validation` pinned the old flag and now pins the
  refusal.
- `verify_valid`'s `roots` holds every BUMP's height, flagged leaf or not, and
  a BUMP whose walk fails is not valid (0.4.1 skipped a root it could not
  compute). Two BUMPs at one height with different roots stay not valid.
- No signature changed and no type gained a field or a variant.

### Notes: cross-SDK parity

Read at the pin, not run against the reference:

- The lone leaf: the reference accepts one at any offset and returns the txid
  as the root (`ts-stack@edf6e03 packages/sdk/src/transaction/MerklePath.ts:345`,
  `:390-391`); so do this crate's `MerklePath::from_binary` and
  `compute_root`, unchanged. The whole-BEEF verdict follows the reader and the
  chain: the only transaction of a block is its coinbase, at index 0
  (bsv-stack-lean `docs/readings/one-transaction-block-lone-leaf.md`).
- The trailing byte: the reference's `Beef.fromBinary` is the prefix parser
  and `fromBinaryStrict` the framed one, which throws "Serialized BEEF
  contains trailing data" (`Beef.ts:1286-1309`); its `fromString` is strict
  (`:1319`). This crate's `from_binary` is now the framed one; `from_reader`
  is the prefix parser.
- The atomic rule: the reference refuses an atomic BEEF unless every
  transaction is in the subject's ancestry (`Beef.ts:482-491`, `:420`, checked
  by `verifyValid` at `:1064`), which refuses the same rows by another rule.
- The txid-only flag: the reference's `verifyValid` refuses every txid-only
  entry unless `allowTxidOnly` is true and then accepts every one
  (`Beef.ts:1070`, `:1101-1104`). This crate reads each entry, as its reader
  does.

## [0.4.1] - 2026-10-09

A raw transaction with no input is invalid bytes (bsv-stack-lean #58, found by
the middleware's door, bsv-middleware-rs 0.4.0). The rule is the node's and is
cited, not restated: bsv-script-lean at `87f0461`,
`lean/BsvScript/TxRules.lean:85` (`checkTransactionCommon`, the verdict
`vinEmpty`; the theorem `checkTransactionCommon_vinEmpty`, `:216-219`), its
page `docs/BLOCK-CONSENSUS.md:31-32`, the S6 issue #61 under the charter #58.
The posture of 0.4.0 stands: nothing is refused for a size or a count.

### Fixed: a transaction with no input was read as valid

- The streaming reader held an unproven transaction by its inputs alone, so
  one with no input passed with nothing proven beneath it, and a payment
  spending it was `Valid` whenever the BEEF also carried any BUMP the headers
  knew (a proven stranger beside it was enough). `Beef::verify_valid` read the
  same bytes as valid for the same reason. Under a BUMP index the bytes were
  taken on the BUMP's word, though no block holds such a transaction.
- `verify_stream`, `verify_stream_structure`, `verify_stream_two_pass`,
  `verify_stream_async` and `BeefStream` itself now refuse it as
  `Invalid { offset, kind: Kind::NoInputs, reason: Reason::NoInputs }`, the
  offset the transaction's leading byte, with or without a BUMP index, in V1
  and V2. The decoder refuses the element when its last byte is read
  (`BeefDecoder`), and `BeefIndex::fold` holds an element built by hand to the
  same rule.
- `Beef::verify_valid` and `Beef::is_valid` answer not valid for a BEEF that
  carries one (`BeefTx::has_no_inputs`, new).
- The witnesses, red at 0.4.0 (`Valid` in every one) and green here, in
  `tests/beef_stream.rs`:
  `a_transaction_with_no_input_is_invalid_bytes_at_its_offset` (the
  middleware's BEEF: a proven stranger, the transaction with no input, a
  payment spending it), `a_transaction_with_no_input_is_invalid_under_a_bump_too`
  and `the_asynchronous_reader_refuses_a_transaction_with_no_input`;
  `the_leans_no_input_rows_have_the_leans_offsets` holds the Lean rows'
  offsets (111, 147 behind an Atomic prefix, 49 under a BUMP).
- The specification moved with it: `BeefOfAnySize` of bsv-stack-lean gains
  `Reason.noInputs` and its theorem (NL-1c). The rows this crate replays gave
  their proven anchor one input; `tests/beef_stream_deep.rs` holds the Lean's
  new counts (6,000,112 bytes and 6,700,132 units of work at 100,000 links).

### Changed

- `Kind` and `Reason` gain the variant `NoInputs`, and `Kind::ALL` is
  `[Kind; 19]`. Neither enum is `#[non_exhaustive]`: an exhaustive `match` on
  `Kind` or `Reason` needs the one new arm, and a binding typed `[Kind; 18]`
  needs `19`.
- A BEEF built for a test around a synthetic root (a `Transaction::new()` with
  outputs and no input) is no longer valid to `verify_valid` or the streaming
  reader. Give the root an input and a merkle path, as `examples/beef_spv.rs`
  now does (the README's block follows it).
- `Transaction::verify` is unchanged: it still walks a linked object graph and
  still exempts a transaction with no inputs from the value rule.

### Notes: cross-SDK parity

- The reference's `Beef.verifyValid` has no such check
  (`ts-stack@edf6e03 packages/sdk/src/transaction/Beef.ts:1054-1075`, and the
  sort at `:1456-1470` queues an unproven transaction with no input with
  nothing to wait on), so it reads these bytes as valid. This crate follows
  the node. Read at the pin, not run against the reference.

## [0.4.0] - 2026-10-09

The posture (bsv-stack-lean, the charter "a BEEF of any size", the owner's
ruling of 2026-10-09): a valid BEEF is never refused for its size or its
counts. A refusal is for invalid bytes only, and names them. 0.3.35 gave doors
a verdict by size (`BeefLimits`); 0.4.0 takes that verdict away and gives them
a reader whose memory does not grow with the body.

### Added: the streaming BEEF reader (`transaction::beef_stream`)

- `verify_stream(source, headers, subject) -> io::Result<Verdict>` reads a BEEF
  from any `std::io::Read` in one pass, one step per element. Each BUMP's root
  is computed by a linear walk and checked against the `Headers` as it streams
  (no header at a height is fail closed); each unproven transaction's inputs
  are resolved against the index and their scripts executed against the parent
  output the index kept; a subject is held to the Atomic rule (it is the last
  transaction, and every other transaction is spent by a later one).
- The verdict is `Valid { subject, roots }`, `Invalid { offset, kind, reason }`
  or `SpendRefused { offset, txid, input, why }`. An `Invalid` carries the
  offset of the byte it names and one of eighteen `Kind`s (`Kind::ALL`), none
  of which is a size or a count. A spend the interpreter refuses is not one of
  the eighteen: it is the script's verdict on a transaction, and
  `verify_stream_structure` leaves it out.
- `BeefStream` yields the elements one at a time (`Element::Bump` with its
  root, `Element::Tx` with its txid hashed while the bytes passed,
  `Element::TxidOnly`) and holds one chunk of the source and the one element
  in hand. `BeefDecoder` is the same reader fed slices, for a source that is
  not a `Read`; `AsyncByteSource` and `verify_stream_async` read a request
  body or an object store's body stream against a `ChainTracker`.
- `BeefIndex` is what the reader keeps: one entry per element and one per txid
  a BUMP carries at level 0; with scripts, each unspent output until a later
  input spends it. Never a sibling hash, never a transaction's bytes after its
  step.
- `verify_stream_two_pass` reads a source that can be read again (an object
  at rest) twice: `referenced_outpoints` learns which outputs are spent, and
  the verifying pass keeps those alone. One pass cannot know which outputs
  will be spent and keeps every unspent one, which for transactions carrying
  large outputs nothing spends is their bytes.
- `Cursor` is the state after `k` elements, with `to_binary` / `from_binary`;
  `StreamVerifier::resume(cursor, source, headers)` over the rest of the stream
  yields the verdict of the whole, refusal for refusal.
- The specification is the Lean definition `BeefOfAnySize` of bsv-stack-lean
  (six theorems: `accept_iff_valid`, `accept_independent_of_size`,
  `memory_bounded_per_element`, `refusal_names_invalid_bytes`, `work_linear`,
  `resume_sound`). `tests/beef_stream.rs` replays its rows with their offsets
  and kinds, the BRC-62 example among them; `tests/beef_stream_deep.rs` reads
  the P0-5 chain at 1,000, 10,000 and 100,000 links on a 1 MiB stack and the
  P0-5c wide BUMP at 8,192 and 16,384 leaves, and holds the Lean's own counts
  at those sizes; `tests/memory_profiling.rs` measures the peak heap: 16,988
  bytes for the stream alone at every depth, about 128 bytes per element for
  the verdict at 100,000 links.
- One shape is accepted that the Lean definition refuses: the one-leaf BUMP of
  a block with only one transaction, whose root is the txid, as the reference
  and `MerklePath` read it (`MerklePath::from_coinbase_txid`).

### Changed (breaking): `BeefLimits` has no verdict

- `BeefLimits::max_bytes` is removed. `max_txs` and `max_bumps` are memory
  hints: how many entries the in-memory parse may reserve room for, never more
  than the bytes left could fill.
- `Beef::from_binary_with_limits` is deprecated and refuses nothing it did not
  refuse without limits. The three `BeefError` refusals of 0.3.35 (`BEEF of N
  bytes is over max_bytes`, `BEEF claims N BUMPs, over max_bumps`, `BEEF claims
  N transactions, over max_txs`) are gone. A count the bytes cannot honor is
  refused where the bytes run out (`ReaderUnderflow`), never for the count.
- Migration: delete `max_bytes` from a `BeefLimits { .. }` literal. A door
  that called `from_binary_with_limits` to bound a stranger's BEEF calls
  `verify_stream` on the body's reader instead and drops its 413. Code that
  matched on the three messages has nothing left to match. `Beef::from_binary`
  is unchanged and stays the reader for small bodies and for building.

## [0.3.35] - 2026-10-08

### Fixed: no walk over a BEEF's ancestry recurses (bsv-stack-lean #57, P0-5)

- A stranger's BEEF that is one chain of unproven transactions took the stack
  one frame (or several) per link: on a 1 MiB thread, the order of a WASM
  stack in a Worker, release builds aborted by 1,000 links in the link of
  `Transaction::from_beef` / `from_atomic_beef` (`Beef::find_atomic_transaction`),
  by 2,000 in `to_beef` / `to_atomic_beef` (and `to_beef_v1`, the same walk),
  in `Clone` of the linked result and in `id()` of a chain built with
  `add_input_from_tx`, by 4,000 in the overlay's `Historian` / `SyncHistorian`, and by 16,000 in the
  `Drop` of the linked result. A stack overflow is an abort, not a panic: in a
  Worker it takes every request in flight on the instance.
- Every one of those walks now keeps its work on the heap, in the recursive
  walk's order: the link (one full link per txid, a bare stub per repeat,
  cycle-safe, the same `source_transaction` shape), the serializers' ancestor
  collection, the historians, and `Transaction`'s `Clone` and `Drop`. `id()`
  hashes a chain's txid-less sources deepest first before it reads them. The
  witness, `tests/beef_deep_chain.rs`, runs each walk alone on a 1 MiB thread
  at 100,000 links; `iterative_equivalence_tests` in `beef.rs` holds each new
  walk to the 0.3.34 form on seeded random BEEFs.
- `Beef::sort_txs` rescanned the pending list once per resolved link, so a
  chain written newest first sorted in quadratic time (767.8 s for 128,000
  links in a release build). It now computes the same order in one pass, as
  the reference does (`@bsv/sdk` `Beef.#topoSort`).
- `to_beef` cloned each ancestor's whole ancestry into the BEEF it was
  building (quadratic in a chain's depth); it stores each ancestor without its
  sources, and writes the same bytes.

### Added: `Beef::from_binary_with_limits` and `BeefLimits`

- `BeefLimits { max_txs, max_bumps, max_bytes }` and
  `Beef::from_binary_with_limits(bin, &limits)`: a door that reads a stranger's
  BEEF refuses one over its byte length, BUMP count or transaction count with a
  `BeefError` naming the limit and the count, each count checked on its prefix
  before an entry of that kind is read. `Beef::from_binary` is unchanged (no
  bound beyond the bytes). `tests/beef_limits.rs`.

### Changed: `Transaction` implements `Drop`

- The ancestry is dropped one transaction at a time. A type with `Drop`
  cannot have a field moved out of an owned value, so code such as
  `if let Some(mp) = tx.merkle_path { .. }` or `let inputs = tx.inputs;` on an
  owned `Transaction` no longer compiles (E0509). Migration, one line:
  `tx.merkle_path.take()` / `std::mem::take(&mut tx.inputs)`, or borrow
  (`tx.merkle_path.as_ref()`). Compiled against this tree:
  bsv-wallet-toolbox-rs, bsv-wallet-cli, bsv-middleware-rs, rust-message-box,
  bsv-middleware-cloudflare, bsv-storage-cloudflare, rust-wallet-infra build
  unchanged; the overlay engine's `GET /tx/bump` route
  (`crates/overlay-cloudflare/src/routes.rs`) needs the one-line migration.

### Fixed: the BUMP parse is linear in its leaves (bsv-stack-lean #57, P0-5c)

- `MerklePath::from_reader` (under `from_binary`, `from_hex` and every BEEF
  parse) checks that every level-0 leaf computes the same root, and each check
  walked the tree again: a linear scan of each level for the sibling, a missing
  sibling recomputed from level 0. One BUMP of 8,192 flagged leaves with empty
  upper levels (294,433 bytes) took 225.7 s to parse in a release build, about
  five times per doubling, inside any `BeefLimits`. The check now shares every
  node it finds or computes across the walks, each level indexed by offset
  once, as the reference does (`@bsv/sdk` `MerklePath.computeRootCached`):
  0.051 s for the same bytes. `compute_root` uses the same walk. The answers
  and the errors are the 0.3.34 ones (`linear_root_equivalence_tests` holds
  the new walk to the old one on seeded random paths); the witness is
  `tests/merkle_path_cost.rs`.
- A tree-height byte over 64 shifted an offset by 64 or more: `attempt to
  shift right with overflow` in a debug build (or any build with
  `overflow-checks`), a wrong error in a release one. It is refused at the
  parse, before any shift, with `MerklePathError("Invalid tree height: 65,
  over the maximum height 64")`; `MerklePath::new` and `new_unchecked` refuse a
  path of more than 64 levels the same way, and no shift by a height can panic.

### Changed: `{:?}` of a `Transaction` prints a linked source as its txid

- `Transaction` and `TransactionInput` implement `Debug` by hand: an input's
  `source_transaction` prints as `Some("<txid>")`, never as the source's whole
  ancestry. The derived `Debug` printed every linked ancestor, one recursion
  per link, so `format!("{:?}", tx)` of a 1,000-link chain overflowed a 1 MiB
  stack and aborted. Every other field prints as the derive printed it. Code
  that parses `{:?}` output of a linked transaction sees the change.

## [0.3.34] - 2026-10-08

### Changed: QUEUED, REQUESTED_BY_NETWORK and CONFIRMED are accepted on a 2xx

- The reference's spec (`specs/broadcast/arc.yaml`) and go-sdk accept these three
  non-error states; the reference's TypeScript code reports them as an invalid
  response. bsv-rs follows the spec: the word is carried as the success message,
  a hint about the transaction and never evidence. An unknown word is still an
  invalid response. (bsv-stack-lean #35, the owner's ruling of 2026-10-08.)

### Fixed: an ARC answer is judged by its `txStatus`, never by the HTTP code

- `ArcBroadcaster::broadcast` read the HTTP code and nothing else: every 2xx
  was a `BroadcastResponse` with the body's `txStatus` as its message, so a
  wallet recorded as accepted a transaction the node refused (REJECTED,
  DOUBLE_SPEND_ATTEMPTED, MINED_IN_STALE_BLOCK, the ORPHAN statuses), and a
  2xx with no `txStatus` at all was a success. ARC answers 2xx whenever it
  processed the request and puts the verdict in the body
  (`arc@e7efc5b internal/api/handler/default.go:489-500`).
- Now the body's `txStatus` decides, by the reference's rule
  (`ts-stack@edf6e03 packages/sdk/src/transaction/broadcasters/ARC.ts:110-180`):
  `DOUBLE_SPEND_ATTEMPTED`, `REJECTED`, `INVALID`, `MALFORMED`,
  `MINED_IN_STALE_BLOCK` and any status or `extraInfo` containing `ORPHAN` are
  a `BroadcastFailure` whose `code` is the status word, whose `description` is
  the status word and the `extraInfo`, and whose `more` carries `extraInfo`
  and `competingTxs` when sent; a missing `txStatus`, a status word outside
  the reference's accepted set, or a malformed `competingTxs` list is
  `ERR_INVALID_RESPONSE`; a failure naming another transaction's id is
  `ERR_TXID_MISMATCH`. An accepted status is a success whose `message` is the
  status word and whose `competing_txs` are ARC's, lower-cased. The non-2xx
  path is unchanged.
- Pinned by `tests/vectors/arc_tx_status_verdicts.json` (17 recorded 2xx
  bodies and their verdicts; shared with the other ports), served through
  wiremock in `tests/broadcaster_http_tests.rs`
  (`an_arc_2xx_answer_is_judged_by_its_tx_status_not_by_the_http_code`, 14 of
  17 wrong before the fix) and replayed through the verdict alone in
  `src/transaction/broadcasters/arc.rs`. bsv-stack-lean #35, P0-2.
- Migration: none in the API. Callers that matched `Ok(_)` on every 2xx now
  receive `Err(BroadcastFailure)` with the real verdict; a caller that treated
  `response.message == "REJECTED"` as a failure by hand can drop that check.

### Notes: cross-SDK parity

- The success `message` stays the status word alone; the reference appends
  the `extraInfo` (`ARC.ts:176`). The success path keeps ARC's echoed `txid`
  without the reference's mismatch check (`ARC.ts:161-171`); the failure path
  has it (`ARC.ts:136-146`). A `BroadcastFailure` always carries the
  submitted `txid`; the reference sets it only when ARC echoed a valid one
  (`ARC.ts:152`).
- An explicit `"competingTxs": null`, which ARC sends on an ordinary 2xx
  (`arc@e7efc5b pkg/api/arc.go:429`, no `omitempty`; `doc/api.md:1512`), is
  read as absent. Read as written, the reference refuses it as
  `ERR_INVALID_RESPONSE` (`ARC.ts:129-132`); not run here.
- The accepted set is the reference's nine words. The Go port adds `QUEUED`,
  `REQUESTED_BY_NETWORK` and `CONFIRMED` (`go-sdk@511b58c
  transaction/broadcaster/arc.go:198-216`); ARC's own enum has `QUEUED` and
  `REQUESTED_BY_NETWORK` (`metamorph_api.proto:13-28`). Here, as in the
  reference, those two words on a 2xx are `ERR_INVALID_RESPONSE`.

## [0.3.33] - 2026-10-06

### Changed

- follows bitcoin-sv v1.2.3's fixed-width operand decoding and OP_SPLIT position bound (int_serialization.h:61-118, interpreter.cpp:1708-1721 at 6504a3a).
- Under a flag word, `OP_SUBSTR`'s offset and length and `OP_LEFT`'s and
  `OP_RIGHT`'s count use checked signed 64-bit decoding. The era-width and
  minimal-encoding checks precede conversion; `getint` saturation follows it.
  Decode failures use the node's script-number error mapping
  (`script_num.cpp:80-91`, `interpreter.cpp:1807-1809` at
  `6504a3aff65ba97c0f6c80962b033e35ecbfed4b`). `OP_SPLIT` positions under a
  flag word are bounded by `INT32_MAX` and the data length.
- Tests cover nine-byte sign encodings, ten-byte encodings, the signed
  minimum and signed-range boundary, all four splice operands, check order,
  and `OP_SPLIT` at `INT32_MAX` and `INT32_MAX + 1`. The split boundary is
  tested with a synthetic data length, without a multi-gigabyte allocation.
  The existing splice witness cases carry v1.2.3 expectations.

### Notes: cross-SDK parity

- The default mode retains the TypeScript SDK's unrestricted number reader.
  Under a flag word the splice operands follow the pinned node's fixed-width
  construction sites (`interpreter.cpp:622-625`, `655-656`, `680-681`).

## [0.3.32] - 2026-10-05

### Fixed: the `int64` operand reader above 8 bytes follows the node's measured reading

- Under a word, the offset and length operands of `OP_SUBSTR`, `OP_LEFT` and
  `OP_RIGHT` (the reference's `int64` path, `CScriptNum` with `big_int`
  false, `src/script/interpreter.cpp:622-625`, `651-653`, `676-678`;
  `bsv::deserialize<int64_t>`, `src/script/int_serialization.h:64-95`) are now
  read, at 9 bytes and more, as the node's build reads them. Before: the
  two's-complement `int64` of the element's first 8 bytes, the rest never
  read. After: every byte but the last OR-ed into a 64-bit pattern at bit
  position `8 * (i mod 8)` (byte 8 lands on byte 0's position, byte 9 on byte
  1's, with period 8), the last byte dropped, no sign bit read, the pattern a
  two's-complement `int64`. The two readings are the same at 9 bytes and
  whenever the bytes from the ninth to the last but one are zero; they differ
  from 10 bytes: `00 00 00 00 00 00 00 00 04 01` was 0 and is 4, as the node
  reads it on the block path and the mempool path. Elements of 0 to 8 bytes
  (the reference's code as written, the sign-magnitude reading), the length
  test and the minimal-encoding rule before the read, `getint`'s saturation
  to the `int` range after it, the routing (the three opcodes, under the block
  and the standard word) and the default mode (a script number of any length,
  as the TypeScript SDK reads it) are unchanged. No operand is refused that
  was not refused before: the node refuses none on this path.
- Why it was wrong: the reference's loop shifts an `int64_t` by 64 bits and
  more from the tenth byte (`int_serialization.h:75`), undefined in C++, and
  0.3.29 took the one determinate case (zero tail bytes) as the rule. The
  specification's owner ruled on 2026-10-05 (bsv-script-lean,
  `docs/records/20261005-221333-owner-rulings-32.md`, R1) that where the
  pinned reference leaves this reader undefined the node's measured reading
  is consensus; the measurements and the rule are public in bsv-script-lean,
  `docs/records/20261006-010651-r1-reading-public.md` (section 3 the cases,
  section 4 the rule).
- What is measured and what is not: on the node (bitcoin-sv v1.2.2,
  `879fc8b`) lengths 1, 9 and 10; at 16 and 17 bytes builds of the same
  source carry the fold and the node's own runs are owed (at 17 bytes one
  vectorized arm64 build of that source reads 0 where this crate, with the
  scalar builds, reads 4); 11 through 15 bytes and 18 and above are
  unmeasured, the rule extended by its mechanism. The rule is the measured
  builds', not a reading of the C++, and claims nothing for another binary of
  the same source (the specification's D178). `fold_int64_operand`
  (`src/script/spend.rs`) says so at the site.
- Pinned by `tests/script_int64_fold_witness.rs` (15 tests): one for each
  case of the record's section 3, named by its id (`f1_offset_10_bytes`,
  `f1_control_offset_op4`, `f1_control_offset_9_bytes`, `gen_00796`,
  `f1_offset_16_bytes`, `f1_offset_17_bytes`,
  `f1_control_offset_17_bytes_byte0`), each asserting the value read under
  both words; the boundary lengths 8, 9, 10, 11 (the smallest unmeasured), 17
  (the largest measured) and 18; the same reader on `OP_LEFT` and `OP_RIGHT`;
  the default mode unchanged. Eight of the fifteen were RED on 0.3.31 (the
  10-byte, 16-byte and 17-byte cases, the 10, 11, 17 and 18 boundaries,
  `OP_LEFT`/`OP_RIGHT`). `tests/script_int64_operand_witness.rs` (0.3.29) stays
  green, its assertions unchanged.

### Notes: cross-SDK parity

- The TypeScript SDK reads these operands as script numbers of any length;
  this crate's default mode keeps that. Under a word this crate follows the
  node's measured build where the reference source is undefined: a stated
  finding, scoped as above.

## [0.3.31] - 2026-09-29

### Documented: the block path's stack budget (the guard of Calhooon/bsv-rs#30)

- The docs of `Spend` (the module's memory budget section, `Spend::memory_limit`,
  `Spend::stack_memory_policy`, `Spend::set_stack_memory_policy`),
  `SpendParams::memory_limit`, `ScriptFlags::max_stack_memory_usage`,
  `flags::DEFAULT_STACK_MEMORY_USAGE_POLICY`,
  `ScriptEvaluationError::resource_limit` and `is_resource_limit`, the README,
  the crate guides and the witnesses' module doc
  (`tests/script_stack_memory_witness.rs`) now state the block path's budget
  as the reference sets it: a node's is its operator's mandatory
  `-maxstackmemoryusageconsensus`
  (bitcoin-sv v1.2.2 does not start without it, `src/bitcoind.cpp:140-157`),
  in which 0 means `INT64_MAX` (`src/configscriptpolicy.cpp:280-283`), not a
  constant. They give the recipe for a caller modelling a node run with 0,
  `memory_limit: Some(usize::MAX)` (the evaluation then allocates what the
  script asks, `OP_NUM2BIN` alone up to `INT32_MAX` bytes, and decides as that
  node does), and they say that a decline is an `Err` whose `resource_limit`
  is `Some`, which a caller that judges validity must not read as invalid. No
  behaviour changes.

### Corrected

- The 0.3.30 entry gave the block path's figure as "`INT64_MAX` on the block
  path (`consensus.h:82`)" and "the block path's own figure is unbounded": both
  now read as the operator's mandatory setting, 0 meaning `INT64_MAX`.
- The witnesses' module doc (`tests/script_stack_memory_witness.rs`, 0.3.30)
  gave the block path's budget as "`INT64_MAX` on the block path
  (`consensus.h:82`)" and the node's own figure as "unbounded", and the doc of
  its `INT32_MAX` row named "the reference's consensus instance" as the one
  that allocates 2 GiB: they now read as the operator's mandatory setting and
  as a node run with `-maxstackmemoryusageconsensus=0`.

## [0.3.30] - 2026-09-27

### Fixed: the stack memory budget under a word (Calhooon/bsv-rs#30)

- The interpreter held one local budget in every mode, 32,000,000 bytes for
  each stack apart, counting the bytes alone, and stopped a script that
  exceeded it with a resource limit (`ScriptEvaluationError::resource_limit`,
  no verdict). After Genesis the reference bounds a script's memory by the
  stack memory budget of the path and by nothing else
  (`src/consensus/consensus.h:81-82`): on the block path the operator's
  mandatory `-maxstackmemoryusageconsensus` (`src/bitcoind.cpp:140-157`; 0
  means `INT64_MAX`, `consensus.h:82`) and the node's
  `-maxstackmemoryusagepolicy` on the
  mempool path, 100,000,000 bytes by default (`src/policy/policy.h:153`;
  `GetMaxStackMemoryUsage`, `src/configscriptpolicy.cpp:139-154`). It counts
  the main and the alt stack as one budget (the alt stack is a child stack,
  `src/script/interpreter.cpp:1993`, whose growth the parent counts,
  `src/script/limitedstack.cpp:196-199`), each element at its size plus 32
  bytes (`LimitedVector::ELEMENT_OVERHEAD`, `src/script/limitedstack.h:43`),
  and refuses a growth that would exceed the budget before it happens
  (`limitedstack.cpp:194-209`; `OP_NUM2BIN`'s pad is charged before the
  resize, `:66` then `:68`), `SCRIPT_ERR_STACK_SIZE`
  (`interpreter.cpp:1815-1817`). Under a word the interpreter now counts as
  the node counts. `SpendParams::memory_limit: None` selects a local budget of
  100,000,000 bytes on the node's count on both paths (`Spend::memory_limit`):
  the block path's own figure is the operator's setting, which a library
  cannot know and, at 0, embedded in a wallet cannot honor, so above the local
  budget the evaluator still declines
  with a resource limit, at the higher figure and on the node's count. On the
  mempool path the policy's excess is a verdict with a fixed message,
  `Stack size limit exceeded: N bytes, the stack memory policy is M bytes.`
  (`resource_limit: None`; `Spend::stack_memory_policy`;
  `Spend::set_stack_memory_policy` for a node configured otherwise, 0
  selecting no policy verdict as the node's 0 does,
  `configscriptpolicy.cpp:289-292`; `ScriptFlags::max_stack_memory_usage`;
  `flags::DEFAULT_STACK_MEMORY_USAGE_POLICY`, `flags::STACK_ELEMENT_OVERHEAD`).
  An explicit `memory_limit` wins in every mode and stays a resource limit;
  the policy's verdict fires at its own figure whatever the local budget. An
  alt stack the unlocking script leaves non-empty stays charged while the
  locking script runs, as on the node, whose alt stack is created per script
  and dropped without releasing its elements' charge (`LimitedStack` declares
  no destructor, `limitedstack.h:78-151`). Every refusal of the budget under a
  word comes before the allocation it would need: `OP_NUM2BIN`'s pad on the
  node's count after the minimal-encoding test, as the reference orders the
  two, and the numeric left shift's result on its exact length (the
  magnitude's bits plus the count, one byte for each 8 bits and one for the
  sign's room) after the size tests of Calhooon/bsv-rs#21; that exact length
  also decides the reference's size test after the shift
  (`src/script/script_num.cpp:315-316`, `SCRIPT_ERR_SCRIPTNUM_OVERFLOW`)
  before the shift is computed. The default mode is unchanged: 32,000,000
  bytes for each stack apart, the bytes alone, the `element-size` refusals
  before allocation (`tests/resource_limits.rs`). Found by the same
  differential run against bitcoin-sv v1.2.2 (`879fc8b`): four transactions
  the reference decides stopped here at the local budget, two under both
  words (a 32,000,001-byte number built by `OP_NUM2BIN` and read by `OP_1ADD`
  on a coin created after Chronicle, `SCRIPT_ERR_SCRIPTNUM_OVERFLOW` on both
  paths; a 40,000,000-byte element built and dropped, valid on both paths)
  and two under the block word (the number 1 shifted left to exactly
  32,000,000 bytes, valid, and to 32,000,001 bytes past the size test before
  the shift, `SCRIPT_ERR_SCRIPTNUM_OVERFLOW` at the test after it; on the
  mempool path both overflow the policy's number length first). Pinned by
  `tests/script_stack_memory_witness.rs`: the four witnesses and a fifth of
  the same family (the size test before the shift) under the block word, the
  standard word and the default mode, and the budget's edges at the node's
  figures (exactly 100,000,000 bytes on the node's count admitted on both
  paths and one byte more refused, the policy's verdict on the mempool path
  and the resource limit on the block path; the same total split across the
  two stacks; the unlocking script's alt stack left charged; a policy of 0;
  an explicit budget of 1,000 bytes and one of 200,000,000 bytes) and at
  small figures (the 32 bytes of each element, the shared budget, the pad
  charged before the resize, the shift's exact length and charge). RED on 0.3.29: 18 of the file's 22 rows that
  use no 0.3.30 API (the other six set or read the new knobs), run on the
  published crate; the four that pass are the default mode's row of the
  32,000,001-byte read, the shifts refused before the shift on the mempool
  path and on both, and the shift's exact length at a number length of 16.

### Fixed: `OP_NUM2BIN`'s size bound under a word (Calhooon/bsv-rs#30)

- Under a word a size below 0 or above `INT32_MAX` is refused before anything
  is allocated, `SCRIPT_ERR_PUSH_SIZE` on every path, as the reference
  refuses it (`src/script/interpreter.cpp:1747-1749`), with the message
  `OP_NUM2BIN requires a size from 0 to 2147483647, found N.`. The
  interpreter's 1 GiB element bound, which is not the reference's after
  Genesis, applies in the default mode only (to `OP_NUM2BIN`'s size and to
  `OP_CAT`'s result, with the message it had); under a word a size between
  1 GiB and `INT32_MAX` is decided by the budget, its growth charged before
  the resize (on the mempool path the policy's verdict, on the block path the
  local budget's resource limit, nothing allocated). The verdict on a size
  above `INT32_MAX` is unchanged (`SCRIPT_ERR_PUSH_SIZE`); its message under a
  word is new. Pinned by the same file: a size of 2^31, of `INT32_MAX` and of
  -1 under both words and in the default mode.

### Tests

- The CI step of the consensus witness files also runs
  `tests/script_stack_memory_witness.rs` (about 100 MB at its peak: its large
  rows run one at a time) and `tests/resource_limits.rs`, which pins the
  default mode's budget and had never run in CI.

## [0.3.29] - 2026-09-27

### Fixed: an undefined base hash type refused under STRICTENC (Calhooon/bsv-rs#23)

- `Spend::check_signature_encoding` tested the DER form, the low-S rule and
  the FORKID bit and never the base type, so a signature made over the BIP143
  digest of a hash type such as `0x44` (base 4 | FORKID) verified. Under
  `SCRIPT_VERIFY_STRICTENC` the reference refuses a signature whose hash type
  is not defined (`src/script/interpreter.cpp:291-294`,
  `SCRIPT_ERR_SIG_HASHTYPE`): `SigHashType::isDefined`
  (`src/script/sighashtype.h:82-90`) clears the CHRONICLE, FORKID and
  ANYONECANPAY bits and requires what is left to be ALL (1), NONE (2) or
  SINGLE (3); both node words carry STRICTENC (`src/script/standard.h:57`,
  `:64`). The interpreter now applies the test under a word carrying STRICTENC
  and in the default mode (the TypeScript SDK refuses such a type too), after
  the DER and low-S rules and before the CHRONICLE and FORKID rules, as the
  reference orders them; the message is
  `The signature's hash type (0xNN) has no defined base type.`. Found by the
  same differential run against bitcoin-sv v1.2.2 (`879fc8b`), three
  transactions (bases 0, 4 and 31). Pinned by
  `tests/script_undefined_hashtype_witness.rs`: the witness (`0x44`) refused
  under the block word, the standard word and the default mode, its two
  siblings (`0x40`, `0x5f`) refused, the witness valid under the block word
  without STRICTENC (the reference does not test the base without the flag);
  the boundary cases re-type the witness's signature: every defined base with
  any of the other bits passes the test and then fails to verify (a false
  top), every undefined base is refused. RED on 0.3.28: 5 of 7 rows.

### Fixed: the signature hash dispatched on the CHRONICLE bit (Calhooon/bsv-rs#22)

- The interpreter computed the BIP143 digest for every hash type. The
  reference's `SignatureHash` (`src/script/interpreter.cpp:2112-2124`) does
  so only when `SCRIPT_ENABLE_SIGHASH_FORKID` is in the flags and the type
  carries the FORKID bit and not the CHRONICLE bit (`SIGHASH_CHRONICLE = 0x20`,
  `src/script/sighashtype.h:14`); every other type is hashed by the original
  serializer (`SignatureHashOriginal`, `2086-2110`;
  `CTransactionSignatureSerializer`, `1841-1958`: the version; the inputs, only
  the signed one under ANYONECANPAY, the others with an empty script and, under
  SINGLE or NONE, a zero sequence; the scriptCode as `SerializeScriptCode`
  writes it, `1864-1892`, a length prefix of the scriptCode's size minus its
  `OP_CODESEPARATOR`s and the bytes the parser reads with the separators
  removed, stopping where `GetOp` fails, `script.h:164-195`; the outputs, none
  under NONE, the null output at every index but the signed one under SINGLE;
  the lock time; the 4-byte type), and the constant `one` when SINGLE names an
  output the transaction does not have (`2094-2102`). So a signature made over
  the original digest with the CHRONICLE bit, valid on the reference under a
  post-Chronicle word, was a false top here, and one made over BIP143 with that
  bit verified here where the reference refuses it. `Spend::verify_signature`
  now dispatches as `SignatureHash` does (FORKID is always enabled in this
  interpreter: the CHRONICLE bit selects the original digest, its absence
  BIP143), in every mode, as the TypeScript SDK does; under a word carrying
  STRICTENC and not CHRONICLE the bit is refused before verification, as the
  reference's `CheckSignatureEncoding` does (`291-303`,
  `SCRIPT_ERR_ILLEGAL_CHRONICLE`; the message
  `The signature must not use SIGHASH_CHRONICLE before Chronicle.`). New in
  `primitives::bsv::sighash`: `SIGHASH_CHRONICLE`,
  `compute_sighash_dispatched_for_signing`,
  `compute_sighash_original_for_signing` and
  `build_sighash_preimage_original`; `compute_sighash`,
  `compute_sighash_for_signing` and `build_sighash_preimage` keep computing
  BIP143. Found by the same differential run against bitcoin-sv v1.2.2
  (`879fc8b`), 21 transactions. Pinned by
  `tests/script_sighash_dispatch_witness.rs`: the witness (a P2PK spend whose
  locking script ends in `OP_RETURN 0x4c`, signed `0x61` over the original
  digest) valid under the block word, the standard word and the default mode,
  refused under a block word of the era before Chronicle; and the whole class
  as one table under both words (the six defined types with the bit, each
  with and without ANYONECANPAY; three-input spends under ALL, NONE, SINGLE
  with and without its output, ANYONECANPAY, one and two `OP_CODESEPARATOR`s;
  five more truncated pushes after a top-level `OP_RETURN`; the bit on a coin
  created before Chronicle; a CHRONICLE-bit signature made over BIP143, which
  the reference refuses). RED on 0.3.28: 21 of 21 rows.

### Fixed: the two bounds of the numeric shifts (Calhooon/bsv-rs#21)

- `OP_LSHIFTNUM` and `OP_RSHIFTNUM` shifted by a count of any size, so
  `1 OP_RSHIFTNUM 2147483648` was 0 and a valid spend, and a left shift's size
  was tested only against the interpreter's local memory budget (a resource
  limit, not a verdict). The reference reads the count and the value as big
  integers (`src/script/interpreter.cpp:708-711`, `744-747`) and applies
  `CScriptNum::operator<<=` / `operator>>=`: a left shift first refuses a
  result whose size, the value's serialized size plus `count / 8` bytes,
  would exceed the era's maximum number length (`src/script/script_num.cpp:305-308`,
  `SCRIPT_ERR_SCRIPTNUM_OVERFLOW`, `interpreter.cpp:1807-1810`), before any
  shift; then on both shifts a count above `INT_MAX` throws `big_int_error`
  (`src/big_int.cpp:359-369`, `383-393`), caught as `SCRIPT_ERR_BIG_INT`
  (`interpreter.cpp:1819-1821`); a right shift has no size test
  (`script_num.cpp:363-367`). Under a word the interpreter now applies both,
  in that order, before its memory budget; the message of the second is
  `<opcode> count (N) does not fit an int.`. The negative-count refusal, the
  shifts, the result's length test and the default mode (the TypeScript SDK
  shifts by any count) are unchanged. Found by the same differential run
  against bitcoin-sv v1.2.2 (`879fc8b`). Pinned by
  `tests/script_shift_count_witness.rs` (the witness under the block word and
  the standard word: the big-integer error; the default mode: valid; RED on
  0.3.28) and its boundary cases (a right shift by `INT_MAX` is 0 and valid;
  left shifts of 1 by `INT_MAX` and `INT_MAX + 1` overflow the number length
  before any allocation, at the block path's 32,000,000 bytes and the mempool
  path's 10,000; a zero value follows the same tests; an ordinary shift and a
  coin created before Chronicle are unchanged).

### Fixed: the `int64` reading of the `OP_SUBSTR`, `OP_LEFT` and `OP_RIGHT` operands (Calhooon/bsv-rs#20)

- The three Chronicle splice opcodes read their length and offset operands as
  script numbers of any length under the era's limit. The reference builds
  them as a `CScriptNum` on its `int64` path (`src/script/interpreter.cpp:622-625`,
  `651-653`, `676-678`; the constructor's default `big_int = false`,
  `src/script/script_num.h:60-63`), where `bsv::deserialize<int64_t>`
  (`src/script/int_serialization.h:64-95`) returns the two's-complement
  `int64` of the first 8 bytes of an element longer than 8 bytes and never
  reads the rest (`:78-79`), then `getint` saturates the value to the `int`
  range (`src/script/script_num.cpp:394-420`). So a 9-byte operand
  `04 00 00 00 00 00 00 00 80` is 4 to the reference and was −4 here, a range
  refusal. Under a word `Spend::read_splice_operand` now reads the operands
  that way (the length test and the minimal-encoding rule first, as at every
  read); an element of 1 to 8 bytes decodes exactly as before. The default
  mode is unchanged: the TypeScript SDK reads a script number of any length.
  Found by the same differential run against bitcoin-sv v1.2.2 (`879fc8b`).
  Pinned by `tests/script_int64_operand_witness.rs` (the witness under the
  block word and the standard word: valid; the default mode: the range
  refusal; RED on 0.3.28) and its boundary cases (an 8-byte operand with its
  sign bit set is −4 on both sides, a 9-byte operand with a zero ninth byte
  and a 10-byte operand with zero tail bytes are 4, `OP_LEFT` and `OP_RIGHT`
  read their length the same way, an 8-byte `INT64_MAX` offset is out of
  range on both sides).

## [0.3.28] - 2026-09-23

### Fixed: the low-S check at the curve order (Calhooon/bsv-rs#14)

- A signature whose `r` or `s` is at or above the curve order was refused as
  high-S (`The signature must have a low S value.`) before verification. The
  reference's `CPubKey::CheckLowS` (`src/pubkey.cpp:356-365`) parses laxly
  (`ecdsa_signature_parse_der_lax`, `146-173`): such a value overflows into the
  all-zero signature, which is low, so the check passes and the signature then
  fails to verify; under version 1 with NULLFAIL the script is
  `SCRIPT_ERR_SIG_NULLFAIL` (`src/script/interpreter.cpp:1491-1497`), otherwise
  a false top element. `Spend::check_signature_encoding` now treats an `r` or
  `s` at or above the order as the zero signature for the low-S check; the
  high-S refusal applies to `n/2 < s < n` only. Both verdicts were invalid; the
  rule and the message differed, found by the same differential run against
  bitcoin-sv v1.2.2 (`879fc8b`). Pinned by `tests/script_low_s_order_witness.rs`
  (the witness, a version-1 P2PK spend with `s` = the order, under the block
  word, the standard word and the default mode; RED on 0.3.27) and by the
  boundary tests in `spend.rs` (`s = n/2` low, `s = n/2 + 1` and `s = n - 1`
  high, `s = n`, `s = n + 1` and `r = n` the zero signature).

### Fixed: the script-number length limit (Calhooon/bsv-rs#17)

- The interpreter read a script number of any length. The reference builds
  every number it reads with the maximum length of the coin's era and throws
  `scriptnum_overflow_error` before the minimal-encoding check
  (`src/script/script_num.cpp:62-68`; `SCRIPT_ERR_SCRIPTNUM_OVERFLOW`,
  `src/script/interpreter.cpp:1807-1810`): 750,000 bytes for a coin created
  after Genesis and 32,000,000 after Chronicle on the block path
  (`src/consensus/consensus.h:64`, `:66`), the node's
  `-maxscriptnumlengthpolicy` on the mempool path, 10,000 by default
  (`src/policy/policy.h:156`; `GetMaxScriptNumLength`,
  `src/configscriptpolicy.cpp:79-110`, the era from the coin's flags,
  `interpreter.cpp:2269-2274`). Under a word the interpreter now applies that
  limit before the decode at every read (`ScriptFlags::max_script_num_length`,
  `Spend::max_script_num_length`; the mempool path's policy through
  `Spend::set_script_num_length_policy`, 0 selecting the consensus limit; a
  word carrying the mempool word's four bits is judged on the mempool path,
  `ScriptFlags::is_mempool_word`), on every arithmetic result before it is
  pushed (`script_num.cpp:164`, `194`, `214`, `301-315`), at `OP_BIN2NUM`'s
  result (`interpreter.cpp:1789-1790`, the same refusal as a non-minimal
  result), and as the 4-byte limit on `OP_CHECKMULTISIG`'s two counts
  (`1519-1525`, `1550-1552`). The message is `Script number overflow: N bytes,
  the limit is M bytes.`. The default mode is unchanged: the TypeScript SDK
  reads a number of any length. Found by the same differential run against
  bitcoin-sv v1.2.2 (`879fc8b`): a version-2 spend of a coin created between
  Genesis and Chronicle whose script builds the number 1 followed by 2^20 zero
  bytes (1,048,577 bytes) and reads it with `OP_1ADD` was valid here under
  every word and mode. Pinned by `tests/script_num_length_witness.rs` (the
  witness under the block word and the standard word: overflow; the default
  mode: valid; the same coin created after Chronicle: within 32,000,000,
  valid) and by the boundary tests in `spend.rs` (750,000 / 750,001 for a coin
  created after Genesis, 32,000,000 / 32,000,001 after Chronicle, 10,000 /
  10,001 under the standard word, a policy of 0 falling back to the consensus
  limit, the length test before the minimal-encoding test, a product longer
  than the limit refused before the push, an `OP_BIN2NUM` result beyond the
  limit refused, a 5-byte `OP_CHECKMULTISIG` count refused under a word).
### Tests

- Nine assertions that a fresh signature is 70 to 73 bytes long replaced by
  what the reference admits: the element parses as a DER signature with its
  sighash byte, re-encodes to the same bytes and is 9 to 73 bytes long
  (`IsValidSignatureEncoding`, `src/script/interpreter.cpp:177-194`); the
  multisig unlock test signs with fixed keys. A minimal DER `r` or `s` is
  shorter than 32 bytes when its leading byte is zero, so the old lower bound
  failed on about one key in 13,000 (`test_multisig_unlock_has_dummy_op_0` on
  `main`, Calhooon/bsv-rs#16). Test-only; the interpreter is unchanged.

### Corrected

- The 0.3.27 entry and the header of `tests/script_residual_witnesses.rs`
  said "nine witness transactions"; the file holds ten, of eight rules (two
  each for the truncated push and the undefined opcode, one each for the
  second `OP_ELSE`, `OP_VER`, `OP_2DIV`, `OP_2MUL`, `0xb7` as `OP_RSHIFTNUM`
  and the FORKID scriptCode). One count at every site now.

## [0.3.27] - 2026-09-23

### Fixed: five consensus rules the interpreter got wrong in every mode (Calhooon/bsv-rs#12)

The same differential run against bitcoin-sv v1.2.2 (`879fc8b`) that found #10
recorded five further divergences from the block-validation rules, each with a
witness transaction; they are `tests/script_residual_witnesses.rs` (ten
transactions of eight rules, each pinned under the block word and in the
default mode; all ten 0.3.26 verdicts move, by design; this sentence said nine
until 0.3.28 corrected it). Every citation is `src/script/interpreter.cpp`
unless named.

- **A truncated push is a parse failure, not a shorter push.** A push that
  declares more bytes than the script holds (a direct push cut short, a
  `OP_PUSHDATA1/2/4` whose length bytes or data are missing) is refused when
  the interpreter's walk reaches it, executed or not: the reference's `GetOp`
  returns false (`script.h:190-191`) and the script is
  `SCRIPT_ERR_BAD_OPCODE` (`450-451`). `Script::from_binary` stays lenient (a
  container, as the TypeScript SDK's is); the new `Script::truncated_push()`
  names the chunk, and `Spend` refuses there: `A push declares more bytes than
  the script holds; the script cannot be parsed past it (pc=N).` Bytes after a
  top-level `OP_RETURN` are data on both sides and are not examined.
- **An undefined opcode executed is a failure.** `0xba`-`0xff` were NOPs; the
  reference's `default:` is `SCRIPT_ERR_BAD_OPCODE` when one is executed
  (`1795`; the TypeScript SDK agrees). They now fall to the invalid-opcode arm
  (`Invalid opcode N (pc=M).`); in an unexecuted branch they are still skipped.
- **One `OP_ELSE` per `OP_IF` after Genesis.** A second `OP_ELSE` for the same
  `OP_IF`/`OP_NOTIF` is unbalanced (`conditional_tracker.cpp:51-55`,
  `829-831`): `OP_ELSE may only be used once for each OP_IF or OP_NOTIF after
  Genesis.` (the TypeScript SDK's text, which applies it only under explicit
  flags; every UTXO here is post-Genesis, so it applies in every mode).
- **The post-Chronicle UTXO opcodes are implemented.** For a coin created after
  Chronicle, `OP_2MUL` and `OP_2DIV` compute (`1247-1254`; `-7 OP_2DIV` is
  `-3`, toward zero), `OP_VER` pushes the transaction version as 4
  little-endian bytes (`598-608`), `OP_VERIF`/`OP_VERNOTIF` are conditionals on
  "the top element is exactly those 4 bytes" (`773-812`), and `0xb3`-`0xb7`
  are `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`, `OP_LSHIFTNUM`, `OP_RSHIFTNUM`
  (`609-764`; the two shifts act on script numbers, a right shift toward zero
  as OpenSSL's `BN_rshift` does, a left shift refused before it is computed
  when its result would not fit the memory budget, a local `ScriptResourceLimit`
  where the reference's bound is its consensus number length). Before
  Chronicle the two arithmetic opcodes stay disabled, the three version opcodes
  are refused when executed (`OP_VER is disabled until Chronicle.`) and skipped
  when not (post-Genesis, `773-781`), and `0xb3`-`0xb7` are NOPs (discouraged
  under `DISCOURAGE_UPGRADABLE_NOPS`). The gate: a word's
  `UTXO_AFTER_CHRONICLE` bit (`ScriptFlags::block(PostChronicle)` sets it);
  without a word, the TypeScript SDK's `isAfterChronicle()`, which is its
  relaxed branch, transaction version > 1; `Spend::set_utxo_after_chronicle`
  overrides either. `0xb3`-`0xb7` keep their `OP_NOP4`-`OP_NOP8` names in ASM
  (this crate's `OP_SUBSTR`/`OP_LEFT`/`OP_RIGHT` constants are the legacy
  `0x7f`-`0x81` names, as before).
- **A FORKID signature's push stays in the scriptCode.** `CleanupScriptCode`
  (`255-263`, applied at `1484` and per signature at `1573-1578`) deletes a
  signature's push from the scriptCode only when the signature does not carry
  `SIGHASH_FORKID`; FORKID is always enabled here, so a non-empty signature is
  never deleted and a signature whose push appears in the scriptCode cannot
  verify (its own bytes are hashed in), as on the reference. An empty signature
  carries no hash type and is still deleted as an `OP_0` push, as on the
  reference. The TypeScript SDK deletes every signature (a stated divergence).
- **A RETURN inside a conditional stops execution but not the walk.** After
  Genesis a non-top-level `OP_RETURN` stops execution while the conditionals
  must still balance and every later opcode must still parse (`856-871` with
  `482`); the interpreter cleared its conditional stack and jumped to the end.
  A top-level `OP_RETURN` still ends the script successfully whatever follows.

### Added

- `Script::truncated_push() -> Option<usize>`, `Spend::set_utxo_after_chronicle(bool)`,
  `BigNumber::shl_bits` and `BigNumber::shr_bits_toward_zero`. `SpendParams`
  and every error text of 0.3.26 are unchanged; `is_opcode_disabled` is
  private.

### Notes: cross-SDK parity

- The TypeScript SDK's default mode already runs the Chronicle opcodes on its
  relaxed branch and refuses undefined opcodes; it applies the single-ELSE rule
  only under explicit flags, keeps a lenient parser that never refuses a
  truncated push, and deletes every signature from the scriptCode. This crate
  follows the reference's consensus rules in every mode and states the three
  differences here.
- The ts-stack census (`tests/conformance_scripts.rs`) re-pins the classes
  these rules touch; the fixtures that expected `BAD_OPCODE` for an undefined
  or truncated opcode, the Chronicle opcodes for a post-Chronicle UTXO, or
  the second-ELSE refusal now pass instead of being counted unsupported.

## [0.3.26] - 2026-09-23

### Added: the node's flag words (`script::flags`)

- `ScriptFlags`: the script verification flag word with bitcoin-sv v1.2.2's
  bit values (`src/script/script_flags.h:13-111`) and names (`from_names`,
  `names`; the node's RPC table, `src/rpc/misc.cpp:1284-1305`), `from_bits`
  (a bit this crate does not know is refused, never ignored), `check` (a word
  this interpreter cannot honor, or one the reference itself refuses, is named:
  no `SIGHASH_FORKID`, no `GENESIS`, no `UTXO_AFTER_GENESIS`, `CHRONICLE`
  without `GENESIS`, `UTXO_AFTER_CHRONICLE` without `UTXO_AFTER_GENESIS`,
  `CLEANSTACK` without `P2SH`), and the two derivations a node makes:
  `ScriptFlags::block(era)`, the block-validation word
  (`src/verify_script_flags.cpp:32-81` with the per-input flags of
  `src/policy/policy.h:226-245`), and `ScriptFlags::standard(era)`, the mempool
  word (`11-30`; `policy.h:178-223`). For a post-Chronicle block they are
  `0x3D462F` and `0x3D47FF`; the standard word is the block word plus exactly
  `NULLDUMMY | MINIMALDATA | DISCOURAGE_UPGRADABLE_NOPS | CLEANSTACK`, which a
  block never carries (`policy.h:178-190`).
- `ProtocolEra` (`PostGenesis`, `PostChronicle`) with the mainnet activation
  heights 620,538 and 943,816 (`src/chainparams.cpp:18,23`) and
  `ProtocolEra::mainnet(height)` (`src/protocol_era.cpp:21-39`).
- `Spend::set_flags(word)` and `Spend::flags()`: every rule the interpreter
  enforces is re-derived from the word and the transaction version exactly as
  the reference derives it at the rule's site, under the reference's version
  gate `EnforceNonMalleability` (`src/script/interpreter.cpp:40-44`: at
  Chronicle a transaction of version 2 or above is malleable and every
  malleability restriction is switched off for it). The rules and their
  sites: MINIMALDATA (`433`), LOW_S (`282-288`), CLEANSTACK (`2436-2445`),
  NULLDUMMY (`1664-1670`), NULLFAIL (`1491-1497`, `1640-1646`), MINIMALIF
  (`795-803`), SIGPUSHONLY (`2321-2334`: post-Chronicle only for version <= 1),
  DISCOURAGE_UPGRADABLE_NOPS (`522`, `565`, `765-771`), COMPRESSED_PUBKEYTYPE
  (`322-327`). A word `check` refuses is reported by `validate` as `Invalid
  verification flags: …`, as the reference reports `SCRIPT_ERR_INVALID_FLAGS`
  (`2312-2313`, `2436-2437`). `set_require_minimal` and `set_require_push_only`
  still override a derived rule when called afterwards. `SpendParams` is
  unchanged; nothing a downstream builds with a literal moved.
- Four rules the interpreter did not have, each active only under a word
  that carries its flag: NULLFAIL (a signature that fails must be the empty
  vector: `OP_CHECKSIG requires failing signatures to be empty.`; for
  CHECKMULTISIG, every signature when the operation fails), MINIMALIF
  (`OP_IF and OP_NOTIF require minimal truth values.`),
  DISCOURAGE_UPGRADABLE_NOPS (an executed `OP_NOP1`-`OP_NOP10`: `… is
  discouraged by verification flags.`; the three texts are the TypeScript
  SDK's), COMPRESSED_PUBKEYTYPE (`The public key must be compressed.`).
- `tests/script_flags_witnesses.rs`: seven witness transactions (200-byte
  transactions with a synthetic previous output), each the smallest case of a
  divergence the differential below found, each pinned under the block word,
  the standard word and the default mode, with the 0.3.24 verdict recorded
  beside it. `examples/script.rs` (and the README block that is that file)
  shows the three verdicts of one untidy version-1 spend.

### Fixed: a consensus oracle can select the block word (Calhooon/bsv-rs#10)

- Used as a consensus validator, the interpreter judged a version-1 spend by
  MINIMALDATA, CLEANSTACK and NULLDUMMY, relay-only rules that no block word
  carries, so it rejected consensus-valid version-1 spends; it had no NULLFAIL
  rule at all; and it applied NULLDUMMY regardless of the transaction version
  where the reference gates it. Found by a differential run of 0.3.24 against
  bitcoin-sv v1.2.2's flag derivation, one witness transaction per divergence.
  On 0.3.25, in its only mode, all seven witnesses diverge from the block word
  (RED, recorded in the pull request); on this release the block word agrees
  with the reference on all seven, and any consumer that judges on the
  network's behalf now selects it with one call.
- The default mode's NULLDUMMY is gated on the transaction version like its
  MINIMALDATA, LOW_S and CLEANSTACK (the TypeScript SDK's
  `shouldEnforceNullDummy` is `!isRelaxed()`): a version-2 CHECKMULTISIG with
  a non-empty dummy is accepted, as the reference accepts it in a block and at
  relay. **This is the only default-mode verdict this release changes**; the
  witness test pins it (one of seven recorded verdicts moves). Everything else
  in the default mode is 0.3.25's: strict for version <= 1, relaxed for
  version >= 2, push-only unlocking scripts at every version, no NULLFAIL.
- `tests/script_mutators_keep_parsed_chunks.rs` reformatted (the 0.3.25 file
  was not `cargo fmt --check`-clean).

### Notes: cross-SDK parity

- The TypeScript SDK's `verifyFlags` applies a flag as given: under explicit
  flags it enforces NULLDUMMY, MINIMALDATA, LOW_S and CLEANSTACK at every
  transaction version, and it has no `CHRONICLE` flag. This crate's words are
  the NODE's words: `set_flags` applies the reference's version gate at the
  reference's sites, so `ScriptFlags::standard(ProtocolEra::PostChronicle)` on
  a version-2 spend enforces none of the four, exactly as a relaying node
  does. The pre-Chronicle words (`ProtocolEra::PostGenesis`) have the gate
  always on, which is the TypeScript explicit-flags behavior for those four.
- The default mode still has no NULLFAIL rule at version <= 1 (TypeScript
  parity), although the reference's block word has carried NULLFAIL since the
  DAA fork (`src/verify_script_flags.cpp:65-69`): a version-1 spend with a
  failing non-empty signature verifies here by default and fails on the
  network. The Go SDK's interpreter takes the same rule as a flag
  (`scriptflag.VerifyNullFail`). Select a word to get the node's answer.
- `UTXO_AFTER_CHRONICLE` is accepted in a word, but the opcodes it re-enables
  on the reference for a coin created after Chronicle (`OP_2MUL`, `OP_2DIV`,
  `OP_VER`, `OP_VERIF`, `OP_VERNOTIF`; the Chronicle meanings of
  `OP_NOP4`-`OP_NOP8`) are not implemented: a script using one is refused as
  disabled, or treated as a NOP, regardless. The next interpreter gap.
- The ts-stack conformance census (`tests/conformance_scripts.rs`) still runs
  the default mode; its `unsupported` classes for NULLFAIL, MINIMALIF and
  DISCOURAGE_UPGRADABLE_NOPS therefore stand, and the class that counted
  "NULLDUMMY always enforced" is re-cut to the version gate. Driving the
  node fixtures through `ScriptFlags::from_names` is the next census step.

## [0.3.25] - 2026-09-22

### Fixed

- Every in-place mutator of `Script` (`write_script`, `write_opcode`, `write_bin`,
  `write_number`, `remove_codeseparators`, `find_and_delete`, `set_chunk_opcode`)
  invalidated the byte cache BEFORE parsing. On a script built with
  `Script::from_binary` (raw bytes cached, chunks parsed lazily) that dropped the
  only source of chunks, the parse ran on nothing, and the script came back EMPTY:
  `set_chunk_opcode` on a 25-byte P2PKH lock serialized to 0 bytes. A downstream
  mutation census (bolt-rs, 2026-08) tested a zero-byte lock and read it as a clean
  result; btg-token #11 fixed it here rather than carry the trap. The order is now
  parse, then invalidate, in all seven. Pinned by
  `tests/script_mutators_keep_parsed_chunks.rs` (six tests, RED on 0.3.24, GREEN here).
  No API or wire change; a `Script` built by `write_*` from empty was never affected.

## [0.3.24] - 2026-09-09

### Added

- `GlobalKVStore::with_resolver(wallet, config, network, resolver)`: build the
  store over a caller-owned `LookupResolver` (a custom facilitator, pinned
  SLAP trackers, host overrides, or a test double). `new`/`with_network` are
  unchanged and route through it.
- `examples/`: `keys`, `script`, `transaction`, `brc42`, `beef_spv`, `overlay`,
  each a runnable program that CI compiles (`cargo build --examples
  --all-features`). The README's code blocks are these files byte for byte,
  pinned by `tests/readme_examples.rs`.

### Fixed

- Five `GlobalKVStore` tests asserted an overlay ERROR by relying on the
  network being ABSENT ("without live SLAP hosts the resolver errors"): on
  any machine with a route to the public SLAP trackers the real resolver
  answered and the tests failed. They now inject a resolver with an empty
  host list for the service (the resolver refuses before any request) and a
  facilitator that refuses anyway. The full suite is green online and offline.

### Documented

- `README.md` and `CLAUDE.md` rewritten from scratch: what the crate is and is
  not, the feature matrix from `Cargo.toml`, the interpreter's and BEEF's
  contracts, the conformance discipline (shared vectors + the `ts-stack`
  corpus), the wasm32 story, the known cross-SDK divergences, the release
  procedure, and the measured test counts. The crate docs (`lib.rs`) match.
- The BRC naming: the `auth` module implements BRC-103 mutual authentication
  and its BRC-104 HTTP transport (the successors of BRC-31/Authrite); older
  comments that still say BRC-31 describe the same protocol.

## [0.3.23] - 2026-09-09

### Fixed: reference parity in the script interpreter (`Spend`)

- `OP_NUM2BIN` refuses a size operand larger than the local memory budget BEFORE
  allocating it (the TypeScript SDK's `element-size` check). Previously a
  9-byte script (`OP_1 <1e9> OP_NUM2BIN`) allocated up to
  `MAX_SCRIPT_ELEMENT_SIZE` (1 GB) and only then tripped the stack budget on
  the push, on a Cloudflare Worker that is an isolate kill, not a refusal.
- Resource exhaustion is its own error class: `ScriptEvaluationError` gains
  `resource_limit: Option<ScriptResourceLimit { resource: ScriptResource
  (Stack | AltStack | ElementSize), limit, attempted }>` and
  `is_resource_limit()`, mirroring the SDK's `ScriptResourceLimitError`
  (`'stack' | 'alt-stack' | 'element-size'`, the same message shape
  `<label> has exceeded <limit> bytes`). A caller whose bar is the network
  (an overlay door) can now tell the evaluator's budget from the script's
  verdict without matching message text. Every other error keeps
  `resource_limit: None`. (`ScriptEvaluationError` gained a public field; a
  struct literal elsewhere needs `resource_limit: None`.)
- Found by the bsv-low W-A money gate's delta-verify (2026-09-09).

## [0.3.22] - 2026-09-09

### Fixed: BEEF linking is linear and verify walks by txid

- **`Beef::find_atomic_transaction` / `Transaction::from_beef` link each
  distinct unproven parent ONCE, and every later input sourcing the same txid
  gets a bare stub.** 0.3.21 linked every input in full by cloning the
  memoized parent, which is EXPONENTIAL IN MEMORY on a diamond chain: when
  each level spends both outputs of the previous unproven level (a wallet's
  ordinary change chain), every level then carries two full copies of the
  level below it, so 24 levels means 2^24 subtrees and `from_beef` dies on
  memory before verification even starts. The stub is the parent transaction
  itself (its outputs are what the input spends, and it carries the BUMP when
  the BEEF proves it), with every one of ITS inputs' `source_transaction` left
  `None`, so structure and work are linear in the BEEF. A 24-level diamond now
  links to 47 source objects (2 per level) instead of ~2^24, in 57 ms.
  Building a stub never copies a subtree, and the memo is filled before the
  descent, so a BEEF whose source links form a cycle terminates instead of
  recursing forever.
- **`Transaction::verify` walks BY TXID, not by object graph.** It first
  gathers every transaction reachable through `source_transaction` into a map
  keyed by txid (a copy carrying a merkle path wins outright, otherwise the
  copy with the most linked sources, and only the winner is descended), then
  processes each txid exactly once: a proven transaction is checked against
  the chain tracker and not descended; an unproven one is fee-checked when a
  fee model is given, and has every input's script executed with the source
  looked up BY TXID (the txid the input names, falling back to the id of
  whatever source object it holds, as TS does). Nothing is cloned in the walk,
  and no result depends on which copy of a parent an input happens to hold, so
  the linear structure above verifies exactly like a fully duplicated one.
  This is what 0.3.20 lacked: its walk reached a bare clone and refused a
  complete BEEF with `Input N has no source transaction`, which is what pushed
  0.3.21 into cloning everything. Error texts are unchanged (`Input N has no
  source transaction`, `Script validation failed for input N: ...`, `Fee is
  too low`, `Invalid merkle path for transaction ...`).
- **The reference's value rule is now enforced**: an unproven transaction whose
  outputs pay out more than its inputs bring in makes `verify` return
  `Ok(false)`, matching the TS SDK's `outputTotal > inputTotal` check, which
  the Rust walk had never carried. A transaction with no inputs at all is
  exempt (there is no ancestry to weigh it against; it is a synthetic root,
  never something the walk can judge).
- Regression tests: `a_deep_diamond_chain_links_and_verifies_in_linear_time`
  (24 levels: `from_beef` + `verify` in well under a second, and an upper
  bound on the number of linked source objects), the middle-level
  `a_corrupted_signature_in_the_middle_of_the_chain_is_refused`,
  `an_unproven_spend_creating_satoshis_is_refused`, and
  `two_inputs_from_one_unproven_parent_are_both_linked` (now asserting the
  linear structure: input 0 fully linked, input 1 a stub, both verifying).
  The exponential shape was found by the zanaadu overlay engine's own
  regression suite (2026-09-08).

## [0.3.21] - 2026-09-09 (YANKED: links every duplicate input by cloning, exponential on diamond chains; use 0.3.22)

### Fixed: BEEF ancestry linking for every input (ts-sdk parity)

- **`Beef::find_atomic_transaction` / `Transaction::from_beef` link EVERY input's
  `source_transaction` fully, however many inputs source the same
  transaction.** The previous walk kept a `visited` set keyed by txid and
  attached a bare clone to every input after the first, so two inputs sourcing
  the same unproven parent (a covenant output plus that transaction's own
  change, the ordinary shape of a wallet's second spend) left the second copy
  with no sources and no merkle path, and `Transaction::verify` failed it with
  `Input N has no source transaction` for a BEEF that carried everything. The
  TS SDK never sees this because its inputs share one `Transaction` object by
  reference; Rust owns a `Box` per input. The walk now memoizes the fully
  linked transaction per txid and reuses it for every later input: the linked
  structure equals the TS one and the work is linear in the BEEF, never
  exponential along a chain whose spends source two outputs of their parent.
  Regression test `two_inputs_from_one_unproven_parent_are_both_linked`; found
  live on zanaadu beta (2026-09-08) the first day its overlay executed scripts
  on submit.

### Added: midstate-reuse sighash API (`SighashCache`)

- **`primitives::bsv::sighash::SighashCache`**, a cache over one
  transaction's BIP-143 midstates (`hashPrevouts`, `hashSequence`,
  `hashOutputs`), following rust-bitcoin's `SighashCache` pattern. Each
  midstate is computed lazily at most once per scope class and reused across
  inputs; the free functions recompute all three per call, making per-input
  signing of an n-input transaction O(n²) in hashing (a measured ~9× penalty
  at n=50). One cache instance safely serves mixed sighash scopes
  (ALL/NONE/SINGLE × ANYONECANPAY × FORKID). API:
  `SighashCache::new(&RawTransaction)` / `from_parts(...)`,
  `hash_prevouts(scope)`, `hash_sequence(scope)`,
  `hash_outputs(input_index, scope)`,
  `preimage(input_index, subscript, satoshis, scope)`,
  `sighash(...)` (display order), `sighash_for_signing(...)` (signing order).
- `build_sighash_preimage` (and therefore `compute_sighash` /
  `compute_sighash_for_signing`) is now a thin wrapper over a fresh
  single-use `SighashCache`, one preimage implementation in the crate,
  public API and behavior unchanged. Byte-equality is pinned by scope-class
  unit tests, by the 499-vector cross-SDK sighash suite run through the cache
  across every input, and by the 5,116-vector ts-stack conformance census
  (`tests/conformance_scripts.rs`), whose sighash path now exercises the
  cache directly.

### Documented

- RFC 6979 digest-domain note on `PrivateKey::sign` and in the `sighash`
  module docs: for a digest >= n (P ≈ 2⁻¹²⁸ for sha256d output), k256 seeds
  the nonce DRBG with `bits2octets(digest)` per the RFC while libsecp256k1
  and `@bsv/sdk` seed it with the raw digest bytes, deterministic signature
  bytes differ across stacks in that regime only; in-range digests are signed
  byte-identically. Pinned by `rfc6979_in_range_digest_der_is_pinned` and
  `rfc6979_digest_ge_n_der_is_pinned` in `tests/ec_tests.rs`.

## [0.3.19] - 2026-08-25

### Fixed: BEEF merkle-path reattachment (ts-sdk parity)

- **`Transaction::from_beef` and `Beef::find_atomic_transaction` dropped the
  merkle path.** Both cloned the parsed transaction out of the BEEF, so the
  returned transaction carried `merkle_path: None` even when the BEEF proved
  it, every caller asking "is this mined?" got "no" forever. Bumps live in
  `Beef::bumps` and are referenced by `BeefTx::bump_index` rather than being
  stored inside the transaction, so they must be reattached explicitly.
  This diverged from the TypeScript reference: `@bsv/sdk`'s
  `Transaction.fromBEEF` resolves the target txid and calls
  `Beef.findAtomicTransaction`, which runs `addInputProof` to set
  `current.merklePath` and link input sources.
- **`Beef::add_input_proof`** (private) ports that traversal: walk the
  transaction graph, attach the BUMP where one exists and stop descending that
  branch (a proven transaction needs no ancestry), otherwise link each input's
  `source_transaction` from the BEEF and continue into it. `from_beef` now
  routes through `find_atomic_transaction` the way `fromBEEF` routes through
  `findAtomicTransaction`, so both entry points behave identically.
- Regression tests are proven non-vacuous (reverting the fix fails them), and
  the fixture builds its BEEF through this crate's own writer so it cannot
  drift from the wire format.

## [0.3.16] - 2026-07-09

### Fixed: Spend engine ts-sdk parity

Four `Spend` divergences from the TypeScript `@bsv/sdk` engine, surfaced by
executing large OP_PUSH_TX-style covenant scripts that are valid under ts-sdk
and accepted by mainnet nodes but failed bsv-rs local validation:

- **Version-based relaxed mode.** ts-sdk runs transactions with version > 1
  under post-Genesis "relaxed" semantics (`Spend.isRelaxed()`): MINIMALDATA,
  LOW_S and CLEANSTACK are not enforced. bsv-rs enforced all three
  unconditionally. `Spend` now mirrors ts-sdk (version <= 1 keeps the strict
  behavior), with explicit overrides via `set_require_minimal()`.
  27 previously-unsupported cross-SDK conformance vectors now execute and
  pass (census repinned in `tests/conformance_scripts.rs`).
- **Combined-script CHECKSIG subscript.** When a CHECKSIG executes in the
  unlocking script after an OP_CODESEPARATOR, the signed subscript continues
  across the unlock/lock boundary into the full locking script (legacy
  combined-script consensus semantics, matching ts-sdk and node behavior).
  bsv-rs previously truncated the subscript at the unlocking script, wrongly
  rejecting OP_PUSH_TX-style in-script signatures. The unlock→lock context
  switch now also resets `last_code_separator`, clears the alt stack, and
  requires terminated conditionals, as ts-sdk does.
- **High-S signature verification.** `ecdsa::verify` normalizes signatures to
  low-S before k256 `verify_prehash`, which rejects high-S by default. ECDSA
  (and consensus) accepts both `(r, s)` and `(r, n − s)`; low-S remains a
  script-layer *policy*, now correctly scoped to strict (version <= 1) mode.
- **Push-only opt-out.** `Spend::set_require_push_only(false)` allows
  executable code in unlocking scripts, which ts-sdk permits (the default
  remains enforced).

### Added

- `Transaction::invalidate_caches()` is now public: `inputs`/`outputs` are
  public fields, and mutating them directly (e.g. setting an output's
  satoshis or an input's `unlocking_script`) left `to_binary()`/`hash()`/
  `id()` returning stale cached serializations with no way to flush them.

## [0.3.14] - 2026-07-04

### Fixed

- **Panic / OOM-abort on adversarial length prefixes (bounded pre-allocation).**
  Every parser that pre-allocated a collection sized by an attacker-controlled
  count read from the input (`Vec::with_capacity(count)`,
  `HashMap::with_capacity(count)`, `vec![default; count]`) could be made to
  abort the process with a capacity-overflow / OOM panic *before a single
  element was read*. A ~20-byte crafted BEEF whose transaction input-count
  varint is `0xFE FF FF FF FF` (u32::MAX) makes `Transaction::from_beef` /
  `Transaction::from_binary` allocate billions of `TransactionInput`s and
  abort, a trivially cheap denial-of-service (and on `wasm32`, where the build
  is `panic = abort`, it is unrecoverable: `.ok()` cannot catch it).

  All such sites now bound the pre-allocation to what the remaining buffer could
  actually contain via the new `primitives::bounded_capacity(count, remaining,
  min_elem_bytes)` helper, `count.min(remaining / min_elem_bytes)`. The read
  loop already errors the instant the buffer is exhausted, so parse results are
  unchanged for both valid and malicious input; only the (now bounded) capacity
  hint changes. A bogus count now yields `Err`, never a panic.

  Hardened sites: `transaction::Transaction::{from_reader, from_ef}`
  (input/output counts, and the EF `source_output_index` placeholder-output
  fabrication, which is now rejected above a 16 MiB allocation budget, the
  placeholder length is computed in `u64` via `ef_source_placeholder_len` so the
  `+ 1` cannot overflow on 32-bit targets: on `wasm32` `source_output_index as
  usize + 1` wrapped `u32::MAX` to `0`, defeating the budget check and then
  index-OOB-panicking on a zero-length vec),
  `primitives::bsv::sighash::parse_transaction`, `overlay` binary lookup
  responses, `wallet::wire` (string arrays/maps, action/output/certificate
  arrays, keyrings), and `auth` certificate/header parsing. Purely defensive;
  no API change beyond the additive `bounded_capacity` export → patch bump.

## [0.3.11] - 2026-05-20

### Fixed

- **wasm32 `Peer::to_peer` / BRC-103 handshake hang.** The `wasm` feature now
  enables `futures-timer/wasm-bindgen`. The wasm `wait_with_timeout` helper
  (the `Peer` handshake timeout) races the handshake future against a
  `futures_timer::Delay`, but the `wasm` feature previously pulled
  `futures-timer` *without* its `wasm-bindgen` feature. On
  `wasm32-unknown-unknown` that selected `futures-timer`'s native timer-thread
  backend, so `Delay::new` panicked (`thread::spawn` is unsupported) on the
  first poll, hanging/aborting any `Peer::to_peer` call that initiates a
  handshake inside a Cloudflare Worker or browser `wasm-bindgen-futures`
  executor. Enabling `futures-timer/wasm-bindgen` flips it to the
  `gloo-timers`/`setTimeout` backend, which works in those environments.
  Pure additive feature wiring (no API change) → patch bump.

## [0.3.7] - 2026-04-21

### Added

- **`bsv_rs::overlay::create_signed_overlay_admin_token`**, produces
  TS-parity 5-field signed SHIP/SLAP advertisement tokens. Byte-exact
  match with `@bsv/sdk 1.10.1`'s
  `pushdrop.lock(fields, [2, protocol_name], '1', 'anyone', forSelf=true,
  includeSignature=true, lockPosition='before')`, the exact call
  `@bsv/overlay-discovery-services/src/WalletAdvertiser.ts` makes and
  what `nanostore.babbage.systems` / `overlay-us-1.bsvb.tech` validators
  admit under `tm_ship` / `tm_slap`.

  PushDrop layout:
  ```
  <locking_pubkey:33>  OP_CHECKSIG
  <"SHIP"|"SLAP">
  <identity_key:33>
  <domain>
  <topic_or_service>
  <signature_der>
  OP_2DROP OP_2DROP OP_DROP
  ```

  Locking pubkey + signing key are BRC-42 children of `root_key` for
  `protocolID = (SecurityLevel::Counterparty, "service host interconnect"
  | "service lookup availability")`, `keyID = "1"`, `counterparty =
  Anyone`, `forSelf = true`. Signature is ECDSA (RFC 6979 deterministic)
  over `sha256(concat(fields[0..4]))`.

  Takes `&PrivateKey` (not `&PublicKey`) because the function has to
  SIGN the advert.

- **`tests/vectors/overlay_admin_token_ts_parity.json`**, byte-exact
  parity vectors generated from `@bsv/sdk 1.10.1`. 5 cases covering SHIP
  (3 inputs, including long topic) + SLAP (2 inputs).

- **`tests/overlay_admin_token_ts_parity_tests.rs`**, blocking parity
  gate: loads the TS vectors and asserts
  `create_signed_overlay_admin_token(...)` reproduces them verbatim,
  plus a determinism guard for RFC-6979 signing.

### Deprecated

- **`bsv_rs::overlay::create_overlay_admin_token`** (soft deprecation,
  still compiles). It emits a 4-field unsigned PushDrop with the
  identity key as locking key, a shape `@bsv/overlay-discovery-services`
  requires but never admits, so any advert built with it is silently
  rejected by peer validators. See the `#[deprecated]` attribute for
  the migration pointer. The `decode_overlay_admin_token` reader still
  accepts both 4- and 5-field shapes for backward-compat.

### Notes: cross-SDK parity

- **Matches TS (`@bsv/sdk` 1.10.1)** byte-exact, the version deployed
  at `nanostore.babbage.systems` and `overlay-us-1.bsvb.tech`. Locking
  key + signing key both use `counterparty=Anyone, forSelf=true`, which
  is what `pushdrop.lock(...)` emits when `WalletAdvertiser.ts` calls
  it.

- **Diverges from Go SDK** (`github.com/bsv-blockchain/go-sdk/overlay/admin-token`).
  Go uses `counterparty=Self, forSelf=false`. By BRC-42 symmetry that
  yields the same locking pubkey, but `createSignature` with
  `counterparty=Self` derives a different signing key, so signatures
  differ and Go-produced tokens fail TS validators too. The Go SDK
  needs its own fix; `bsv-rs` matches the deployed reality.

## Earlier releases (from the release commits; no entries were written at the time)

- 0.3.20 (2026-09-09): the `Transaction::verify` walk that 0.3.21/0.3.22 replaced (refused a complete BEEF whose duplicate-input parents were bare clones).
- 0.3.18 (2026-07-21): `SighashCache`, the midstate-reuse sighash API (documented under 0.3.21 above).
- 0.3.17 (2026-07): the 0.3.16 parity work's follow-up release.
- 0.3.15 (2026-07-07): three conformance-surfaced fixes (two panics, the fee formula).
- 0.3.13 (2026-05-26): the BRC-104 transport timeout fix.
- 0.3.10 (2026-05-20): `SocketIoTransport` (Socket.IO 5 / Engine.IO 4 + BRC-103, substrate-agnostic).
- 0.3.9 (2026-05-19): the wasm32 `SystemTime::now` panic fixed (`js_sys::Date` behind the `wasm` feature).
- 0.3.8 (2026-05-19): the wasm32 runtime-agnostic `Peer` timeout (`futures-timer`).
- 0.3.6 (2026-04-20): the canonical 48-byte nonce, with the legacy 32-byte accept window.
- 0.3.4 and earlier: tracked in git history.

[0.3.7]: https://github.com/Calhooon/bsv-rs/releases/tag/v0.3.7
