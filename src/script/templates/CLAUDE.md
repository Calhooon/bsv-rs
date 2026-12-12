# BSV Script Templates
> High-level APIs for common Bitcoin script patterns

## Overview

This module provides ready-to-use templates for creating and spending common Bitcoin script types. Templates abstract away the complexity of script construction and signing, providing simple interfaces for standard transaction patterns like P2PKH (Pay-to-Public-Key-Hash), P2PK (Pay-to-Public-Key), Multisig (M-of-N), R-Puzzles, and PushDrop data envelopes.

The implementation maintains cross-SDK compatibility with the TypeScript and Go BSV SDKs through shared script structures and signing conventions.

## Files

| File | Purpose |
|------|---------|
| `mod.rs` | Module root; submodule declarations and public re-exports, and the key templates' one signing step (#1328): `key_unlock` and `key_sign_with_sighash`, the two doors of `P2PK`, `P2PKH` and `PushDrop`, compute the scope, sign through `sign_sighash` and write the unlocking script by the template's writer (`signature_alone`, or `build_p2pkh_unlocking_script` of `../template.rs`), the writer a function item and the estimate a closure that captures nothing, so a template built holds neither on the heap (`tests/script_template_unlock_heap_1328.rs`); `RPuzzle` and `Multisig` each sign through one private function of their own file, `sign_sighash_with_k` and `sign_sighash_each` |
| `p2pkh.rs` | P2PKH template for the most common Bitcoin transaction type |
| `p2pk.rs` | P2PK template for direct public key locking (simpler than P2PKH); `lock` refuses a hybrid `06`/`07` key, whose spend the node refuses under STRICTENC (#625, `tests/p2pk_hybrid_625.rs`) |
| `multisig.rs` | Multisig (M-of-N) template using OP_CHECKMULTISIG; `lock` refuses a 33-byte key not tagged `02`/`03` only where every spend reaches it: with `j` the highest bad index, when `n - 1 - j < m`, the walk going from the last pushed key down (#625, `tests/p2pk_hybrid_625.rs`) |
| `pushdrop.rs` | PushDrop template for data envelopes with embedded fields and P2PK lock; `lock` pushes `locking_public_key` compressed, through the crate-visible `lock_with_key_bytes` (#545); the module's `#[path]` test child follows |
| `pushdrop_tests.rs` | `pushdrop.rs`'s unit tests: the lock-before and lock-after scripts and their decoding, the minimal push encoding, the drop count, the unlocking length estimate and signing with a sighash; a `#[path]` test child of `pushdrop.rs`, moved from it for the file-size ratchet (#1319, #1187); compiled only while `pushdrop.rs` declares it, which `tests/arch_src_files_declared_1187.rs` holds for every file under `src/` |
| `pushdrop_key_bytes.rs` | `PushDrop::lock_with_key_bytes`, `pub(crate)` (a port helper: the reference has one `lock`, taking the key as text; its vector tests the unit file `pushdrop_key_bytes_545_tests.rs`): the key pushed as the bytes given, the reference's `lock` pushing a wallet's answer as returned (`PushDrop.ts:158-175`, #545); `read_wallet_key` and `WalletKey::lock` (under `wallet` since #782), the read and the lock at a given position: the answer read by `PublicKey::from_hex`, pushed as the bytes `toArray(_, 'hex')` reads (an odd-length text with a leading `0`); called by `lock_with_wallet` alone, the door the five wallet sites lock through since #816 (the identity reveal, the contacts manager, the registry, the local store and, the last to move, the global store, whose helper `wallet_key_lock` is removed), the key text judged before any signature is asked; `tests/arch_pushdrop_wallet_key_order_816.rs` refuses the removed name, a second caller of the read and a `create_signature` named in a module whose sites lock |
| `pushdrop_wallet.rs` | Under `wallet` (#782): `PushDrop::lock_with_wallet`, public, the reference's wallet-aware `PushDrop.lock` (`PushDrop.ts:130-202` at `ts-stack@edf6e03`): `get_public_key` for the protocol, key ID, counterparty and `for_self`, then, when `include_signature`, `create_signature` over the fields concatenated (same protocol, key ID and counterparty, no `for_self`), the signature pushed as the last field as the wallet returned it, the key text read (`read_wallet_key`) before the signature is asked, as the reference decodes it ahead of the signature (#782's fold), and pushed as returned, both calls carrying the originator; a wallet error returned as it came, no signature asked after a failed key call. Residues, stated: the key text is read by `PublicKey::from_hex` (the reference refuses a text that is not hex in `Invalid hex string` and pushes a valid-hex one unparsed) and #545's odd-length opcode. The five wallet sites' door since #816 (`src/identity/reveal.rs`, `src/identity/contacts_actions.rs`, `src/registry/token.rs`, `src/kvstore/local_token.rs`, `src/kvstore/global_actions.rs`; `tests/pushdrop_lock_key_order_816.rs`). Witness `tests/script_pushdrop_wallet_lock_782.rs` against `tests/vectors/pushdrop_wallet_lock_782.json` |
| `pushdrop_wallet_unlock.rs` | Under `wallet` (#803): `PushDrop::unlock_with_wallet`, public, the reference's wallet-aware `PushDrop.unlock` (`PushDrop.ts:205-262` at `ts-stack@edf6e03`), returning `PushDropWalletUnlock` (re-exported from `templates`); since #816 `PushDrop::unlock_with_wallet_defaults`, the same door with the reference's two defaults (`signOutputs = 'all'`, `anyoneCanPay = false`, `PushDrop.ts:219-224` at `ts-stack@57c5f130`, the scope `0x41`; pinned by `the_defaults_door_takes_the_references_unlock_defaults_816`): `sign(SigningContext)` returns a future (the context taken by value and read before the future starts, so the future is `Send` on every target and holds no `Script` borrow, #803's fold; until #843d1 a caller whose own future had to be `Send` held each locking script owned across the await, a `Script` being `Send` and not `Sync` then; since #843d1 a borrowed script may be held: `sign`'s rustdoc keeps the owned form as a compiled `no_run` example, the second fold; a `ScriptTemplateUnlock` owns what it holds and this template borrows its wallet, so `Transaction::sign` does not drive it: the caller signs and sets the input's unlocking script; the owned form is driven, below) and asks `create_signature` once, `data` SHA-256 of the BIP143 preimage under `compute_sighash_scope(sign_outputs, anyone_can_pay)` (the reference's `computeSignatureScope`, `SignatureUtils.ts:44-68`), through the one signer `wallet::pushdrop::sign`, the answer read as DER and pushed with the scope byte; `estimate_length` 73. Before the wallet is asked: an input index past the inputs and a source amount past 21e14 refused in the reference's words (`TransactionError`). The amount and locking script are the context's (the reference's two optional arguments and its linked-source comparison have no twin: #848's row), a scriptCode named by `with_script_code` is the one signed. One residue, stated: a wallet's high-S answer is written low-S by `Signature::to_der`, where the reference pushes it as answered. Witness `tests/script_pushdrop_wallet_unlock_803.rs` against `tests/vectors/pushdrop_wallet_unlock_803.json`. Since #816 `PushDrop::unlock_with_owned_wallet(Arc<W>, Option<String>, ..)` returns a `ScriptTemplateUnlock` built by the crate-private `ScriptTemplateUnlock::awaited`: its closure reads the context through the same `Read::of` (the same refusals, before the wallet) and answers a boxed `'static + Send` future over the same `Read::sign`, so the script is the borrowed form's byte for byte; `estimate_length` 73, so the fee model sizes an input that carries it; `Transaction::sign` awaits it in its input's turn, the template left on the input, an error ending the signing at its input with the scripts of the inputs before it written and every template still in place; the synchronous `ScriptTemplateUnlock::sign` refuses it (`CryptoError`, the class a template answers when it makes no signature, no verdict on a script) before the context is read and asks the wallet nothing. The reference's shape (`PushDrop.ts:219-264`, `Transaction.ts:939-1043` at `ts-stack@85a1a4a6`), its residues the inputs awaited in order where the reference starts them together and writes no script unless all answer (`:994-1039`), and a linked source amount past 21e14 refused here by the template (`sourceSatoshis must be a valid number of satoshis`) where the reference's `sign` refuses it ahead of every template in words of its own (`:969`). Witness `tests/transaction_sign_wallet_unlock_816.rs`; fuzzed by `fuzz_pushdrop_unlock_owned_wallet` |
| `pushdrop_position.rs` | Crate-visible, under `overlay`: `PushDrop::decode_before` (the reference's default lock position alone, #537) and the reference-words helpers; it refuses a key alone and a key without `OP_CHECKSIG` second, which `decode()` reads as the reference does since #618; its vector tests the unit file `pushdrop_position_603_tests.rs`, inside the script surface's mutation selection (#603) |
| `pushdrop_reference_read.rs` | Private: `decode()`'s reading of a key alone and of a key whose second chunk is not `OP_CHECKSIG`, the reference's `PushDrop.decode` at its default position (`PushDrop.ts:63-121`: the second chunk never read, each field pushed before a *next* DROP ends the read; #618, `tests/script_pushdrop_decode_618.rs`); the canonical path (`decode_before`) still refuses both; `decode_reference_before` is crate-visible since #718, the contacts manager's read; and `reference_fields`, the one field loop of every `decode` path (`:96-115`, #618's fold) |
| `rpuzzle.rs` | R-Puzzle template for knowledge-based locking using ECDSA K-values; `lock` frames its value through `ScriptChunk::new_push` (to `OP_PUSHDATA4`), and `compute_r_from_k` and the K-value signature refuse a scalar past 32 bytes through `BigNumber::to_bytes_be_checked` (#1605) |

## Key Exports

```rust
pub use multisig::Multisig;
pub use p2pk::P2PK;
pub use p2pkh::P2PKH;
pub use pushdrop::{LockPosition, PushDrop};
pub use rpuzzle::{RPuzzle, RPuzzleType};
```

## Template APIs

### P2PKH

Pay-to-Public-Key-Hash is the most common Bitcoin transaction type. Funds are locked to a public key hash and can only be spent by providing a valid signature from the corresponding private key.

**Locking:** `OP_DUP OP_HASH160 <20-byte pubkeyhash> OP_EQUALVERIFY OP_CHECKSIG`
**Unlocking:** `<signature> <publicKey>`

```rust
#[derive(Debug, Clone, Copy, Default)]
pub struct P2PKH;

impl P2PKH {
    pub fn new() -> Self
    pub fn lock_from_address(address: &str) -> Result<LockingScript>  // mainnet 0x00 or testnet 0x6f
    pub fn unlock(private_key: &PrivateKey, sign_outputs: SignOutputs, anyone_can_pay: bool) -> ScriptTemplateUnlock
    pub fn sign_with_sighash(private_key: &PrivateKey, sighash: &[u8; 32], sign_outputs: SignOutputs, anyone_can_pay: bool) -> Result<UnlockingScript>
}

impl ScriptTemplate for P2PKH {
    fn lock(&self, params: &[u8]) -> Result<LockingScript>  // params = 20-byte pubkey hash
}
```

### P2PK

Pay-to-Public-Key locks funds directly to a public key. Simpler than P2PKH but reveals the public key before spending. The unlock only requires a signature.

**Locking:** `<pubkey> OP_CHECKSIG`
**Unlocking:** `<signature>`

```rust
#[derive(Debug, Clone, Copy, Default)]
pub struct P2PK;

impl P2PK {
    pub fn new() -> Self
    pub fn unlock(private_key: &PrivateKey, sign_outputs: SignOutputs, anyone_can_pay: bool) -> ScriptTemplateUnlock
    pub fn sign_with_sighash(private_key: &PrivateKey, sighash: &[u8; 32], sign_outputs: SignOutputs, anyone_can_pay: bool) -> Result<UnlockingScript>
}

impl ScriptTemplate for P2PK {
    fn lock(&self, params: &[u8]) -> Result<LockingScript>  // params = 33-byte compressed or 65-byte uncompressed key; a hybrid 06/07 key refused (#625)
}
```

### Multisig

M-of-N multi-signature scripts require M valid signatures from a set of N public keys. Supports 1-16 keys with threshold 1-16 (threshold <= N).

**Locking:** `OP_M <pubkey1> ... <pubkeyN> OP_N OP_CHECKMULTISIG`
**Unlocking:** `OP_0 <sig1> ... <sigM>` (OP_0 required by historical off-by-one bug)

Signatures must appear in the same order as their corresponding public keys in the locking script.

```rust
#[derive(Debug, Clone)]
pub struct Multisig {
    pub threshold: u8,
}

impl Multisig {
    pub fn new(threshold: u8) -> Self
    pub fn lock_from_keys(&self, pubkeys: &[PublicKey]) -> Result<LockingScript>  // recommended API
    pub fn unlock(signers: &[PrivateKey], sign_outputs: SignOutputs, anyone_can_pay: bool) -> ScriptTemplateUnlock
    pub fn sign_with_sighash(signers: &[PrivateKey], sighash: &[u8; 32], sign_outputs: SignOutputs, anyone_can_pay: bool) -> Result<UnlockingScript>
}

impl ScriptTemplate for Multisig {
    fn lock(&self, params: &[u8]) -> Result<LockingScript>  // params = concatenated 33-byte compressed keys; a tag not 02/03 refused where every spend reaches it (n - 1 - j < m, j the highest bad index; #625)
}
```

### RPuzzle

R-Puzzles lock funds using the R-value component of an ECDSA signature. Anyone who knows the K-value (nonce) can spend, regardless of which private key they use.

**Locking (raw):** `OP_OVER OP_3 OP_SPLIT OP_NIP OP_1 OP_SPLIT OP_SWAP OP_SPLIT OP_DROP <r-value> OP_EQUALVERIFY OP_CHECKSIG`
**Locking (hashed):** Same prefix + `OP_<HASH> <r-hash> OP_EQUALVERIFY OP_CHECKSIG`
**Unlocking:** `<signature> <publicKey>`

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RPuzzleType {
    #[default] Raw,    // Raw R value (largest script)
    Sha1,              // SHA-1 (20 bytes)
    Sha256,            // SHA-256 (32 bytes)
    Hash256,           // Double SHA-256 (32 bytes)
    Ripemd160,         // RIPEMD-160 (20 bytes)
    Hash160,           // HASH160 (20 bytes)
}

impl RPuzzleType {
    pub fn hash(self, data: &[u8]) -> Vec<u8>
}

#[derive(Debug, Clone, Copy, Default)]  // Default = RPuzzleType::Raw
pub struct RPuzzle { pub puzzle_type: RPuzzleType }

impl RPuzzle {
    pub fn new(puzzle_type: RPuzzleType) -> Self
    pub fn compute_r_from_k(k: &BigNumber) -> Result<[u8; 32]>  // R = k*G x-coordinate
    pub fn unlock(k: &BigNumber, private_key: &PrivateKey, sign_outputs: SignOutputs, anyone_can_pay: bool) -> ScriptTemplateUnlock
    pub fn sign_with_sighash(k: &BigNumber, private_key: &PrivateKey, sighash: &[u8; 32], sign_outputs: SignOutputs, anyone_can_pay: bool) -> Result<UnlockingScript>
}

impl ScriptTemplate for RPuzzle {
    fn lock(&self, params: &[u8]) -> Result<LockingScript>  // params = R value or its hash
}
```

### PushDrop

Data envelope template that embeds arbitrary data fields alongside a P2PK lock. Used by token protocols like BSV-20. Implements `PartialEq` (compares compressed pubkey, fields, and position).

**Locking (before, default):** `<pubkey> OP_CHECKSIG <field1> <field2> ... OP_2DROP ... OP_DROP`
**Locking (after):** `<field1> <field2> ... OP_2DROP ... OP_DROP <pubkey> OP_CHECKSIG`
**Unlocking:** `<signature>` (pubkey already in locking script)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LockPosition {
    #[default] Before,  // P2PK lock before data fields
    After,              // P2PK lock after data fields
}

#[derive(Debug, Clone)]
pub struct PushDrop {
    pub locking_public_key: PublicKey,
    pub fields: Vec<Vec<u8>>,
    pub lock_position: LockPosition,
}

impl PushDrop {
    pub fn new(locking_public_key: PublicKey, fields: Vec<Vec<u8>>) -> Self
    pub fn with_position(self, position: LockPosition) -> Self  // builder pattern
    pub fn lock(&self) -> LockingScript                          // note: no Result, infallible; the key compressed
    // under `wallet` (#782): the reference's wallet-aware lock; the key as the wallet returned it, the signature last
    pub async fn lock_with_wallet<W: WalletInterface + ?Sized>(wallet: &W, originator: Option<&str>, fields: Vec<Vec<u8>>, protocol_id: Protocol, key_id: &str, counterparty: Counterparty, for_self: bool, include_signature: bool, position: LockPosition) -> Result<LockingScript>
    pub fn decode(script: &LockingScript) -> Result<Self>        // decode existing script
    pub fn unlock(private_key: &PrivateKey, sign_outputs: SignOutputs, anyone_can_pay: bool) -> ScriptTemplateUnlock
    // under `wallet` (#803): the reference's wallet-aware unlock; `PushDropWalletUnlock::sign(&self, SigningContext<'_>) -> impl Future<Output = Result<UnlockingScript>> + Send + '_`, `estimate_length() -> usize` (73)
    pub fn unlock_with_wallet<'a, W: WalletInterface + ?Sized>(wallet: &'a W, originator: Option<&'a str>, protocol_id: Protocol, key_id: &str, counterparty: Counterparty, sign_outputs: SignOutputs, anyone_can_pay: bool) -> PushDropWalletUnlock<'a, W>
    // the same with the reference's two defaults, `SignOutputs::All` and `anyone_can_pay` false (scope 0x41; #816)
    pub fn unlock_with_wallet_defaults<'a, W: WalletInterface + ?Sized>(wallet: &'a W, originator: Option<&'a str>, protocol_id: Protocol, key_id: &str, counterparty: Counterparty) -> PushDropWalletUnlock<'a, W>
    // the wallet owned: a template an input carries, sized by `fee` and awaited by `Transaction::sign` (#816)
    pub fn unlock_with_owned_wallet<W: WalletInterface + ?Sized + 'static>(wallet: Arc<W>, originator: Option<String>, protocol_id: Protocol, key_id: &str, counterparty: Counterparty, sign_outputs: SignOutputs, anyone_can_pay: bool) -> ScriptTemplateUnlock
    pub fn sign_with_sighash(private_key: &PrivateKey, sighash: &[u8; 32], sign_outputs: SignOutputs, anyone_can_pay: bool) -> Result<UnlockingScript>
    pub fn estimate_unlocking_length(&self) -> usize             // always 73
}
```

**Minimal Encoding:** PushDrop automatically applies Bitcoin Script minimal encoding rules:
- Empty data or `[0]` -> `OP_0`
- Single byte 1-16 -> `OP_1` through `OP_16`
- Single byte `0x81` (-1) -> `OP_1NEGATE`
- Other data -> standard push

**DROP Operations:** Uses `OP_2DROP` for pairs and `OP_DROP` for remaining single field. Example for 5 fields: `OP_2DROP OP_2DROP OP_DROP`.

## Sighash Types

| SignOutputs | anyone_can_pay | Scope Byte | Description |
|-------------|----------------|------------|-------------|
| `All` | `false` | `0x41` | Sign all inputs and outputs (most common) |
| `All` | `true` | `0xC1` | Sign only this input, all outputs |
| `None` | `false` | `0x42` | Sign all inputs, no outputs |
| `None` | `true` | `0xC2` | Sign only this input, no outputs |
| `Single` | `false` | `0x43` | Sign all inputs, only output at same index |
| `Single` | `true` | `0xC3` | Sign only this input and corresponding output |

All scope bytes include `SIGHASH_FORKID` (0x40) as required by BSV.

## Implementation Notes

### Estimated Unlocking Lengths

| Template | Estimate | Components |
|----------|----------|------------|
| P2PKH | 108 bytes | 1 push + 72 sig + 1 sighash + 1 push + 33 pubkey |
| P2PK | 74 bytes | 1 push + 72 sig + 1 sighash |
| RPuzzle | 108 bytes | Same as P2PKH (sig + pubkey) |
| PushDrop | 73 bytes | 1 push + 72 sig (signature only, pubkey in lock) |
| Multisig | 1 + M*74 | OP_0 + M * (1 push + 72 sig + 1 sighash) |

These are worst-case estimates; actual DER signatures may be 1-2 bytes shorter.

### R-Puzzle Internals

- **K value security:** Must be non-zero, less than curve order, and kept secret until spending
- **`compute_r_from_k`:** Computes `R = k * G` using secp256k1, returns x-coordinate as 32 bytes; K's 32 bytes are held in `Zeroizing` (#912)
- **`sign_with_k` (private):** Raw ECDSA signing with predetermined nonce `k`, computing `s = k^-1 * (z + r * d) mod n`; the key read through `PrivateKey::secret_scalar`, K's bytes in `Zeroizing` (#912). Bypasses RFC 6979 deterministic nonces. Enforces low-S (BIP 62).
- **R-extraction prefix:** The 9-opcode prefix parses a DER signature on the stack to extract the R value for comparison

### PushDrop Decoding

`decode()` determines lock position by examining the first chunk:
- If first chunk is a 33 or 65-byte data push (public key) -> lock-before
- Otherwise -> lock-after

Minimal-encoded opcodes are converted back to bytes: `OP_0` -> `[0]`, `OP_RESERVED` -> `[0]`, `OP_1`-`OP_16` -> `[1]`-`[16]`, `OP_1NEGATE` -> `[0x81]`. Each chunk is a field until the *next* chunk is a DROP or 2DROP (`PushDrop.ts:96-115`, #618's fold): a trailing DROP alone is one empty field, and lock-after with no DROP reads the key and `OP_CHECKSIG` as fields, as the reference's `'after'` does

### Multisig Signature Ordering

OP_CHECKMULTISIG walks through keys and signatures in order, matching each signature to the next available key. In a 2-of-3 with keys [A, B, C], signing with A and C produces `<sigA> <sigC>`, not `<sigC> <sigA>`.

## Related Documentation

- `../CLAUDE.md` - Script module documentation
- `../template.rs` - `ScriptTemplate` trait and `SigningContext` (not in templates/)
- `../../primitives/ec/CLAUDE.md` - Elliptic curve primitives (PrivateKey, PublicKey, Signature)
- `../../primitives/bsv/CLAUDE.md` - BSV primitives (TransactionSignature, sighash computation)
