# Rules

Reference: ts-stack packages/sdk/src/script/templates/ PushDrop.ts, P2PKH.ts, RPuzzle.ts and SignatureUtils.ts; the reference has no P2PK or Multisig template, so the node decides those.

1. A template refuses a lock whose spend no word lets pass: `P2PK::lock` a hybrid `06`/`07` key, `Multisig::lock` a 33-byte key not tagged `02`/`03` only where every spend reaches it (with `j` the highest bad index, when `n - 1 - j < m`) (`tests/p2pk_hybrid_625.rs`).
2. The wallet sites lock a PushDrop through `PushDrop::lock_with_wallet` alone, which reads the wallet's key text (`read_wallet_key`) before any signature is asked, as the reference does (`tests/arch_pushdrop_wallet_key_order_816.rs`, `tests/pushdrop_lock_key_order_816.rs`).
3. `PushDrop::decode` reads as the reference's `PushDrop.decode`, a key alone and a key whose second chunk is not `OP_CHECKSIG` included, through one field loop (`reference_fields`); the canonical path, `decode_before`, still refuses both (`tests/script_pushdrop_decode_618.rs`, `tests/kvstore_local_parser_words_489.rs`).
4. A wallet unlock refuses an input index past the inputs and a source amount past 21e14 before the wallet is asked; the synchronous `ScriptTemplateUnlock::sign` refuses an awaited unlock (`CryptoError`, no verdict on a script) before the context is read and asks the wallet nothing (`tests/transaction_sign_wallet_unlock_816.rs`).
5. An R-Puzzle's K is non-zero, below the curve order and kept secret until spending: its 32 bytes are held in `Zeroizing`, and `compute_r_from_k` and the K-value signature refuse a scalar past 32 bytes (`tests/push_framing_and_checked_bytes_1605.rs`, `tests/ec_tests.rs`; the `Zeroizing` part has no test: no machine reads how the bytes are held).
6. The scope byte P2PKH, P2PK and PushDrop's wallet unlock sign under includes `SIGHASH_FORKID` (0x40), with ALL, NONE or SINGLE and `SIGHASH_ANYONECANPAY` as asked (`tests/template_tests.rs`, `tests/script_pushdrop_wallet_unlock_803.rs`).
