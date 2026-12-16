| Date | Change | Rows claimed | A | B | Figures | Verdict | Raw runs |
|---|---|---|---|---|---|---|---|
| 2026-12-16 | #92, S2 of `docs/design/92-sign-verify-throughput.md`: a public key memoized once. Tried on one head and not landed, so no line under `src/` changes. The head (`f4e5edff` over `80caa664`) kept a `PrivateKey`'s public point in a private `OnceLock` beside the secret, filled by the first call of `public_key` and carried by `Clone`; the key grew from 32 to 128 bytes on 64-bit pointers, and a boxed signing template by 96 bytes. A form that grows no type was looked for and does not exist: signing an input computes its key's public key once, not twice, and that once is the point the unlocking script carries | `transaction_sign_verify/sign_100_p2pkh`; `sign_paths/sign_100_p2pkh_distinct_keys` | `80caa664` | `f4e5edff` | The counts, run 49697687865 of `speed-stage1.yml`, every bench target, every reading exact on A, B and A': 328 rows, 36 moved. The claimed rows: `transaction_sign_verify/sign_100_p2pkh` 112,861,694 to 74,782,518 instructions (-33.74%), its heap bytes 3,818,883 to 3,828,483; `sign_paths/sign_100_p2pkh_distinct_keys` 97,165,241 to 59,075,066 instructions (-39.20%), its heap bytes 180,486 to 190,086 (+5.32%). Three rows read `SLOWER`: those two by their heap bytes (+9,600 each, 100 boxed templates each holding a key 96 bytes larger) and `sign_paths/cached_deriver_hit` by its instructions, 7,593 to 7,862 (+3.54%; a hit returns a larger key). Each signing row lost 38.08 million instructions, 100 times `sign_paths/public_key_of_a_fresh_key` (381,740): one multiplication an input, because each row's setup asks every key's public key to lock the outputs it spends before the templates clone the keys, so every clone carried a point already kept. The rule's `KEEP` is not met and the change had not landed: `DECLINE` | `DECLINE` | run 49697687865 of `speed-stage1.yml` (its `stage1` artifact holds `stage1.json`); the count of public keys an input's signing computes is given beside the entry |

## Measured beside the entry

- What was tried. `PrivateKey::public_key` multiplies the base point by the
  secret on every call. The head kept the point in a private `OnceLock` beside
  the secret on the first call, carried it through `Clone`, and started it
  empty in every key made from a secret. The public keys were the ones the
  multiplication gives, byte for byte, over 2,000 seeded keys and the edge
  keys.
- The counts of the head: run 49697687865 of `speed-stage1.yml` (A
  `80caa664`, B `f4e5edff`), 328 rows, every reading exact on A, B and A', A'
  equal to A in every row. Besides the three rows `SLOWER` named in the
  table, two unclaimed rows read `FASTER`: `Schnorr Proofs/Schnorr::generate_proof`
  1,829,635 to 1,448,972 instructions (-20.81%) and
  `Schnorr Proofs/Schnorr::verify_proof` 3,601,409 to 2,839,529 (-21.16%),
  whose timed loop asks the same two keys' public keys on every iteration
  (`benches/primitives_bench.rs`), which the kept point answered free. The 31 other rows that moved read
  `LEVEL`: instructions alone, the largest `Key Generation/PrivateKey::random`
  2,010 to 2,022 (+0.60%, 12 instructions).
- How many public keys an input's signing computes. On `15475d4b`, a scratch
  counter added to `PrivateKey::public_key` and a transaction of five inputs
  signed by `Transaction::sign`, every template given a key read from bytes
  that had never answered `public_key`: five P2PKH inputs under five distinct
  keys count 5, five P2PKH inputs under one key count 5, five P2PK inputs
  under five distinct keys count 0. `PrivateKey::sign` computes no public key
  since the signature is made from the secret scalar (2026-12-13), and the one
  call an input is the P2PKH writer's (`build_p2pkh_unlocking_script` in
  `src/script/template.rs`), which writes the compressed point into the
  unlocking script. So the head's gain was that one call made free by a point
  the bench's setup had already kept, not a second call taken out.
- What the rule gives ("The rule" of `docs/SPEED-LOOP.md`): `SLOWER` is any
  rise of heap bytes, and `KEEP` needs no row `SLOWER` but one a revert's
  counts acquit. The rise is the change's own (a larger key in every template
  and every cache entry), so no revert's counts could clear it. The table
  gives `DECLINE` to a change that "had not landed and its counts do not meet
  `KEEP`".
- For the next change on this path. The one multiplication an input pays is
  the point its unlocking script needs, so it is saved only where a point
  computed before is held: in the key, in the template, or in a store kept
  through a signing. The first two grow a value that is boxed or cached,
  which the heap rows read `SLOWER`; the third holds something derived from
  the secret where nothing is held today. With distinct keys there is no
  earlier point to reuse at all, and the row of distinct keys is the one a
  wallet's signing runs.
