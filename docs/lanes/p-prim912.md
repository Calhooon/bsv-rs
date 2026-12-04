# Lane p-prim912: the bucket #912 (primitives, the ECDH result)

Opened from `origin/beta` at `6af16a36`. The bucket's three lines were
answered by `docs/lanes/fix-912-primitives.md` (#985, landed at `cb950611`);
its reads found two more copies of the same kind outside its subject, which
became rows of the bucket. No peer's bytes reach any line: each is how this
process holds its own secret.

## The table

| Line | Fate | Evidence |
|---|---|---|
| 1. The private scalar copied out for `mul_scalar` and not wiped | ALREADY TRUE (#985) | `src/primitives/ec/public_key.rs:303` (`mul_secret` through `PrivateKey::secret_scalar`, `private_key.rs:302`); pinned by `tests/arch_ecdh_secret_hygiene_912.rs` |
| 2. `PublicKey`'s `==` in variable time | ALREADY TRUE (#985) | `impl PartialEq for PublicKey` through `subtle::ConstantTimeEq`, `src/primitives/ec/public_key.rs`; pinned by `public_key_equality_reads_its_bytes_without_an_early_exit_912` |
| 3. `derive_child` takes no shared-secret cache callbacks | ALREADY TRUE (a stated row) | The root `CLAUDE.md`'s divergence list, the row opening "`derive_child` takes no shared-secret cache callbacks" (line 294 at `6af16a36`, landed by `5d68befd`), with the reference's lines (`PrivateKey.ts:439-444`, `PublicKey.ts:205-210`, `KeyDeriver.ts`, `CachedKeyDeriver.ts:50-58` at `ts-stack@edf6e03`) and go-sdk's; the same paragraph in `src/primitives/ec/CLAUDE.md` |
| 4. `generate_proof`'s `z = r + e*a` reads the nonce and the key through `to_bytes()` (`src/primitives/bsv/schnorr.rs:114-115`) | BUILT | `z` in k256 scalars read through `secret_scalar`, the working value in `Zeroizing<Scalar>`; RED: the fourth test of `tests/arch_ecdh_secret_hygiene_912.rs`, `copies a secret out unwiped at lines [114, 115]` on a scratch copy of `6af16a36` |
| 5. The RPuzzle signer's `k256::SecretKey::from_slice(&private_key.to_bytes())` (`src/script/templates/rpuzzle.rs:379`) | BUILT | The scalar through `secret_scalar`; the caller's K written to its bytes inside `Zeroizing` (the same class: the nonce gives the key); RED: the same test, `lines [379, 384]` with the proof fixed and the signer not; `RPuzzle::compute_r_from_k` (`rpuzzle.rs:177`), the same nonce's bytes, wrapped too, RED at `lines [177]` with the other two fixed |

Counts: built 2, already true 3, needs a decision 0, not a defect 0.

## The reference

`ts-stack@edf6e03` `packages/sdk/src/primitives/Schnorr.ts` computes
`r.add(e.mul(aArg)).umod(this.curve.n)`; go-sdk@2ca481c
`primitives/schnorr/schnorr.go:52-56` the same in `big.Int`. Neither wipes a
copy; the value is the same here (`e` is below n, `compute_challenge`
reduces it). The reference's `RPuzzle` signs through `privateKey.sign(.., k)`;
the signature here is the same scalars' and unchanged.

## What a wipe does not reach (stated)

k256's own temporaries (the products and sums), a moved value's old place,
the caller's own `BigNumber` K, `BigNumber::to_bytes_be`'s own working bytes
of K, the nonce's `U256`, `NonZeroScalar` and inverse in `sign_with_k` (its
`U256` and `NonZeroScalar` in `compute_r_from_k`), and the copies the public
doors return by name. The other sites #985's survey listed (`derive_child`'s `BigNumber`,
`PrivateKey`'s `PartialEq`, P-256, Shamir's coefficients) are not rows of
this bucket and are left as that record states, and so is one site that
record does not list: `compat/bip32.rs:137,222,362,373` (the master and
child secret as `BigNumber`s, the key held as raw bytes in the struct),
`primitives/bsv/shamir.rs:403` (the recovered secret written by
`to_bytes_be(32)` into an unwiped `Vec`) and `primitives/ec/private_key.rs:364`
(`derive_child`'s new key written the same way, beside the `:345` copy that
record lists).

## The gate

`cargo test --test arch_ecdh_secret_hygiene_912` (4 passed), the proof
tests of `src/primitives/bsv/schnorr.rs` (the response pinned to the
replaced formula's value by `the_response_is_the_bignumber_formulas_value_912`)
and `tests/template_tests.rs`'s 36 recorded RPuzzle spends (byte for byte
unchanged), and the required set of the pull request's CI.
