### Documented: the P2SH output rule of the streaming BEEF verifiers reads the next block's height (#1834)

- `SpendRefusal::P2shOutput` answers for the block an unproven transaction would be mined in, the next one, even when every proven ancestor of the transaction lies below the Genesis height. SV Node judges a transaction that arrives alone the same way (v1.2.3, `src/validation.cpp:1031-1035`, the rule at `:609-622`). A transaction mined below the Genesis height is presented with its proof, and is then valid. `docs/CONTRACTS.md` and the variant's documentation now say so, and a test holds the answers of the one-pass, the two-pass and the async verifier, with and without chain parameters. No verdict and no error text changes.

Migration: none.
