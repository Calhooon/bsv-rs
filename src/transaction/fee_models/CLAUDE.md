# Rules

Reference: `~/bsv/ts-stack/packages/sdk/src/transaction/fee-models/` (SatoshisPerKilobyte.ts, LivePolicy.ts); the size formula is the node's, a stated divergence in `docs/DIVERGENCES.md`.

1. `SatoshisPerKilobyte` charges the node's formula: the floor of size times rate over 1000, raised to one satoshi where the rate is above zero; a rate of zero charges nothing. Held by `tests/transaction_fee_rate_of_zero.rs`.
2. `LivePolicy` keeps a policy's exact ratio of satoshis to bytes and charges the floor of size times satoshis over bytes, at least one satoshi where the satoshis are above zero; the whole rate `refresh`, `cached_rate` and `effective_rate` hand out is rounded up, so a model built from it never pays less than the policy. Held by `tests/live_policy_below_one_satoshi_a_kilobyte.rs`.
3. A size times rate past `u64::MAX` is an `Err`, never wrapped. Held by `tests/live_policy_implausible_policy.rs`.
4. The size is `transaction_size`'s, and an input with neither an unlocking script nor a template is refused. Held by `tests/transaction_size_helpers_1067.rs`.
5. `LivePolicy` has no default endpoint: its `Default`s carry an empty URL that `refresh` refuses before any request, and `with_url` and `with_config` refuse a text that is no absolute http(s) URL with a host. Held by `tests/live_policy_url_1066.rs` and `tests/arch_arc_deprecated.rs`.
6. `refresh` refuses a policy outside the bounds a service can hold, judged on the exact ratio, and keeps the cache. Held by `tests/live_policy_implausible_policy.rs`.
7. A fault of the way at `refresh` is `Error::TransportFault` through the one classifier. Held by `tests/transport_fault_surveyed_98.rs`.
8. `LivePolicyConfig`'s `Debug` prints no API key and no user info, query or fragment of its URL. Held by `tests/secret_debug.rs`. A failed fetch's error names the URL with its query and fragment `<redacted>`. Held by `tests/secret_error_text.rs` and `tests/arch_secret_debug.rs`.
