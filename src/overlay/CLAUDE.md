# Rules

## Lookup

1. `LookupResolver::new` reads the SLAP trackers, the host overrides and the additional hosts
   as the reference's constructor does, each refusal in its words; held by
   `tests/endpoint_constructor_class_1066.rs`.
2. A SLAP answer's host is admitted only from an admin token decoded and authenticated, one
   that fails skipped; held by `tests/overlay_admin_token_envelope_544.rs` and
   `tests/lookup_slap_admission_786.rs`.
3. The answer is always the merged output list, empty when no host answered one; a freeform
   answer contributes nothing; held by `tests/lookup_freeform_precedence_815.rs`.
4. Each host's outcome is recorded in the reputation tracker as the reference records it, a
   SLAP tracker accounted as a host; held by `tests/lookup_host_accounting_760.rs` and
   `tests/lookup_tracker_accounting_762.rs`.
5. A lookup limit reached is `OverlayResourceLimit`, and a decline is neutral for the host's
   reputation; held by `tests/lookup_limits_775.rs` and
   `tests/lookup_decline_neutral_merge_1606.rs`.

## Topic broadcast

6. A topic is a canonical `tm_` name under one rule with the advertisement's name; held by
   `tests/overlay_topic_names_1077.rs`.
7. A STEAK the reference's `validateSTEAK` refuses fails its host; held by
   `tests/overlay_ship_steak_815.rs`.
8. An acknowledgment list naming a topic outside the broadcast's refuses `new`, nothing sent;
   held by `tests/overlay_ship_requirements_tb.rs`.
9. Off-chain values are an array of integers from 0 to 255, any other value failing the
   broadcast; held by `tests/overlay_broadcast_off_chain_815.rs`.

## Faults and retries

10. The HTTPS facilitators' faults of the way answer `Error::TransportFault` by the one
    classifier; held by `tests/transport_fault_overlay_98.rs`.
11. Only structured `WalletReviewActions` evidence qualifies for the shared double-spend retry,
    at most five attempts, each competing transaction acknowledged before another; held by
    `wallet_retry_tests.rs`.

Reference: `~/bsv/ts-stack` at the pin, its sdk's `LookupResolver.ts` and `SHIPBroadcaster.ts`.
