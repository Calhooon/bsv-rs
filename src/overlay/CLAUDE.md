# Rules

## Lookup

1. `LookupResolver::new` reads the SLAP trackers, the host overrides and the additional hosts
   as the reference's constructor does, each refusal in its words; held by
   `tests/endpoint_constructor_class_1066.rs`.
2. A SLAP answer's host is admitted only from an admin token decoded and authenticated, one
   that fails skipped, and the admitted host is read as its canonical origin by `ship_origin`,
   as the SHIP discovery and the configured hosts read theirs; held by
   `tests/overlay_admin_token_envelope_544.rs`, `tests/lookup_slap_admission_786.rs`,
   `tests/lookup_slap_host_origin_1723.rs` and `tests/arch_slap_host_origin_1723.rs`.
3. The answer is always the merged output list, empty when no host answered one; a freeform
   answer contributes nothing; held by `tests/lookup_freeform_precedence_815.rs`.
4. Each host's outcome is recorded in the reputation tracker as the reference records it, a
   SLAP tracker accounted as a host; held by `tests/lookup_host_accounting_760.rs` and
   `tests/lookup_tracker_accounting_762.rs`.
5. A lookup limit reached is `OverlayResourceLimit`, and a decline is neutral for the host's
   reputation; held by `tests/lookup_limits_775.rs` and
   `tests/lookup_decline_neutral_merge_1606.rs`.
6. A discovery holds its service only while it leads, freed by a guard that removes its own
   registration when it is dropped, so a dropped leader leaves no waiter waiting and a later
   query for that service leads afresh; a completed discovery sends its result to the waiters;
   held by `tests/overlay_lookup_coalescing_cancel_1669.rs` and
   `tests/arch_overlay_in_flight_guard_1669.rs`.

## Topic broadcast

7. A topic is a canonical `tm_` name under one rule with the advertisement's name; held by
   `tests/overlay_topic_names_1077.rs`.
8. A STEAK the reference's `validateSTEAK` refuses fails its host; held by
   `tests/overlay_ship_steak_815.rs`.
9. An acknowledgment list naming a topic outside the broadcast's refuses `new`, nothing sent;
   held by `tests/overlay_ship_requirements_tb.rs`.
10. Off-chain values are an array of integers from 0 to 255, any other value failing the
    broadcast; held by `tests/overlay_broadcast_off_chain_815.rs`.

## Faults and retries

11. The HTTPS facilitators' faults of the way answer `Error::TransportFault` by the one
    classifier; held by `tests/transport_fault_overlay_98.rs`.
12. Only structured `WalletReviewActions` evidence qualifies for the shared double-spend retry,
    at most five attempts, each competing transaction acknowledged before another; held by
    `wallet_retry_tests.rs`.

Reference: `~/bsv/ts-stack` at the pin, its sdk's `LookupResolver.ts` and `SHIPBroadcaster.ts`.
