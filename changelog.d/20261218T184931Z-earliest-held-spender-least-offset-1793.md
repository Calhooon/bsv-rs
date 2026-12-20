### Performance: the earliest-spender probe reads one offset kept in step with the waiting set (#1793)

- **What changed.** `Deferred` keeps, beside the stream offsets of the transactions that wait on each parent txid, the least of those offsets, set as the list is pushed to and removed with the list when the parent is read. `earliest_spender_of` reads that least offset. Every verdict, cursor byte and error text is the same, and a cursor resume rebuilds the offset with the waiting set.
- **Why.** The earliest spender of a parent is a function of the least waiting offset alone, so the crate keeps that offset in step with the set.
- **Which tests pin it.** `the_earliest_spender_probe_is_linear_in_the_held_set_1793` and its siblings (`src/transaction/beef_stream/deferred_spender_probe_1793_tests.rs`) count the offsets the probe consults and hold that count to a ceiling linear in the stream's elements, through a cursor resume; each fails if the probe consults more than a bounded number of offsets per element. The least-offset answer is unchanged, held on the maintained read and on a direct minimum.
- **Migration.** None.
