# The public surface's budget between releases

`tests/arch_public_surface_budget_1331.rs` holds the count of the item lines of
`docs/public-surface.txt` to a budget: `PUBLIC_ITEMS_BASE`, the count at the last fold,
plus the signed count of every fragment in this folder (#1187). A change that adds or
removes public items adds one fragment and edits no shared line, so two such changes do
not conflict:

    docs/public-surface.d/<YYYYMMDDTHHMMSSZ>-<slug>.txt

- `<YYYYMMDDTHHMMSSZ>` is the time the fragment was written, in UTC, and `<slug>` is
  lower-case letters and digits in words joined by `-`, as a changelog fragment is named;
- the file is one line ended by one newline: the signed count of item lines the change
  adds (`+`) or removes (`-`), a space, and what they are:
  `+2 Response::payment and Response::with_payment`.

`python3 -B .github/scripts/public_surface.py` prints, when the snapshot it writes is not
at the budget, the signed count the fragment states. The guard refuses a count above the
budget and one below it (a fragment that overstates), and any file here that is no
fragment but this one.

At a release, `python3 -B .github/scripts/public_surface.py fold <version>` moves the
fragments' sum into `PUBLIC_ITEMS_BASE`, their lines into the section below under the
version, and deletes them. This file stays, so the folder does: `public_surface.py --check`,
run on every pull request, refuses the folder without it. `PUBLIC_ITEMS_BASE` is held to
the figure recorded below before the fragments plus every line folded under a version, so
it moves by a fold alone, never by hand.

## Folded

### Before the fragments

PUBLIC_ITEMS_BASE before the fragments: `5103`.

The budget was set on the tip of #1331; #1671 adds three: the hand-written `Debug` of
`Reader` and `Writer`, and `output_debug!`, which writes it for the six records that carry
`custom_instructions`, each a derive before; and six of the JSON reader's private error
type (its `serde::de::Error`, `Error`, `Debug` and `Display`, and the `Display` of its
length and its expected names), no item a caller names; and three more hand-written
`Debug`, each a derive before: `LookupAnswer`'s, the crate-private storage
`Advertisement`'s and the crate-private `Digits`' (a number's text under judgment); #1328
takes one away: the `Drop` of the parse budget's own reservation, a private type; #1496
adds eight: `PresentedPayment` (its re-export, the struct, its two fields, `new` and its
`Debug`), `Response::payment` and `Response::with_payment`; #1720 adds two:
`with_spend_height` on the two streaming readers.

### 0.9.15

- `+1` the across-era verifier's NotJudgedCause::CoinEraUnsettled, a new variant of the non_exhaustive enum (#1793)
- `+1` BeefIndex::held_bytes, the heap the streaming reader's index holds by a model
- `-1` impl Number for BigNumber (src/script/spend/num.rs; the trait is pub(crate), so no caller names it)
- `+8` the stream work bound: NotJudgedCause::StreamWorkBudgetExceeded, WorkBudget::per_stream, WorkBudget::with_per_stream and WorkBudget::charge_stream, and with_stream_work_budget and stream_work_spent on the two streaming readers
- `+1` STEP_PEAK_MUL_TRANSFORM_FOR_TEST (src/script/spend/mod.rs; an internal-test-doors item, #[doc(hidden)], no part of the API)
- `+2` the number doors of internal-test-doors hand their answers back: number_engine_run_for_test and its two tuple aliases NumberReadingsForTest and NumberRunForTest, in place of number_engine_agree_for_test
- `+1` impl Drop for Secret (src/wallet/cached_key_deriver/secret_cache.rs; the cached deriver's kept shared secret, a private type, so no caller names it)
- `+21` the streaming readers' element memory bound (#91): StreamMemoryBudget, StreamMemoryBound, ReaderDecline with their fields, constructors and Display, with_stream_memory_budget on the three readers, the ReaderDeclined arms of Verdict and StreamError, Verdict::is_decline and the re-export
