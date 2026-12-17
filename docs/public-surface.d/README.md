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
