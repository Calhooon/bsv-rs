# The measurement the speed loop's layouts rest on (#1346)

[SPEED-LOOP.md](SPEED-LOOP.md), "The rule", judges a change by its counts and
takes a timing, when one is taken as a confirmation, as A against B with each
side read at the least of its three link layouts. This page holds the measurement of
2026-12-07 that rule rests on: its parameters and its tables, copied from the
measurement's own record. The recipe of a layout is
[benches/README.md](../benches/README.md), "Layouts"; the scripts are
`tools/layouts/`.

## What was measured

- **The tree.** The commit `156d4aa0`, with one lockfile (`cargo
  generate-lockfile --offline` on that commit) and the toolchain `rustc
  1.100.1 (20ddd0171 2026-11-25)` by its version, no `RUSTFLAGS`, built for
  `aarch64-apple-darwin` and timed on the quiet host.
- **The five layouts.** Layout 0 as cargo builds it, and layouts 1 to 4 by
  the seeds 1 to 4 of `tools/layouts/mkorder.py` (the same objects relinked,
  eight blocks of the text symbols in an order drawn from the seed). Every
  function's instructions are the same in each, with addresses masked:

  | binary | functions | layout 0 against the relink with an empty order: equal, moved | against layouts 1, 2, 3, 4: equal (differ), moved |
  |---|---:|---|---|
  | class probe | 779 | 779, 0 | 779 (0) each, 777 moved |
  | harness | 778 | 778, 0 | 778 (0) each, 776 moved |
  | probe | 766 | 766, 0 | 766 (0) each, 764 moved |
  | `script_bench` | 4,665 | 4,665, 0 | 4,665 (0) each, 4,663 moved |
  | `script_spend` | 4,849 | 4,849, 0 | 4,849 (0) each, 4,847 moved |

  The linker follows the order file for about 94 percent of adjacent pairs, so
  a layout is a fixed function of the binary and the seed, not exactly the
  file's order.
- **The instruments, 146 rows.** Three harnesses of the interpreter's script
  parse built outside the tree for this measurement, each a crate whose one
  dependency is the tree (the class probe, 76 rows; the probe, 12; the
  harness, 30), timed in 8 rounds of 200 samples, a round one process of each
  build in order; and the benches `script_bench` (27 rows) and `script_spend`
  (1 row), one Criterion process a build (100 samples, 1 s warm-up, 3 s). A
  build's figure for a row is the median of its process medians (the
  Criterion estimate for the benches).
- **Two attempts.** Attempt 1 in the order of layouts 0 to 4, attempt 2 in
  the reverse order. Every new binary was run once before the timed chain,
  and the chain started on a quiet minute.

## The rules compared

The share and the floor are the tool's: a row is named when one side's figure
is over the other's by more than 5 percent and by more than 50 ns, in both
attempts.

| rule | a side's figure for a row |
|---|---|
| R0 | one build a side (the rule before #1346) |
| R1(L) | the median over its L layouts |
| R2(L) | the least over its L layouts (the rule the record adopts, L = 3) |
| R3(L) | a separation test: every layout of B slower than every layout of A, by any margin |

How the five builds of one tree are split into "A" and "B" was written down
before the run: R0 over the 20 ordered pairs of single builds; L = 3 over the
30 ordered splits into two groups of three that share one build (five builds
hold no two disjoint groups of three), and over the 20 ordered disjoint splits
of three and two (3+2). A row is counted when any split names it. With a
shared build, R3 can never name a row, so for R3 the 3+2 split is the
informative one.

## Rows named on an unchanged tree

| instrument (rows) | R0 (20 pairs) | R1(3) | R2(3) | R3(3) | R1(3+2) | R2(3+2) | R3(3+2) |
|---|---|---|---|---|---|---|---|
| class probe (76) | 1 | 0 | 0 | 0 | 0 | 0 | 45 |
| probe (12) | 0 | 0 | 0 | 0 | 0 | 0 | 2 |
| harness (30) | 0 | 0 | 0 | 0 | 0 | 0 | 12 |
| script_bench (27) | 0 | 0 | 0 | 0 | 0 | 0 | 5 |
| script_spend (1) | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| **all (146)** | **1** | **0** | **0** | **0 (blind)** | **0** | **0** | **65** |

The largest false difference that passes 50 ns in both attempts, over every
split: R0 +5.06 percent (named); R1(3) +3.70 (overlap), +4.09 (3+2); R2(3)
+2.37 (overlap), +3.72 (3+2).

The one row R0 names: the class probe's `15_pushdata4_data_cut/chunks`,
layout 2 against layout 0 (+5.1 percent, about 1,700 ns a pass, in both
attempts), one of the 20 ordered pairs. Its five layouts read 33.5, 33.6,
35.2, 34.7 and 33.8 us: one layout of five slow and four level, the slow tail
the least of three takes out.

A second unchanged tree (the class probe alone: another commit, one change
on `156d4aa0`, its five layouts judged against each other in the same
attempts): R0 0, R1(3) 0, R2(3) 0, R3(3) 0
(blind), R1(3+2) 0, R2(3+2) 0, R3(3+2) 37 of 76; its worst spread 4.6
percent.

The worst spreads over the five layouts (the greatest over the least, the
larger of the two attempts): `script_bench` `Script Serialization/to_hex
(P2PKH)` 10.4%, `Template Lock/P2PK::lock` 7.8%, `Script
Serialization/to_binary (P2PKH)` 6.3%; the harness's `b_p2pkh_lock/chunks_bounded`
6.2%; `script_bench` `Template Lock/Multisig::lock_from_keys (2-of-3)` 5.7%,
`Script Parsing/Script::from_binary (P2PKH)` 5.5%; the harness's
`b_p2pkh_lock/e2e` 5.1%; the class probe's `15_pushdata4_data_cut/chunks`
5.1%. Every row whose spread passes 5 percent but the last is under 1 us,
where the 50 ns floor keeps it from being named.

## Planted slowdowns

Slowdowns of known size were planted in one hot path each (a spin in the
code, on copies of the tree never committed), each tree built in five layouts
and judged against the unchanged tree's five, interleaved process by process
in two attempts, the rows filtered to the planted path's (the class probe's
four `03_conditionals_if_endif` cells; `script_bench`'s two `OP_PUSHDATA2`
rows). Two sets were planted, `p` (the spin inside the conditional's arm) and
`q` (the spin at the parse's entry), each at three sizes; a size below is as
read (the median over five layouts), not as aimed.

| planted (row) | read: as built / median of 5 | R0 | R1(3) | R2(3) | R3(3) | R1(5) | R2(5) | R3(5) |
|---|---|---|---|---|---|---|---|---|
| q3, class `03_cond.../chunks` | +2.2, +2.5 / +2.7, +2.8 | no | no | no | yes | no | no | yes |
| q3, bench `chunks (OP_PUSHDATA2)` | +2.5, +2.2 / +2.3, +1.8 | no | no | no | yes | no | no | yes |
| p3, bench | +5.6, +4.9 / +5.1, +5.0 | no | yes | yes | yes | yes | yes | yes |
| q6, class | +4.7, +4.8 / +5.5, +5.6 | no | yes | yes | yes | yes | yes | yes |
| q6, bench | +5.2, +5.2 / +5.1, +4.9 | yes | no | yes | yes | no | yes | yes |
| p6, bench | +8.2, +7.7 / +8.1, +7.8 | yes | yes | yes | yes | yes | yes | yes |
| q12, class | +10.2, +10.6 / +10.9, +11.0 | yes | yes | yes | yes | yes | yes | yes |
| q12, bench | +11.1, +11.4 / +11.0, +10.9 | yes | yes | yes | yes | yes | yes | yes |
| p12, bench | +13.8, +13.5 / +13.5, +13.5 | yes | yes | yes | yes | yes | yes | yes |
| p3, p6, p12, class | +57 to +61 | yes | yes | yes | yes | yes | yes | yes |

The floor, read off the table:

| rule | about 3 (+2 to +3) | about 6 (+5 to +6, three trees) | about 12 (+10 to +14) |
|---|---|---|---|
| R0 | n | 1 of 3 (the one whose as-built pair read over 5 in both) | y |
| R1(3) | n | 2 of 3 | y |
| R2(3) | n | 3 of 3 | y |
| R3(3) | y | 3 of 3 | y |
| R1(5) | n | 2 of 3 | y |
| R2(5) | n | 3 of 3 | y |
| R3(5) | y | 3 of 3 | y |

R0's verdict on a slowdown of 5 to 6 percent depends on which layout each side
was built in. R1 and R2 are bounded by the rule's own 5 percent; R3 names a 2
percent slowdown, and also 65 rows of an unchanged tree: it is a test of
difference, not of size. A real pair of two commits whose conditionals' cell
reads +9.8 percent (`a9ea38334` against `f5b3ee592`, in five layouts each) is
named by every rule in every layout combination.

## The minutes

The quiet host's minutes for one judgement (two attempts):

| rule | every instrument | the class probe alone |
|---|---:|---:|
| R0 (one build a side) | 43 | 20 |
| L = 3 (three builds a side) | 129 | 59 |
| L = 5 | 214 | 98 |

L = 3 is six builds and two attempts, about 10.7 minutes a build an attempt. A
judgement narrowed by `--only` stays seconds a row.

## What it does not settle

- R1(5), R2(5) and R3(5) were not judged on an unchanged tree (that needs ten
  builds of one source), so five layouts a side is not the rule.
- The hosted A against B (`bench.yml`) measured one build a side when this
  was written; since #1346 it reads each side at the least of three layouts,
  and whether that passes an unchanged tree on a hosted runner is read by the
  dispatches recorded in `SPEED-LOOP.md`.
- A real slowdown of +3 percent is not named by R2(3), by design: the rule's
  share is 5 percent.
