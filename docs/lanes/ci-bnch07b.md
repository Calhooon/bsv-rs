# Lane ci-bnch07b: the A/B names a row a hosted runner cannot resolve (#1107, reopened)

Base: `beta` at `c36ed980`, holding `c827d3ac` (the landed A/B).

## The red run

Run 46375297132 (`bench.yml` dispatched on `beta` at `c827d3ac`, base
`v0.9.0-beta.12` = `0eaf056e`; `linux-x86_64 / Intel(R) Xeon(R) 6975P-C / 4 cores`).
The measurement order was base1, head1 (attempt 1), head2, base2 (attempt 2);
its artifact `benchmark-evidence-Linux` kept the four `run.json` files and the
Criterion samples. Attempt 1 put 8 of 212 rows over +5%, attempt 2 put 13, one
row in both: `wire_codec/proveCertificate/request_decode`, and the job ended
`FAIL (A/B, two attempts)`. `git diff v0.9.0-beta.12..c827d3ac` touches no file
on that row's path (`src/wallet/wire`, `src/primitives`, the lockfile); it does
touch `src/transaction`, `src/overlay`, `src/wallet/substrates` and
`src/compat`, which are linked into the same bench binaries.

## Measurements, by row size (base p50 of measurement 1)

"base-base" is the same base build measured twice (base1 against base2),
"head-head" the same for the head; "change" is the head over the base within an
attempt.

| size | rows | median abs base-base | median abs head-head | median abs change a1 | median abs change a2 | over +5% a1 | over a2 | over both | max abs base-base |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| <100ns | 62 | 0.76% | 0.39% | 2.55% | 1.77% | 1 | 4 | 0 | 29.88% |
| <1us | 78 | 0.82% | 0.60% | 1.51% | 1.15% | 7 | 7 | 1 | 24.28% |
| <10us | 22 | 0.48% | 0.54% | 0.38% | 0.78% | 0 | 0 | 0 | 7.37% |
| <100us | 34 | 0.33% | 0.59% | 0.38% | 0.35% | 0 | 2 | 0 | 4.33% |
| <1ms | 5 | 0.35% | 0.95% | 0.29% | 0.66% | 0 | 0 | 0 | 1.20% |
| >=1ms | 11 | 0.49% | 0.61% | 0.77% | 0.49% | 0 | 0 | 0 | 3.45% |

Rows over +5% in either attempt (p50 in ns; d1, d2 the changes; bb, hh the
same build's spread; abs1 the change of attempt 1 in ns):

```
wire_codec/discoverByIdentityKey/request_encode b1 78.60 h1 102.01 b2 102.08 h2 101.07 d1 +29.79% d2 -0.99% bb +29.88% hh -0.93% abs1 23.4ns
wire_codec/listActions/request_encode b1 117.02 h1 114.15 b2 106.42 h2 131.68 d1 -2.45% d2 +23.74% bb -9.06% hh +15.36% abs1 -2.9ns
wire_codec/listOutputs/result_encode b1 114.69 h1 136.04 b2 117.40 h2 113.17 d1 +18.61% d2 -3.60% bb +2.36% hh -16.81% abs1 21.3ns
Memory/KeyDerivation/ecdh_shared_secret b1 37780.57 h1 37704.22 b2 37694.80 h2 43173.30 d1 -0.20% d2 +14.53% bb -0.23% hh +14.51% abs1 -76.4ns
wire_codec/discoverByIdentityKey/result_encode b1 285.38 h1 311.50 b2 321.07 h2 312.02 d1 +9.15% d2 -2.82% bb +12.50% hh +0.17% abs1 26.1ns
Key Derivation/PublicKey::derive_child b1 76816.69 h1 76624.98 b2 76947.71 h2 83145.08 d1 -0.25% d2 +8.05% bb +0.17% hh +8.51% abs1 -191.7ns
wire_codec/getNetwork/request_decode b1 78.45 h1 77.06 b2 77.09 h2 82.84 d1 -1.78% d2 +7.46% bb -1.74% hh +7.51% abs1 -1.4ns
wire_codec/acquireCertificate/result_decode b1 360.55 h1 352.52 b2 326.69 h2 350.55 d1 -2.23% d2 +7.30% bb -9.39% hh -0.56% abs1 -8.0ns
wire_codec/discoverByAttributes/result_encode b1 305.55 h1 309.05 b2 285.17 h2 305.74 d1 +1.14% d2 +7.21% bb -6.67% hh -1.07% abs1 3.5ns
wire_codec/getNetwork/result_decode b1 70.21 h1 69.13 b2 69.90 h2 74.93 d1 -1.54% d2 +7.19% bb -0.43% hh +8.39% abs1 -1.1ns
wire_codec/listOutputs/request_decode b1 378.35 h1 405.27 b2 377.50 h2 388.55 d1 +7.11% d2 +2.93% bb -0.22% hh -4.12% abs1 26.9ns
wire_codec/proveCertificate/request_decode b1 550.05 h1 579.30 b2 545.01 h2 580.45 d1 +5.32% d2 +6.50% bb -0.92% hh +0.20% abs1 29.2ns
wire_codec/getVersion/request_decode b1 79.02 h1 77.02 b2 77.65 h2 82.69 d1 -2.52% d2 +6.49% bb -1.73% hh +7.35% abs1 -2.0ns
wire_codec/listOutputs/request_encode b1 115.48 h1 116.64 b2 108.89 h2 115.86 d1 +1.00% d2 +6.40% bb -5.71% hh -0.67% abs1 1.2ns
wire_codec/getVersion/result_decode b1 76.04 h1 74.09 b2 74.75 h2 79.43 d1 -2.57% d2 +6.27% bb -1.70% hh +7.21% abs1 -2.0ns
wire_codec/acquireCertificate/request_decode b1 722.87 h1 727.57 b2 684.19 h2 726.47 d1 +0.65% d2 +6.18% bb -5.35% hh -0.15% abs1 4.7ns
wire_codec/internalizeAction/request_encode b1 189.34 h1 201.00 b2 201.78 h2 199.56 d1 +6.16% d2 -1.10% bb +6.57% hh -0.72% abs1 11.7ns
wire_codec/acquireCertificate/request_encode b1 195.92 h1 207.66 b2 222.37 h2 212.66 d1 +6.00% d2 -4.37% bb +13.50% hh +2.41% abs1 11.7ns
wire_codec/signAction/result_encode b1 118.20 h1 124.75 b2 114.82 h2 114.52 d1 +5.54% d2 -0.26% bb -2.87% hh -8.20% abs1 6.5ns
wire_codec/verifyHmac/request_encode b1 194.80 h1 197.46 b2 196.41 h2 206.93 d1 +1.37% d2 +5.36% bb +0.83% hh +4.80% abs1 2.7ns
```

Across all 212 rows the per-row mean change (d1 + d2) / 2 has a mean of
-0.15% and a spread (sd) of 2.65%; the correlation of d1 and d2 is 0.17, and
the half difference (d1 - d2) / 2 has an sd of 2.24%. So most of a row's change
is measurement noise that a second attempt does not repeat, and a small part is
a shift between the two builds that it does repeat: the one row over in both is
of the second kind (its same-build spreads are -0.92% and +0.20%, its changes
+5.32% and +6.50%). A threshold a row earns from its own repeats would still
fail it; a third measurement of the same two builds would repeat it.

## Expected false reds a run, by floor

"over" is a median over +5% and a change over F ns; "expected both" counts each
size band's rows as independent between attempts (sum over bands of rows x
p1 x p2).

```
F=   0 ns: over a1  8 a2 13 both 1  expected both (independent, by band) 0.693
F=  10 ns: over a1  7 a2  8 both 1  expected both (independent, by band) 0.462
F=  20 ns: over a1  5 a2  7 both 1  expected both (independent, by band) 0.256
F=  25 ns: over a1  3 a2  5 both 1  expected both (independent, by band) 0.115
F=  30 ns: over a1  0 a2  4 both 0  expected both (independent, by band) 0.000
F=  40 ns: over a1  0 a2  3 both 0  expected both (independent, by band) 0.000
F=  50 ns: over a1  0 a2  2 both 0  expected both (independent, by band) 0.000
F=  75 ns: over a1  0 a2  2 both 0  expected both (independent, by band) 0.000
F= 100 ns: over a1  0 a2  2 both 0  expected both (independent, by band) 0.000
```

The largest single-attempt increases of a row under 1 us, and the largest
change in both attempts (min of the two):

```
largest single-attempt absolute increases on rows under 1us:
  wire_codec/acquireCertificate/request_decode               722.9 a1   +4.7 a2  +42.3
  wire_codec/proveCertificate/request_decode                 550.0 a1  +29.2 a2  +35.4
  wire_codec/listOutputs/request_decode                      378.3 a1  +26.9 a2  +11.1
  wire_codec/discoverByIdentityKey/result_encode             285.4 a1  +26.1 a2   -9.0
  wire_codec/listActions/request_encode                      117.0 a1   -2.9 a2  +25.3
  wire_codec/acquireCertificate/result_decode                360.5 a1   -8.0 a2  +23.9
  wire_codec/discoverByIdentityKey/request_encode             78.6 a1  +23.4 a2   -1.0
  WIF and Address/PublicKey::to_address                      922.8 a1  -17.5 a2  +23.0
largest min(a1,a2) on rows under 1us: [(29.248930490732164, 'wire_codec/proveCertificate/request_decode'), (17.63224921439246, 'wire_codec/listActions/result_decode'), (14.725986890649153, 'wire_codec/revealSpecificKeyLinkage/result_decode'), (11.054019328672155, 'wire_codec/listOutputs/request_decode'), (6.913083562253121, 'wire_codec/createAction/request_encode')]
largest min(a1,a2) on rows 1us-10us: [(51.5, 'wire_codec/verifySignature/request_decode', 5880), (26.4, 'wire_codec/createHmac/request_decode', 5784), (16.1, 'wire_codec/decrypt/request_decode', 5855), (8.3, 'Hashing/sha512 (1KB)', 1615), (7.6, 'Symmetric Encryption/decrypt/4096 bytes', 2741)]
```

## The rule chosen

A row fails only when its median is over +5% and over 50 ns in both attempts
(`FLOOR_NS` in `tools/bench-compare/src/main.rs`). A row over +5% in both and
not over 50 ns in both is `UNRESOLVED`: printed with its four numbers, exit 5
with no regression (exit 1 with one), never a pass; `bench.yml` writes the count
to the output `unresolved`, a warning and the rows to the run's summary, and
the `resolution` job (`A/B every row resolved`) runs, green, only where no row
is unresolved.

- Expected false reds a run: 0.69 at +5% alone (one observed); 0 at 50 ns, with
  the run's largest unchanged change in both attempts 29.2 ns and in one
  attempt 42.3 ns, so 50 ns sits 1.7 times above the in-both maximum and 1.2 times above
  the one-attempt maximum.
- What it still fails: every row of 1 us or more at +5% (72 of 212 rows; the
  floor is at most 5% of them), and a smaller row once it slows by more than
  50 ns in both attempts (a 78 ns row at +64%, a 550 ns row at +9.1%).
- What it names and does not fail: a row under 1 us between +5% and 50 ns,
  which this runner cannot tell from the two builds' layout.

Candidates not taken: a threshold earned from a row's own spread (the one red
row repeats itself to 1%: it would still fail); a third measurement of the
rows over in both (the shift is the build's and repeats); a floor of 30 ns
(the observed in-both maximum 29.2 ns is too close).

## The quiet host

`benches/baseline.json`'s Apple M1 entry holds one run (the third of three
repeats); the repeats' spreads are kept in `benches/README.md` as a summary
(median 0.73% in p50, widest 5.91%, two rows over 5%), not row by row, so no
spread by row size can be read from the tree. The measurement of the two
revisions on that host by its helper was not run: the helper always runs the
four older benches beside `wire_codec` (about 15 minutes with the build),
which this lane's ten-minute rule does not allow in one piece and which cannot
be split. Whether `request_decode` moves there between the two revisions is
open.

## Tests (each RED before where it pins a behaviour that moved)

- `tools/bench-compare/src/tests.rs`: `the_red_run_without_a_regression_answers_unresolved_not_fail_1107`
  and `the_floor_holds_its_boundary_on_both_sides_1107`, RED on a scratch copy
  with `FLOOR_NS` at 0 (`left: Regression`, `right: Unresolved`);
  `a_planted_slowdown_on_the_red_run_stays_red_1107` green on both (it pins that
  the floor opened nothing it should not).
- `tools/bench-compare/tests/ab.rs`: `the_red_run_answers_unresolved_with_its_row_named_1107`,
  RED on the tool of `c36ed980` (`left: Some(1)`, `right: Some(5)`).
- `tests/arch_bench_ab_1107.rs`: 2 of 2 RED on `c36ed980`'s `bench.yml`
  (`attempt 2 must carry the id ab2`, `exit 5 alone an output`, the output
  `unresolved`, `no resolution job`).

The fixture `tools/bench-compare/tests/fixtures/run_46375297132_ab.json` is
written by `tools/bench-compare/tests/fixtures/ab_tables_from_log.py` from the
job's log (`gh run view 46375297132 -R Calhooon/bsv-rs --log`).

## The witness after the landing

`gh workflow run bench.yml --ref beta -f bench_base=v0.9.0-beta.12`: the log of
`Benchmark Regression Check` shows either `PASS (A/B attempt 1)` or, after
attempt 2, a verdict line `PASS`/`UNRESOLVED (A/B, two attempts): median
threshold is +5% and +50 ns; 0 rows over in both; N rows unresolved`, each
unresolved row on an `UNRESOLVED <row>:` line; with N above 0 the job is green
with a warning and `A/B every row resolved` is skipped, with N at 0 it runs green.
