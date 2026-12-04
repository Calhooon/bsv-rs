# t-clk27: two wall-clock bounds re-reasoned under a measured margin (#1027)

Base: `origin/beta` at `1cff1a8a4b32f81535507176ed2d0436979c8f41`. On `beta` alone: the stable line takes emergency fixes only. Test only; no file under `src/` moves.

## The margins read

The full-matrix run 46243317204 (`ci.yml` dispatched on beta at `7e7398b4`, every leg green), nextest's per-test times from the job logs:

| Test | ubuntu stable | windows stable | macos-15-intel stable | macos-15-intel beta | Bound |
|---|---:|---:|---:|---:|---|
| `a_reversed_deep_chain_is_valid_on_the_three_readers_in_linear_time_on_a_small_stack` (whole test: the chain built, three readings) | 6.97 s | 16.36 s | 14.92 s | 19.15 s | 30 s per reading |
| `http::a_json_content_length_past_32_mib_is_refused_before_the_read_775` | 22 ms | 27 ms | 27 ms | 31 ms | 1200 ms |
| `http::a_binary_content_length_past_32_mib_is_refused_before_the_read_775` | 27 ms | 59 ms | 30 ms | 40 ms | 1200 ms |

The readings' own times are not in the logs (nextest keeps a passing test's output), so a single reading's share of 19.15 s was unknown: on a host twice as slow as the slowest leg one reading could pass 30 s with nothing quadratic. The declared-length tests sit over twenty times inside their bound.

## The change

- `tests/beef_deep_chain.rs`: each reader over the reversed chain at 100,000 links and at 6,250 in one run; the longer reading under 64 times the shorter. Local (Apple M-series, debug): 15.4 (`verify_structure`), 16.5 (stream, no scripts), 15.9 (stream, scripts); a later run on the same kind of host, at the default depth and at `BEEF_DEPTH=32000`, 16.1 to 18.3. The ratio on macos-15-intel is read at the next full-matrix dispatch. A quadratic reader is 256; 64 is a factor of four from each. A uniformly slow host cancels in the ratio; a load slowing the longer reading less than about four times more than the shorter passes. A quadratic part is caught when it costs more than four times the linear work at 100,000 links (`(1 + q) / (1/16 + q/256) > 64` exactly when `q > 4`). Below 1,000 links at the smaller depth (a `BEEF_DEPTH` stack probe) the ratio is not judged. Every reading prints its time, both depths and the ratio.
- `tests/lookup_limits_775.rs`: the bound kept at 1200 ms (it sits under the lookup's 1500 ms timeout, which is what tells a refusal at the head from one after the read), its margin written beside it, the time printed.

## RED

A scratch copy (`git archive` of the base, the new test file overlaid, its own target dir, both removed after), each mutant planted alone, `BEEF_DEPTH=32000` (2,000 links at the smaller depth):

| Mutant | Reader that failed | Ratio |
|---|---|---:|
| a rescan of the pending list per accepted link in `dependency_order` | `verify_structure` | 238.0 |
| a scan of the held set per released link in `BeefIndex::release_one` | `verify_structure` (its reader folds through the held set) | 162.9 |
| the same, the whole-path reader skipped in the scratch test | stream, no scripts | 194.0 |

## Not verified

The ratio on macos-15-intel itself: the next full-matrix dispatch prints it (`--nocapture` is not on in CI, so it shows in a failure only; the bound is a factor of four from the measured ratio).
