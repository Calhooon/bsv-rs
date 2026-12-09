`probe_replay.json`: the three probes of a diff dispatched on 2026-12-09 (runs 48262521729,
48262526165 and 48262530615), cut from their shards' artifacts for
`test_nightly_mutants.py`'s replay. Each run holds its plan's files, mutants a surface and
each file's stage-one set, and each surface's listing in the tool's order (round-robin: the
i-th mutant listed was shard i mod n's). A mutant is `[file, stage-one fate, seconds,
stage-two fate, seconds, lone re-run fate, seconds]`, the seconds the tool's own build and
test phases summed, a fate `c` caught, `u` unviable, `m` missed, `t` timeout, `null` where
the shard never reached it. Each run also holds each surface's recorded shard count
(`shards`) and the positions of the two entries of each mutant the tool listed twice
(`duplicates`, the first kept; one source compiled under two module paths). No name, path
of a runner or log is kept.
