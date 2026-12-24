### Fixed: a `Spend` run again after `reset()` is charged the work its first run was (#1826)

The BIP-143 hashes a signature check computes once a transaction (`hashPrevouts`, `hashSequence`, `hashOutputs`) stay in the transaction's cache across a `reset()`, and the run after it was not charged for them. Under a `work_limit` the second run of a script that checks a signature so reported less work than the first, and a limit below the first run's figure could decline the first run and admit the second. A run after a `reset()` is now charged again for each such hash the spend was charged for before, so it reports the same work and gives the same answer. The hashes stay cached, and one that another spend of the same transaction paid for stays free. No verdict on a script moves, and nothing about a first run, or a run with no `work_limit`, changes.

Migration: none.
