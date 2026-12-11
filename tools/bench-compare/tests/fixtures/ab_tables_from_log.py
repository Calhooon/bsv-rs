#!/usr/bin/env python3
"""Write the two A/B tables of a `bench.yml` run as the fixture `src/tests.rs` and `tests/ab.rs` read.

Usage (the run of 2026-11-30 whose check went red without a regression, #1107):

    gh run view 46375297132 -R Calhooon/bsv-rs --log > run.log
    python3 -I ab_tables_from_log.py run.log 46375297132 > run_46375297132_ab.json

The input is the job log as `gh run view --log` prints it (job, step, timestamp, then the
line). The tables are read from the step `A/B attempt 2, the head then the base`, which prints
attempt 1's table again and then its own: each row's base and head median in nanoseconds, as
the tool printed them (two decimals). Rows marked NEW or GONE are not compared and not kept.

The input may also be that step's output as the run's artifact keeps it, `ab2.out` of
`benchmark-evidence-Linux` (the tool's lines alone, no tab in them), for a run whose log names
no step (the A against A run of 2026-12-11 the counts' rule was read on, #1346):

    gh run download 48725985010 -R Calhooon/bsv-rs -n benchmark-evidence-Linux -D evidence
    python3 -I ab_tables_from_log.py evidence/bench-results/ab2.out 48725985010 > run_48725985010_ab.json
"""
import json
import re
import sys

STEP = "A/B attempt 2, the head then the base"
HEADER = re.compile(r"^A/B attempt ([12]) on (.+)$")
ROW = re.compile(r"^\| (.+?) \| ([0-9.]+) \| ([0-9.]+) \| [-+][0-9.]+% \| [A-Z ()0-9a-z<]+ \|$")


def main() -> None:
    log, run_id = sys.argv[1], sys.argv[2]
    attempts: list[dict] = []
    machine = None
    with open(log, encoding="utf-8") as lines:
        for raw in lines:
            parts = raw.rstrip("\n").split("\t", 2)
            if len(parts) == 1:
                text = parts[0]
            elif len(parts) != 3 or parts[1] != STEP:
                continue
            else:
                text = parts[2].split(" ", 1)[1] if " " in parts[2] else ""
            header = HEADER.match(text)
            if header:
                machine = header.group(2)
                attempts.append({"base": {}, "head": {}})
                continue
            row = ROW.match(text)
            if row and attempts:
                attempt = attempts[-1]
                attempt["base"][row.group(1)] = float(row.group(2))
                attempt["head"][row.group(1)] = float(row.group(3))
    if len(attempts) != 2 or attempts[0]["base"].keys() != attempts[1]["base"].keys():
        raise SystemExit(f"expected two tables of the same rows, read {len(attempts)}")
    json.dump(
        {
            "run": f"https://github.com/Calhooon/bsv-rs/actions/runs/{run_id}",
            "machine": machine,
            "rows": len(attempts[0]["base"]),
            "attempts": attempts,
        },
        sys.stdout,
        indent=1,
        sort_keys=True,
    )
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
