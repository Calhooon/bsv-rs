#!/usr/bin/env python3
"""Which proofs the `proof` job runs, read from a pull request's labels and body.

The label `lint` asks for P2 (the per-lint cell check) and P3 (the mutant listing check); the
label `cut` asks for P3 alone, with the cut's two kinds (`moved-to-helper`, `new-function`): a
check of a cut's statement order is a later change, and the plan says so when it prints. With
neither label nothing runs and the job is green.
The body declares what a check may see move, one line each:

  Proof-lints: uninlined_format_args, if_not_else
  Proof-mutant-kinds: delete-not, swap-eq-ne

A lint label with no `Proof-lints:` line is refused (P2 would have nothing to hold the slice
to). Names are checked for their alphabet here; P2 and P3 refuse a name they do not know.

Usage: LABELS=a,b BODY=... proof_plan.py OUTPUT_FILE
Writes `lint=`, `cut=`, `lints=`, `kinds=` lines (the step output form) and prints the plan.
"""

import os
import re
import sys

LINTS = re.compile(r"^\s*Proof-lints:\s*(.*?)\s*$", re.MULTILINE)
KINDS = re.compile(r"^\s*Proof-mutant-kinds:\s*(.*?)\s*$", re.MULTILINE)
LINT_NAME = re.compile(r"^(clippy::)?[a-z][a-z0-9_]*$")
KIND_NAME = re.compile(r"^[a-z][a-z-]*$")
CUT_KINDS = ("moved-to-helper", "new-function")


def names(pattern, body, alphabet, what):
    found = []
    for line in pattern.findall(body or ""):
        for name in (part.strip() for part in line.split(",")):
            if not name:
                continue
            if not alphabet.match(name):
                raise ValueError(f"a {what} that is not a name: {name!r}")
            found.append(name)
    return found


def plan(labels, body):
    labels = {label.strip() for label in (labels or "").split(",") if label.strip()}
    lint, cut = "lint" in labels, "cut" in labels
    lints = names(LINTS, body, LINT_NAME, "lint")
    kinds = names(KINDS, body, KIND_NAME, "mutant kind")
    if lint and not lints:
        raise ValueError("the label `lint` asks for P2, but the body has no `Proof-lints:` line")
    if cut:
        kinds += [kind for kind in CUT_KINDS if kind not in kinds]
    return {
        "lint": "true" if lint else "false",
        "cut": "true" if cut else "false",
        "lints": ",".join(lints),
        "kinds": ",".join(kinds),
    }


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    try:
        chosen = plan(os.environ.get("LABELS", ""), os.environ.get("BODY", ""))
    except ValueError as error:
        print(f"proof: {error}")
        return 1
    runs = []
    if chosen["lint"] == "true":
        runs += ["P2 (lints: " + chosen["lints"] + ")"]
    if chosen["lint"] == "true" or chosen["cut"] == "true":
        runs += ["P3 (kinds: " + (chosen["kinds"] or "none") + ")"]
    if chosen["cut"] == "true":
        runs += ["no extraction check (a later change)"]
    print("proof: runs " + "; ".join(runs) if runs else "proof: no label asks for a proof: nothing runs")
    with open(argv[0], "a", encoding="utf-8") as handle:
        for key, value in chosen.items():
            handle.write(f"{key}={value}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
