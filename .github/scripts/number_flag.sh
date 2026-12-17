#!/usr/bin/env bash
# The number engine's unstable flag `a8-numbers` (#514), built and tested by one text that both
# workflows run (#1183): features.yml's `tests (32-bit)` and `tests (a8-numbers)` jobs, and
# ci.yml's 32-bit shards when a pull request changes one of their sources
# (`affected_tests.py`'s `numbers`).
#
#   number_flag.sh unit-32 <target>              the number type's unit tests with the flag on
#                                                a 32-bit target
#   number_flag.sh suite [<cargo test word> ...]  the unit and integration suite with the flag
#                                                (`--no-run`: its build alone)
set -euo pipefail

case "${1:-}" in
  unit-32)
    if [ "$#" -ne 2 ]; then
      echo "number_flag.sh unit-32 <target>" >&2
      exit 2
    fi
    cargo test --target "$2" --no-default-features --features "transaction,a8-numbers,internal-test-doors" --lib --no-fail-fast -- primitives::number:: primitives::bignum script::spend::num_int::
    ;;
  suite)
    shift
    cargo test --features "full,http,websocket,a8-numbers,internal-test-doors" --lib --tests --no-fail-fast "$@"
    ;;
  *)
    echo "number_flag.sh unit-32 <target> | suite [<cargo test word> ...]" >&2
    exit 2
    ;;
esac
