### Release: the tag's run drops the parts that gate nothing new

- **What changed.** `release.yml` no longer calls `docs.yml`, `msrv.yml`, `machete.yml` and `bench.yml`, runs no `front-pages` job, and does not run the page script's tests a second time inside `page`. The publish waits for `ci.yml`, `features.yml`, `advisories`, `release-checks.yml` and the signing.
- **Why nothing is lost.** On a tag `ci.yml` still runs the workflow lint and the page script's tests (`weekly checks`) and the two builds on the minimum compiler (`checks`). A test now holds those two builds in `checks` and refuses a condition that skips them at a tag, and another holds `Cargo.toml` to `rust-version = "1.88"`, which `msrv.yml` read. The unused-dependency check could not fail its run, and the benchmark build, the scoreboard and the front pages' check never held the publish. The five workflows stay and are dispatched by hand; `front-pages.yml` is the last act of a release sitting (`RELEASING.md` steps 4, 5 and 24).

Migration: none. No code, public item, wire form, verdict, derivation or error text moves.
