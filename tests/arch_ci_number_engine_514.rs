//! #514: the hosted 32-bit job of `features.yml` runs the number engine on
//! `i686-unknown-linux-gnu`: its unit tests with the differential doors
//! `internal-test-doors` builds, after the width check, and, in a release
//! build, the 32-bit transform's long rows, the divide's top rung on long
//! operands and the memory the multiply and the divide hold there.

use std::fs;

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The number type's unit tests with the doors, on the 32-bit target.
const UNIT_32: &str = "cargo test --target \"$TARGET_32\" --no-default-features --features \"transaction,internal-test-doors\" --lib --no-fail-fast -- primitives::number:: primitives::number_oracle:: primitives::bignum script::spend::num_int::";

#[test]
fn the_32_bit_job_runs_the_number_type_s_unit_tests_with_the_doors_514() {
    let features = read(".github/workflows/features.yml");
    let job = features
        .split("\n  tests-32-bit:\n")
        .nth(1)
        .expect("features.yml has the `tests-32-bit` job");
    let job = job.split("\n  tests-").next().unwrap_or(job);
    let line = format!("        run: |\n          {UNIT_32}\n");
    assert!(job.contains(&line), "the 32-bit job lacks `{line}`");
    assert!(
        job.find("pointers are 32 bits wide") < job.find(&line),
        "the width is asserted before the number type's tests run"
    );
}

/// The 32-bit transform's long rows and the divide's top rung on long operands
/// are ignored in a plain run, so the hosted 32-bit job names them, with the
/// memory of the multiply and of the divide there (the divide's long classes
/// ignored too, and named); each name is a test of the tree.
#[test]
fn the_32_bit_job_runs_the_transform_s_long_rows_and_its_memory_514() {
    let features = read(".github/workflows/features.yml");
    let job = features
        .split("\n  tests-32-bit:\n")
        .nth(1)
        .expect("features.yml has the `tests-32-bit` job");
    let job = job.split("\n  tests-").next().unwrap_or(job);
    let build = "cargo test --release --target \"$TARGET_32\" --no-default-features --features \"transaction,internal-test-doors\"";
    // (the ignored unit test, the file that holds it)
    let rows = [
        (
            "the_32_bit_residue_rows_from_2_17_to_2_23_agree_514",
            "src/primitives/number/large/ntt32_tests.rs",
        ),
        (
            "the_products_at_the_split_above_2_23_agree_514",
            "src/primitives/number/large/ntt32_tests.rs",
        ),
        (
            "the_top_rung_to_a_quarter_mebibyte_is_num_bigints_514",
            "src/primitives/number/large/div/newton_tests.rs",
        ),
    ];
    let binaries = [
        "number_mul_peak_514",
        "number_mul_peak_ntt_514",
        "number_div_peak_514",
        "script_budget_before_allocation_348",
    ];
    let names: Vec<&str> = rows.iter().map(|(name, _)| *name).collect();
    let long = format!(
        "{build} --lib --no-fail-fast -- --ignored {}\n",
        names.join(" ")
    );
    let memory = format!(
        "{build} --test {} --no-fail-fast\n",
        binaries.join(" --test ")
    );
    let long_divide = "a_long_divide_holds_at_most_step_peak_div_514";
    let divide =
        format!("{build} --test number_div_peak_514 --no-fail-fast -- --ignored {long_divide}\n");
    assert!(job.contains(&long), "the 32-bit job lacks `{long}`");
    assert!(job.contains(&memory), "the 32-bit job lacks `{memory}`");
    assert!(job.contains(&divide), "the 32-bit job lacks `{divide}`");
    for (name, file) in rows {
        let tests = read(file);
        let at = tests.find(&format!("fn {name}()"));
        assert!(at.is_some(), "no test `{name}` in {file}");
        let before = &tests[..at.unwrap_or(0)];
        let attributes = before.rsplit("\n\n").next().unwrap_or("");
        assert!(attributes.contains("#[ignore"), "`{name}` is not ignored");
    }
    let peak = read("tests/number_div_peak_514.rs");
    assert!(
        peak.contains(&format!("fn {long_divide}()")),
        "no test `{long_divide}`"
    );
}
