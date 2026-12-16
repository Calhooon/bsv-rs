//! The pedantic group of Clippy is denied whole by `Cargo.toml`'s `[lints.clippy]` (#1369),
//! in every target: the library, its unit tests, the integration tests, the benches, the
//! examples and `build.rs`; the Clippy step of `ci.yml` runs with `-D warnings`, so a new
//! site of a pedantic lint in any target fails the build. The lints the slices of #1315 fixed
//! one by one (#1359, #1360, #1361, #1362, #1363, #1364, #1368) are held by the group since.
//!
//! This file holds what that rests on and nothing the compiler holds: the table denies the
//! group at a priority below its rows, allows each lint of `DECLINED` once with its reason on
//! the line above and names no other lint of the group; `src/lib.rs` denies the five of
//! `LIBRARY_DENIED` for the library (`cfg_attr(not(test), deny(..))`); no cargo configuration
//! file lowers a lint; and no source under `src/`, `tests/`, `benches/`, `examples/` or
//! `build.rs` lowers the group or a lint of it that the table does not decline, nor a source
//! under `src/` a lint of `LIBRARY_HELD`, by an `allow(..)` or an `expect(..)`, plain or inside
//! a `cfg_attr`, outer or inner, over one line or several, but at an outer site `ALLOWED`
//! names, each lint with its reason, the list held to exactly the allowances the tree carries. Read at the string level, with the readers of
//! `tests/support/lint_attributes.rs`: an attribute is read where it opens its line, so a
//! text of a test that opens a line with one is a row of `PLANTS`. `PEDANTIC` is the group as
//! the Clippy the gates name reads it, held to the gates' stable, so a new stable asks for the
//! group to be read again on it.
//!
//! The lint `missing_errors_doc` does not read a method of an `#[async_trait]` trait, whose
//! return the macro rewrites to a boxed future, nor a trait method returning `impl Future`, so
//! it cannot hold a public trait's methods. The last test holds them: every method of a public
//! trait in `docs/public-surface.txt` (the public surface tool's lines, held to the sources by
//! `tests/arch_public_surface_843.rs`, every feature's) that returns a `Result`, an alias of
//! one, or a future of one carries an `# Errors` section in its doc comment.
#![allow(clippy::expect_used, clippy::panic)] // Source reads are test assertions.

#[path = "support/lint_attributes.rs"]
mod lint_attributes;

use lint_attributes::{attributes, lint_table, names, reason_above, rows, rust_files};
use std::fs;
use std::path::{Path, PathBuf};

/// The Clippy toolchain `PEDANTIC` was read on: the stable `tools/gates/gates.toml` names.
const TOOLCHAIN: &str = "1.100.1";

/// The lints of the pedantic group on Clippy `TOOLCHAIN`, sorted, as
/// `clippy-driver -W help` lists the group.
const PEDANTIC: &[&str] = &[
    "assert_is_empty",
    "assigning_clones",
    "bool_to_int_with_if",
    "borrow_as_ptr",
    "case_sensitive_file_extension_comparisons",
    "cast_lossless",
    "cast_possible_truncation",
    "cast_possible_wrap",
    "cast_precision_loss",
    "cast_ptr_alignment",
    "cast_sign_loss",
    "checked_conversions",
    "cloned_instead_of_copied",
    "collapsible_else_if",
    "comparison_chain",
    "copy_iterator",
    "decimal_bitwise_operands",
    "default_trait_access",
    "doc_broken_link",
    "doc_comment_double_space_linebreaks",
    "doc_link_with_quotes",
    "doc_markdown",
    "duration_suboptimal_units",
    "elidable_lifetime_names",
    "enum_glob_use",
    "expl_impl_clone_on_copy",
    "explicit_deref_methods",
    "explicit_into_iter_loop",
    "explicit_iter_loop",
    "filter_map_next",
    "flat_map_option",
    "float_cmp",
    "fn_params_excessive_bools",
    "format_collect",
    "format_push_string",
    "if_not_else",
    "ignore_without_reason",
    "ignored_unit_patterns",
    "implicit_clone",
    "implicit_hasher",
    "inconsistent_struct_constructor",
    "index_refutable_slice",
    "inefficient_to_string",
    "inline_always",
    "into_iter_without_iter",
    "invalid_upcast_comparisons",
    "ip_constant",
    "items_after_statements",
    "iter_filter_is_ok",
    "iter_filter_is_some",
    "iter_not_returning_iterator",
    "iter_without_into_iter",
    "large_digit_groups",
    "large_futures",
    "large_stack_arrays",
    "large_types_passed_by_value",
    "linkedlist",
    "macro_use_imports",
    "manual_assert",
    "manual_assert_eq",
    "manual_bit_width",
    "manual_ilog2",
    "manual_instant_elapsed",
    "manual_is_power_of_two",
    "manual_is_variant_and",
    "manual_let_else",
    "manual_midpoint",
    "manual_string_new",
    "many_single_char_names",
    "map_unwrap_or",
    "match_bool",
    "match_same_arms",
    "match_wild_err_arm",
    "match_wildcard_for_single_variants",
    "maybe_infinite_iter",
    "mismatching_type_param_order",
    "missing_errors_doc",
    "missing_fields_in_debug",
    "missing_panics_doc",
    "must_use_candidate",
    "mut_mut",
    "naive_bytecount",
    "needless_bitwise_bool",
    "needless_continue",
    "needless_for_each",
    "needless_pass_by_value",
    "needless_raw_string_hashes",
    "no_effect_underscore_binding",
    "no_mangle_with_rust_abi",
    "non_std_lazy_statics",
    "nonminimal_bool",
    "option_as_ref_cloned",
    "option_option",
    "overly_complex_bool_expr",
    "ptr_as_ptr",
    "ptr_cast_constness",
    "ptr_offset_by_literal",
    "pub_underscore_fields",
    "range_minus_one",
    "range_plus_one",
    "redundant_closure_for_method_calls",
    "redundant_else",
    "ref_as_ptr",
    "ref_binding_to_reference",
    "ref_option",
    "ref_option_ref",
    "return_self_not_must_use",
    "same_functions_in_if_condition",
    "same_length_and_capacity",
    "self_only_used_in_recursion",
    "semicolon_if_nothing_returned",
    "should_panic_without_expect",
    "similar_names",
    "single_char_pattern",
    "single_match_else",
    "stable_sort_primitive",
    "str_split_at_newline",
    "string_add_assign",
    "struct_excessive_bools",
    "struct_field_names",
    "too_many_lines",
    "transmute_ptr_to_ptr",
    "trivially_copy_pass_by_ref",
    "unchecked_time_subtraction",
    "unicode_not_nfc",
    "uninlined_format_args",
    "unnecessary_box_returns",
    "unnecessary_debug_formatting",
    "unnecessary_join",
    "unnecessary_literal_bound",
    "unnecessary_semicolon",
    "unnecessary_trailing_comma",
    "unnecessary_wraps",
    "unnested_or_patterns",
    "unreadable_literal",
    "unsafe_derive_deserialize",
    "unused_async",
    "unused_async_trait_impl",
    "unused_self",
    "used_underscore_binding",
    "used_underscore_items",
    "verbose_bit_mask",
    "wildcard_imports",
    "with_capacity_zero",
    "zero_sized_map_values",
];

/// The lints the table allows, each with its reason on the line above its row.
const DECLINED: &[&str] = &[
    "struct_excessive_bools",
    "wildcard_imports",
    "format_push_string",
    "match_same_arms",
    "many_single_char_names",
    "option_option",
    "struct_field_names",
    "no_effect_underscore_binding",
    "used_underscore_binding",
    "unused_async_trait_impl",
    "cast_possible_truncation",
    "cast_sign_loss",
    "cast_possible_wrap",
    "cast_precision_loss",
    "too_many_lines",
];

/// The declined lints `src/lib.rs` denies for the library outside its unit tests: the narrowing
/// cast (#1197), the three other casts and the long function (#1369).
const LIBRARY_DENIED: &[&str] = &[
    "cast_possible_truncation",
    "cast_sign_loss",
    "cast_possible_wrap",
    "cast_precision_loss",
    "too_many_lines",
];

/// The declined lints `src/lib.rs` denies that only `ALLOWED` may lower under `src/`: the
/// narrowing cast, the fifth of `LIBRARY_DENIED`, is held by `tests/arch_narrowing_guard_1197.rs`.
const LIBRARY_HELD: &[&str] = &[
    "cast_sign_loss",
    "cast_possible_wrap",
    "cast_precision_loss",
    "too_many_lines",
];

/// The allowances of a held lint that a source keeps, each a file and one lint its allowance
/// names, the reason written beside the allowance. Of `LIBRARY_HELD` under `src/`: a cast whose
/// range is checked before it or follows from its operands (a varint's tier, an index of a JSON
/// number, a byte, a block height, a clamped timespan, a clock's millis, a fee's digit), and a
/// count, a size or a span in milliseconds compared or scored as a double, as the reference's
/// JavaScript number holds it. Of the group's other lints: a public
/// signature a fix would retype, the `serialize` of a serde adapter whose signature serde's
/// `with` fixes, a private constructor the public ones pass their values to, an `async`
/// function that awaits only under a feature, a `Result` kept where its lint's rewrite would
/// change a function's mutants, a switch whose fold reads `self`, the wordlists' array a
/// `const fn` builds, a measured `#[inline(always)]`, the cursor's flags passed as read and the
/// workflows' names read as written.
const ALLOWED: &[(&str, &str)] = &[
    ("src/auth/certificates/certificate_json.rs", "ref_option"),
    ("src/auth/certificates/certificate_json.rs", "ref_option"),
    ("src/auth/clients/fallback.rs", "unused_async"),
    ("src/auth/transports/http/payload.rs", "cast_sign_loss"),
    ("src/block/difficulty.rs", "cast_sign_loss"),
    ("src/block/difficulty.rs", "cast_sign_loss"),
    ("src/block/difficulty.rs", "cast_sign_loss"),
    ("src/compat/bip39/mnemonic.rs", "unnecessary_wraps"),
    ("src/compat/bip39/wordlists/mod.rs", "large_stack_arrays"),
    ("src/compat/ecies.rs", "unnecessary_wraps"),
    ("src/compat/ecies.rs", "unnecessary_wraps"),
    ("src/overlay/facilitators.rs", "cast_sign_loss"),
    ("src/overlay/facilitators/steak_body.rs", "cast_sign_loss"),
    (
        "src/overlay/host_reputation_tracker.rs",
        "cast_precision_loss",
    ),
    (
        "src/overlay/host_reputation_tracker.rs",
        "cast_precision_loss",
    ),
    (
        "src/overlay/host_reputation_tracker.rs",
        "cast_precision_loss",
    ),
    (
        "src/overlay/topic_broadcaster/off_chain.rs",
        "cast_sign_loss",
    ),
    ("src/primitives/bsv/polynomial.rs", "needless_pass_by_value"),
    ("src/script/cursor.rs", "inline_always"),
    ("src/script/spend/key_point.rs", "unused_self"),
    ("src/script/template.rs", "unused_async"),
    (
        "src/script/templates/pushdrop_wallet_unlock.rs",
        "needless_pass_by_value",
    ),
    ("src/storage/downloader.rs", "unused_async"),
    ("src/storage/upload_headers.rs", "cast_precision_loss"),
    ("src/storage/uploader.rs", "needless_pass_by_value"),
    ("src/storage/uploader.rs", "unused_async"),
    ("src/storage/uploader.rs", "unused_async"),
    ("src/storage/uploader.rs", "unused_async"),
    ("src/storage/uploader.rs", "unused_async"),
    (
        "src/transaction/beef_stream/cursor.rs",
        "fn_params_excessive_bools",
    ),
    ("src/transaction/fee_models/live_policy.rs", "unused_async"),
    (
        "src/transaction/transaction/sign_fee.rs",
        "cast_precision_loss",
    ),
    ("src/transaction/transaction/sign_fee.rs", "cast_sign_loss"),
    ("src/transaction/transaction/sign_fee.rs", "unused_async"),
    ("src/util/time.rs", "cast_sign_loss"),
    ("src/wallet/client.rs", "unused_async"),
    ("src/wallet/key_deriver.rs", "unnecessary_wraps"),
    ("src/wallet/proto_wallet.rs", "needless_pass_by_value"),
    (
        "src/wallet/substrates/http_json.rs",
        "needless_pass_by_value",
    ),
    (
        "src/wallet/substrates/http_wire.rs",
        "needless_pass_by_value",
    ),
    ("src/wallet/types.rs", "ref_option"),
    ("src/wallet/types.rs", "ref_option"),
    ("src/wallet/types/json_forms.rs", "ref_option"),
    ("src/wallet/types/json_forms.rs", "ref_option"),
    ("src/wallet/types/json_forms.rs", "ref_option"),
    ("src/wallet/wire/encoding.rs", "inline_always"),
    ("src/wallet/wire/processor.rs", "unnecessary_wraps"),
    (
        "tests/arch_ci_sibling_judge_97.rs",
        "case_sensitive_file_extension_comparisons",
    ),
    ("tests/wallet_txid_migration_843w1.rs", "ref_option"),
    ("tests/wallet_txid_migration_843w1.rs", "ref_option"),
];

/// The texts of a test that open a line as an attribute does and are no attribute of its
/// own, each its file and the attribute's text as `attributes` reads it.
const PLANTS: &[(&str, &str)] = &[(
    "tests/arch_narrowing_guard_1197.rs",
    "#![allow(clippy::pedantic)]\\n\";",
)];

/// The files of a cargo configuration, which could pass a lint's level to every build.
const CARGO_CONFIGS: &[&str] = &[".cargo/config.toml", ".cargo/config"];

/// The refusals of the table: the group denied once below its rows, each declined lint
/// `"allow"` once with a reason above it, no other lint of the group named.
fn table_refusals(table: &str) -> Vec<String> {
    let rows = rows(table);
    let mut errors = Vec::new();
    let group: Vec<&str> = rows
        .iter()
        .filter(|(_, key, _)| key == "pedantic")
        .map(|(line, _, _)| table.lines().nth(*line).unwrap_or("").trim())
        .collect();
    if group != ["pedantic = { level = \"deny\", priority = -1 }"] {
        errors.push(format!(
            "the group is {group:?}, not one `pedantic = {{ level = \"deny\", priority = -1 }}`"
        ));
    }
    for lint in DECLINED {
        let found: Vec<_> = rows.iter().filter(|(_, key, _)| key == lint).collect();
        match found.as_slice() {
            [(line, _, level)] => {
                if level != "allow" || table.lines().nth(*line).is_some_and(|l| l.contains('{')) {
                    errors.push(format!("{lint} is not a plain \"allow\""));
                }
                if reason_above(table, *line).is_none() {
                    errors.push(format!("{lint} has no reason on the line above it"));
                }
            }
            [] => errors.push(format!("{lint} is not in the table")),
            _ => errors.push(format!("{lint} is written {} times", found.len())),
        }
    }
    for (_, key, level) in &rows {
        if PEDANTIC.contains(&key.as_str()) && !DECLINED.contains(&key.as_str()) {
            errors.push(format!(
                "{key} is \"{level}\" in the table, a lint the group denies"
            ));
        }
    }
    errors
}

/// The lints the library's denials in a crate root's text name, sorted: each attribute
/// `#![cfg_attr(not(test), deny(..))]` read for the names of `DECLINED`.
fn library_denied(lib: &str) -> Vec<String> {
    let mut out: Vec<String> = attributes(lib)
        .into_iter()
        .filter(|(_, body)| {
            let body = body.replace("( ", "(");
            body.starts_with("#![cfg_attr(not(test), deny(")
        })
        .flat_map(|(_, body)| {
            DECLINED
                .iter()
                .filter(move |lint| names(&body, lint))
                .map(|lint| (*lint).to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    out.sort();
    out
}

/// The lints a lowering may not name: the group's lints the table does not decline, and in a
/// source under `src/` the lints of `LIBRARY_HELD`.
fn held(in_src: bool) -> Vec<&'static str> {
    PEDANTIC
        .iter()
        .copied()
        .filter(|lint| !DECLINED.contains(lint) || (in_src && LIBRARY_HELD.contains(lint)))
        .collect()
}

/// The allowances in a text that lower the group or a held lint: an `allow(` or `expect(`
/// naming one, with its line, its text and the held lints it names; `in_src` for a source
/// under `src/`.
fn lowerings(text: &str, in_src: bool) -> Vec<(usize, String, Vec<&'static str>)> {
    let held = held(in_src);
    attributes(text)
        .into_iter()
        .filter(|(_, body)| body.contains("allow(") || body.contains("expect("))
        .filter_map(|(line, body)| {
            let lints: Vec<&str> = held.iter().copied().filter(|l| names(&body, l)).collect();
            (names(&body, "pedantic") || !lints.is_empty()).then_some((line, body, lints))
        })
        .collect()
}

/// Whether a lowering is an allowance the list accepts: an outer attribute, no group, a reason
/// written, and the file and each held lint it names a row of `allowed`.
fn accepted(shown: &str, body: &str, lints: &[&str], allowed: &[(&str, &str)]) -> bool {
    !lints.is_empty()
        && !body.starts_with("#![")
        && !names(body, "pedantic")
        && body.contains("reason =")
        && lints.iter().all(|lint| allowed.contains(&(shown, lint)))
}

/// The stable toolchain the gates' table names, from its `stable = "..."` line.
fn gates_stable(gates: &str) -> Option<&str> {
    gates
        .lines()
        .find_map(|line| line.trim().strip_prefix("stable = "))
        .map(|value| value.trim().trim_matches('"'))
}

#[test]
fn the_table_denies_the_pedantic_group_and_declines_each_lint_once_1369() {
    let manifest = fs::read_to_string("Cargo.toml").expect("Cargo.toml");
    let errors = table_refusals(lint_table(&manifest));
    assert!(
        errors.is_empty(),
        "the lint table denies the pedantic group and declines each lint once, with its reason:\n{}",
        errors.join("\n")
    );
}

#[test]
fn the_library_denies_the_casts_and_the_long_function_1369() {
    let lib = fs::read_to_string("src/lib.rs").expect("src/lib.rs");
    let mut expected: Vec<String> = LIBRARY_DENIED.iter().map(|s| (*s).to_string()).collect();
    expected.sort();
    assert_eq!(
        library_denied(&lib),
        expected,
        "src/lib.rs denies for the library, outside its unit tests, the declined lints that hold it"
    );
    let clippy = fs::read_to_string("clippy.toml").expect("clippy.toml");
    assert!(
        clippy
            .lines()
            .any(|line| line.trim() == "too-many-lines-threshold = 60"),
        "clippy.toml bounds a function of the library at 60 lines"
    );
}

#[test]
fn no_cargo_configuration_names_a_lint_1369() {
    for path in CARGO_CONFIGS {
        if let Ok(text) = fs::read_to_string(path) {
            assert!(
                !text.contains("clippy") && !text.contains("rustflags"),
                "{path} passes flags to every build, a lint's level among them"
            );
        }
    }
}

#[test]
fn the_pedantic_lints_were_read_on_the_gates_stable_1369() {
    let gates = fs::read_to_string("tools/gates/gates.toml").expect("tools/gates/gates.toml");
    let stable = gates_stable(&gates).expect("tools/gates/gates.toml names CI's stable");
    assert_eq!(
        stable, TOOLCHAIN,
        "CI's stable moved: read the pedantic group again on it (`clippy-driver -W help`), \
         then move PEDANTIC and TOOLCHAIN"
    );
    let mut sorted = PEDANTIC.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, PEDANTIC, "PEDANTIC is sorted, each lint once");
    for lint in DECLINED.iter().chain(LIBRARY_DENIED) {
        assert!(PEDANTIC.contains(lint), "{lint} is a lint of the group");
    }
}

#[test]
fn no_source_lowers_the_pedantic_group_1369() {
    let mut files = Vec::new();
    for dir in ["src", "tests", "benches", "examples"] {
        rust_files(Path::new(dir), &mut files);
    }
    files.push(PathBuf::from("build.rs"));
    files.sort();
    for floor in [
        "src/lib.rs",
        "tests/arch_pedantic_style_denied_1359.rs",
        "benches/script_bench.rs",
        "examples/quickstart.rs",
    ] {
        assert!(
            files.iter().any(|path| path == Path::new(floor)),
            "the walk reads the tree's sources, {floor} among them"
        );
    }
    let mut errors = Vec::new();
    let mut allowed: Vec<(String, String)> = Vec::new();
    let mut planted: Vec<(String, String)> = Vec::new();
    for path in &files {
        let text = fs::read_to_string(path).expect("a source file");
        let shown = path.display().to_string().replace('\\', "/");
        for (line, body, lints) in lowerings(&text, shown.starts_with("src/")) {
            if PLANTS.contains(&(shown.as_str(), body.as_str())) {
                planted.push((shown.clone(), body));
            } else if accepted(&shown, &body, &lints, ALLOWED) {
                allowed.extend(
                    lints
                        .iter()
                        .map(|lint| (shown.clone(), (*lint).to_string())),
                );
            } else {
                errors.push(format!("{shown}:{line}: {body}"));
            }
        }
    }
    assert!(
        errors.is_empty(),
        "an allowance lowers the pedantic group the table of Cargo.toml denies (#1369):\n{}",
        errors.join("\n")
    );
    allowed.sort();
    let mut expected: Vec<(String, String)> = ALLOWED
        .iter()
        .map(|(path, lint)| ((*path).to_string(), (*lint).to_string()))
        .collect();
    expected.sort();
    assert_eq!(
        allowed, expected,
        "the allowances of a lint of the group are the sites ALLOWED names, each with its reason"
    );
    let plants: Vec<(String, String)> = PLANTS
        .iter()
        .map(|(path, body)| ((*path).to_string(), (*body).to_string()))
        .collect();
    assert_eq!(planted, plants, "each text PLANTS names is in its file");
}

/// The table as this change writes it, for the plants below.
fn good_table() -> String {
    let mut table = String::from(
        "\nunwrap_used = \"deny\"\n# a\npedantic = { level = \"deny\", priority = -1 }\n",
    );
    for lint in DECLINED {
        table.push_str(&format!("# why {lint}\n{lint} = \"allow\"\n"));
    }
    table
}

#[test]
fn the_table_reader_refuses_each_planted_fault_1369() {
    let good = good_table();
    assert_eq!(table_refusals(&good), Vec::<String>::new());
    let warned = good.replace(
        "level = \"deny\", priority = -1",
        "level = \"warn\", priority = -1",
    );
    assert_eq!(table_refusals(&warned).len(), 1, "the group at warn");
    let above = good.replace("priority = -1", "priority = 1");
    assert_eq!(table_refusals(&above).len(), 1, "the group above its rows");
    let absent = good.replace("pedantic = { level = \"deny\", priority = -1 }\n", "");
    assert_eq!(table_refusals(&absent).len(), 1, "no group");
    let twice = format!("{good}pedantic = {{ level = \"deny\", priority = -1 }}\n");
    assert_eq!(table_refusals(&twice).len(), 1, "the group twice");
    let no_reason = good.replace("# why option_option\n", "");
    assert_eq!(
        table_refusals(&no_reason),
        ["option_option has no reason on the line above it"]
    );
    let missing = good.replace("# why too_many_lines\ntoo_many_lines = \"allow\"\n", "");
    assert_eq!(
        table_refusals(&missing),
        ["too_many_lines is not in the table"]
    );
    let denied = good.replace(
        "wildcard_imports = \"allow\"",
        "wildcard_imports = \"warn\"",
    );
    assert_eq!(
        table_refusals(&denied).len(),
        1,
        "a declined lint not allowed"
    );
    let ranked = good.replace(
        "struct_field_names = \"allow\"",
        "struct_field_names = { level = \"allow\", priority = -2 }",
    );
    assert_eq!(
        table_refusals(&ranked).len(),
        1,
        "a declined lint below the group"
    );
    let lowered = format!("{good}# a reason\nsimilar_names = \"allow\"\n");
    assert_eq!(
        table_refusals(&lowered),
        ["similar_names is \"allow\" in the table, a lint the group denies"]
    );
    let shown = format!("{good}doc_markdown = {{ level = \"warn\", priority = 0 }}\n");
    assert_eq!(
        table_refusals(&shown).len(),
        1,
        "a held lint lowered to warn"
    );
    let nursery = format!("{good}use_self = \"allow\"\n");
    assert_eq!(
        table_refusals(&nursery),
        Vec::<String>::new(),
        "a lint outside the group"
    );
}

#[test]
fn the_library_reader_reads_each_denial_1369() {
    let lib = "#![cfg_attr(not(test), deny(clippy::cast_possible_truncation))]\n\
               #![cfg_attr(\n    not(test),\n    deny(\n        clippy::cast_sign_loss,\n        \
               clippy::too_many_lines\n    )\n)]\n";
    assert_eq!(
        library_denied(lib),
        [
            "cast_possible_truncation",
            "cast_sign_loss",
            "too_many_lines"
        ]
    );
    for not_the_library in [
        "#![deny(clippy::cast_sign_loss)]",
        "#![cfg_attr(test, deny(clippy::cast_sign_loss))]",
        "#![cfg_attr(not(test), warn(clippy::cast_sign_loss))]",
        "// #![cfg_attr(not(test), deny(clippy::cast_sign_loss))]",
        "#![cfg_attr(not(test), deny(clippy::cast_sign_loss_other))]",
    ] {
        assert_eq!(
            library_denied(not_the_library),
            Vec::<String>::new(),
            "{not_the_library}"
        );
    }
}

#[test]
fn the_scanner_finds_each_form_of_a_lowering_1369() {
    let refused = [
        "#[allow(clippy::if_not_else)]\nfn f() {}",
        "#[allow(\n    clippy::cast_lossless,\n    reason = \"a widening\"\n)]\nfn f() {}",
        "#![allow(clippy::uninlined_format_args)]",
        "#[expect(clippy::map_unwrap_or)]\nfn f() {}",
        "#[cfg_attr(all(), allow(clippy::redundant_else))]\nfn f() {}",
        "#![allow(clippy::pedantic)]",
        "#[allow(clippy::pedantic, reason = \"r\")]\nfn f() {}",
        "/// A doc comment.\n#[allow(clippy::doc_markdown)]\nfn f() {}",
        "fn f() {\n    #[allow(clippy::semicolon_if_nothing_returned)]\n    let x = 1;\n}",
        "#[allow(\n    clippy::cast_possible_truncation, // see [the guard]\n    clippy::if_not_else\n)]\nfn f() {}",
        "#[allow(clippy::inline_always, reason = \"measured\")]\n#[inline(always)]\nfn f() {}",
        "#[expect(clippy::unused_async, reason = \"public\")]\npub async fn f() {}",
        "#[cfg_attr(not(feature = \"http\"), allow(clippy::unused_async))]\npub async fn f() {}",
        "mod m {\n    #![allow(clippy::needless_raw_string_hashes)]\n}",
        "macro_rules! m {\n    ($($e:expr),*) => { 0 $( + { #[allow(clippy::map_unwrap_or)] let v = $e; v } )* };\n}",
        "fn f() { let s = \"a\"; #[expect(clippy::if_not_else, reason = \"r\")] let t = 1; }",
        "macro_rules! m { () => { let q = '\"'; #[allow(clippy::if_not_else)] let x = 1; } }",
    ];
    for text in refused {
        for in_src in [false, true] {
            assert_eq!(
                lowerings(text, in_src).len(),
                1,
                "a lowering not found in {text:?}"
            );
        }
    }
    let library = [
        "#[allow(clippy::too_many_lines)]\nfn f() {}",
        "mod m {\n    #![allow(clippy::too_many_lines)]\n}",
        "#[allow(clippy::cast_sign_loss, reason = \"r\")]\nfn f() {}",
        "#[cfg_attr(not(test), expect(clippy::cast_possible_wrap))]\nfn f() {}",
        "#![allow(\n    clippy::cast_precision_loss,\n    reason = \"r\"\n)]",
    ];
    for text in library {
        assert_eq!(
            lowerings(text, true).len(),
            1,
            "a library lowering in {text:?}"
        );
        assert!(
            lowerings(text, false).is_empty(),
            "a lowering read in {text:?}"
        );
    }
    let passed = [
        "// #[allow(clippy::if_not_else)]\nfn f() {}",
        "#[allow(clippy::cast_lossless_other)]\nfn f() {}",
        "#[allow(clippy::float_cmp_const)]\nfn f() {}",
        "#[allow(clippy::needless_pass_by_ref_mut)]\nfn f() {}",
        "#[allow(clippy::too_many_arguments)]\nfn f() {}",
        "#![cfg_attr(not(test), deny(clippy::if_not_else))]",
        "#[allow(clippy::cast_possible_truncation, reason = \"bounded\")]\nfn f() {}",
        "    \"#[allow(clippy::if_not_else)]\\n\",",
        "let s = \"x #[allow(clippy::if_not_else)]\";",
        "let s = \"a \\\" #[allow(clippy::if_not_else)]\";",
    ];
    for text in passed {
        for in_src in [false, true] {
            assert!(
                lowerings(text, in_src).is_empty(),
                "a lowering read in {text:?}"
            );
        }
    }
    let allowed = [("src/x.rs", "similar_names")];
    let one = ["similar_names"];
    let with_reason = "#[allow(clippy::similar_names, reason = \"r\")]";
    assert!(accepted("src/x.rs", with_reason, &one, &allowed));
    assert!(!accepted(
        "src/x.rs",
        "#[allow(clippy::similar_names)]",
        &one,
        &allowed
    ));
    assert!(!accepted("src/y.rs", with_reason, &one, &allowed));
    let two = "#[allow(clippy::similar_names, clippy::if_not_else, reason = \"r\")]";
    assert!(!accepted(
        "src/x.rs",
        two,
        &["similar_names", "if_not_else"],
        &allowed
    ));
    let grouped = "#[allow(clippy::similar_names, clippy::pedantic, reason = \"r\")]";
    assert!(!accepted("src/x.rs", grouped, &one, &allowed));
    let both = [
        ("src/x.rs", "cast_sign_loss"),
        ("src/x.rs", "cast_precision_loss"),
    ];
    let casts = ["cast_precision_loss", "cast_sign_loss"];
    let listed = "#[allow(clippy::cast_precision_loss, clippy::cast_sign_loss, reason = \"r\")]";
    assert!(accepted("src/x.rs", listed, &casts, &both));
    assert!(!accepted("src/x.rs", listed, &casts, &both[..1]));
    let inner = "#![allow(clippy::cast_sign_loss, reason = \"r\")]";
    assert!(!accepted("src/x.rs", inner, &["cast_sign_loss"], &both));
}

/// The return type a surface item's signature names: the text after its last `->` outside
/// brackets, up to a `where`. `None` for an item returning nothing.
fn return_type(item: &str) -> Option<&str> {
    let bytes = item.as_bytes();
    let mut depth: i64 = 0;
    let mut arrow = None;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'-' if bytes.get(i + 1) == Some(&b'>') => {
                if depth == 0 {
                    arrow = Some(i + 2);
                }
                i += 1;
            }
            b'(' | b'<' | b'[' => depth += 1,
            b')' | b'>' | b']' => depth -= 1,
            _ => {}
        }
        i += 1;
    }
    let ret = item[arrow?..].trim();
    Some(ret.split(" where ").next().unwrap_or(ret).trim())
}

/// The last segment of the path a type opens with, after a future's `Output = ` if it names one.
fn head_name(ty: &str) -> &str {
    let ty = ty.rsplit("Future<Output = ").next().unwrap_or(ty);
    let path: &str = ty
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == ':'))
        .next()
        .unwrap_or("");
    path.rsplit("::").next().unwrap_or(path)
}

/// The surface's cells of an item line: file under `src/`, container, item.
fn surface_rows() -> Vec<(String, String, String)> {
    let text = fs::read_to_string("docs/public-surface.txt").expect("docs/public-surface.txt");
    text.lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('\t').collect();
            (cells.len() == 4).then(|| (cells[0].into(), cells[1].into(), cells[3].into()))
        })
        .collect()
}

/// The names that stand for a `Result`: `Result` and each public alias whose type is one.
fn result_names(rows: &[(String, String, String)]) -> Vec<String> {
    let mut out = vec!["Result".to_string()];
    for (_, _, item) in rows {
        if let Some(rest) = item.strip_prefix("pub type ") {
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            let value = rest.split_once(" = ").map_or("", |(_, value)| value);
            if head_name(value) == "Result" {
                out.push(name);
            }
        }
    }
    out
}

/// The identifier a text opens with.
fn ident(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    &text[..end]
}

/// Whether a method's doc comment in a source text carries `# Errors`: the trait is found by its
/// head, the method by `fn <name>` after it, and the doc lines and attributes above it read.
fn method_documents_errors(text: &str, trait_name: &str, method: &str) -> Option<bool> {
    let lines: Vec<&str> = text.lines().collect();
    let opens = |line: &str, word: &str, name: &str| {
        let code = line.split("//").next().unwrap_or("");
        let needle = format!("{word} ");
        code.match_indices(&needle).any(|(at, _)| {
            !code[..at].ends_with(|c: char| c.is_ascii_alphanumeric() || c == '_')
                && ident(&code[at + needle.len()..]) == name
        })
    };
    let head = lines
        .iter()
        .position(|line| opens(line, "trait", trait_name))?;
    let at = head
        + lines[head..]
            .iter()
            .position(|line| opens(line, "fn", method))?;
    let mut errors = false;
    for line in lines[..at].iter().rev() {
        let line = line.trim();
        if line.starts_with("///") {
            errors |= line == "/// # Errors";
        } else if line.is_empty()
            || line.starts_with("//")
            || line.ends_with(';')
            || line.ends_with('{')
            || line.ends_with('}')
        {
            break;
        }
    }
    Some(errors)
}

/// Each public trait method of the surface that returns a `Result`, as `file`, trait, method.
fn fallible_trait_methods(rows: &[(String, String, String)]) -> Vec<(String, String, String)> {
    let names = result_names(rows);
    rows.iter()
        .filter_map(|(file, container, item)| {
            let trait_name = ident(container.strip_prefix("trait ")?);
            let signature = item.strip_prefix("async ").unwrap_or(item);
            let method = ident(signature.strip_prefix("fn ")?);
            let ret = return_type(item)?;
            names.iter().any(|name| name == head_name(ret)).then(|| {
                (
                    format!("src/{file}"),
                    trait_name.to_string(),
                    method.to_string(),
                )
            })
        })
        .collect()
}

#[test]
fn every_fallible_public_trait_method_documents_its_errors_1362() {
    let rows = surface_rows();
    let methods = fallible_trait_methods(&rows);
    for (trait_name, method) in [
        ("WalletInterface", "get_public_key"),
        ("Broadcaster", "broadcast"),
        ("ChainTracker", "mining_tip"),
        ("AsyncByteSource", "next_chunk"),
        ("SocketIoSink", "send_socketio"),
    ] {
        assert!(
            methods
                .iter()
                .any(|(_, t, m)| t == trait_name && m == method),
            "{trait_name}::{method} is read as a fallible trait method"
        );
    }
    let mut missing = Vec::new();
    for (file, trait_name, method) in &methods {
        let text = fs::read_to_string(file).expect("a surface file");
        match method_documents_errors(&text, trait_name, method) {
            Some(true) => {}
            Some(false) => missing.push(format!("{file}: {trait_name}::{method}")),
            None => missing.push(format!("{file}: {trait_name}::{method} not found")),
        }
    }
    assert!(
        missing.is_empty(),
        "a public trait method that returns a Result carries `# Errors` (#1362), the lint does \
         not read it:\n{}",
        missing.join("\n")
    );
}
