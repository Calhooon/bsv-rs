"""P3, the mutant listing check, against planted faults and honest changes.

The faults: a comparison moved into a macro (`manual_assert`'s fix: cargo-mutants makes no
mutant inside a macro's arguments, so the comparison's mutants vanish), a declared kind in a
file the pull request does not touch, a mutant that vanishes from a cut without reappearing in
a helper. The honest changes: positions and lifetime names moved, the L1 slice's measured
delta under its declared kinds, a body cut into a helper.
"""

import contextlib
import io
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import proof_mutant_listing as p3  # noqa: E402

BASE = """\
src/primitives/bignum.rs:120:12: replace > with < in BigNumber::to_bytes_be
src/primitives/bignum.rs:120:12: replace > with == in BigNumber::to_bytes_be
src/primitives/bignum.rs:118:5: replace BigNumber::to_bytes_be -> Vec<u8> with vec![]
src/script/spend/flow.rs:301:12: delete ! in Spend::op_nop4_to_nop8
src/wallet/wire/transceiver_actions.rs:88:20: replace != with == in WalletWireTransceiver<T>::create_action
src/script/spend/arithmetic_room.rs:44:9: delete match arm [one] in describe
src/transaction/beef/parse.rs:200:9: replace Beef::parse<'a> -> Result<Beef<'a>, Error> with Ok(Default::default())
src/transaction/beef/parse.rs:210:20: replace < with > in Beef::parse
src/transaction/beef/parse.rs:212:20: delete ! in Beef::parse
"""


def listing(text):
    return p3.read_listing(text)


def judge(head, declared, files=None, base=BASE):
    return p3.judge(listing(base), listing(head), declared, files)[0]


def without(text, *needles):
    lines = text.splitlines(keepends=True)
    return "".join(line for line in lines if not any(n in line for n in needles))


class PlantedFaults(unittest.TestCase):
    def test_a_comparison_moved_into_a_macro_is_refused(self):
        head = without(BASE, "replace > with")
        refusals = judge(head, ["delete-not", "delete-match-arm", "swap-eq-ne"])
        self.assertEqual(
            sorted(refusals),
            [
                "vanished: src/primitives/bignum.rs: replace > with < in BigNumber::to_bytes_be",
                "vanished: src/primitives/bignum.rs: replace > with == in BigNumber::to_bytes_be",
            ],
        )

    def test_a_declared_kind_in_a_file_the_pull_request_does_not_touch_is_refused(self):
        head = without(BASE, "delete ! in Spend")
        refusals = judge(head, ["delete-not"], files={"src/error.rs"})
        self.assertEqual(len(refusals), 1, refusals)
        self.assertIn("a file the pull request does not touch", refusals[0])

    def test_an_undeclared_kind_is_refused(self):
        head = without(BASE, "delete match arm")
        refusals = judge(head, ["delete-not"])
        self.assertEqual(
            refusals,
            ["vanished: src/script/spend/arithmetic_room.rs: delete match arm [one] in describe"],
        )

    def test_a_mutant_vanishing_from_a_cut_without_reappearing_is_refused(self):
        head = without(BASE, "replace < with > in Beef::parse") + (
            "src/transaction/beef/parse.rs:230:5: replace check_header -> Result<(), Error> with Ok(())\n"
        )
        refusals = judge(head, ["moved-to-helper", "new-function"])
        self.assertEqual(
            refusals, ["vanished: src/transaction/beef/parse.rs: replace < with > in Beef::parse"]
        )

    def test_a_mutant_appearing_in_an_old_function_is_refused(self):
        head = BASE + "src/transaction/beef/parse.rs:213:20: replace == with != in Beef::parse\n"
        refusals = judge(head, ["new-function", "moved-to-helper"])
        self.assertEqual(
            refusals, ["appeared: src/transaction/beef/parse.rs: replace == with != in Beef::parse"]
        )


class HonestChanges(unittest.TestCase):
    def test_positions_and_lifetime_names_moved_pass_with_nothing_declared(self):
        head = (
            BASE.replace(":120:12:", ":131:16:")
            .replace("Beef::parse<'a> -> Result<Beef<'a>, Error>", "Beef::parse -> Result<Beef<'_>, Error>")
        )
        self.assertEqual(judge(head, []), [])

    def test_the_style_slice_delta_passes_under_its_declared_kinds(self):
        head = without(BASE, "delete ! in Spend", "delete match arm").replace(
            "replace != with == in WalletWireTransceiver<T>::create_action",
            "replace == with != in WalletWireTransceiver<T>::create_action",
        )
        files = {
            "src/script/spend/flow.rs",
            "src/script/spend/arithmetic_room.rs",
            "src/wallet/wire/transceiver_actions.rs",
        }
        self.assertEqual(judge(head, ["delete-not", "delete-match-arm", "swap-eq-ne"], files), [])

    def test_a_body_cut_into_a_helper_passes_under_the_cut_kinds(self):
        head = (
            BASE.replace(
                "src/transaction/beef/parse.rs:210:20: replace < with > in Beef::parse",
                "src/transaction/beef/parse.rs:240:20: replace < with > in check_header",
            )
            + "src/transaction/beef/parse.rs:238:5: replace check_header -> Result<(), Error> with Ok(())\n"
        )
        self.assertEqual(judge(head, ["moved-to-helper", "new-function"]), [])

    def test_a_number_literal_given_separators_passes_with_nothing_declared(self):
        base = "src/a.rs:3:9: delete match arm 0x10000..= 0xffffffff in varint_size\n"
        head = "src/a.rs:4:9: delete match arm 0x10000..= 0xffff_ffff in varint_size\n"
        self.assertEqual(p3.judge(p3.read_listing(base), p3.read_listing(head), [])[0], [])

    def test_a_number_literal_of_another_value_is_refused(self):
        base = "src/a.rs:3:9: delete match arm 0x10000..= 0xffffffff in varint_size\n"
        head = "src/a.rs:3:9: delete match arm 0x10000..= 0xfffffffe in varint_size\n"
        self.assertEqual(len(p3.judge(p3.read_listing(base), p3.read_listing(head), [])[0]), 2)

    def test_an_identifier_holding_digits_keeps_its_separators(self):
        self.assertEqual(
            p3.normalize_text("replace u32_max_2 -> u32 with 1_000 in f_1"),
            "replace u32_max_2 -> u32 with 1000 in f_1",
        )

    def test_a_char_literal_is_not_read_as_a_lifetime(self):
        self.assertEqual(
            p3.normalize_text("delete match arm Some(b'Z') in validate"),
            "delete match arm Some(b'Z') in validate",
        )


# Every operator mutation text `cargo mutants --list` (27.1.0, the version the `proof` job pins)
# prints for this tree: the binary and unary replacements, each read as `TEXT in FUNCTION`.
OPERATOR_MUTATIONS = (
    "delete !", "delete -",
    "replace != with ==", "replace % with +", "replace % with /", "replace & with ^",
    "replace & with |", "replace && with ||", "replace &= with |=", "replace * with +",
    "replace * with /", "replace *= with +=", "replace *= with /=", "replace + with *",
    "replace + with -", "replace += with *=", "replace += with -=", "replace - with +",
    "replace - with /", "replace -= with +=", "replace -= with /=", "replace / with %",
    "replace / with *", "replace /= with %=", "replace /= with *=", "replace < with <=",
    "replace < with ==", "replace < with >", "replace << with >>", "replace <= with >",
    "replace == with !=", "replace > with <", "replace > with ==", "replace > with >=",
    "replace >= with <", "replace >> with <<", "replace >>= with <<=", "replace ^ with &",
    "replace ^ with |", "replace ^= with &=", "replace ^= with |=", "replace | with &",
    "replace | with ^", "replace |= with &=", "replace || with &&",
)


class OperatorsAndTheirFunction(unittest.TestCase):
    """The normalizer never changes a mutation's operators or its ` in FUNCTION` tail."""

    def test_every_operator_mutation_reads_back_with_its_function(self):
        self.assertEqual(len(set(OPERATOR_MUTATIONS)), 45)
        for mutation in OPERATOR_MUTATIONS:
            for function in ("outputs", "Beef::atomic_closure", "WalletWireTransceiver<T>::create_action"):
                text = f"{mutation} in {function}"
                with self.subTest(text=text):
                    self.assertEqual(p3.normalize_text(text), text)
                    self.assertEqual(p3.split_function(p3.normalize_text(text)), (mutation, function))

    def test_every_operator_beside_an_ampersand_reads_back_with_its_function(self):
        ampersand = [m for m in OPERATOR_MUTATIONS if "&" in m]
        self.assertEqual(len(ampersand), 9)
        for mutation in ampersand:
            line = f"src/a.rs:3:9: {mutation} in helper"
            with self.subTest(line=line):
                self.assertEqual(p3.read_listing(line), {("src/a.rs", f"{mutation} in helper"): 1})

    def test_a_match_guards_code_keeps_its_operators(self):
        text = "replace match guard a > 0 && b & 0x80 == 0 with true in check"
        self.assertEqual(p3.normalize_text(text), text)

    def test_the_reference_spellings_still_normalize(self):
        for before, after in (
            ("replace f -> &'a str with \"\" in g", "replace f -> &str with \"\" in g"),
            ("replace f -> &'a mut Beef with Box::leak(x)", "replace f -> &mut Beef with Box::leak(x)"),
            ("replace f -> Option<&'a str> with None", "replace f -> Option<&str> with None"),
            ("replace f -> &'static str with \"\"", "replace f -> &'static str with \"\""),
            ("replace Beef::parse<'a> -> Result<Beef<'a>, Error> with Ok(x)", "replace Beef::parse -> Result<Beef, Error> with Ok(x)"),
            ("replace f -> Cow<'a, str> with x", "replace f -> Cow<str> with x"),
            ("replace f -> Map<T, 'a> with x", "replace f -> Map<T> with x"),
        ):
            with self.subTest(before=before):
                self.assertEqual(p3.normalize_text(before), after)

    def test_a_reference_and_its_lifetime_elided_read_as_one(self):
        base = "src/a.rs:3:9: replace f -> &'a str with \"\"\n"
        head = "src/a.rs:5:9: replace f -> &str with \"\"\n"
        self.assertEqual(p3.judge(listing(base), listing(head), [])[0], [])


class TheCutsMovedOperators(unittest.TestCase):
    """Two cuts whose `||` to `&&` mutant moved with its code into an added function."""

    PAIRS = (
        ("src/wallet/substrates/result_values/action_binding.rs", "outputs", "output_at_position"),
        ("src/transaction/beef_atomic.rs", "Beef::atomic_closure", "closure_positions"),
    )

    def test_a_moved_operator_mutant_is_explained_as_moved_to_helper(self):
        for path, old, new in self.PAIRS:
            base = f"{path}:321:54: replace || with && in {old}\n"
            head = f"{path}:340:30: replace || with && in {new}\n"
            with self.subTest(path=path):
                refusals, explained = p3.judge(
                    listing(base), listing(head), ["moved-to-helper", "new-function"], {path}
                )
                self.assertEqual(refusals, [])
                self.assertEqual(
                    explained, [f"moved-to-helper: {path}: replace || with &&: {old} -> {new}"]
                )

    def test_an_operator_mutant_that_vanished_and_did_not_move_is_refused(self):
        path = "src/wallet/substrates/result_values/action_binding.rs"
        base = f"{path}:321:54: replace || with && in outputs\n"
        head = f"{path}:340:5: replace output_at_position -> Result<()> with Ok(())\n"
        refusals, explained = p3.judge(
            listing(base), listing(head), ["moved-to-helper", "new-function"], {path}
        )
        self.assertEqual(refusals, [f"vanished: {path}: replace || with && in outputs"])
        self.assertEqual(
            explained,
            [f"new-function: {path}: replace output_at_position -> Result<()> with Ok(())"],
        )


class Reading(unittest.TestCase):
    def test_a_line_that_is_no_listing_line_exits_2(self):
        with tempfile.TemporaryDirectory() as folder:
            base, head = os.path.join(folder, "base"), os.path.join(folder, "head")
            with open(base, "w", encoding="utf-8") as h:
                h.write(BASE)
            with open(head, "w", encoding="utf-8") as h:
                h.write("Found 3 mutants to test\n")
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(p3.main([base, head]), 2)
                self.assertEqual(p3.main([base, base]), 0)
                self.assertEqual(p3.main([base, base, "--declare", "no-such-kind"]), 1)

    def test_a_line_with_no_position_stays_unreadable(self):
        with self.assertRaises(p3.Unreadable):
            p3.read_listing("src/a.rs: replace || with && in outputs\n")


class TheWorkflowsListings(unittest.TestCase):
    """The hosted job writes the two listings this check reads: a listing carrying colour codes
    names no file the pull request touches, so the job turns colour off for every command it runs."""

    WORKFLOW = os.path.join(os.path.dirname(__file__), "..", "workflows", "proof.yml")

    def test_the_proof_job_lists_mutants_with_colour_off(self):
        with open(self.WORKFLOW, encoding="utf-8") as handle:
            text = handle.read()
        job = text.split("\n  proof:\n", 1)[1]
        env = job.split("\n    steps:\n", 1)[0]
        self.assertIn("\n      CARGO_TERM_COLOR: never", env + "\n")
        for line in text.splitlines():
            if "CARGO_TERM_COLOR" in line:
                self.assertTrue(line.strip().endswith("never"), line)
            self.assertNotIn("--colors=always", line)
            self.assertNotIn("--colors always", line)


if __name__ == "__main__":
    unittest.main()
