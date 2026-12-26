"""Tests of paths by key (ADR-112), of the faults in them and of the empty node.

As in test_cases.py, expected bytes are typed from the ADR, and no failure
prints worked-out bytes.
"""

import itertools
import unittest
from unittest import mock

import cases
from test_cases import (
    BY_KEY,
    NODE_LABELS,
    ZERO,
    Reference,
    h,
    make_case,
    path_by_key,
    raw,
    run_cases,
    work_out,
)


def key_text(key: int) -> str:
    return "0x" + f"{key:064x}"


def at(key: int) -> dict:
    return {"key": key_text(key)}


def node(level: int, index: int, value: str) -> dict:
    return {"level": str(level), "index": str(index), "node": value}


def bytes_of_map(*bits: int) -> bytes:
    return sum(1 << bit for bit in bits).to_bytes(48, "big")


# The path asked is that of key 0, whose own child is 0 on every level. So
# sibling k of a level is child k + 1.
LEAF, AT_0, AT_8, AT_383, OTHER = h(0xA0), h(0xA1), h(0xA2), h(0xA3), h(0xEE)
TREE = {
    "leaves": [{**at(0), "leaf": LEAF}, {**at(1), "leaf": AT_0}],
    "nodes": [node(2, 3, AT_8), node(127, 3, AT_383)],
    "pathOf": at(0),
}
HONEST = bytes_of_map(0, 8, 383) + raw(AT_0) + raw(AT_8) + raw(AT_383)

NEW_FIELDS = {
    "omittedSibling": {"sibling": "8"},
    "zeroSibling": {"sibling": "4"},
    "cutSibling": {"sibling": "383"},
    "extraSibling": {"value": OTHER},
}
CHANGED = {"sibling": "8", "value": OTHER}
ALL_FAULTS = {**NEW_FIELDS, "changedSibling": CHANGED, "shownFor": at(2)}


def one(label: str, fields: dict) -> dict:
    (case,) = work_out([make_case(label, fields)])
    return case


class ExamplesOfAdr112(unittest.TestCase):
    def test_the_four_rows_of_sibling_bit_byte_and_value(self):
        value = h(0x5A)
        for level, k, bit, byte, byte_value, filled in (
            (0, 0, 0, 47, 0x01, {"leaves": [{**at(1), "leaf": value}]}),
            (2, 1, 7, 47, 0x80, {"leaves": [], "nodes": [node(2, 2, value)]}),
            (2, 2, 8, 46, 0x01, {"leaves": [], "nodes": [node(2, 3, value)]}),
            (127, 2, 383, 0, 0x80,
             {"leaves": [], "nodes": [node(127, 3, value)]}),
        ):
            with self.subTest(f"level {level}, k {k}"):
                the_map = bytearray(48)
                the_map[byte] = byte_value
                expected = bytes(the_map) + raw(value)

                case = one("0x0402", {**filled, "pathOf": at(0)})

                self.assertEqual(int.from_bytes(the_map, "big"), 1 << bit)
                self.assertTrue(raw(case["path"]) == expected, "path")
                self.assertTrue(
                    cases.accepts_path_by_key(
                        "0x0402", expected, 0, ZERO, raw(case["result"])
                    )
                )

    def test_the_fifth_example(self):
        key = int("1b" + "00" * 30 + "e4", 16)
        parent = key >> 6
        first, second, third = h(0xB1), h(0xB2), h(0xB3)
        fields = {
            "leaves": [{**at(key), "leaf": LEAF}],
            "nodes": [
                node(2, 4 * parent + 1, first),
                node(2, 4 * parent + 3, second),
                node(127, 3, third),
            ],
            "pathOf": at(key),
        }
        the_map = bytearray(48)
        the_map[0], the_map[46], the_map[47] = 0x80, 0x01, 0x80

        path = raw(one("0x0402", fields)["path"])

        self.assertEqual(len(path), 144)
        self.assertTrue(
            path == bytes(the_map) + raw(first) + raw(second) + raw(third), "path"
        )


class GoodPaths(unittest.TestCase):
    def test_the_path_of_an_entry(self):
        for label in BY_KEY:
            with self.subTest(label):
                case = one(label, TREE)

                self.assertEqual(
                    list(case),
                    ["id", "label", "input", "bytes", "result", "path"],
                )
                self.assertTrue(raw(case["path"]) == HONEST, "path")

    def test_the_path_in_an_empty_tree(self):
        case = one("0x0402", {"leaves": [], "pathOf": at(5)})

        self.assertEqual(list(case), ["id", "label", "input", "result", "path"])
        self.assertTrue(raw(case["result"]) == ZERO, "root")
        self.assertTrue(raw(case["path"]) == bytes(48), "path")

    def test_a_field_that_changes_nothing_refuses_nothing(self):
        absent = {"leaves": [], "nodes": [node(127, 3, AT_383)], "pathOf": at(0)}
        for name, fields, expected in (
            (
                "same sibling",
                {**TREE, "changedSibling": {"sibling": "8", "value": AT_8}},
                HONEST,
            ),
            ("same key", {**TREE, "shownFor": at(0)}, HONEST),
            (
                "another absent key in the same empty part",
                {**absent, "shownFor": at(1)},
                bytes_of_map(383) + raw(AT_383),
            ),
        ):
            with self.subTest(name):
                case = one("0x0402", fields)

                self.assertTrue("refused" not in case, name)
                self.assertTrue(raw(case["path"]) == expected, name)


class ShownPaths(unittest.TestCase):
    """What the reader is handed, and that its answer alone refuses."""

    def test_the_bytes_and_the_key_of_each_fault(self):
        root = Reference("0x0402", TREE).node(128, 0)
        for field, key, shown in (
            (
                "omittedSibling",
                0,
                bytes_of_map(0, 383) + raw(AT_0) + raw(AT_383),
            ),
            (
                "zeroSibling",
                0,
                bytes_of_map(0, 4, 8, 383)
                + raw(AT_0) + ZERO + raw(AT_8) + raw(AT_383),
            ),
            (
                "cutSibling",
                0,
                bytes_of_map(0, 8, 383) + raw(AT_0) + raw(AT_8),
            ),
            ("extraSibling", 0, HONEST + raw(OTHER)),
            (
                "changedSibling",
                0,
                bytes_of_map(0, 8, 383)
                + raw(AT_0) + raw(OTHER) + raw(AT_383),
            ),
            ("shownFor", 2, HONEST),
        ):
            with self.subTest(field), mock.patch.object(
                cases, "accepts_path_by_key", wraps=cases.accepts_path_by_key
            ) as reader:
                case = one("0x0402", {**TREE, field: ALL_FAULTS[field]})

                reader.assert_called_once()
                given = reader.call_args.args
                self.assertTrue(
                    given == ("0x0402", shown, key, raw(LEAF), root), field
                )
                self.assertEqual(case.get("refused"), "path")

    def test_a_fault_refuses_only_through_the_reader(self):
        for field, value in ALL_FAULTS.items():
            with self.subTest(field), mock.patch.object(
                cases, "accepts_path_by_key", return_value=True
            ):
                case = one("0x0402", {**TREE, field: value})

                self.assertTrue("refused" not in case, field)

    def test_a_value_of_the_wrong_length(self):
        for field, value in (
            ("changedSibling", {"sibling": "8", "value": OTHER[:-2]}),
            ("changedSibling", {"sibling": "8", "value": OTHER + "00"}),
            ("extraSibling", {"value": OTHER[:-2]}),
            ("extraSibling", {"value": OTHER + "00"}),
        ):
            with self.subTest(field):
                case = one("0x0402", {**TREE, field: value})

                self.assertEqual(case.get("refused"), "length")


class Reader(unittest.TestCase):
    """The reader alone, on bytes."""

    def setUp(self):
        tree = Reference("0x0402", TREE)
        self.honest = path_by_key(tree, 0)
        self.root = tree.node(128, 0)

    def accepts(self, path: bytes, key: int = 0) -> bool:
        return cases.accepts_path_by_key(
            "0x0402", path, key, raw(LEAF), self.root
        )

    def assert_refused(self, path: bytes, key: int = 0):
        self.assertTrue(self.accepts(self.honest), "the honest path")
        self.assertFalse(self.accepts(path, key))

    def test_a_set_bit_with_32_zero_bytes(self):
        # The root is still right: sibling 4 is zero either way.
        sent = self.honest[48:]
        self.assert_refused(
            bytes_of_map(0, 4, 8, 383) + sent[:32] + ZERO + sent[32:]
        )

    def test_32_bytes_left_over(self):
        self.assert_refused(self.honest + raw(OTHER))

    def test_1_byte_left_over(self):
        self.assert_refused(self.honest + b"\x00")

    def test_32_bytes_missing(self):
        self.assert_refused(self.honest[:-32])

    def test_1_byte_missing(self):
        self.assert_refused(self.honest[:-1])

    def test_fewer_than_48_bytes(self):
        # A single leaf has no sibling, so only the length is wrong here.
        root = Reference(
            "0x0402", {"leaves": [{**at(0), "leaf": LEAF}]}
        ).node(128, 0)

        def accepts(path: bytes) -> bool:
            return cases.accepts_path_by_key("0x0402", path, 0, raw(LEAF), root)

        self.assertTrue(accepts(bytes(48)), "the honest path")
        for length in (47, 1, 0):
            with self.subTest(length):
                self.assertFalse(accepts(bytes(length)))

    def test_a_changed_sibling(self):
        changed = bytearray(self.honest)
        changed[-1] ^= 1
        self.assert_refused(bytes(changed))

    def test_another_key(self):
        self.assert_refused(self.honest, key=2)

    def test_a_sibling_left_out(self):
        sent = self.honest[48:]
        self.assert_refused(bytes_of_map(0, 383) + sent[:32] + sent[64:])


class Stops(unittest.TestCase):
    def assert_stops(self, label: str, fields: dict, message: str):
        # The good case before it shows that nothing is written early.
        good = make_case("0x0102", {"spendSecret": h(1)}, "good")
        code, stdout, stderr, written = run_cases(
            [good, make_case(label, fields)]
        )

        self.assertEqual(
            (code, stdout, stderr), (1, "", f"stopped: case probe: {message}\n")
        )
        self.assertTrue(written is None, "written")

    def test_a_new_field_without_a_path(self):
        without = {k: v for k, v in TREE.items() if k != "pathOf"}
        for field, value in NEW_FIELDS.items():
            with self.subTest(field):
                self.assert_stops(
                    "0x0402",
                    {**without, field: value},
                    "a path is shown or changed, but none is asked",
                )

    def test_a_new_field_in_a_tree_by_place(self):
        fields = {
            "leaves": [{"leaf": LEAF, "position": "0"}],
            "pathOf": {"position": "0"},
        }
        for field, value in NEW_FIELDS.items():
            with self.subTest(field):
                self.assert_stops(
                    "0x0104",
                    {**fields, field: value},
                    f"{field} is only for a path by key",
                )

    def test_two_faults_in_one_tree(self):
        for first, second in itertools.combinations(ALL_FAULTS, 2):
            with self.subTest(f"{first} {second}"):
                self.assert_stops(
                    "0x0402",
                    {**TREE, first: ALL_FAULTS[first],
                     second: ALL_FAULTS[second]},
                    f"more than one of {first}, {second} in a tree by key",
                )

    def test_a_zero_sibling_that_is_omitted_or_changed(self):
        for field, value in (
            ("omittedSibling", {"sibling": "4"}),
            ("changedSibling", {"sibling": "4", "value": OTHER}),
        ):
            with self.subTest(field):
                self.assert_stops(
                    "0x0402",
                    {**TREE, field: value},
                    f"{field} names sibling 4, which is zero",
                )

    def test_a_zero_sibling_that_is_not_zero(self):
        self.assert_stops(
            "0x0402",
            {**TREE, "zeroSibling": {"sibling": "8"}},
            "zeroSibling names sibling 8, which is not zero",
        )

    def test_a_cut_sibling_that_is_not_the_last_one(self):
        only_zero = {"leaves": [], "pathOf": at(0)}
        for name, fields, sibling in (
            ("an earlier one", TREE, "8"),
            ("a zero one", TREE, "382"),
            ("a tree without siblings", only_zero, "383"),
        ):
            with self.subTest(name):
                self.assert_stops(
                    "0x0402",
                    {**fields, "cutSibling": {"sibling": sibling}},
                    "cutSibling does not name the last sibling that is not zero",
                )

    def test_a_sibling_the_map_does_not_have(self):
        for field, value in (
            ("omittedSibling", {"sibling": "384"}),
            ("zeroSibling", {"sibling": "384"}),
            ("cutSibling", {"sibling": "384"}),
            ("changedSibling", {"sibling": "384", "value": OTHER}),
        ):
            with self.subTest(field):
                self.assert_stops(
                    "0x0402",
                    {**TREE, field: value},
                    "the path has no sibling 384",
                )

    def test_a_name_that_a_new_field_does_not_know_or_lacks(self):
        for field, value in NEW_FIELDS.items():
            (name,) = value
            for what, given, message in (
                (
                    "unknown",
                    {**value, "surprise": "1"},
                    f"unknown field in {field}: surprise",
                ),
                ("lacking", {}, f"missing field in {field}: {name}"),
            ):
                with self.subTest(f"{field} {what}"):
                    self.assert_stops("0x0402", {**TREE, field: given}, message)


class EmptyNode(unittest.TestCase):
    def children(self, *values: str) -> dict:
        return {f"child{child}": value for child, value in enumerate(values)}

    def test_four_zero_children_are_zero_and_nothing_is_hashed(self):
        for label in NODE_LABELS:
            with self.subTest(label):
                case = one(label, self.children(h(0), h(0), h(0), h(0)))

                self.assertEqual(list(case), ["id", "label", "input", "result"])
                self.assertEqual(case["result"], h(0))

    def test_one_child_that_is_not_zero_is_hashed(self):
        for label, child in itertools.product(NODE_LABELS, range(4)):
            with self.subTest(f"{label} child{child}"):
                values = [h(0)] * 4
                values[child] = h(1)
                case = one(label, self.children(*values))

                self.assertEqual(
                    list(case), ["id", "label", "input", "bytes", "result"]
                )
                self.assertTrue(case["result"] != h(0), label)


if __name__ == "__main__":
    unittest.main()
