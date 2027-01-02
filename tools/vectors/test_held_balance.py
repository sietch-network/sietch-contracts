"""Tests held_balance.py and vectors/held-balance-histories.json.

The numbers of the hand-made histories are typed here from ADR-120 point 2, its table of
examples and its cases A and B. None is taken from the program.
"""

import contextlib
import io
import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest import mock

import held_balance


ROOT = Path(__file__).resolve().parents[2]
FILE = ROOT / "vectors" / "held-balance-histories.json"

DEPOSIT, PAYMENT, QUESTION = "deposit", "payment", "question"

DAY = 86_400
REACH = 2_505_600  # 29 days: how long after its end a peak still counts.
WINDOW = 2_592_000  # 30 days.
MOST = 2**96 - 1

T0 = 1_800_000_000


def example_table() -> dict:
    t1 = T0 + 10 * DAY
    t2 = t1 + 2 * DAY
    t3 = t2 + DAY
    first = [(T0, 100_000)]
    joined = [(T0, 100_000), (t1, 1_000_000)]
    peak = [(t2, 1_000_000)]
    peaks = [(t2, 1_000_000), (t3, 60_000)]
    end = [(T0, 0), (t3 + 12, 500)]

    # Each step: time, kind, amount, users' money, Levels, Peaks, B.
    up_to_the_payment = [
        (T0, DEPOSIT, 100_000, 100_000, first, [], 0),
        (T0 + 86_399, QUESTION, 0, 100_000, first, [], 0),
        (T0 + 86_400, QUESTION, 0, 100_000, first, [], 100_000),
        (t1, DEPOSIT, 900_000, 1_000_000, joined, [], 100_000),
        (t1 + 86_399, QUESTION, 0, 1_000_000, joined, [], 100_000),
        (t1 + 86_400, QUESTION, 0, 1_000_000, joined, [], 1_000_000),
        (t2, PAYMENT, 950_000, 50_000, [(T0, 50_000)], peak, 1_000_000),
    ]
    later_rows = [
        (t2, DEPOSIT, 10_000, 60_000, [(T0, 50_000), (t2, 60_000)], peak, 1_000_000),
        (t3, PAYMENT, 60_000, 0, [(T0, 0)], peaks, 1_000_000),
        (t3 + 12, DEPOSIT, 500, 500, end, peaks, 1_000_000),
        (t2 + 2_505_600, QUESTION, 0, 500, end, peaks, 1_000_000),
        (t2 + 2_505_601, QUESTION, 0, 500, end, peaks, 60_000),
        (t3 + 2_505_600, QUESTION, 0, 500, end, peaks, 60_000),
        # No peak is in reach any more, and the 500 have been held for 24 hours.
        (t3 + 2_505_601, QUESTION, 0, 500, end, peaks, 500),
    ]
    without_the_later_rows = [
        (t2 + 2_505_600, QUESTION, 0, 50_000, [(T0, 50_000)], peak, 1_000_000),
        (t2 + 2_505_601, QUESTION, 0, 50_000, [(T0, 50_000)], peak, 50_000),
    ]
    return {
        "ADR-120 example table": up_to_the_payment + later_rows,
        "ADR-120 example table without the later rows": up_to_the_payment
        + without_the_later_rows,
    }


def blocks_of_two_changes() -> dict:
    t = T0 + 10 * DAY
    # Cases A and B give t as "at least 86,400 seconds after" the change before.
    a = T0 + 86_400
    t1 = T0 + 12
    t2 = T0 + 24
    b = t2 + 86_400

    def held(time):
        return (time, DEPOSIT, 1_000_000, 1_000_000, [(T0, 1_000_000)], [], 0)

    def deposit_first(time):
        return [
            held(T0),
            (time, DEPOSIT, 10_000, 1_010_000, [(T0, 1_000_000), (time, 1_010_000)], [],
             1_000_000),
            (time, PAYMENT, 10_000, 1_000_000, [(T0, 1_000_000)], [], 1_000_000),
        ]

    return {
        "payment then deposit of 10,000 in one block": [
            held(T0),
            (t, PAYMENT, 10_000, 990_000, [(T0, 990_000)], [(t, 1_000_000)], 1_000_000),
            (t, DEPOSIT, 10_000, 1_000_000, [(T0, 990_000), (t, 1_000_000)],
             [(t, 1_000_000)], 1_000_000),
        ],
        "deposit then payment of 10,000 in one block": deposit_first(t),
        "case A": deposit_first(a),
        "case B": [
            (T0, DEPOSIT, 100, 100, [(T0, 100)], [], 0),
            (t1, DEPOSIT, 400, 500, [(T0, 100), (t1, 500)], [], 0),
            (t2, DEPOSIT, 400, 900, [(T0, 100), (t1, 500), (t2, 900)], [], 0),
            (b, PAYMENT, 200, 700, [(T0, 100), (t1, 500), (t2, 700)], [(b, 900)], 900),
            (b, PAYMENT, 400, 300, [(T0, 100), (t1, 300)], [(b, 900)], 900),
        ],
    }


def rows() -> dict:
    t = T0 + 10 * DAY
    first = [(T0, 100_000)]
    joined = [(T0, 100_000), (t, 1_000_000)]
    million = [(T0, 1_000_000)]
    two_days = T0 + 2 * DAY
    # Row 15: asked 40 days after the last change, the fall 28.5 days before that.
    asked = T0 + 40 * DAY
    fall = asked - 2_462_400
    return {
        "row 3": [
            (T0, DEPOSIT, 100_000, 100_000, first, [], 0),
            (t, DEPOSIT, 900_000, 1_000_000, joined, [], 100_000),
            (t + 23 * 3_600, QUESTION, 0, 1_000_000, joined, [], 100_000),
            (t + 86_399, QUESTION, 0, 1_000_000, joined, [], 100_000),
            (t + 86_400, QUESTION, 0, 1_000_000, joined, [], 1_000_000),
        ],
        "row 4": [
            (T0, DEPOSIT, 1_000_000, 1_000_000, million, [], 0),
            (T0 + 86_399, QUESTION, 0, 1_000_000, million, [], 0),
            (T0 + 86_400, QUESTION, 0, 1_000_000, million, [], 1_000_000),
        ],
        "row 13": [
            (T0, DEPOSIT, 100_000, 100_000, first, [], 0),
            (t, DEPOSIT, 900_000, 1_000_000, joined, [], 100_000),
            (t + 12, PAYMENT, 1, 999_999, [(T0, 100_000), (t, 999_999)], [], 100_000),
        ],
        "row 14": [
            (T0, DEPOSIT, 1_000_000, 1_000_000, million, [], 0),
            (two_days - 3_600, DEPOSIT, 10_000, 1_010_000,
             [(T0, 1_000_000), (two_days - 3_600, 1_010_000)], [], 1_000_000),
            (two_days, PAYMENT, 30_000, 980_000, [(T0, 980_000)],
             [(two_days, 1_000_000)], 1_000_000),
        ],
        "row 15": [
            (T0, DEPOSIT, 1_000_000, 1_000_000, million, [], 0),
            (fall, PAYMENT, 1_000_000, 0, [(T0, 0)], [(fall, 1_000_000)], 1_000_000),
            (asked, QUESTION, 0, 0, [(T0, 0)], [(fall, 1_000_000)], 1_000_000),
            (asked + 43_200, QUESTION, 0, 0, [(T0, 0)], [(fall, 1_000_000)], 1_000_000),
            (asked + 43_201, QUESTION, 0, 0, [(T0, 0)], [(fall, 1_000_000)], 0),
        ],
    }


def edges() -> dict:
    hundred = [(T0 + 12, 100)]
    again = [(T0, 0), (T0 + 24, 50)]
    most = [(T0, MOST)]
    less = [(T0, MOST - 1)]
    day = T0 + DAY
    peak = [(day, MOST)]
    return {
        "amount 0": [
            (T0, DEPOSIT, 0, 0, [], [], 0),
            (T0 + 12, DEPOSIT, 100, 100, hundred, [], 0),
            (T0 + 24, DEPOSIT, 0, 100, hundred, [], 0),
            (T0 + 36, PAYMENT, 0, 100, hundred, [], 0),
            (T0 + 12 + 86_400, QUESTION, 0, 100, hundred, [], 100),
        ],
        "fall to 0 and a deposit after it": [
            (T0, DEPOSIT, 100, 100, [(T0, 100)], [], 0),
            (T0 + 12, PAYMENT, 100, 0, [(T0, 0)], [], 0),
            (T0 + 24, DEPOSIT, 50, 50, again, [], 0),
            (T0 + 24 + 86_399, QUESTION, 0, 50, again, [], 0),
            (T0 + 24 + 86_400, QUESTION, 0, 50, again, [], 50),
        ],
        "highest amount 2^96 - 1": [
            (T0, DEPOSIT, MOST, MOST, most, [], 0),
            (day, QUESTION, 0, MOST, most, [], MOST),
            (day, PAYMENT, 1, MOST - 1, less, peak, MOST),
            (day + 2_505_600, QUESTION, 0, MOST - 1, less, peak, MOST),
            (day + 2_505_601, QUESTION, 0, MOST - 1, less, peak, MOST - 1),
        ],
    }


HAND_MADE = {**example_table(), **blocks_of_two_changes(), **rows(), **edges()}


def document() -> dict:
    return json.loads(FILE.read_bytes())


def steps_of(history: dict) -> list:
    return [
        (
            int(step["time"]),
            step["kind"],
            int(step["amount"]),
            int(step["usersMoney"]),
            [(int(entry["time"]), int(entry["level"])) for entry in step["levels"]],
            [(int(entry["time"]), int(entry["level"])) for entry in step["peaks"]],
            int(step["b"]),
        )
        for step in history["steps"]
    ]


def histories() -> dict:
    return {history["name"]: steps_of(history) for history in document()["histories"]}


def generated() -> list:
    return [steps for name, steps in histories().items() if name.startswith("generated ")]


def render(changed: dict) -> bytes:
    return (json.dumps(changed, indent=2) + "\n").encode()


class HandMade(unittest.TestCase):
    def test_every_history_has_the_numbers_of_the_adr(self):
        found = histories()
        for name, steps in HAND_MADE.items():
            with self.subTest(name):
                self.assertEqual(found.get(name), steps)

    def test_every_other_history_is_generated(self):
        others = [name for name in histories() if name not in HAND_MADE]

        self.assertEqual(others, [f"generated {number}" for number in range(1, len(others) + 1)])


class Form(unittest.TestCase):
    def test_numbers_are_decimal_text_and_no_key_stands_twice(self):
        def once(pairs):
            keys = [key for key, _ in pairs]
            self.assertEqual(len(keys), len(set(keys)), keys)
            return dict(pairs)

        def leaves(value, key):
            if isinstance(value, dict):
                for name, part in value.items():
                    leaves(part, name)
            elif isinstance(value, list):
                for part in value:
                    leaves(part, key)
            else:
                self.assertIs(type(value), str, key)
                if key not in ("name", "kind"):
                    self.assertRegex(value, r"\A(0|[1-9][0-9]*)\Z", key)

        leaves(json.loads(FILE.read_bytes(), object_pairs_hook=once), None)

    def test_every_step_has_the_same_fields(self):
        fields = ["time", "kind", "amount", "usersMoney", "levels", "peaks", "b"]
        for history in document()["histories"]:
            for step in history["steps"]:
                self.assertEqual(list(step), fields)

    def test_times_never_fall_and_a_question_has_the_amount_0(self):
        for name, steps in histories().items():
            with self.subTest(name):
                times = [step[0] for step in steps]
                self.assertEqual(times, sorted(times))
                self.assertGreaterEqual(times[0], T0)
                for _, kind, amount, *_ in steps:
                    self.assertIn(kind, (DEPOSIT, PAYMENT, QUESTION))
                    if kind == QUESTION:
                        self.assertEqual(amount, 0)


def common_start(before: list, after: list) -> int:
    length = 0
    while length < min(len(before), len(after)) and before[length] == after[length]:
        length += 1
    return length


def sources_of_b(time: int, levels: list, peaks: list) -> tuple:
    """The two amounts of which point 2 takes the greater as B: held now, and the peak."""
    held = ([0] + [level for since, level in levels if since <= time - DAY])[-1]
    peak = ([level for end, level in peaks if end >= time - REACH] + [0])[0]
    return held, peak


def count(history: list) -> Counter:
    found = Counter()
    money = 0
    levels, peaks = [], []
    changes = []
    amounts = set()
    dropped = {"Levels": set(), "Peaks": set()}
    for time, kind, amount, money_after, levels_after, peaks_after, b in history:
        # Distances from what stood before the step: a level, a peak, an earlier change.
        for name, earlier, distance in (
            ("a level", [since for since, _ in levels], DAY),
            ("a peak", [end for end, _ in peaks], REACH),
            ("a change", changes, WINDOW),
        ):
            for d in (distance - 1, distance, distance + 1):
                if time - d in earlier:
                    found[f"{d} seconds after {name}"] += 1

        if money_after < money:
            added = [entry for entry in peaks_after if entry not in peaks]
            found["fall that adds a peak" if added else "fall that adds no peak"] += 1
            gone = len(peaks) - common_start(peaks, peaks_after)
            found["fall that drops peaks"] += gone > 0
            found["fall that drops several peaks"] += gone > 1
            found["fall that drops several levels"] += len(levels) - len(levels_after) > 1
            found["fall to exactly a level of Levels"] += money_after in [
                level for _, level in levels[:-1]
            ]
        if money_after != money:
            found["several changes in one block"] += time in changes
            found["equal amounts"] += amount in amounts
            amounts.add(amount)
            changes.append(time)

        # A place that was dropped, and now holds an entry again.
        for name, old, new in (("Levels", levels, levels_after), ("Peaks", peaks, peaks_after)):
            kept = common_start(old, new)
            dropped[name].update(range(len(new), len(old)))
            rewritten = dropped[name] & set(range(kept, len(new)))
            found[f"place of {name} written again after a drop"] += bool(rewritten)
            dropped[name] -= rewritten

        held, peak = sources_of_b(time, levels_after, peaks_after)
        found["B from held now"] += b == held > peak
        found["B from Peaks"] += b == peak > held
        money, levels, peaks = money_after, levels_after, peaks_after
    return found


class Generated(unittest.TestCase):
    def test_there_are_at_least_four_of_at_most_300_steps(self):
        self.assertGreaterEqual(len(generated()), 4)
        for steps in generated():
            self.assertLessEqual(len(steps), 300)

    def test_they_reach_every_kind_of_step(self):
        found = sum((count(steps) for steps in generated()), Counter())
        at_least_3 = [
            "fall that adds a peak",
            "fall that drops peaks",
            "fall that adds no peak",
            "B from held now",
            "B from Peaks",
        ]
        at_least_1 = [
            "several changes in one block",
            "equal amounts",
            "fall to exactly a level of Levels",
            "fall that drops several levels",
            "fall that drops several peaks",
            "place of Levels written again after a drop",
            "place of Peaks written again after a drop",
            "86399 seconds after a level",
            "86400 seconds after a level",
            "86401 seconds after a level",
            "2505599 seconds after a peak",
            "2505600 seconds after a peak",
            "2505601 seconds after a peak",
            "2591999 seconds after a change",
            "2592000 seconds after a change",
            "2592001 seconds after a change",
        ]
        for name in at_least_3:
            with self.subTest(name):
                self.assertGreaterEqual(found[name], 3)
        for name in at_least_1:
            with self.subTest(name):
                self.assertGreaterEqual(found[name], 1)


class Program(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.file = Path(temporary.name) / FILE.name
        patched = mock.patch.object(held_balance, "FILE", self.file)
        patched.start()
        self.addCleanup(patched.stop)

    def run_program(self, *arguments: str) -> tuple:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = held_balance.main(list(arguments))
        return status, err.getvalue()

    def assert_refused(self, changed: bytes, reason: str):
        self.file.write_bytes(changed)
        status, err = self.run_program()
        self.assertEqual(status, 1)
        self.assertIn(reason, err)

    def test_the_committed_file_passes(self):
        # The changed files below are rendered in this way, so only their change fails them.
        self.assertEqual(render(document()), FILE.read_bytes())
        self.file.write_bytes(FILE.read_bytes())

        self.assertEqual(self.run_program(), (0, ""))

    def test_writing_again_gives_the_same_bytes(self):
        self.assertEqual(self.run_program("--write"), (0, ""))
        first = self.file.read_bytes()
        self.assertEqual(self.run_program("--write"), (0, ""))

        self.assertEqual(self.file.read_bytes(), first)
        self.assertEqual(first, FILE.read_bytes())

    def test_a_changed_level_fails(self):
        changed = document()
        changed["histories"][0]["steps"][3]["levels"][1]["level"] = "999999"

        self.assert_refused(render(changed), "histories[0].steps[3].levels[1].level")

    def test_a_changed_time_fails(self):
        changed = document()
        changed["histories"][1]["steps"][1]["time"] = str(T0 + 86_398)

        self.assert_refused(render(changed), "histories[1].steps[1].time")

    def test_a_changed_b_fails(self):
        changed = document()
        changed["histories"][-1]["steps"][-1]["b"] += "0"

        last = len(changed["histories"]) - 1
        step = len(changed["histories"][-1]["steps"]) - 1
        self.assert_refused(render(changed), f"histories[{last}].steps[{step}].b")

    def test_a_missing_entry_fails(self):
        changed = document()
        del changed["histories"][0]["steps"][3]["levels"][0]

        self.assert_refused(render(changed), "histories[0].steps[3].levels")

    def test_another_form_of_the_same_values_fails(self):
        self.assert_refused(FILE.read_bytes() + b"\n", "only in form")

    def test_a_file_that_is_not_json_fails(self):
        self.assert_refused(b"{", "is not JSON")

    def test_a_missing_file_fails(self):
        status, err = self.run_program()

        self.assertEqual(status, 1)
        self.assertIn("is missing", err)

    def test_another_argument_is_refused(self):
        self.assertEqual(self.run_program("--read")[0], 2)
        self.assertFalse(self.file.exists())

    def test_one_step_on_which_both_ways_disagree_writes_nothing(self):
        # Only the very last step of the last history, so that every step has to be compared.
        history = document()["histories"][-1]
        last = int(history["steps"][-1]["time"])
        right = held_balance.defined_highest

        def wrong(changes, time):
            return right(changes, time) + (time == last)

        with mock.patch.object(held_balance, "defined_highest", wrong):
            status, err = self.run_program("--write")
            self.assertFalse(self.file.exists())
            self.file.write_bytes(b"as before")
            self.assertEqual(self.run_program("--write")[0], 1)

        self.assertEqual(status, 1)
        self.assertIn(f"history {history['name']!r}, step {len(history['steps']) - 1}", err)
        self.assertEqual(self.file.read_bytes(), b"as before")


if __name__ == "__main__":
    unittest.main()
