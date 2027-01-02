#!/usr/bin/env python3
"""Checks vectors/held-balance-histories.json, or with --write writes it: fixed histories of
users' money with Levels, Peaks and B after every step (ADR-120 points 1 and 2).
vectors/README.md has the form.

The lists follow the table of point 2. B is worked out twice, from the lists and from the
definition alone, and nothing is written unless both agree at every step.
"""

import hashlib
import json
import sys
from bisect import bisect_left, bisect_right
from pathlib import Path


FILE = Path(__file__).resolve().parents[2] / "vectors" / "held-balance-histories.json"

DAY = 86_400  # 24 hours: how long money has to stay to count.
REACH = 2_505_600  # 29 days: how long after its end a peak counts.
WINDOW = 2_592_000  # 30 days: how far back a stretch may begin.
MOST = 2**96 - 1  # The highest amount of 12 bytes.
START = 1_800_000_000

DEPOSIT, PAYMENT, QUESTION = "deposit", "payment", "question"

# The generated histories. Their seeds are their numbers, so another count only adds or
# removes histories at the end.
GENERATED = 4
STEPS = 150
AMOUNTS = (0, 500, 1_000, 10_000, 10_000, 250_000, 900_000)


class Disagreement(Exception):
    pass


def held_now(levels: list, time: int) -> int:
    held = 0
    for since, level in levels:
        if since <= time - DAY:
            held = level
    return held


def change_lists(levels: list, peaks: list, time: int, money: int) -> None:
    """Takes users' money after a change. Levels holds (since, level), Peaks (end, level)."""
    before = levels[-1][1] if levels else 0
    if money > before:
        if levels and levels[-1][0] == time:
            levels[-1] = (time, money)
        else:
            levels.append((time, money))
    elif money < before:
        held = held_now(levels, time)
        if money < held:
            while peaks and peaks[-1][1] <= held:
                peaks.pop()
            if not peaks or peaks[-1][0] != time:
                peaks.append((time, held))
        place = 0
        while levels[place][1] < money:
            place += 1
        levels[place:] = [(levels[place][0], money)]


def listed_highest(levels: list, peaks: list, time: int) -> int:
    """B from the two lists."""
    peak = 0
    for end, level in peaks:
        if end >= time - REACH:
            peak = level
            break
    return max(held_now(levels, time), peak)


def defined_highest(changes: list, time: int) -> int:
    """B by the definition alone, from every change (time, users' money) in its order.

    A stretch longer than 24 hours is never held higher than its first 24 hours, so only
    stretches of 24 hours are tried.
    """
    times = [at for at, _ in changes]
    first, last = time - WINDOW, time - DAY
    # What a stretch covers changes only where its first or its last second passes a change.
    starts = {first}
    for at in times:
        starts.update((at, at - DAY + 1))
    best = 0
    for start in starts:
        if first <= start <= last:
            # It begins after the changes of its first second and ends before those of its
            # last, so that it covers as few amounts as it can.
            after = bisect_right(times, start)
            end = bisect_left(times, start + DAY)
            amounts = [changes[after - 1][1] if after else 0]
            amounts += [money for _, money in changes[after:end]]
            best = max(best, min(amounts))
    return best


def worked(name: str, moves: list) -> dict:
    """The history of the file that follows from its moves (time, kind, amount)."""
    money = 0
    levels, peaks, changes, steps = [], [], [], []
    for number, (time, kind, amount) in enumerate(moves):
        if kind != QUESTION:
            money += amount if kind == DEPOSIT else -amount
            change_lists(levels, peaks, time, money)
            changes.append((time, money))
        listed = listed_highest(levels, peaks, time)
        defined = defined_highest(changes, time)
        if listed != defined:
            raise Disagreement(
                f"history {name!r}, step {number}: B is {listed} from the lists and "
                f"{defined} from the definition"
            )
        steps.append(
            {
                "time": str(time),
                "kind": kind,
                "amount": str(amount),
                "usersMoney": str(money),
                "levels": [{"time": str(at), "level": str(level)} for at, level in levels],
                "peaks": [{"time": str(at), "level": str(level)} for at, level in peaks],
                "b": str(listed),
            }
        )
    return {"name": name, "steps": steps}


def hand_made() -> list:
    """The histories of the ADR, as (name, moves)."""

    def deposit(time, amount):
        return (time, DEPOSIT, amount)

    def payment(time, amount):
        return (time, PAYMENT, amount)

    def ask(time):
        return (time, QUESTION, 0)

    t0 = START
    t1 = t0 + 10 * DAY
    t2 = t1 + 2 * DAY
    t3 = t2 + DAY
    table = [
        deposit(t0, 100_000),
        ask(t0 + DAY - 1),
        ask(t0 + DAY),
        deposit(t1, 900_000),
        ask(t1 + DAY - 1),
        ask(t1 + DAY),
        payment(t2, 950_000),
    ]
    later_rows = [
        deposit(t2, 10_000),
        payment(t3, 60_000),
        deposit(t3 + 12, 500),
        ask(t2 + REACH),
        ask(t2 + REACH + 1),
        ask(t3 + REACH),
        ask(t3 + REACH + 1),
    ]

    # The block with two changes, in a vault that holds 1,000,000 since t0.
    block = t0 + 10 * DAY
    held = deposit(t0, 1_000_000)

    # Case B.
    b = t0 + 24 + DAY

    # Row 15: asked 40 days after t0, the fall 28.5 days before that.
    asked = t0 + 40 * DAY
    fall = asked - 2_462_400

    day = t0 + DAY
    return [
        ("ADR-120 example table", table + later_rows),
        (
            "ADR-120 example table without the later rows",
            table + [ask(t2 + REACH), ask(t2 + REACH + 1)],
        ),
        (
            "payment then deposit of 10,000 in one block",
            [held, payment(block, 10_000), deposit(block, 10_000)],
        ),
        (
            "deposit then payment of 10,000 in one block",
            [held, deposit(block, 10_000), payment(block, 10_000)],
        ),
        ("case A", [held, deposit(day, 10_000), payment(day, 10_000)]),
        (
            "case B",
            [
                deposit(t0, 100),
                deposit(t0 + 12, 400),
                deposit(t0 + 24, 400),
                payment(b, 200),
                payment(b, 400),
            ],
        ),
        (
            "row 3",
            [
                deposit(t0, 100_000),
                deposit(block, 900_000),
                ask(block + 23 * 3_600),
                ask(block + DAY - 1),
                ask(block + DAY),
            ],
        ),
        ("row 4", [held, ask(day - 1), ask(day)]),
        ("row 13", [deposit(t0, 100_000), deposit(block, 900_000), payment(block + 12, 1)]),
        (
            "row 14",
            [
                held,
                deposit(t0 + 2 * DAY - 3_600, 10_000),
                payment(t0 + 2 * DAY, 30_000),
            ],
        ),
        (
            "row 15",
            [held, payment(fall, 1_000_000), ask(asked), ask(asked + 43_200), ask(asked + 43_201)],
        ),
        (
            "amount 0",
            [
                deposit(t0, 0),
                deposit(t0 + 12, 100),
                deposit(t0 + 24, 0),
                payment(t0 + 36, 0),
                ask(t0 + 12 + DAY),
            ],
        ),
        (
            "fall to 0 and a deposit after it",
            [
                deposit(t0, 100),
                payment(t0 + 12, 100),
                deposit(t0 + 24, 50),
                ask(t0 + 24 + DAY - 1),
                ask(t0 + 24 + DAY),
            ],
        ),
        (
            "highest amount 2^96 - 1",
            [
                deposit(t0, MOST),
                ask(day),
                payment(day, 1),
                ask(day + REACH),
                ask(day + REACH + 1),
            ],
        ),
    ]


class Stream:
    """Numbers from SHA-256 over a seed and a counter, the same with every Python."""

    def __init__(self, seed: str):
        self.seed = seed.encode()
        self.counter = 0

    def pick(self, choices):
        block = hashlib.sha256(self.seed + self.counter.to_bytes(8, "big")).digest()
        self.counter += 1
        return choices[int.from_bytes(block, "big") % len(choices)]


def generated(number: int) -> list:
    """The moves of a history from a fixed seed: STEPS of them, put together from scenes."""
    stream = Stream(f"held balance history {number}")
    moves, levels, peaks, changes = [], [], [], []
    time = START
    money = 0

    def change(kind, amount, gap):
        nonlocal time, money
        time += gap
        if kind == PAYMENT:
            amount = min(amount, money)
        money += amount if kind == DEPOSIT else -amount
        change_lists(levels, peaks, time, money)
        changes.append(time)
        moves.append((time, kind, amount))

    def climb():
        """Deposits in blocks of their own: Levels grows."""
        for _ in range(stream.pick((2, 3, 4, 5))):
            change(DEPOSIT, stream.pick(AMOUNTS), stream.pick((12, 12, 3_600)))

    def stairs():
        """Payments more than a day apart: each adds a peak below the one before."""
        for _ in range(stream.pick((2, 3, 4))):
            change(PAYMENT, money // stream.pick((4, 8, 20)), DAY + stream.pick((1, 12, 3_600)))

    def fall():
        """A fall to exactly an older level, far down or to nothing."""
        target = stream.pick([level for _, level in levels[:-1]] + [money // 10, 0])
        change(PAYMENT, money - target, stream.pick((0, 12, DAY)))

    def new_high():
        """More than every peak, held for about a day: the fall after it drops peaks."""
        top = max([level for _, level in peaks], default=money)
        change(DEPOSIT, max(top - money, 0) + stream.pick(AMOUNTS), 12)
        change(PAYMENT, stream.pick(AMOUNTS), stream.pick((DAY - 1, DAY, DAY + 1)))

    def one_block():
        """Several changes of the same amount in one block."""
        amount = stream.pick(AMOUNTS)
        gap = stream.pick((12, DAY))
        for _ in range(stream.pick((3, 4, 5))):
            change(stream.pick((DEPOSIT, PAYMENT)), amount, gap)
            gap = 0

    def boundary():
        """Questions at a distance that decides an answer, and a second to each side."""
        nonlocal time
        distance, anchors = stream.pick(
            (
                (DAY, [since for since, _ in levels]),
                (REACH, [end for end, _ in peaks]),
                (WINDOW, changes),
            )
        )
        anchors = [anchor for anchor in anchors if anchor + distance - 1 >= time]
        if anchors:
            anchor = stream.pick(anchors)
            for time in (anchor + distance - 1, anchor + distance, anchor + distance + 1):
                moves.append((time, QUESTION, 0))

    climb()
    while len(moves) < STEPS:
        stream.pick((climb, stairs, fall, new_high, one_block, boundary))()
    return moves[:STEPS]


def document() -> bytes:
    histories = [worked(name, moves) for name, moves in hand_made()]
    histories += [
        worked(f"generated {number}", generated(number)) for number in range(1, GENERATED + 1)
    ]
    return (json.dumps({"histories": histories}, indent=2) + "\n").encode()


def difference(found, expected, at: str) -> str | None:
    """Where the first value is that is not as expected, or None if all are."""
    if isinstance(found, dict) and isinstance(expected, dict) and list(found) == list(expected):
        parts = [(f"{at}.{key}" if at else key, found[key], expected[key]) for key in expected]
    elif isinstance(found, list) and isinstance(expected, list) and len(found) == len(expected):
        parts = [(f"{at}[{i}]", a, b) for i, (a, b) in enumerate(zip(found, expected))]
    else:
        return None if found == expected else at
    places = (difference(a, b, place) for place, a, b in parts)
    return next((place for place in places if place is not None), None)


def problem_of(expected: bytes) -> str | None:
    """Why the committed file is not the one that --write writes, or None if it is."""
    try:
        found = FILE.read_bytes()
    except FileNotFoundError:
        return "is missing"
    if found == expected:
        return None
    try:
        where = difference(json.loads(found), json.loads(expected), "")
    except ValueError:
        return "is not JSON"
    return "differs only in form" if where is None else f"differs at {where}"


def main(arguments: list[str]) -> int:
    if arguments not in ([], ["--write"]):
        print("usage: held_balance.py [--write]", file=sys.stderr)
        return 2
    try:
        expected = document()
    except Disagreement as error:
        print(f"{error}: nothing is written", file=sys.stderr)
        return 1
    if arguments:
        FILE.write_bytes(expected)
        print(f"wrote {FILE.name}")
        return 0
    problem = problem_of(expected)
    if problem:
        print(f"{FILE.name} {problem}", file=sys.stderr)
        return 1
    print(f"{FILE.name} is as worked out")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
