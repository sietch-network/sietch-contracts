import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import published


SCRIPT = Path(__file__).resolve().parent / "published.py"
COMMITTED = Path(__file__).resolve().parents[2] / "vectors" / "CORRECTIONS.md"

VECTORS = "vectors/sietch-vectors.json"
CORRECTIONS = "vectors/CORRECTIONS.md"
PREAMBLE = "# Corrections\n\nMade up text.\n"


def case(identifier: str, label: str = "0x0101") -> dict:
    return {
        "id": identifier,
        "label": label,
        "input": {"asset": "2", "marker": "0x22"},
        "bytes": "0x0101",
        "result": "0xaa",
    }


def entry(old: dict, replacement: str) -> str:
    return "\n".join(
        [
            f"## {old['id']}",
            "",
            f"- Replacement: {replacement}",
            "- Place: section 1, table 1",
            "- Confirmed by: Made Up",
            "",
            "```json",
            json.dumps(old, indent=2),
            "```",
        ]
    )


class Repository(unittest.TestCase):
    """A temporary repository with two published cases, `a` and `b`, in its second commit."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.top = Path(temporary.name)
        self.root = self.top / "repository"

        # Neither the helpers here nor the script may read this machine's git settings.
        kept = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        kept.update(HOME=str(self.top), XDG_CONFIG_HOME=str(self.top), GIT_CONFIG_NOSYSTEM="1")
        environment = mock.patch.dict(os.environ, kept, clear=True)
        environment.start()
        self.addCleanup(environment.stop)

        # The folder is its own git directory, so that a sandbox which refuses to create a
        # `.git` can run these tests. `git -C` finds it in the same way.
        (self.top / ".gitconfig").write_text("[safe]\n\tbareRepository = all\n")
        self.init(self.root)
        self.work_in(self.root)
        (self.root / "vectors").mkdir()
        self.git("config", "user.name", "Made Up")
        self.git("config", "user.email", "made.up@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "gc.auto", "0")

        self.version = "0x0100"
        self.cases = [case("a"), case("b")]
        self.entries = []
        (self.root / CORRECTIONS).write_text(PREAMBLE)
        self.start = self.commit()
        self.base = self.publish()

    def git_at(self, folder: Path, *arguments: str) -> str:
        done = subprocess.run(
            ["git", "-C", str(folder), *arguments], capture_output=True, text=True, check=True
        )
        return done.stdout.strip()

    def git(self, *arguments: str) -> str:
        return self.git_at(self.root, *arguments)

    def init(self, folder: Path):
        options = ["--quiet", "--bare", "--template=", "--initial-branch=main"]
        self.git_at(self.top, "init", *options, str(folder))

    def work_in(self, repository: Path):
        self.git_at(repository, "config", "core.bare", "false")
        self.git_at(repository, "config", "core.worktree", str(repository))

    def clone(self, *options: str) -> Path:
        copied = self.top / "clone"
        self.git_at(
            self.top, "clone", "--quiet", "--bare", "--template=", *options,
            self.root.as_uri(), str(copied),
        )
        self.work_in(copied)
        self.git_at(copied, "checkout", "--quiet", "--force", "main")
        return copied

    def commit(self) -> str:
        self.git("add", "--all", "--", "vectors")
        self.git("commit", "--quiet", "--allow-empty", "--message=made up")
        return self.git("rev-parse", "HEAD")

    def write(self):
        document = {"interfaceVersion": self.version, "cases": self.cases}
        (self.root / VECTORS).write_text(json.dumps(document, indent=2))
        (self.root / CORRECTIONS).write_text("\n\n".join([PREAMBLE, *self.entries]) + "\n")

    def publish(self) -> str:
        self.write()
        return self.commit()

    def case(self, identifier: str) -> dict:
        return next(c for c in self.cases if c["id"] == identifier)

    def correct(self, old: str, new: str):
        """Takes `old` out, puts `new` in with the same label, and writes the entry."""
        gone = self.case(old)
        self.cases.remove(gone)
        self.cases.append(case(new, gone["label"]))
        self.entries.append(entry(gone, new))

    def found(self, base: str | None = None) -> list[str]:
        self.write()
        return published.problems(self.root, base or self.base)

    def assert_only(self, message: str, base: str | None = None):
        self.assertEqual(self.found(base), [message])

    def remove_object(self, name: str):
        identifier = self.git("rev-parse", name)
        (self.root / "objects" / identifier[:2] / identifier[2:]).unlink()


class Cases(Repository):
    def test_nothing_changed(self):
        self.assertEqual(self.found(), [])

    def test_a_case_added(self):
        self.cases.append(case("c"))
        self.assertEqual(self.found(), [])

    def test_the_order_of_cases_and_keys_may_change(self):
        self.cases = [dict(reversed(list(c.items()))) for c in reversed(self.cases)]
        self.assertEqual(self.found(), [])

    def test_other_fields_of_the_file_are_ignored(self):
        self.write()
        document = json.loads((self.root / VECTORS).read_text())
        document["counts"] = {"0x0101": "2"}
        (self.root / VECTORS).write_text(json.dumps(document))
        self.assertEqual(published.problems(self.root, self.base), [])

    def test_the_input_of_a_case_changed(self):
        self.case("a")["input"]["marker"] = "0x23"
        self.assert_only("case a: has changed")

    def test_the_bytes_of_a_case_changed(self):
        self.case("a")["bytes"] = "0x0102"
        self.assert_only("case a: has changed")

    def test_the_result_of_a_case_changed(self):
        self.case("a")["result"] = "0xab"
        self.assert_only("case a: has changed")

    def test_the_label_of_a_case_changed(self):
        self.case("a")["label"] = "0x0102"
        self.assert_only("case a: has changed")

    def test_a_key_added_to_a_case(self):
        self.case("a")["refused"] = "length"
        self.assert_only("case a: has changed")

    def test_the_refusal_reason_of_a_refused_case_changed(self):
        refused = self.case("a")
        del refused["bytes"], refused["result"]
        refused["refused"] = "length"
        self.base = self.publish()
        refused["refused"] = "leftover"
        self.assert_only("case a: has changed")

    def test_the_type_of_a_value_changed(self):
        # 1, 1.0 and true are equal to Python.
        self.case("a")["input"]["asset"] = 1
        self.base = self.publish()
        for other in (True, 1.0, "1"):
            with self.subTest(other=other):
                self.case("a")["input"]["asset"] = other
                self.assert_only("case a: has changed")

    def test_the_interface_version_changed(self):
        self.version = "0x0101"
        self.assert_only(f"{VECTORS}: interfaceVersion has changed")

    def test_a_case_removed_without_an_entry(self):
        del self.cases[0]
        self.assert_only(f"case a: is gone and has no entry in {CORRECTIONS}")

    def test_a_case_removed_with_an_entry_and_a_replacement(self):
        self.correct("a", "a2")
        self.assertEqual(self.found(), [])

    def test_a_replacement_corrected_again(self):
        self.correct("a", "a2")
        second = self.publish()
        self.correct("a2", "a3")
        self.assertEqual(self.found(second), [])

    def test_an_old_id_back_with_the_old_content(self):
        self.correct("a", "a2")
        second = self.publish()
        self.cases.append(case("a"))
        self.assert_only("case a: has an entry and stands in the file", second)

    def test_an_old_id_back_with_new_content(self):
        self.correct("a", "a2")
        second = self.publish()
        self.cases.append(case("a", "0x0102"))
        self.assert_only("case a: has an entry and stands in the file", second)

    def test_a_case_with_a_new_entry_that_stays_in_the_file(self):
        self.entries.append(entry(self.case("a"), "a2"))
        self.cases.append(case("a2"))
        self.assert_only("case a: has an entry and stands in the file")


class Entries(Repository):
    def setUp(self):
        super().setUp()
        self.correct("a", "a2")
        self.corrected = self.publish()

    def test_an_entry_changed(self):
        self.entries[0] = self.entries[0].replace("Made Up", "Somebody Else")
        self.assert_only("entry a: is in BASE and was changed", self.corrected)

    def test_an_entry_deleted(self):
        self.entries.clear()
        self.assert_only("entry a: is in BASE and was deleted", self.corrected)

    def test_the_text_above_and_the_blank_lines_around_an_entry_may_change(self):
        self.write()
        (self.root / CORRECTIONS).write_text(f"# Other text\n\n\n\n{self.entries[0]}\n\n\n  \n")
        self.assertEqual(published.problems(self.root, self.corrected), [])

    def test_an_entry_twice(self):
        self.entries.append(self.entries[0])
        self.assert_only(f"{CORRECTIONS}: entry a stands twice", self.corrected)

    def publish_broken(self) -> str:
        """Commits the entry with an empty Place."""
        self.entries[0] = self.entries[0].replace("section 1, table 1", "")
        return self.publish()

    def test_a_broken_entry_in_base(self):
        broken = self.publish_broken()
        self.assert_only("entry a in BASE: line 4 must be '- Place: ' and a value", broken)

    def test_a_broken_entry_repaired(self):
        good = self.entries[0]
        broken = self.publish_broken()
        self.entries[0] = good
        self.assertEqual(
            self.found(broken),
            [
                "entry a in BASE: line 4 must be '- Place: ' and a value",
                "entry a: is in BASE and was changed",
            ],
        )
        self.assertEqual(self.found(self.publish()), [])

    def test_a_broken_entry_deleted(self):
        broken = self.publish_broken()
        self.entries.clear()
        self.assertEqual(
            self.found(broken),
            [
                "entry a in BASE: line 4 must be '- Place: ' and a value",
                "entry a: is in BASE and was deleted",
            ],
        )


class NewEntry(Repository):
    """A correct correction of `a`, of which each test breaks one rule."""

    def setUp(self):
        super().setUp()
        self.correct("a", "a2")

    def change(self, old: str, new: str):
        self.assertIn(old, self.entries[0])
        self.entries[0] = self.entries[0].replace(old, new, 1)

    def test_without_the_old_id(self):
        self.change("## a", "##")
        self.assertEqual(
            self.found(),
            [
                f"case a: is gone and has no entry in {CORRECTIONS}",
                "entry ##: the heading must be '## ' and the old ID",
            ],
        )

    def test_a_heading_not_in_the_form(self):
        self.change("## a", "##  a")
        self.assert_only("entry a: the heading must be '## ' and the old ID")

    def test_without_the_blank_line_after_the_heading(self):
        self.change("## a\n\n", "## a\n")
        self.assert_only("entry a: line 2 must be blank")

    def test_without_the_replacement(self):
        self.change("- Replacement: a2\n", "")
        self.assert_only("entry a: line 3 must be '- Replacement: ' and a value")

    def test_with_an_empty_replacement(self):
        self.change("- Replacement: a2", "- Replacement:  ")
        self.assert_only("entry a: line 3 must be '- Replacement: ' and a value")

    def test_without_the_place(self):
        self.change("- Place: section 1, table 1\n", "")
        self.assert_only("entry a: line 4 must be '- Place: ' and a value")

    def test_with_an_empty_place(self):
        self.change("- Place: section 1, table 1", "- Place:  ")
        self.assert_only("entry a: line 4 must be '- Place: ' and a value")

    def test_without_who_confirmed(self):
        self.change("- Confirmed by: Made Up\n", "")
        self.assert_only("entry a: line 5 must be '- Confirmed by: ' and a value")

    def test_with_nobody_who_confirmed(self):
        self.change("- Confirmed by: Made Up", "- Confirmed by:  ")
        self.assert_only("entry a: line 5 must be '- Confirmed by: ' and a value")

    def test_without_the_old_case(self):
        self.entries[0] = self.entries[0].split("\n\n```json")[0]
        self.assert_only("entry a: the old case must be one fenced json block after a blank line")

    def test_text_after_the_old_case(self):
        self.entries[0] += "\nA remark."
        self.assert_only("entry a: the old case must be one fenced json block after a blank line")

    def test_a_block_that_is_not_marked_as_json(self):
        self.change("```json", "```")
        self.assert_only("entry a: the old case must be one fenced json block after a blank line")

    def test_an_empty_block_for_the_old_case(self):
        self.entries[0] = self.entries[0].split("```json")[0] + "```json\n```"
        self.assert_only("entry a: the old case: cannot be read (JSONDecodeError)")

    def test_an_old_case_that_is_no_json(self):
        self.change('"id": "a",', '"id": "a"')
        self.assert_only("entry a: the old case: cannot be read (JSONDecodeError)")

    def test_a_key_twice_in_the_old_case(self):
        self.change('"id": "a",', '"id": "a",\n  "id": "a",')
        self.assert_only("entry a: the old case: duplicate key 'id'")

    def test_an_old_case_that_differs_from_base(self):
        self.change('"result": "0xaa"', '"result": "0xab"')
        self.assert_only("entry a: the old case is not the one in BASE")

    def test_an_id_that_was_never_published(self):
        self.entries.append(entry(case("z"), "z2"))
        self.cases.append(case("z2"))
        self.assert_only("entry z: there is no case with this ID in BASE")

    def test_a_replacement_that_is_missing(self):
        del self.cases[-1]
        self.assert_only("entry a: the replacement a2 is not in the file")

    def test_a_replacement_that_was_there_before(self):
        del self.cases[-1]
        self.change("- Replacement: a2", "- Replacement: b")
        self.assert_only("entry a: the replacement b is not a new case, it is in BASE")

    def test_a_replacement_with_another_label(self):
        self.cases[-1]["label"] = "0x0102"
        self.assert_only("entry a: the replacement a2 has another label")


class Commits(Repository):
    def test_first_publication_with_the_full_history(self):
        self.assertEqual(published.problems(self.clone(), self.start), [])

    def test_first_publication_with_only_one_commit_fetched(self):
        self.assertEqual(
            published.problems(self.clone("--depth=1"), self.start),
            [f"BASE '{self.start}': not a commit that can be read"],
        )

    def test_two_commits_of_which_the_first_changes_a_case(self):
        self.case("a")["result"] = "0xab"
        self.publish()
        self.cases.append(case("c"))
        self.publish()
        self.assert_only("case a: has changed")

    def test_a_case_added_and_then_changed_after_base(self):
        self.cases.append(case("c"))
        self.publish()
        self.case("c")["result"] = "0xab"
        self.publish()
        self.assertEqual(self.found(), [])

    def test_head_as_base_compares_the_working_tree(self):
        self.case("a")["result"] = "0xab"
        self.assert_only("case a: has changed", "HEAD")

    def test_the_vector_file_deleted(self):
        (self.root / VECTORS).unlink()
        self.assertEqual(
            published.problems(self.root, self.base), [f"{VECTORS}: is in BASE and gone now"]
        )

    def test_the_corrections_file_deleted(self):
        (self.root / CORRECTIONS).unlink()
        self.assertEqual(
            published.problems(self.root, self.base), [f"{CORRECTIONS}: is in BASE and gone now"]
        )


class Base(Repository):
    def assert_unread(self, base: str):
        self.assert_only(f"BASE '{base}': not a commit that can be read", base)

    def test_unknown(self):
        self.assert_unread("no-such-branch")

    def test_zeros_only(self):
        self.assert_unread("0" * 40)

    def test_an_object_that_is_no_commit(self):
        self.assert_unread(self.git("rev-parse", "HEAD^{tree}"))

    def test_text_that_starts_with_a_dash(self):
        self.write()
        with mock.patch.object(subprocess, "run", wraps=subprocess.run) as run:
            found = published.problems(self.root, "--all")
        self.assertEqual(found, ["BASE '--all': not a commit that can be read"])
        for call in run.call_args_list:
            arguments = call.args[0]
            guard = arguments.index("--end-of-options")
            self.assertTrue(all("--all" not in argument for argument in arguments[:guard]))

    def test_no_ancestor_of_head(self):
        self.git("switch", "--quiet", "--create=side")
        side = self.commit()
        self.git("switch", "--quiet", "main")
        self.assert_only(f"BASE '{side}': not an ancestor of HEAD", side)

    def test_history_that_cannot_be_walked(self):
        self.commit()
        middle = self.git("rev-parse", "HEAD")
        self.commit()
        self.remove_object(middle)
        self.assert_only(f"BASE '{self.base}': git merge-base failed")

    def test_files_that_cannot_be_listed(self):
        # "Cannot be listed" must not read as "nothing was published".
        self.write()
        self.remove_object(f"{self.base}:vectors")
        self.assertEqual(published.problems(self.root, self.base), ["BASE: git ls-tree failed"])

    def test_a_file_that_cannot_be_shown(self):
        self.write()
        self.remove_object(f"{self.base}:{VECTORS}")
        self.assertEqual(
            published.problems(self.root, self.base), [f"{VECTORS} in BASE: git show failed"]
        )


class Files(Repository):
    def assert_vectors(self, data: bytes, message: str):
        self.write()
        (self.root / VECTORS).write_bytes(data)
        self.assertEqual(published.problems(self.root, self.base), [message])

    def assert_document(self, document, message: str):
        self.assert_vectors(json.dumps(document).encode(), f"{VECTORS}: {message}")

    def document(self, *cases) -> dict:
        return {"interfaceVersion": "0x0100", "cases": [*self.cases, *cases]}

    def test_no_json(self):
        self.assert_vectors(b"{", f"{VECTORS}: cannot be read (JSONDecodeError)")

    def test_no_utf_8(self):
        self.assert_vectors(b"\xff", f"{VECTORS}: cannot be read (UnicodeDecodeError)")

    def test_no_json_in_base(self):
        (self.root / VECTORS).write_text("{")
        broken = self.commit()
        self.assert_only(f"{VECTORS} in BASE: cannot be read (JSONDecodeError)", broken)

    def test_a_folder_in_place_of_a_file(self):
        self.write()
        (self.root / VECTORS).unlink()
        (self.root / VECTORS).mkdir()
        self.assertEqual(
            published.problems(self.root, self.base),
            [f"{VECTORS}: cannot be read (IsADirectoryError)"],
        )

    def test_a_linked_file(self):
        self.write()
        (self.root / CORRECTIONS).rename(self.root / "elsewhere.md")
        (self.root / CORRECTIONS).symlink_to(self.root / "elsewhere.md")
        self.assertEqual(
            published.problems(self.root, self.base), [f"{CORRECTIONS}: is reached through a link"]
        )

    def test_a_linked_folder(self):
        # git lists nothing behind a link, so the next comparison would find nothing published.
        self.write()
        (self.root / "vectors").rename(self.root / "elsewhere")
        (self.root / "vectors").symlink_to("elsewhere")
        self.assertEqual(
            published.problems(self.root, self.base), [f"{VECTORS}: is reached through a link"]
        )

    def test_not_an_object(self):
        self.assert_document([], "not an object")

    def test_without_the_interface_version(self):
        self.assert_document({"cases": self.cases}, "the key interfaceVersion is missing")

    def test_without_cases(self):
        self.assert_document({"interfaceVersion": "0x0100"}, "the key cases is missing")

    def test_cases_that_are_no_list(self):
        self.assert_document({"interfaceVersion": "0x0100", "cases": {}}, "cases is not a list")

    def test_a_case_without_a_text_id_or_label(self):
        broken = {
            "no object": "c",
            "no id": {"label": "0x0101"},
            "number as id": {"id": 3, "label": "0x0101"},
            "empty id": {"id": "", "label": "0x0101"},
            "id of two lines": {"id": "c\nd", "label": "0x0101"},
            "no label": {"id": "c"},
        }
        for name, other in broken.items():
            with self.subTest(name):
                self.assert_document(
                    self.document(other), "case number 2: id or label is not one line of text"
                )

    def test_an_id_twice(self):
        self.assert_document(self.document(case("a")), "case a: the id stands twice")

    def test_a_key_twice(self):
        self.write()
        data = (self.root / VECTORS).read_bytes()
        twice = data.replace(b'"id": "a",', b'"id": "a", "id": "a",')
        self.assertNotEqual(data, twice)
        self.assert_vectors(twice, f"{VECTORS}: duplicate key 'id'")

    def test_corrections_that_are_no_utf_8(self):
        self.write()
        (self.root / CORRECTIONS).write_bytes(b"\xff")
        self.assertEqual(
            published.problems(self.root, self.base),
            [f"{CORRECTIONS}: cannot be read (UnicodeDecodeError)"],
        )


class Command(Repository):
    """The script copied into the temporary repository, run from another directory."""

    def setUp(self):
        super().setUp()
        (self.root / "tools" / "vectors").mkdir(parents=True)
        self.script = self.root / "tools" / "vectors" / "published.py"
        shutil.copy(SCRIPT, self.script)

    def run_script(self, *arguments: str, **environment: str):
        return subprocess.run(
            [sys.executable, "-B", str(self.script), *arguments],
            cwd=self.top,
            env={**os.environ, **environment},
            capture_output=True,
            text=True,
        )

    def assert_outcome(self, done, status: int, stdout: str = "", stderr: str = ""):
        self.assertEqual((done.returncode, done.stdout, done.stderr), (status, stdout, stderr))

    def test_passes(self):
        self.assert_outcome(self.run_script(self.base), 0)

    def test_fails_with_one_line_for_each_problem(self):
        self.case("a")["result"] = "0xab"
        del self.cases[1]
        self.write()
        self.assert_outcome(
            self.run_script(self.base),
            1,
            stderr=f"case a: has changed\ncase b: is gone and has no entry in {CORRECTIONS}\n",
        )

    def test_says_that_nothing_is_published_yet(self):
        (self.root / VECTORS).unlink()
        self.commit()
        self.assert_outcome(self.run_script("HEAD"), 0, stdout="nothing is published yet\n")

    def test_does_not_say_so_when_the_base_cannot_be_read(self):
        (self.root / VECTORS).unlink()
        self.assert_outcome(
            self.run_script("none"), 1, stderr="BASE 'none': not a commit that can be read\n"
        )

    def test_wrong_usage(self):
        for arguments in ((), (self.base, self.base)):
            with self.subTest(arguments=len(arguments)):
                self.assert_outcome(
                    self.run_script(*arguments), 2, stderr="usage: published.py BASE\n"
                )

    def test_an_inherited_git_dir_does_not_change_the_repository(self):
        other = self.top / "other"
        self.init(other)
        self.assert_outcome(self.run_script(self.base, GIT_DIR=str(other)), 0)


class CommittedFile(unittest.TestCase):
    def test_the_form_shown_in_it_is_not_an_entry(self):
        text = COMMITTED.read_text(encoding="utf-8")
        self.assertIn("- Replacement: ", text)
        self.assertEqual(published.entries(text, CORRECTIONS), {})


if __name__ == "__main__":
    unittest.main()
