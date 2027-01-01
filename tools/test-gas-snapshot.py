#!/usr/bin/env python3
"""Tests of tools/gas-snapshot.py, each on made-up files under test/ with a fake forge.

The program takes the folder above its own for the repository root, so each case gets a
copy of it in a temporary root and starts it from another folder.
"""

from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest


REPO = Path(__file__).resolve().parent.parent
PROGRAM = REPO / "tools" / "gas-snapshot.py"

LEFT_OUT = "^(test_the_(abi|storage_layout)_|test_the_vectors_|testFuzz_)"
VECTORS_ADVICE = (
    "Read the published vector file, vectors/sietch-vectors.json, in the body of a test whose "
    "name starts with test_the_vectors_ or of a function whose name starts with vectorCases, "
    "and give no other test such a name."
)
VECTORS_ELSEWHERE = (
    "a read of the published vector file outside the body of a test that is left out of the "
    "gas comparison"
)
NO_VECTORS = "reads nothing of the published vector file in its own body"
ADVICE = (
    "Read a file under out/ in the test itself and start its name with test_the_abi_ "
    "or test_the_storage_layout_, and give no other test such a name."
)
ELSEWHERE = "a path into out/ outside the body of a test that is left out of the gas comparison"
NO_READ = "reads no file under out/ in its own body"
NEEDS_THE_PREFIX = (
    "has a parameter, so Forge fuzzes it: start its name with testFuzz_ "
    "to leave it out of the gas comparison"
)
MUST_LOSE_THE_PREFIX = (
    "has no parameter, so Forge does not fuzz it: take testFuzz_ from its name "
    "to keep it in the gas comparison"
)

FAKE_FORGE = """#!/usr/bin/env bash
printf '%s\\n' "$PWD" "$@" >>"$FORGE_LOG"
exit "$FORGE_STATUS"
"""

# A test that is left out, laid out as forge fmt does it.
READS_OUT = """contract MadeUpTest {
    function test_the_abi_is_made_up()
        public
        view
    {
        vm.readFile("out/A.sol/A.json");
    }
}
"""


class GasSnapshotTest(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        folder = Path(temp.name).resolve()
        self.root = folder / "root"
        (self.root / "tools").mkdir(parents=True)
        shutil.copy(PROGRAM, self.root / "tools")
        self.elsewhere = folder / "elsewhere"
        self.elsewhere.mkdir()
        fake = folder / "bin" / "forge"
        fake.parent.mkdir()
        fake.write_text(FAKE_FORGE)
        fake.chmod(0o755)
        self.log = folder / "forge.log"
        self.bin = fake.parent

    def write(self, content: str, name: str = "MadeUp.t.sol") -> None:
        path = self.root / "test" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def run_program(
        self, *arguments: str, forge_status: int = 0, program: Path = None
    ) -> subprocess.CompletedProcess:
        environment = dict(os.environ)
        environment["PATH"] = f"{self.bin}{os.pathsep}{environment['PATH']}"
        environment["FORGE_LOG"] = str(self.log)
        environment["FORGE_STATUS"] = str(forge_status)
        program = program or self.root / "tools" / PROGRAM.name
        return subprocess.run(
            [sys.executable, "-B", str(program), *arguments],
            cwd=self.elsewhere,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )

    def forge_calls(self) -> list:
        """The folder forge was started in and its arguments, empty if it never was."""
        return self.log.read_text().splitlines() if self.log.exists() else []

    def expect_pass(self, content: str) -> None:
        self.write(content)

        result = self.run_program("--check")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(len(self.forge_calls()), 5)

    def expect_refusal(self, *problems: str, advice: bool = True) -> None:
        """Both modes report exactly these problems and do not start forge."""
        expected = [*problems, ADVICE] if advice else list(problems)
        for arguments in ([], ["--check"]):
            result = self.run_program(*arguments)

            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertEqual(result.stderr.splitlines(), expected)
            self.assertEqual(self.forge_calls(), [])

    def test_without_an_argument_forge_writes_the_snapshot(self) -> None:
        self.write(READS_OUT)

        result = self.run_program()

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.forge_calls(), [str(self.root), "snapshot", "--no-match-test", LEFT_OUT]
        )

    def test_with_check_forge_compares(self) -> None:
        self.write(READS_OUT)

        result = self.run_program("--check")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.forge_calls(),
            [str(self.root), "snapshot", "--no-match-test", LEFT_OUT, "--check"],
        )

    def test_another_argument_is_refused(self) -> None:
        self.write(READS_OUT)

        for arguments in (["--diff"], ["--check", "--diff"], ["--check", "--check"], [""]):
            with self.subTest(arguments=arguments):
                result = self.run_program(*arguments)

                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stderr, "usage: gas-snapshot.py [--check]\n")
                self.assertEqual(self.forge_calls(), [])

    def test_the_failure_status_of_forge_comes_through(self) -> None:
        self.write(READS_OUT)

        for arguments in ([], ["--check"]):
            with self.subTest(arguments=arguments):
                result = self.run_program(*arguments, forge_status=3)

                self.assertEqual(result.returncode, 3, result.stderr)

    def test_the_repository_as_it_is_passes(self) -> None:
        result = self.run_program("--check", program=PROGRAM)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(Path(self.forge_calls()[0]).resolve(), REPO)

    def test_out_read_by_a_test_with_another_name_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function test_the_views() public view {
        vm.readFile("out/A.sol/A.json");
    }
}
"""
        )

        self.expect_refusal(f"test/MadeUp.t.sol:3: {ELSEWHERE}")

    def test_out_read_by_a_helper_is_refused(self) -> None:
        self.write(
            READS_OUT
            + """contract Helper {
    function artifact() internal view returns (string memory) {
        return vm.readFile("out/A.sol/A.json");
    }
}
"""
        )

        self.expect_refusal(f"test/MadeUp.t.sol:11: {ELSEWHERE}")

    def test_out_read_by_set_up_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function setUp() public {
        vm.readFile("out/A.sol/A.json");
    }
}
"""
        )

        self.expect_refusal(f"test/MadeUp.t.sol:3: {ELSEWHERE}")

    def test_out_in_a_constant_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    string constant ARTIFACT = "out/A.sol/A.json";
}
"""
        )

        self.expect_refusal(f"test/MadeUp.t.sol:2: {ELSEWHERE}")

    def test_out_read_by_a_modifier_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    modifier withArtifact() {
        vm.readFile("out/A.sol/A.json");
        _;
    }
}
"""
        )

        self.expect_refusal(f"test/MadeUp.t.sol:3: {ELSEWHERE}")

    def test_a_helper_named_like_a_left_out_test_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function test_the_abi_read() internal view returns (string memory) {
        return vm.readFile("out/A.sol/A.json");
    }
}
"""
        )

        self.expect_refusal(f"test/MadeUp.t.sol:3: {ELSEWHERE}")

    def test_out_after_a_declaration_without_a_body_is_refused(self) -> None:
        self.write(
            """abstract contract MadeUp {
    function test_the_abi_is_made_up() public virtual;
}

contract MadeUpTest {
    string constant ARTIFACT = "out/A.sol/A.json";
}
"""
        )

        self.expect_refusal(f"test/MadeUp.t.sol:6: {ELSEWHERE}")

    def test_every_way_to_write_the_path_is_refused(self) -> None:
        for literal in (
            '"./out/A.sol/A.json"',
            '"/out/"',
            '"../out/A.json"',
            '"out"',
            "'out/A.sol/A.json'",
            'unicode"out/A.json"',
        ):
            with self.subTest(literal=literal):
                self.write(
                    f"""contract MadeUpTest {{
    string constant PART = {literal};
}}
"""
                )

                self.expect_refusal(f"test/MadeUp.t.sol:2: {ELSEWHERE}")

    def test_out_after_two_slashes_in_a_string_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    string[2] paths = ["https://a", "out/A.json"];
}
"""
        )

        self.expect_refusal(f"test/MadeUp.t.sol:2: {ELSEWHERE}")

    def test_a_file_in_a_folder_below_test_is_checked(self) -> None:
        self.write(
            """string constant ARTIFACT = "out/A.sol/A.json";
""",
            "utils/Paths.sol",
        )

        self.expect_refusal(f"test/utils/Paths.sol:1: {ELSEWHERE}")

    def test_out_only_in_comments_passes(self) -> None:
        self.expect_pass(
            """// Reads "out/A.json" and doesn't say more.
/* "out/A.json"
   'out/A.json' */
contract MadeUpTest {
    /// "out/A.json"
    function test_made_up() public {}
}
"""
        )

    def test_a_folder_name_that_only_holds_out_passes(self) -> None:
        self.expect_pass(
            """contract MadeUpTest {
    string[4] paths = ["layout/A.json", "outer/A.json", "out of gas", "a/about"];
}
"""
        )

    def test_a_brace_in_a_string_or_a_comment_does_not_end_a_test(self) -> None:
        self.expect_pass(
            """contract MadeUpTest {
    function test_the_storage_layout_is_made_up() external view {
        string memory close = "}"; // }
        S memory s = S({path: close});
        /* } */
        vm.readFile("out/A.sol/A.json");
    }
}
"""
        )

    def test_a_left_out_name_without_a_read_is_refused(self) -> None:
        for name in ("test_the_abi_is_made_up", "test_the_storage_layout_is_made_up"):
            with self.subTest(name=name):
                self.write(
                    f"""contract MadeUpTest {{
    function {name}() public view {{
        // vm.readFile("out/A.sol/A.json");
        vm.readFile("layout/A.json");
    }}
}}
"""
                )

                self.expect_refusal(f"test/MadeUp.t.sol:2: {name} {NO_READ}")

    def test_a_function_that_never_ends_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function test_made_up() public {
        if (true) {}
"""
        )

        self.expect_refusal(
            "test/MadeUp.t.sol:2: cannot tell where function test_made_up ends"
        )

    def test_a_comment_or_a_string_that_never_ends_is_refused(self) -> None:
        for opening in ("/*", '"', "'"):
            with self.subTest(opening=opening):
                self.write(f"contract MadeUpTest {{\n    {opening}\n}}\n")

                self.expect_refusal(
                    "test/MadeUp.t.sol:2: cannot tell where this comment or string ends"
                )

    def test_a_test_with_a_parameter_and_another_name_is_refused(self) -> None:
        for name, rest in (
            ("test_made_up", "(uint256 a) public {}"),
            ("testFuzzMadeUp", "(uint256) external pure {}"),
            ("testMadeUp", "(\n        uint256 a,\n        uint256 b\n    ) public {}"),
        ):
            with self.subTest(name=name):
                self.write(f"contract MadeUpTest {{\n    function {name}{rest}\n}}\n")

                self.expect_refusal(
                    f"test/MadeUp.t.sol:2: {name} {NEEDS_THE_PREFIX}", advice=False
                )

    def test_a_testfuzz_name_without_a_parameter_is_refused(self) -> None:
        for rest in ("() public {}", "() external view {}", "(/* uint256 a */) public {}"):
            with self.subTest(rest=rest):
                self.write(f"contract MadeUpTest {{\n    function testFuzz_made_up{rest}\n}}\n")

                self.expect_refusal(
                    f"test/MadeUp.t.sol:2: testFuzz_made_up {MUST_LOSE_THE_PREFIX}",
                    advice=False,
                )

    def test_a_testfuzz_test_with_a_parameter_passes(self) -> None:
        self.expect_pass(
            """contract MadeUpTest {
    function testFuzz_made_up(uint256 a) public {}

    function testFuzz_made_up_with_two(
        uint256 a,
        uint256 b
    ) external pure {}

    function testFuzz_made_up_with_orders(Order[8] calldata orders)
        public
    {}
}
"""
        )

    def test_a_helper_with_a_parameter_passes(self) -> None:
        self.expect_pass(
            """contract MadeUpTest {
    function testHelper(uint256 a) internal pure {}
    function testOwnHelper(uint256 a) private pure {}
}
"""
        )

    def test_a_function_that_is_no_test_may_have_a_parameter(self) -> None:
        self.expect_pass(
            """contract MadeUpTest {
    function setTheFee(uint16 fee) public {}
}
"""
        )

    def test_a_declaration_without_a_body_may_have_a_parameter(self) -> None:
        self.expect_pass(
            """abstract contract MadeUp {
    function test_made_up(uint256 a) public virtual;
}
"""
        )

    def test_only_a_comment_between_the_parentheses_is_no_parameter(self) -> None:
        self.expect_pass(
            """contract MadeUpTest {
    function test_made_up(/* uint256 a */) public {}

    function test_made_up_too(
        // uint256 a
    ) external {}
}
"""
        )

    def test_out_read_by_a_testfuzz_test_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function testFuzz_made_up(uint256 a) public view {
        vm.readFile("out/A.sol/A.json");
    }
}
"""
        )

        self.expect_refusal(f"test/MadeUp.t.sol:3: {ELSEWHERE}")

    def test_the_advice_on_out_follows_when_both_kinds_are_found(self) -> None:
        self.write(
            """contract MadeUpTest {
    function test_made_up(uint256 a) public view {
        vm.readFile("out/A.sol/A.json");
    }
}
"""
        )

        self.expect_refusal(
            f"test/MadeUp.t.sol:2: test_made_up {NEEDS_THE_PREFIX}",
            f"test/MadeUp.t.sol:3: {ELSEWHERE}",
        )

    def expect_vector_refusal(self, *problems: str) -> None:
        """A refusal for the vector file alone: its advice and not the one on out/."""
        self.expect_refusal(*problems, VECTORS_ADVICE, advice=False)

    def test_the_vector_file_read_by_a_test_with_another_name_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function test_the_views() public view {
        vm.readFile("vectors/sietch-vectors.json");
    }
}
"""
        )

        self.expect_vector_refusal(f"test/MadeUp.t.sol:3: {VECTORS_ELSEWHERE}")

    def test_a_vectors_name_without_a_read_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function test_the_vectors_are_made_up() public view {
        // vectorCases("0x0101");
        vm.readFile("vectors/backup-approval.json");
    }
}
"""
        )

        self.expect_vector_refusal(
            f"test/MadeUp.t.sol:2: test_the_vectors_are_made_up {NO_VECTORS}"
        )

    def test_a_vectors_test_that_reads_is_left_out_of_the_comparison(self) -> None:
        for visibility in ("public view", "external view"):
            with self.subTest(visibility=visibility):
                self.log.unlink(missing_ok=True)

                self.expect_pass(
                    f"""contract MadeUpTest {{
    function test_the_vectors_are_made_up() {visibility} {{
        vm.readFile("vectors/sietch-vectors.json");
    }}
}}
"""
                )

                self.assertIn(LEFT_OUT, self.forge_calls())

    def test_the_vector_file_read_by_set_up_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function setUp() public {
        vm.readFile("vectors/sietch-vectors.json");
    }
}
"""
        )

        self.expect_vector_refusal(f"test/MadeUp.t.sol:3: {VECTORS_ELSEWHERE}")

    def test_the_vector_file_read_by_a_modifier_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    modifier withCases() {
        vectorCases("0x0101");
        _;
    }
}
"""
        )

        self.expect_vector_refusal(f"test/MadeUp.t.sol:3: {VECTORS_ELSEWHERE}")

    def test_the_vector_file_in_a_constant_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    string constant PUBLISHED = "vectors/sietch-vectors.json";
}
"""
        )

        self.expect_vector_refusal(f"test/MadeUp.t.sol:2: {VECTORS_ELSEWHERE}")

    def test_the_vector_file_read_by_a_helper_with_another_name_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function published() internal view returns (string memory) {
        return vm.readFile("vectors/sietch-vectors.json");
    }
}
"""
        )

        self.expect_vector_refusal(f"test/MadeUp.t.sol:3: {VECTORS_ELSEWHERE}")

    def test_the_vector_file_read_by_a_testfuzz_test_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function testFuzz_made_up(uint256 a) public view {
        vectorCases("0x0101");
    }
}
"""
        )

        self.expect_vector_refusal(f"test/MadeUp.t.sol:3: {VECTORS_ELSEWHERE}")

    def test_a_helper_named_like_a_vectors_test_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function test_the_vectors_read() internal view {
        vectorCases("0x0101");
    }
}
"""
        )

        self.expect_vector_refusal(f"test/MadeUp.t.sol:3: {VECTORS_ELSEWHERE}")

    def test_a_read_in_the_header_of_a_vectors_test_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function test_the_vectors_are_made_up()
        public
        withFile("vectors/sietch-vectors.json")
    {
        vectorCases("0x0101");
    }
}
"""
        )

        self.expect_vector_refusal(f"test/MadeUp.t.sol:4: {VECTORS_ELSEWHERE}")

    def test_a_read_after_a_helper_without_a_body_is_refused(self) -> None:
        self.write(
            """abstract contract MadeUp {
    function vectorCasesOfMine() internal virtual;
    string constant PUBLISHED = "vectors/sietch-vectors.json";
}
"""
        )

        self.expect_vector_refusal(f"test/MadeUp.t.sol:3: {VECTORS_ELSEWHERE}")

    def test_every_way_to_write_the_vector_file_is_refused(self) -> None:
        for literal in (
            '"vectors/sietch-vectors.json"',
            '"./vectors/sietch-vectors.json"',
            '"/sietch-vectors.json/"',
            '"../vectors/sietch-vectors.json"',
            '"sietch-vectors.json"',
            "'vectors/sietch-vectors.json'",
            'unicode"vectors/sietch-vectors.json"',
        ):
            with self.subTest(literal=literal):
                self.write(
                    f"""contract MadeUpTest {{
    string constant PART = {literal};
}}
"""
                )

                self.expect_vector_refusal(f"test/MadeUp.t.sol:2: {VECTORS_ELSEWHERE}")

    def test_a_path_that_ends_at_the_vectors_folder_is_refused(self) -> None:
        for literal in (
            '"vectors"',
            '"vectors/"',
            '"./vectors/"',
            '"../vectors"',
            '"vectors/."',
            "'vectors/'",
        ):
            with self.subTest(literal=literal):
                self.write(
                    f"""contract MadeUpTest {{
    string constant PART = {literal};
}}
"""
                )

                self.expect_vector_refusal(f"test/MadeUp.t.sol:2: {VECTORS_ELSEWHERE}")

    def test_every_use_of_a_name_that_starts_with_vector_cases_is_refused(self) -> None:
        for statement in (
            'vectorCases("0x0101");',
            'this.vectorCasesCommitted("0x0101");',
            "function() internal read = vectorCasesAll;",
        ):
            with self.subTest(statement=statement):
                self.write(
                    f"""contract MadeUpTest {{
    function test_made_up() public {{
        {statement}
    }}
}}
"""
                )

                self.expect_vector_refusal(f"test/MadeUp.t.sol:3: {VECTORS_ELSEWHERE}")

    def test_a_vector_cases_helper_reads_for_a_vectors_test(self) -> None:
        self.expect_pass(
            """abstract contract MadeUp {
    function vectorCasesPublished() internal view returns (string memory) {
        return vm.readFile("vectors/sietch-vectors.json");
    }

    function vectorCasesOfMine() internal virtual;
}

contract MadeUpTest is MadeUp {
    function test_the_vectors_are_made_up() public view {
        vectorCasesPublished();
    }
}
"""
        )

    def test_a_vector_cases_helper_called_by_another_test_is_refused(self) -> None:
        self.write(
            """contract MadeUpTest {
    function vectorCasesPublished() internal view returns (string memory) {
        return vm.readFile("vectors/sietch-vectors.json");
    }

    function test_made_up() public view {
        vectorCasesPublished();
    }
}
"""
        )

        self.expect_vector_refusal(f"test/MadeUp.t.sol:7: {VECTORS_ELSEWHERE}")

    def test_the_other_files_of_the_vectors_folder_pass(self) -> None:
        self.expect_pass(
            """import {VectorCase, VectorCases} from "./utils/VectorCases.sol";

contract MadeUpTest is VectorCases {
    string constant APPROVAL = "vectors/backup-approval.json";

    function test_made_up() public view {
        vm.readFile("vectors/backup-approval.json");
        vm.readFile("./vectors/own-signatures.json");
        vm.parseJson(APPROVAL, ".vectors");
    }

    function test_the_views() public view {
        vm.readFile("vectors/nist-slh-dsa-sha2-128s.json");
    }

    function testFuzz_made_up(uint256 a) public view {
        vm.readFile("vectors/backup-approval.json");
    }
}
"""
        )

    def test_the_vector_file_only_in_comments_passes(self) -> None:
        self.expect_pass(
            """// vectorCases("0x0101") reads "vectors/sietch-vectors.json".
/* "vectors/" vectorCases */
contract MadeUpTest {
    /// vectorCases, "vectors"
    function test_made_up() public {}
}
"""
        )

    def test_the_advice_on_each_kind_follows_its_problems(self) -> None:
        self.write(
            """contract MadeUpTest {
    function test_made_up() public view {
        vm.readFile("vectors/sietch-vectors.json");
        vm.readFile("out/A.sol/A.json");
    }
}
"""
        )

        self.expect_refusal(
            f"test/MadeUp.t.sol:4: {ELSEWHERE}",
            ADVICE,
            f"test/MadeUp.t.sol:3: {VECTORS_ELSEWHERE}",
            VECTORS_ADVICE,
            advice=False,
        )


if __name__ == "__main__":
    unittest.main()
