"""The wallet and the command line are many files. What would go wrong between them without a word
(stage 49)."""

import ast
import glob
import os
import re
import unittest

import hashchain.commands
from hashchain import wallet

from .helpers import cli, patched

HERE = os.path.dirname(os.path.abspath(__file__))
PROGRAM = os.path.dirname(HERE)
BIG = 900  # lines: a part longer than that is no part


def parts_of(package) -> list:
    """In the order in which the package names them."""
    folder = os.path.dirname(package.__file__)
    there = {name[:-3] for name in os.listdir(folder) if name.endswith(".py")} - {"__init__"}
    named = re.findall(r"^    (\w+) +\S", package.__doc__, flags=re.M)
    assert there == set(named) and len(named) == len(there), there ^ set(named)
    return [(name, os.path.join(folder, name + ".py")) for name in named]


def read(path: str):
    with open(path) as f:
        return ast.parse(f.read())


class Parts(unittest.TestCase):
    def test_none_needs_a_later_one(self):
        for package in (wallet, hashchain.commands):
            before = set()
            for name, path in parts_of(package):
                needs = {
                    node.module.split(".")[0]
                    for node in ast.walk(read(path))
                    if isinstance(node, ast.ImportFrom) and node.level == 1 and node.module
                }
                self.assertLessEqual(
                    needs, before, f"{package.__name__}.{name} needs what comes later"
                )
                before.add(name)
        for _, path in parts_of(wallet):
            # (and the wallet does not know the command line)
            self.assertNotIn("commands", ast.dump(read(path)))

    def test_none_is_so_long_that_nobody_reads_it(self):
        for package in (wallet, hashchain.commands):
            for name, path in parts_of(package):
                with open(path) as f:
                    self.assertLess(len(f.readlines()), BIG, name)

    def test_what_changes_while_it_runs_is_not_handed_on(self):
        """`from .told import found_open` takes what is there at that moment, for ever."""
        changing, taken = set(), set()
        for path in glob.glob(os.path.join(PROGRAM, "hashchain", "**", "*.py"), recursive=True):
            for node in ast.walk(read(path)):
                if isinstance(node, ast.Global):
                    changing |= set(node.names)
                elif isinstance(node, ast.ImportFrom):
                    taken |= {alias.name for alias in node.names}
        self.assertIn("found_open", changing)
        self.assertEqual(changing & taken, set())

    def test_no_test_changes_what_nobody_goes_by(self):
        old = re.compile(
            r"patch\.object\((?:cli|(?:cli\.)?wallet), |setattr, (?:wallet|cli), "
            r"|patch\([\"']hashchain\.(?:wallet|commands|__main__)\b"
        )
        for path in glob.glob(os.path.join(HERE, "*.py")):
            with open(path) as f:
                for number, line in enumerate(f, 1):
                    if (
                        old.search(line)
                        and "re.compile" not in line
                        and "`mock" not in line
                        and "With `" not in line
                    ):
                        self.fail(f"{path}:{number}: use `patched`")

    def test_patched_reaches_every_part(self):
        with patched(wallet, "steady", lambda: 5.0):
            for part in (wallet.nodes, wallet.view, wallet.waiting):
                self.assertEqual(part.steady(), 5.0)
        self.assertNotEqual(wallet.nodes.steady(), 5.0)  # and is put back
        with patched(wallet, "OTHERS_SECONDS", 1):
            self.assertEqual(
                (wallet.nodes.OTHERS_SECONDS, wallet.view.OTHERS_SECONDS, wallet.OTHERS_SECONDS),
                (1, 1, 1),
            )
        with self.assertRaisesRegex(AssertionError, "would test nothing"):
            patched(wallet, "no_such_name", 1)
        with self.assertRaisesRegex(AssertionError, "use `patched`"):
            cli.CATCH_UP = 0


if __name__ == "__main__":
    unittest.main()
