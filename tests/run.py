"""All tests, several at once: python3 -m tests.run [--jobs N] [--part K/N] [name ...]

Each test class is a program of its own, so that none can disturb another. Names are modules, such
as tests.test_wallet; without any it is every test of the program and of `checker`.
"""

import argparse
import os
import re
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LONGEST = 1800  # seconds for one class: the slowest takes about 4 minutes on a laptop


def modules() -> list:
    return [
        f"{folder}.{name[:-3]}"
        for folder in ("tests", "checker")
        for name in sorted(os.listdir(os.path.join(ROOT, folder)))
        if name.startswith("test_") and name.endswith(".py")
    ]


def classes(names: list) -> dict:
    """{class: how many tests it has}"""
    found = {}

    def look(suite):
        for test in suite:
            if isinstance(test, unittest.TestSuite):
                look(test)
            elif type(test).__module__ == "unittest.loader":  # it could not be loaded
                raise SystemExit(f"{test.id()}: {getattr(test, '_exception', 'cannot be loaded')}")
            else:
                # (a set: a module that imports another's tests has them too)
                name = f"{type(test).__module__}.{type(test).__qualname__}"
                found.setdefault(name, set()).add(test.id())

    look(unittest.defaultTestLoader.loadTestsFromNames(names))
    return {name: len(tests) for name, tests in found.items()}


def run(name: str, expected: int) -> tuple:
    """(the class, whether all went well, how many tests ran, seconds, what it printed)"""
    begun = time.monotonic()
    try:
        done = subprocess.run(
            [sys.executable, "-W", "ignore", "-m", "unittest", name],
            cwd=ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
            timeout=LONGEST,
        )
        said, code = done.stdout, done.returncode
    except subprocess.TimeoutExpired:
        said, code = f"not done after {LONGEST} seconds", 1
    ran = sum(map(int, re.findall(r"^Ran (\d+) tests? in ", said, re.MULTILINE)))
    return name, code == 0 and ran == expected, ran, time.monotonic() - begun, said


def main() -> int:
    parser = argparse.ArgumentParser(prog="python3 -m tests.run", description=__doc__)
    parser.add_argument("names", nargs="*", help="modules; all if none is named")
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) * 3 // 4))
    parser.add_argument("--part", default="1/1", help="2/6: the second of six equal parts")
    args = parser.parse_args()
    part, parts = map(int, args.part.split("/"))
    if not 1 <= part <= parts:
        parser.error("--part is K/N, with K from 1 to N")
    os.chdir(ROOT)
    todo = classes(args.names or modules())
    todo = {name: todo[name] for name in sorted(todo)[part - 1 :: parts]}
    failed, ran = [], 0
    with ThreadPoolExecutor(args.jobs) as pool:
        for name, well, count, seconds, said in pool.map(run, todo, todo.values()):
            ran += count
            print(f"{'ok    ' if well else 'FAILED'} {name}: {count} tests, {seconds:.0f} s")
            if not well:
                failed.append(name)
                print(said[-6000:])
            sys.stdout.flush()
    print(f"{ran} of {sum(todo.values())} tests ran, {len(failed)} of {len(todo)} classes failed")
    return 1 if failed or ran != sum(todo.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
