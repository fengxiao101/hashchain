"""What does it save, and cost, to have the balances on the disk?

Makes a state of so many accounts, once in memory and once with a shelf, in
programs of their own, and measures the memory each holds and how long a block
takes that changes entries anywhere in it.
Run: python3 bench/shelf.py [accounts] [changes in a block]
"""

import os
import random
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, ".")
from hashchain.encoding import H  # noqa: E402
from hashchain.shelf import Kept, Shelf  # noqa: E402
from hashchain.state import State  # noqa: E402


def addr(i: int) -> bytes:
    return H(b"bench", i.to_bytes(8, "big"))


def held() -> float:
    """MB this program has in memory now."""
    return (
        int(
            subprocess.run(["ps", "-o", "rss=", "-p", str(os.getpid())], capture_output=True).stdout
        )
        / 1024
    )


def one(kind: str, accounts: int, changes: int) -> None:
    before = held()
    with tempfile.TemporaryDirectory() as folder:
        shelf = Shelf(os.path.join(folder, "state.dat"), bytes(32)) if kind == "disk" else None
        if shelf:
            shelf.open()
        state, start = State(), time.perf_counter()
        for i in range(accounts):
            state[addr(i)] = (i + 1, 0)
            if i % 2000 == 1999 and shelf:
                shelf.tidy([state], shelf.put_away([state]))
        state.root()
        made, rng, times, longest = time.perf_counter() - start, random.Random(1), [], 0
        kept = [state]
        for number in range(200):
            start = time.perf_counter()
            state = state.copy()
            for _ in range(changes):
                state[addr(rng.randrange(accounts))] = (number + 1, 1)
            state.root()
            kept = kept[-60:] + [state]
            if shelf:
                shelf.tidy(kept, shelf.put_away([state]))
            times.append(time.perf_counter() - start)
        del kept[:-1]
        line = (
            f"{kind:>6}: {held() - before:7.0f} MB held; {accounts:,} accounts made in {made:.0f} "
            f"s; a block with {changes} changes takes {1000 * sorted(times)[100]:.0f} ms, the "
            f"slowest {1000 * max(times):.0f} ms"
        )
        if shelf:
            start = time.perf_counter()
            shelf.keep([Kept(bytes(32), 1, 1, state)], 0)
            saved = time.perf_counter() - start
            start = time.perf_counter()
            again = Shelf(shelf._path, bytes(32)).open()[0][0].state
            assert again.root() == state.root()
            line += (
                f"; {shelf.size() / 1e6:.0f} MB of files; a checkpoint {1000 * saved:.0f} ms, "
                f"opened again in {1000 * (time.perf_counter() - start):.0f} ms"
            )
        print(line, flush=True)


if __name__ == "__main__":
    if len(sys.argv) > 3:
        one(sys.argv[3], int(sys.argv[1]), int(sys.argv[2]))
    else:
        for kind in ("memory", "disk"):
            subprocess.run(
                [
                    sys.executable,
                    *sys.argv[:1],
                    *(sys.argv[1:] + ["300000", "500"][len(sys.argv) - 1 :]),
                    kind,
                ],
                check=True,
            )
