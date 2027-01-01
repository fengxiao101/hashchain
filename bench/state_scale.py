"""Does the cost of a block depend on how many accounts exist?

Builds states of several sizes, then times what validating a block does to
the state: take a snapshot, change 200 entries, compute the root.
Run: .venv/bin/python bench/state_scale.py
"""

import sys
import time

sys.path.insert(0, ".")
from hashchain.encoding import H, merkle_root, u64  # noqa: E402
from hashchain.state import State  # noqa: E402


def addr(i):
    return H(b"bench", i.to_bytes(8, "big"))


def block_cost(state, rounds=20):
    best = float("inf")
    for r in range(rounds):
        start = time.perf_counter()
        work = state.copy()
        for i in range(200):
            work[addr(i * 7 + r)] = (i + r, 1)
        work.root()
        best = min(best, time.perf_counter() - start)
    return best


def old_cost(n):
    """What the previous design did per block: copy all, sort all, hash all."""
    plain = {addr(i): (i, 0) for i in range(n)}
    start = time.perf_counter()
    work = dict(plain)
    merkle_root(sorted(b"\x00" + k + u64(v[0]) + u64(v[1]) for k, v in work.items()))
    return time.perf_counter() - start


if __name__ == "__main__":
    sizes = [int(a) for a in sys.argv[1:]] or [10_000, 50_000, 200_000]
    state, built = State(), 0
    for n in sizes:
        for i in range(built, n):
            state[addr(i)] = (i, 0)
        built = n
        state.root()
        print(
            f"{n:>8} accounts: block costs {block_cost(state) * 1000:6.2f} ms (previous design: "
            f"{old_cost(n) * 1000:8.1f} ms)",
            flush=True,
        )
