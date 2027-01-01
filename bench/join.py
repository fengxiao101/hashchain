"""How long a new node takes to fetch and check a chain over a line with a
delay. Signatures are true ones, made once for each payment.

Usage: python3 bench/join.py [BLOCKS] [PAYMENTS PER BLOCK] [DELAY s] [BYTES/s]"""

import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import tempfile  # noqa: E402

from hashchain import sig  # noqa: E402
from hashchain.chain import Params, Tx, address, mine  # noqa: E402
from hashchain.node import Node  # noqa: E402
from tests.lines import Line  # noqa: E402


def main() -> None:
    given = sys.argv[1:] + ["300", "5", "0.1", "1000000"][len(sys.argv) - 1 :]
    blocks, each, delay, width = int(given[0]), int(given[1]), float(given[2]), float(given[3])
    p, now = Params(name="join", difficulty_bits=4), [1_700_000_000]
    with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(8) as crew:
        path = os.path.join(folder, "key")
        sig.generate_key(path)
        suite, pub = sig.public_key(path)
        old = Node(p, clock=lambda: now[0])
        txs = [
            Tx(p.chain_id, suite, pub, i, 5000, ((address(1, bytes(32)), 5),), b"")
            for i in range(blocks * each)
        ]
        txs = list(crew.map(lambda t: replace(t, sig=sig.sign(path, t.signing_message())), txs))
        for i in range(blocks + 1):
            now[0] += 10
            old.submit_block(
                mine(
                    old.chain.build_block(
                        address(suite, pub), txs[(i - 1) * each : i * each] if i else []
                    ),
                    0,
                    10**7,
                ),
                relay=False,
            )
        line = Line(old.start(), delay, width, 0.0)
        new = Node(p, os.path.join(folder, "new"), clock=lambda: now[0])
        sig._verified.clear() if hasattr(sig, "_verified") else None
        begun = time.time()
        while new.chain.tip != old.chain.tip:
            new._sync_round(line.url)
        took = time.time() - begun
        print(
            f"{new.chain.height} blocks of {each} payments over a line of {delay} s and "
            f"{width / 1000:.0f} KB/s: {took:.1f} s, {new.chain.height / took:.1f} blocks a "
            f"second; {line.carried / 1e6:.1f} MB carried"
        )
        new.stop()
        old.stop()


if __name__ == "__main__":
    main()
