"""Judge the chain that a running node shows, from its first block to its tip:

    python3 -m checker.from_node http://127.0.0.1:8001 --network NAME

(and --bits, --spacing, --memory or --rules, if the network was started with them).
Nothing of the program is used: the blocks are fetched, every signature is
checked by OpenSSL, and every rule by `rules.py`. A node that has let old
signatures go cannot be judged like this.

Added beside the checker later, not by its author.
"""

import argparse
import json
import sys
import urllib.request

from .openssl_verify import OpenSSL
from .rules import Bad, Checker, Network, block_hash, read_block


MOST_CHANGES = 20  # times that the node's last blocks may change while it is asked


def ask(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=30) as answer:
        return json.loads(answer.read(64 << 20))


def main() -> int:
    parser = argparse.ArgumentParser(prog="python3 -m checker.from_node")
    parser.add_argument("url")
    parser.add_argument("--network", default="hashchain-dev")
    parser.add_argument("--bits", type=int)
    parser.add_argument("--spacing", type=int, default=10)
    parser.add_argument("--memory", type=int, default=2)
    parser.add_argument("--rules", type=int, choices=(3, 4), default=4)
    args = parser.parse_args()
    bits = args.bits if args.bits is not None else 12 if args.memory else 20
    checker = Checker(
        Network(
            name=args.network,
            difficulty_bits=bits,
            block_seconds=args.spacing,
            retarget_window=17,
            reward=50_000_000,
            halving_interval=max(1, 126_230_400 // args.spacing),
            max_txs=64,
            min_new_account=1000,
            entry_cost=10_000,
            genesis_time=1_798_243_200,
            memory_mb=args.memory,
            max_new=4,
            rules=args.rules,
        ),
        OpenSSL(),
    )
    url, height, payments, back, changes = args.url.rstrip("/"), 1, {}, 1, 0
    try:
        # Until the block that it calls its newest is one that was judged. What it shows must get
        # longer each time, but for a few changes of its last blocks: else it could keep this going
        # for ever, or show nothing at all.
        while True:
            tip = bytes.fromhex(ask(url + "/status")["tip"])
            if tip == checker.genesis_hash:
                raise ValueError("by its own word it has no blocks yet")
            if tip in checker.blocks:
                break
            headers = [bytes.fromhex(h) for h in ask(f"{url}/headers/from/{height}")["headers"]]
            if not headers and height > 1:
                changes, back, height = changes + 1, 2 * back, max(1, height - back)
            elif not headers:
                raise ValueError("it shows no blocks")
            for header in headers:
                raw = bytes.fromhex(ask(url + "/block/raw/" + block_hash(header).hex())["block"])
                try:
                    added = checker.blocks[checker.add(raw)]
                except Bad as error:
                    if str(error) != "unknown parent" or height == 1:
                        raise
                    # It has replaced its last blocks since: go back to where the two part.
                    changes, back, height = changes + 1, 2 * back, max(1, height - back)
                    break
                if added.height != height:
                    raise ValueError(f"it shows block {added.height} in that place")
                payments[added.hash] = len(read_block(raw, 64, args.rules).txs)
                height, back = height + 1, 1
            if changes > MOST_CHANGES:
                raise ValueError(
                    "its last blocks keep changing, and the newest it names was never shown"
                )
    except Bad as error:
        print(f"block {height} is NOT VALID: {error}")
        return 1
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(f"the node could not be asked for block {height}: {error}")
        return 2
    if tip != checker.tip and checker.blocks[tip].work < checker.blocks[checker.tip].work:
        print(
            f"the node goes by block {tip.hex()}, though it has shown a chain with more work: "
            f"{checker.tip.hex()}"
        )
        return 1
    at, count = checker.blocks[tip], 0
    print(f"{at.height} blocks", end="")
    root = at.root
    while at.height:
        count, at = count + payments.get(at.hash, 0), checker.blocks[at.parent]
    print(
        f" with {count} payments: every rule kept and every signature good.\n"
        f"tip {tip.hex()}, state {root.hex()}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
