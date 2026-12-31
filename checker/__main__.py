"""python3 -m checker FILE --name NAME [...]: checks a file of blocks.

FILE holds blocks one after another, each as u32 length || block, parents first.
"""

import argparse
import sys

from .openssl_verify import OpenSSL
from .rules import Bad, Checker, Network, number


def options(prog, description):
    """A parser for FILE and the options that say which network it is."""
    p = argparse.ArgumentParser(prog=prog, description=description)
    p.add_argument("file")
    # TEXT: section 2 gives no default for the name, so it has to be given.
    p.add_argument("--name", "--network", required=True)
    p.add_argument("--difficulty-bits", "--bits", type=int, help="12, or 20 without memory")
    p.add_argument("--block-seconds", "--spacing", type=int, default=10)
    p.add_argument("--retarget-window", type=int, default=17)
    p.add_argument("--reward", type=int, default=50_000_000)
    p.add_argument("--halving-interval", type=int, help="max(1, 126230400 // block seconds)")
    p.add_argument("--max-txs", type=int, default=64)
    p.add_argument("--min-new-account", type=int, default=1_000)
    p.add_argument("--entry-cost", type=int, default=10_000)
    p.add_argument("--genesis-time", type=int, default=1_798_243_200)
    p.add_argument("--memory-mb", "--memory", type=int, default=2)
    p.add_argument("--max-new", type=int, default=4)
    p.add_argument("--rules", type=int, default=4, help="3 or 4")
    return p


def network_of(p, a):
    """The Network that the arguments `a`, read by `p`, describe."""
    if a.difficulty_bits is None:
        a.difficulty_bits = 12 if a.memory_mb else 20
    if a.halving_interval is None:
        a.halving_interval = max(1, 126_230_400 // max(1, a.block_seconds))
    try:
        return Network(name=a.name, **{field: getattr(a, field) for field in Network.RANGES})
    except ValueError as error:
        p.error(str(error))


def arguments(argv):
    p = options("python3 -m checker", __doc__)
    a = p.parse_args(argv)
    return a.file, network_of(p, a)


def blocks_of(file):
    """Yields each block, or None once if the file breaks off."""
    while True:
        head = file.read(4)
        if not head:
            return
        size = number(head)
        block = file.read(size) if len(head) == 4 else b""
        if len(head) < 4 or len(block) < size:
            yield None
            return
        yield block


def main(argv=None):
    path, network = arguments(argv)
    try:
        checker = Checker(network, OpenSSL())
    except RuntimeError as error:
        print(error, file=sys.stderr)
        return 2
    good = count = 0
    with open(path, "rb") as file:
        for position, raw in enumerate(blocks_of(file)):
            count += 1
            try:
                if raw is None:
                    raise Bad("the file breaks off")
                checker.add(raw)
                good += 1
            except Bad as why:
                print("block %d (counted from 0): %s" % (position, why))
    coin = sum(number(value[:8]) for key, value in checker.state().items() if key[0] == 0x00)
    print("height     %d" % checker.height)
    print("tip        %s" % checker.tip.hex())
    print("state root %s" % checker.state_root().hex())
    print("coin       %d in accounts" % coin)
    print("good       %d of %d blocks" % (good, count))
    return 0 if good == count else 1


if __name__ == "__main__":
    sys.exit(main())
