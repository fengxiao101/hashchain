"""Real nodes joined by bad lines: slow, narrow, breaking off, and at times
cut in two halves. All other tests join nodes by the inside of one machine,
where nothing is ever late.

Run: .venv/bin/python bench/lines.py [minutes] [delay in s] [bytes per second] [part of connections
lost]

Every node reaches every other through a small relay of its own that makes
the line bad. Half-way the network is cut into two halves for a fifth of the
time. Four nodes of five mine, and signed payments fill the blocks. At the
end all must hold one chain; and it says what share of the work was lost to
blocks that came too late, which is what bad lines cost."""

import hashlib
import math
import os
import random
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, ".")
from hashchain.networks import cli_params  # noqa: E402
from hashchain.wallet import show_address  # noqa: E402
from hashchain import sig  # noqa: E402
from hashchain.chain import Tx, address  # noqa: E402
from hashchain.net import http_json  # noqa: E402
from hashchain.node import Node  # noqa: E402
from tests.lines import CARRIED, Line  # noqa: E402
from dataclasses import replace  # noqa: E402

NETWORK, SPACING, NODES = "bad-lines", 10, 5
FIRST = 8960


def right_bits() -> int:
    """The difficulty at which the miners here find a block as often as they
    should. (Begun too easy, blocks come by the dozen and most are lost,
    whatever the lines are like.)"""
    header, tried, begun = os.urandom(150), 0, time.time()
    while time.time() < begun + 1:
        for _ in range(1000):
            hashlib.sha256(header + tried.to_bytes(8, "big")).digest()
            tried += 1
    return max(8, int(math.log2(tried * (NODES - 1) * SPACING)))


def main() -> int:
    minutes, delay, width, lost = (
        float(sys.argv[i]) if len(sys.argv) > i else usual
        for i, usual in ((1, 6), (2, 0.2), (3, 250_000), (4, 0.03))
    )
    bits = int(os.environ.get("BITS") or right_bits())  # (the same, to compare two runs)
    params, problems = cli_params(NETWORK, bits, SPACING), []
    base = [
        sys.executable,
        "-W",
        "ignore",
        "-m",
        "hashchain",
        "--network",
        NETWORK,
        "--bits",
        str(bits),
        "--memory",
        "0",
        "--spacing",
        str(SPACING),
    ]
    with tempfile.TemporaryDirectory(prefix="hashchain-lines-") as folder:
        keys = []
        for i in range(NODES - 1):
            path = os.path.join(folder, f"key{i}.pem")
            sig.generate_key(path, 2)  # quick to sign with, and large: 17 KB for each payment
            keys.append((path, *sig.public_key(path)))
        lines = {
            (i, j): Line(FIRST + j, delay, width, lost)
            for i in range(NODES)
            for j in range(NODES)
            if i != j
        }
        nodes, logs = [], []

        def status(i):
            try:
                return http_json("GET", f"http://127.0.0.1:{FIRST + i}/status")[1]
            except (OSError, ValueError):
                return {}

        def pay(i, sent):
            """Everything this key can sign goes to its own node."""
            path, suite, pub = keys[i]
            me = address(suite, pub)
            while not stop.is_set():
                try:
                    said = http_json("GET", f"http://127.0.0.1:{FIRST + i}/account/{me.hex()}")[1]
                    number = said["nonce"] + said["pending"]
                    if said["balance"] < 10**6 or said["pending"] >= 8:
                        stop.wait(1)
                        continue
                    tx = Tx(
                        params.chain_id,
                        suite,
                        pub,
                        number,
                        5000,
                        ((address(1, bytes([i]) * 32), 2000),),
                        b"",
                    )
                    tx = replace(tx, sig=sig.sign(path, tx.signing_message()))
                    code, _ = http_json(
                        "POST", f"http://127.0.0.1:{FIRST + i}/tx", {"tx": tx.encode().hex()}
                    )
                    sent[i] += code == 200
                except (OSError, ValueError, KeyError):
                    stop.wait(1)

        seen = {}  # tip -> when each node first had it

        def look(i):
            while not stop.is_set():
                tip = status(i).get("tip")
                # (what the cut delays is no question of how things are sent)
                if tip and not cut_at:
                    seen.setdefault(tip, {}).setdefault(i, time.time())
                time.sleep(0.15)

        stop, sent, apart, cut_at = threading.Event(), [0] * NODES, 0, []
        try:
            for i in range(NODES):
                logs.append(open(os.path.join(folder, f"node{i}.log"), "wb"))
                argv = base + [
                    "node",
                    "--port",
                    str(FIRST + i),
                    "--data",
                    os.path.join(folder, f"data{i}"),
                ]
                for j in range(NODES):
                    argv += ["--peer", lines[i, j].url] if j != i else []
                if i < NODES - 1:
                    argv += ["--mine", show_address(address(*keys[i][1:]))]
                nodes.append(subprocess.Popen(argv, stdout=logs[-1], stderr=logs[-1]))
            payers = [
                threading.Thread(target=pay, args=(i, sent), daemon=True) for i in range(NODES - 1)
            ]
            for p in payers:
                p.start()
            for i in range(NODES):
                threading.Thread(target=look, args=(i,), daemon=True).start()
            begun, behind = time.time(), []
            while time.time() < begun + 60 * minutes:
                time.sleep(2)
                part = (time.time() - begun) / (60 * minutes)
                if part > 0.39 and not cut_at:
                    cut_at.append(part)
                for (i, j), line in lines.items():
                    line.cut = 0.4 < part < 0.6 and (i < 2) != (j < 2)
                heights = [status(i).get("height", -1) for i in range(NODES)]
                if os.environ.get("SHOW"):
                    print(
                        f"{part:.2f}",
                        heights,
                        [status(i).get("pending") for i in range(NODES)],
                        flush=True,
                    )
                if 0.4 < part < 0.6:
                    apart = max(apart, max(heights) - min(heights))
                elif part > 0.1:
                    behind.append(max(heights) - min(heights))
            stop.set()
            for p in payers:
                p.join(60)
            # still mining: ties are settled by the next block
            deadline, begun = (time.time() + 180, time.time())
            while time.time() < deadline:
                tips = [status(i).get("tip") for i in range(NODES)]
                if len(set(tips)) == 1 and tips[0]:
                    break
                if os.environ.get("SHOW"):
                    print(
                        "after",
                        [status(i).get("height") for i in range(NODES)],
                        [str(t)[:6] for t in tips],
                        flush=True,
                    )
                time.sleep(1)
            else:
                problems.append(
                    "no agreement within three minutes: "
                    f"{[status(i).get('height') for i in range(NODES)]}"
                )
            print(f"agreed {time.time() - begun:.0f} s after the end")
            for i, node in enumerate(nodes):
                if node.poll() is not None:
                    problems.append(f"node {i} ended by itself ({node.returncode})")
                said = status(i)
                for what in (
                    "disk_error",
                    "check_error",
                    "mining_error",
                    "outdated",
                    "clock_error",
                ):
                    if said.get(what):
                        problems.append(f"node {i}: {what}: {said[what]}")
        finally:
            stop.set()
            for node in nodes:
                if node.poll() is None:
                    node.send_signal(signal.SIGINT)
            for node in nodes:
                node.wait(60)
            for log in logs:
                log.close()
        known, main_chain, height, txs, size = set(), None, 0, 0, 0
        for i in range(NODES):
            node = Node(params, os.path.join(folder, f"data{i}"))
            known |= set(node.chain.work)
            if main_chain is None or node.chain.total_work > main_chain[0]:
                main_chain = node.chain.total_work, set(node.chain.main)
                height = node.chain.height
                blocks = [node.chain.blocks[h] for h in node.chain.main[1:]]
                txs, size = sum(len(b.txs) for b in blocks), max(
                    (len(b.encode()) for b in blocks), default=0
                )
            node.stop()
            with open(os.path.join(folder, f"node{i}.log"), "rb") as f:
                if b"Traceback" in (said := f.read()):
                    problems.append(f"node {i}: {said[-600:].decode(errors='replace')}")
        waste = len(known - main_chain[1])
        print(
            f"{minutes:g} minutes, lines of {delay:g} s and {width / 1000:g} KB/s, {lost:.0%} "
            f"breaking: height {height}, {txs} payments of {sum(sent)} mined, largest block "
            f"{size / 1000:.0f} KB"
        )
        print(
            f"  {waste} blocks lost to others ({waste / max(1, waste + height):.0%} of all, the "
            f"time cut in two included); while cut the halves were up to {apart} blocks apart; "
            f"difficulty {bits} bits"
        )
        print(
            f"  otherwise the last node was {sum(behind) / max(1, len(behind)):.1f} blocks behind "
            f"the first, at most {max(behind)}"
        )
        print(
            f"  carried {sum(l.carried for l in lines.values()) / 10**6:.0f} MB between them for "
            f"{sum(len(b.encode()) for b in blocks) / 10**6:.1f} MB of blocks"
        )
        late = sorted(
            t - min(at.values())
            for at in seen.values()
            for t in at.values()
            if t != min(at.values())
        )
        if late:
            print(
                f"  a new block reached another node after {late[len(late) // 2]:.1f} s (half of "
                f"them), {late[9 * len(late) // 10]:.1f} s (nine of ten)"
            )
        print(
            "  of that:",
            ", ".join(f"{what} {size / 10**6:.0f}" for what, size in CARRIED.most_common(8)),
        )
    print("PROBLEMS:" if problems else "no problems: one chain on all nodes")
    for problem in problems:
        print(" -", problem)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
