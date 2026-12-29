"""Soak test: real node processes, mining, payments, and nodes killed and
restarted at random. At the end every node must hold the same chain, with
no coin or token created or lost, those in the exchange pool included.

Run: .venv/bin/python bench/soak.py [minutes] [nodes] [MB of memory for each try at a block; 2]
Everything runs on this machine, in a temporary folder that is removed
afterwards. Only the processes this script starts are stopped.
"""

import collections
import os
import random
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, ".")
from hashchain import __main__ as cli                       # noqa: E402
from hashchain import sig                                   # noqa: E402
from hashchain.chain import address                         # noqa: E402
from hashchain.exchange import LOCKED                       # noqa: E402
from hashchain.node import Node, http_json                  # noqa: E402
from hashchain.state import TAG_POOL, TAG_SHARE, TAG_TOKEN_BALANCE      # noqa: E402

NETWORK, SPACING = "soak", 2
MEMORY = int(sys.argv[3]) if len(sys.argv) > 3 else cli.MEMORY
BITS = 8 if MEMORY else 16
SUPPLY = 10**9              # of the one token
BASE = [sys.executable, "-m", "hashchain", "--network", NETWORK, "--bits", str(BITS), "--memory", str(MEMORY),
        "--spacing", str(SPACING)]


HOME = tempfile.mkdtemp(prefix="hashchain-soak-home-")
KEEP = 25                   # blocks whose signatures a node keeps that lets go of old ones: far fewer than allowed
FORGETS = [sys.executable, "-c", "import sys; sys.path.insert(0, '.')\n"
           "from hashchain import __main__ as cli, node\n"
           f"node.KEEP_LEAST = cli.KEEP_LEAST = {KEEP}; node.PIECE_BYTES, node.FORGET_EVERY = 60_000, 3\n"
           "sys.exit(cli.main())"] + BASE[3:]


class Member:
    def __init__(self, folder, index, port, anchor, miner):
        self.data = os.path.join(folder, f"node{index}")
        self.port, self.anchor, self.miner = port, anchor, miner
        self.url = f"http://127.0.0.1:{port}"
        self.log = open(os.path.join(folder, f"node{index}.log"), "ab")
        self.process, self.starts, self.kills = None, 0, 0
        self.forgets = index >= 2 and index % 2 == 1        # never those that everybody could need

    def start(self):
        args = (FORGETS if self.forgets else BASE) + ["node", "--port", str(self.port), "--data", self.data, "--discover",
                       "--allow-private-peers", "--advertise", self.url]
        if self.anchor:
            args += ["--peer", self.anchor]
        if self.miner:
            args += ["--mine", self.miner]
        if self.forgets:
            args += ["--keep-signatures", str(KEEP)]
        self.process = subprocess.Popen(args, stdout=self.log, stderr=self.log)
        self.starts += 1

    def kill(self, hard=True):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGKILL if hard else signal.SIGINT)
            self.process.wait(30)
            self.kills += 1
        self.process = None

    def status(self):
        try:
            return http_json("GET", self.url + "/status")[1]
        except (OSError, ValueError):
            return None


def wallet(*argv):
    # A chain memory of its own, never the real one in the home folder.
    out = subprocess.run(BASE + [str(a) for a in argv] + ["--trust-node", argv[argv.index("--node") + 1]], capture_output=True,
                         timeout=120, env=dict(os.environ, HASHCHAIN_HOME=HOME))
    return out.returncode, (out.stdout + out.stderr).decode(errors="replace")


def next_payment(rng, keys, addresses, payer, gold, done):
    """What to ask the wallet for: a token first, then its pool, and from
    then on payments and trades in turn."""
    if gold is None:
        return ("issue", keys[0], "gold", SUPPLY) if done["send"] > 3 else None
    if not done["give"]:
        return "send", keys[0], addresses[1], SUPPLY // 4, "--token", gold
    if not done["pool-deposit"]:
        return "pool-deposit", keys[0], gold, 5_000_000, 5_000_000, "--open"
    kind = rng.random()
    if kind < 0.3:
        side = rng.choice(("--sell-coin", "--sell-token"))
        return "trade", keys[payer], gold, side, rng.randrange(100, 400_000), "--yes"
    if kind < 0.4:
        return "pool-deposit", keys[payer], gold, rng.randrange(1000, 200_000), rng.randrange(1000, 200_000), "--yes"
    if kind < 0.5:
        return "pool-withdraw", keys[payer], gold, "--shares", rng.randrange(100, 50_000), "--yes"
    return None


def main():
    minutes = float(sys.argv[1]) if len(sys.argv) > 1 else 5
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    rng = random.Random(2026)
    with tempfile.TemporaryDirectory(prefix="hashchain-soak-") as folder:
        keys = [os.path.join(folder, f"key{i}.pem") for i in range(3)]
        for path in keys:
            sig.generate_key(path)
        addresses = [cli.format_address(address(*sig.public_key(path))) for path in keys]
        members = [Member(folder, i, 8950 + i, None if i == 0 else "http://127.0.0.1:8950",
                          addresses[i] if i < 2 else None) for i in range(count)]
        problems, sent, refused = [], 0, collections.Counter()
        gold, done, fresh = None, collections.Counter(), 0
        try:
            for m in members:
                m.start()
            time.sleep(8)
            end = time.time() + minutes * 60
            while time.time() < end:
                time.sleep(rng.uniform(2, 5))
                action = rng.random()
                up = [m for m in members if m.process and m.process.poll() is None]
                down = [m for m in members if m not in up]
                for m in members:                   # a node must never die by itself
                    if m.process is not None and m.process.poll() is not None:
                        problems.append(f"node on port {m.port} exited by itself "
                                        f"(code {m.process.returncode})")
                        m.process = None
                if action < 0.25 and len(up) > 2:
                    rng.choice(up).kill(hard=rng.random() < 0.7)
                elif action < 0.5 and down:
                    back = rng.choice(down)
                    if back is not members[0] and rng.random() < 0.3:       # a new disk: it starts from nothing
                        shutil.rmtree(back.data, ignore_errors=True)
                        fresh += 1
                    back.start()
                elif up:
                    payer = rng.randrange(2)        # the two mining keys have coin
                    asked = rng.choice(up)
                    heights = {m.port: (m.status() or {}).get("height", -1) for m in up}
                    wanted = next_payment(rng, keys, addresses, payer, gold, done) or (
                        "send", keys[payer], addresses[rng.randrange(3)], rng.randrange(1000, 90_000))
                    code, text = wallet(*wanted, "--node", asked.url)
                    sent += code == 0
                    done["give" if "--token" in wanted else wanted[0]] += code == 0
                    made = re.search(r"token id: (\w+)", text)
                    if made and code == 0:
                        gold = made.group(1)
                    if code != 0:
                        said = [line for line in text.splitlines() if line.startswith(
                            ("error", "STOPPED", "UNCERTAIN"))] or [text]
                        behind = max(heights.values()) - heights[asked.port]
                        refused[f"(node {behind} blocks behind) "
                                + re.sub(r"\(id \w+\.\.\.\)|\d+", "N", said[-1])[:150]] += 1
                    if "Traceback" in text:
                        problems.append("wallet traceback: " + text[-300:])
            # Drain: no more payments or kills; everyone up and still mining
            # until no node has a payment pending (or a minute has passed).
            for m in members:
                if not (m.process and m.process.poll() is None):
                    m.start()
            drain_until, left = time.time() + 60, None
            while time.time() < drain_until:
                time.sleep(3)
                left = [(m.status() or {}).get("pending") for m in members]
                if all(count == 0 for count in left):
                    break
            still_pending = left
            # Settle: mining stopped, time to agree.
            for m in members:
                m.kill(hard=False)
                m.miner = None
                m.start()
            deadline, tips = time.time() + 90, {}
            while time.time() < deadline:
                time.sleep(3)
                tips = {m.port: (m.status() or {}).get("tip") for m in members}
                if len(set(tips.values())) == 1 and None not in tips.values():
                    break
            if None in tips.values():
                problems.append(f"nodes did not answer: {tips}")
        finally:
            for m in members:
                m.kill(hard=False)
                m.log.close()
        # Read every node's stored chain back in this process and check it.
        params = cli.cli_params(NETWORK, BITS, SPACING, memory=MEMORY)
        roots, ends = set(), set()
        for m in members:
            slim = sum(os.path.getsize(os.path.join(m.data, f)) for f in os.listdir(m.data) if f.endswith(".slim"))
            node = Node(params, m.data, full_check=not m.forgets)       # verify every signature again
            if m.forgets:
                print(f"node on port {m.port} let go of the signatures of {slim:,} bytes of blocks")
            chain = node.chain
            state = dict(chain.state())
            coin = sum(v[0] for k, v in state.items() if len(k) == 32 or k[0] == TAG_POOL)
            # (An account that has mined may have been opened by that, which is free.)
            miners = {chain.headers[h].miner for h in chain.main}
            burned = params.entry_cost * sum(1 for k in state if len(k) != 32 or k not in miners)
            minted = sum(params.reward_at(h) for h in range(1, chain.height + 1))
            # (An entry that is gone was paid for too: so at least that much.)
            if minted - coin < burned or (minted - coin) % params.entry_cost:
                problems.append(f"port {m.port}: coin {coin} != minted {minted}, less what storage burned")
            tokens = sum(v if k[0] == TAG_TOKEN_BALANCE else v[1] for k, v in state.items()
                         if len(k) != 32 and k[0] in (TAG_TOKEN_BALANCE, TAG_POOL))
            if tokens != (SUPPLY if gold else 0):
                problems.append(f"port {m.port}: {tokens} of the token, not {SUPPLY}")
            for k, v in state.items():
                if len(k) != 32 and k[0] == TAG_POOL:
                    shares = sum(s for key, s in state.items() if len(key) != 32 and key[0] == TAG_SHARE)
                    if v[2] != shares + LOCKED:
                        problems.append(f"port {m.port}: {shares} shares held, the pool says {v[2]}")
            if chain.state().root() != chain.headers[chain.tip].state_root:
                problems.append(f"port {m.port}: state root mismatch")
            if node._store.skipped:
                problems.append(f"port {m.port}: {node._store.skipped} stored records did not validate")
            txs = sum(len(chain.blocks[h].txs) for h in chain.main)
            roots.add((chain.tip, chain.height, txs))
            ends.add((chain.total_work, chain.headers[chain.tip].prev))
            node.stop()
            with open(os.path.join(folder, f"node{members.index(m)}.log"), "rb") as f:
                if b"Traceback" in f.read():
                    problems.append(f"port {m.port}: traceback in its log")
        if len(roots) != 1 and len(ends) == 1:
            # Mining stopped on two last blocks of the same work: nobody can
            # say which is the better one until there is a next.
            print("the nodes agree up to the last block, of which there are two, equally good")
        elif len(roots) != 1:
            problems.append(f"stored chains differ: {[(t.hex()[:12], h, n) for t, h, n in roots]}")
        tip, height, txs = next(iter(roots))
        print(f"pending on each node when mining stopped: {still_pending}")
        print(f"{minutes} minutes, {count} nodes: height {height}, {txs} payments mined "
              f"({sent} sent, {sum(refused.values())} not sent), "
              f"{sum(m.kills for m in members)} kills, {sum(m.starts for m in members)} starts, {fresh} of them from nothing")
        print("  taken:", ", ".join(f"{n} {what}" for what, n in done.most_common()))
        for why, times in refused.most_common():
            print(f"  not sent {times} times: {why}")
        print("PROBLEMS:" if problems else "no problems: all nodes agree, supply exact, "
              "every stored signature verifies")
        for problem in problems:
            print(" -", problem)
        return 1 if problems else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        shutil.rmtree(HOME, ignore_errors=True)
