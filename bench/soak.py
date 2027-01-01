"""Soak test: real node processes, mining, payments, and nodes killed and
restarted at random. While a node is down, what it keeps on disk about
balances may be damaged, lost, or put back as it was earlier. New nodes are
told a block to hold others against (--anchor). Four notaries sign blocks,
three are enough, and they are killed and restarted as well: what is final on
one node must be so on all, and never be undone. While all this goes on, any
two nodes that hold the same block must name the same balances for it. At the
end every node must hold the same chain, with no coin or token created or
lost, those in the exchange pool and in vaults included.

Run: .venv/bin/python bench/soak.py [minutes] [nodes] [MB of memory for each try at a block; 2]
Everything runs on this machine, in a temporary folder that is removed
afterwards. Only the processes this script starts are stopped.
"""

import collections
import contextlib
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
from hashchain import sig  # noqa: E402
from hashchain.chain import address  # noqa: E402
from hashchain.exchange import LOCKED  # noqa: E402
from hashchain.light import decode_header  # noqa: E402
from hashchain.networks import MEMORY as USUAL, cli_params  # noqa: E402
from hashchain.node import Node, http_json  # noqa: E402
from hashchain.state import TAG_POOL, TAG_SHARE, TAG_TOKEN_BALANCE  # noqa: E402
from hashchain.wallet import parse_address, show_address  # noqa: E402

NETWORK, SPACING = "soak", 2
MEMORY = int(sys.argv[3]) if len(sys.argv) > 3 else USUAL
BITS = 8 if MEMORY else 16
SUPPLY = 10**9  # of the one token
BASE = [
    sys.executable,
    "-m",
    "hashchain",
    "--network",
    NETWORK,
    "--bits",
    str(BITS),
    "--memory",
    str(MEMORY),
    "--spacing",
    str(SPACING),
]


HOME = tempfile.mkdtemp(prefix="hashchain-soak-home-")
KEEP = 25  # blocks whose signatures a node keeps that lets go of old ones: far fewer than allowed
# With so few accounts nothing would ever go to the disk, so every node here
# puts balances away at once, holds next to none, and tidies all the time.
SMALL = (
    "import sys; sys.path.insert(0, '.')\n"
    "from hashchain import __main__ as cli, chain, node, shelf\n"
    "from hashchain.commands import running\n"
    "shelf.CROWN, shelf.SLICES, shelf.LEAST, shelf.CACHED = 2, 4, 20_000, 20\n"
    "chain.AWAY_AFTER, chain.KEEP_AFTER, chain.KEEP_BLOCKS = 1, 30, 7\n"
)
PLAIN = [sys.executable, "-c", SMALL + "sys.exit(cli.main())"] + BASE[3:]
FORGETS = [
    sys.executable,
    "-c",
    SMALL + f"node.KEEP_LEAST = running.KEEP_LEAST = {KEEP}; node.PIECE_BYTES, node.FORGET_EVERY = "
    "60_000, 3\n"
    "sys.exit(cli.main())",
] + BASE[3:]
NAMED = []  # the options that name the notaries, for every node and wallet
DEEP = 20  # how deep a block must be to be named to new nodes


class Member:
    def __init__(self, folder, index, port, anchor, miner):
        self.data = os.path.join(folder, f"node{index}")
        self.port, self.anchor, self.miner = port, anchor, miner
        self.url = f"http://127.0.0.1:{port}"
        self.log = open(os.path.join(folder, f"node{index}.log"), "ab")
        self.process, self.starts, self.kills, self.named, self.old = None, 0, 0, None, None
        self.forgets = index >= 2 and index % 2 == 1  # never those that everybody could need

    def start(self):
        args = (
            (FORGETS if self.forgets else PLAIN)
            + (["--anchor", self.named] if self.named else [])
            + NAMED
            + [
                "node",
                "--port",
                str(self.port),
                "--data",
                self.data,
                "--discover",
                "--allow-private-peers",
                "--advertise",
                self.url,
            ]
        )
        if self.anchor:
            args += ["--peer", self.anchor]
        if self.miner:
            args += ["--mine", self.miner]
        if self.forgets:
            args += ["--keep-signatures", str(KEEP)]
        # (Each has a home of its own: a node remembers the anchor there.)
        self.process = subprocess.Popen(
            args,
            stdout=self.log,
            stderr=self.log,
            env=dict(os.environ, HASHCHAIN_HOME=self.data + "-home"),
        )
        self.starts += 1

    def kill(self, hard=True):
        if self.process and self.process.poll() is None:
            self.process.send_signal(signal.SIGKILL if hard else signal.SIGINT)
            self.process.wait(30)
            self.kills += 1
        self.process = None

    def damage(self, rng) -> str:
        """Something happens to what it keeps about balances. (To the copy
        only: the blocks are what all is worked out from.)"""
        names = (
            [f for f in os.listdir(self.data) if f.startswith("state.dat")]
            if os.path.isdir(self.data)
            else []
        )
        if not names:
            return None
        what, path = rng.choice(
            ("a bit", "cut short", "lost", "all lost", "of before")
        ), os.path.join(self.data, rng.choice(names))
        size = os.path.getsize(path)
        if what == "a bit" and size:
            with open(path, "r+b") as f:
                at = rng.randrange(size)
                f.seek(at)
                byte = f.read(1)[0]
                f.seek(at)
                f.write(bytes([byte ^ 1 << rng.randrange(8)]))
        elif what == "cut short":
            os.truncate(path, rng.randrange(size + 1))
        elif what == "lost":
            os.unlink(path)
        elif what == "all lost":
            for name in names:
                os.unlink(os.path.join(self.data, name))
        elif what == "of before":  # a copy from another day is put back over it
            kept, self.old = self.old, {
                name: open(os.path.join(self.data, name), "rb").read() for name in names
            }
            for name, data in (kept or {}).items():
                with open(os.path.join(self.data, name), "wb") as f:
                    f.write(data)
        return what

    def status(self):
        try:
            return http_json("GET", self.url + "/status")[1]
        except (OSError, ValueError):
            return None


class Signer:
    """One notary, who trusts one node, and keeps its record beside its key."""

    def __init__(self, folder, index, member):
        self.key, self.member, self.process, self.kills = (
            os.path.join(folder, f"notary{index}.pem"),
            member,
            None,
            0,
        )
        sig.generate_key(self.key)
        self.address = show_address(address(*sig.public_key(self.key)))
        self.log, self.home = open(self.key + ".log", "ab"), self.key + "-home"

    def start(self):
        first = [] if os.path.exists(self.key + ".notary") else ["--first-time"]
        self.process = subprocess.Popen(
            BASE
            + NAMED
            + ["notary", self.key, "--depth", "4", "--trust-node", self.member.url]
            + first,
            stdout=self.log,
            stderr=self.log,
            env=dict(os.environ, HASHCHAIN_HOME=self.home),
        )

    def kill(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait(30)
            self.kills += 1
        self.process = None


def look_at_finals(members, finals, seen, problems) -> None:
    """What is final on one node is so on all, and stays so."""
    for m in members:
        with contextlib.suppress(OSError, ValueError, KeyError, IndexError):
            height = (m.status() or {})["settled"]
            if height:
                block_hash = decode_header(
                    bytes.fromhex(
                        http_json("GET", f"{m.url}/headers/from/{height}")[1]["headers"][0]
                    )
                ).hash
                if finals.setdefault(height, block_hash) != block_hash:
                    problems.append(f"two final blocks of height {height}")
                if height < seen.get(m.port, 0):
                    problems.append(
                        f"port {m.port}: final up to {seen[m.port]}, and later only up to {height}"
                    )
                seen[m.port] = height


def wallet(*argv):
    # A chain memory of its own, never the real one in the home folder.
    out = subprocess.run(
        BASE + NAMED + [str(a) for a in argv] + ["--trust-node", argv[argv.index("--node") + 1]],
        capture_output=True,
        timeout=120,
        env=dict(os.environ, HASHCHAIN_HOME=HOME),
    )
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
        return (
            "pool-deposit",
            keys[payer],
            gold,
            rng.randrange(1000, 200_000),
            rng.randrange(1000, 200_000),
            "--yes",
        )
    if kind < 0.5:
        return "pool-withdraw", keys[payer], gold, "--shares", rng.randrange(100, 50_000), "--yes"
    return None


def same_answers(members, addresses, problems) -> int:
    """Nodes that have the same newest block must name the same balances."""
    said = {}
    for m in members:
        with contextlib.suppress(OSError, ValueError, KeyError):
            before = (m.status() or {})["tip"]  # (one that is busy may not answer in time)
            all_ = tuple(
                tuple(
                    sorted(
                        (k, str(v))
                        for k, v in http_json("GET", f"{m.url}/account/{parse_address(a).hex()}")[
                            1
                        ].items()
                        if k in ("balance", "nonce")
                    )
                )
                for a in addresses
            )
            if (m.status() or {}).get("tip") == before and all(all_):
                said.setdefault(before, {}).setdefault(all_, []).append(m.port)
    for tip, answers in said.items():
        if len(answers) > 1:
            problems.append(f"different balances at block {tip[:12]}: {answers}")
    return sum(
        len(ports) for answers in said.values() for ports in answers.values() if len(ports) > 1
    )


def main():
    minutes = float(sys.argv[1]) if len(sys.argv) > 1 else 5
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    rng = random.Random(2026)
    with tempfile.TemporaryDirectory(prefix="hashchain-soak-") as folder:
        keys = [os.path.join(folder, f"key{i}.pem") for i in range(3)]
        for path in keys:
            sig.generate_key(path)
        addresses = [show_address(address(*sig.public_key(path))) for path in keys]
        members = [
            Member(
                folder,
                i,
                8950 + i,
                None if i == 0 else "http://127.0.0.1:8950",
                addresses[i] if i < 2 else None,
            )
            for i in range(count)
        ]
        problems, sent, refused = [], 0, collections.Counter()
        signers, finals, seen = [Signer(folder, i, members[i % count]) for i in range(4)], {}, {}
        NAMED[:] = [x for s in signers for x in ("--notary", s.address)] + [
            "--notaries-needed",
            "3",
        ]
        gold, done, fresh, harmed, compared, named = (
            None,
            collections.Counter(),
            0,
            collections.Counter(),
            0,
            0,
        )
        try:
            for m in members:
                m.start()
            time.sleep(8)
            for s in signers:
                s.start()
            end = time.time() + minutes * 60
            while time.time() < end:
                time.sleep(rng.uniform(2, 5))
                action = rng.random()
                up = [m for m in members if m.process and m.process.poll() is None]
                down = [m for m in members if m not in up]
                for m in members:  # a node must never die by itself
                    if m.process is not None and m.process.poll() is not None:
                        problems.append(
                            f"node on port {m.port} exited by itself (code {m.process.returncode})"
                        )
                        m.process = None
                look_at_finals(up, finals, seen, problems)
                for s in signers:
                    if s.process is None:
                        if rng.random() < 0.3:
                            s.start()
                    elif s.process.poll() is not None:
                        problems.append(
                            f"{s.key} ended by itself, with {s.process.returncode}: "
                            + open(s.key + ".log").read()[-600:]
                        )
                        s.process = None
                    elif rng.random() < 0.03:
                        s.kill()
                if action < 0.25 and len(up) > 2:
                    rng.choice(up).kill(hard=rng.random() < 0.7)
                elif action < 0.5 and down:
                    back = rng.choice(down)
                    # a new disk: it starts from nothing
                    if back is not members[0] and rng.random() < 0.3:
                        shutil.rmtree(back.data, ignore_errors=True)
                        shutil.rmtree(back.data + "-home", ignore_errors=True)
                        fresh, back.named, back.old = fresh + 1, None, None
                        seen.pop(back.port, None)
                        code, text = (
                            wallet("anchor", "--confirmations", DEEP, "--node", rng.choice(up).url)
                            if up
                            else (1, "")
                        )
                        if code == 0:
                            back.named = re.search(r"^--anchor (\S+)", text, re.M)[1]
                            named += 1
                    elif rng.random() < 0.6:
                        harmed[back.damage(rng)] += 1
                    back.start()
                elif action < 0.6:
                    compared += same_answers(up, addresses, problems)
                elif up:
                    payer = rng.randrange(2)  # the two mining keys have coin
                    asked = rng.choice(up)
                    heights = {m.port: (m.status() or {}).get("height", -1) for m in up}
                    wanted = next_payment(rng, keys, addresses, payer, gold, done) or (
                        "send",
                        keys[payer],
                        addresses[rng.randrange(3)],
                        rng.randrange(1000, 90_000),
                    )
                    code, text = wallet(*wanted, "--node", asked.url)
                    sent += code == 0
                    done["give" if "--token" in wanted else wanted[0]] += code == 0
                    made = re.search(r"token id: (\w+)", text)
                    if made and code == 0:
                        gold = made.group(1)
                    if code != 0:
                        said = [
                            line
                            for line in text.splitlines()
                            if line.startswith(("error", "STOPPED", "UNCERTAIN"))
                        ] or [text]
                        behind = max(heights.values()) - heights[asked.port]
                        refused[
                            f"(node {behind} blocks behind) "
                            + re.sub(r"\(id \w+\.\.\.\)|\d+", "N", said[-1])[:150]
                        ] += 1
                    if "Traceback" in text:
                        problems.append("wallet traceback: " + text[-300:])
            # Drain: no more payments or kills; everyone up and still mining
            # until no node has a payment pending (or a minute has passed).
            for m in members:
                if m.process and m.process.poll() is not None:
                    problems.append(
                        f"port {m.port}: the node ended by itself, with {m.process.returncode}"
                    )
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
            if len(set(tips.values())) > 1:  # (what each says of itself then)
                for m in members:
                    st = m.status() or {}
                    print(
                        m.port,
                        {
                            k: v
                            for k, v in st.items()
                            if v
                            and (
                                k.endswith("_error")
                                or k in ("height", "work", "settled", "astray", "peers", "tip")
                            )
                        },
                    )
            if None in tips.values():
                problems.append(f"nodes did not answer: {tips}")
        finally:
            for s in signers:
                s.kill()
                s.log.close()
                with open(s.key + ".log") as f:
                    text = f.read()
                if "Traceback" in text or "WARNING" in text:
                    problems.append("a notary: " + text[-400:])
            for m in members:
                m.kill(hard=False)
                m.log.close()
        # Read every node's stored chain back in this process and check it.
        params = cli_params(NETWORK, BITS, SPACING, memory=MEMORY)
        roots, ends = set(), set()
        for m in members:
            slim = sum(
                os.path.getsize(os.path.join(m.data, f))
                for f in os.listdir(m.data)
                if f.endswith(".slim")
            )
            node = Node(params, m.data, full_check=not m.forgets)  # verify every signature again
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
                problems.append(
                    f"port {m.port}: coin {coin} != minted {minted}, less what storage burned"
                )
            tokens = sum(
                v if k[0] == TAG_TOKEN_BALANCE else v[1]
                for k, v in state.items()
                if len(k) != 32 and k[0] in (TAG_TOKEN_BALANCE, TAG_POOL)
            )
            if tokens != (SUPPLY if gold else 0):
                problems.append(f"port {m.port}: {tokens} of the token, not {SUPPLY}")
            for k, v in state.items():
                if len(k) != 32 and k[0] == TAG_POOL:
                    shares = sum(
                        s for key, s in state.items() if len(key) != 32 and key[0] == TAG_SHARE
                    )
                    if v[2] != shares + LOCKED:
                        problems.append(
                            f"port {m.port}: {shares} shares held, the pool says {v[2]}"
                        )
            if chain.state().root() != chain.headers[chain.tip].state_root:
                problems.append(f"port {m.port}: state root mismatch")
            if node._store.skipped:
                problems.append(
                    f"port {m.port}: {node._store.skipped} stored records did not validate"
                )
            txs = sum(len(chain.blocks[h].txs) for h in chain.main)
            if node.split or node.notaries and node.notaries.foul:
                problems.append(f"port {m.port}: {node.troubles()['notary_error']}")
            if any(
                h <= chain.height and chain.main[h] != block_hash
                for h, block_hash in finals.items()
            ):
                problems.append(f"port {m.port}: a final block was undone")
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
        print(
            f"{minutes} minutes, {count} nodes: height {height}, {txs} payments mined ({sent} "
            f"sent, {sum(refused.values())} not sent), {sum(m.kills for m in members)} kills, "
            f"{sum(m.starts for m in members)} starts, {fresh} of them from nothing ({named} with "
            "an anchor)"
        )
        print(
            "  balances on disk harmed: "
            f"{', '.join(f'{n} times {what}' for what, n in harmed.most_common() if what)}; "
            f"{compared} answers of nodes compared"
        )
        print(
            f"  notaries: {sum(s.kills for s in signers)} times killed, {len(finals)} heights seen "
            f"final, the last of them {max(finals, default=0)}"
        )
        print("  taken:", ", ".join(f"{n} {what}" for what, n in done.most_common()))
        for why, times in refused.most_common():
            print(f"  not sent {times} times: {why}")
        print(
            "PROBLEMS:"
            if problems
            else "no problems: all nodes agree, supply exact, every stored signature verifies"
        )
        for problem in problems:
            print(" -", problem)
        return 1 if problems else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        shutil.rmtree(HOME, ignore_errors=True)
