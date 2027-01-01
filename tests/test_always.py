"""What must ALWAYS hold, tried against thousands of random histories.

Nine rounds of review found flaws one example at a time, mostly in the
pending pool, the wallet's record and the files on disk. These tests do not
replay examples. They state the promise and let a seeded random history
look for a way to break it. Signatures are replaced by a fast stand-in here
(they are tested elsewhere), so a history costs milliseconds.

A failing seed can be replayed exactly.
"""

import contextlib
import hashlib
import io
import os
import random
import re
import struct
import tempfile
import unittest
from collections import Counter
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import files, light
from hashchain import node as node_module
from hashchain import pool as pool_module
from hashchain import sig, store, wallet
from hashchain.chain import (
    ASK,
    CLAIM,
    DEPOSIT,
    ISSUE,
    LOCK,
    ON_VAULTS,
    ORDER,
    PAY,
    REFUND,
    RESCUE,
    TRANSFER,
    VAULT,
    WITHDRAW,
    ZERO_HASH,
    Block,
    Chain,
    Invalid,
    Orphan,
    Params,
    Tx,
    address,
    apply_tx,
    mine,
    tx_root,
    witness_commitment,
)
from hashchain.encoding import H
from hashchain.node import Node
from hashchain.pool import Pool
from hashchain.state import escrow_key, pool_key, vault_key
from .helpers import cli, patched
from tests.helpers import Clock

MINER = bytes([7]) * 32


def fake_sig(suite, pubkey, message) -> bytes:
    return (hashlib.sha256(pubkey + message).digest() * 246)[:7856]


def fast_signatures(case):
    for name, stand_in in (
        ("verify", lambda s, pk, m, given: given == fake_sig(s, pk, m)),
        ("sign", lambda keyfile, m, passphrase=None: fake_sig(1, sig.public_key(keyfile)[1], m)),
        (
            "public_key",
            lambda keyfile, passphrase=None: (
                1,
                hashlib.sha256(os.path.basename(keyfile).encode()).digest(),
            ),
        ),
    ):
        patcher = mock.patch.object(sig, name, stand_in)
        patcher.start()
        case.addCleanup(patcher.stop)


def signed(params, who: int, number, fee, outputs=(), action=(), expires=0) -> Tx:
    pub = who.to_bytes(32, "big")
    tx = Tx(params.chain_id, 1, pub, number, fee, tuple(outputs), b"", tuple(action), expires)
    return replace(tx, sig=fake_sig(1, pub, tx.signing_message()))


class PoolAlways(unittest.TestCase):
    """After every operation: no gaps, every queue payable in full and in
    order, sizes and counts right, limits kept, nothing pushed out by
    someone paying less, and **nobody's payments can be killed by mining
    somebody else's**: a crowd that dies together holds its places free."""

    PARAMS = Params(
        name="always",
        difficulty_bits=4,
        min_new_account=10,
        entry_cost=2000,
        max_txs=6,
        reward=20_000,
        rules=4,
    )

    def history(self, seed: int, steps: int = 250):
        rng, p = random.Random(seed), self.PARAMS
        chain = Chain(p, Clock())
        people = list(range(1, 7))
        addr = {w: address(1, w.to_bytes(32, "big")) for w in people}
        for w in people:
            chain.add_block(mine(chain.build_block(addr[w]), 0, 10**7))
        pool, secret, escrows, tokens = Pool(p, rng.choice((0, 1))), bytes(32), [], []
        vaults = []
        hashlock = hashlib.sha256(secret).digest()
        mined, accepted = 0, 0
        for _ in range(steps):
            state, height = chain.state(), chain.height + 1
            choice = rng.random()
            if choice < 0.75:
                who = rng.choice(people)
                balance, count = state.get(addr[who], (0, 0))
                number = (
                    count + rng.randrange(0, 6)
                    if rng.random() < 0.3
                    else count + len(pool.queue(addr[who], count))
                )
                fee = rng.choice((0, 1, 8, 9, 20, 100, 5000, balance, balance // 2))
                expires = rng.choice((0, 0, height - 1, height, height + 2, height + 9))
                kind = rng.random()
                outputs, action = (), ()
                if kind < 0.08:
                    action = (
                        ISSUE,
                        b"gold",
                        rng.choice((rng.randrange(1, 50), rng.randrange(1, 50), 5000)),
                    )
                elif kind < 0.35 and tokens:
                    # Holdings are small, so entries are emptied and made again.
                    action = (TRANSFER, rng.choice(tokens))
                    outputs = [(addr[rng.choice(people)], rng.choice((1, 2, 10, 25)))]
                elif kind < 0.7:
                    outputs = [
                        (addr[rng.choice(people)], rng.choice((1, 10, 500, max(1, balance // 3))))
                        for _ in range(rng.choice((1, 1, 2, 30)))
                    ]
                elif kind < 0.8 and tokens:
                    token = rng.choice(tokens[:2] + tokens[-2:])
                    action = rng.choice(
                        (
                            (ORDER, token, True, rng.randrange(1, 9000), rng.randrange(1, 20)),
                            (ORDER, token, False, rng.randrange(1, 9), rng.randrange(1, 3000)),
                            (
                                DEPOSIT,
                                token,
                                rng.choice((20, 3000)),
                                rng.choice((30, 2000)),
                                rng.randrange(1, 90),
                            ),
                            (DEPOSIT, tokens[-1], 3000, 2000, 1),
                            (WITHDRAW, token, rng.choice((1, 100, 900)), 0, 0),
                        )
                    )
                    waiting = [
                        t.action[1] for t in pool.queue(addr[who], count) if t.kind == DEPOSIT
                    ]
                    if waiting and rng.random() < 0.5:  # out of a pool that may not be there yet
                        action = (WITHDRAW, waiting[0], 1, 0, 0)
                elif kind < 0.85 or not escrows:
                    asset = rng.choice([ZERO_HASH] + tokens[-3:])
                    action = (
                        LOCK,
                        asset,
                        rng.randrange(1, 5000 if asset == ZERO_HASH else 6),
                        addr[rng.choice(people)],
                        hashlock,
                        height + rng.choice((0, 3, 6, 40)),
                    )
                else:
                    escrow = rng.choice([e for e in escrows if escrow_key(e) in state] or escrows)
                    action = rng.choice(
                        ((CLAIM, escrow, secret), (CLAIM, escrow, secret), (REFUND, escrow))
                    )
                # (in every second history, or the rest gets too rare)
                if seed % 2 and rng.random() < 0.25:
                    outputs, mine_ = (), [
                        (v, state[vault_key(v)]) for v in vaults if vault_key(v) in state
                    ]
                    action = (
                        VAULT,
                        rng.choice([ZERO_HASH] + tokens[-2:]),
                        rng.choice((3, 2100, 9000)),
                        addr[rng.choice(people)],
                        rng.choice((1, 2, 30)),
                    )
                    if mine_ and rng.random() < 0.8:
                        name, v = rng.choice(mine_)
                        what = rng.choice(
                            (PAY, PAY, ASK, RESCUE)
                            if v[5] and height >= v[7]
                            else (ASK, RESCUE) if not v[5] else ON_VAULTS
                        )
                        who = next(w for w in people if addr[w] == v[3 if what == RESCUE else 2])
                        number = state[addr[who]][1] + (
                            len(pool.queue(addr[who], state[addr[who]][1]))
                            if rng.random() < 0.7
                            else 0
                        )
                        action = (
                            what,
                            name,
                            *(
                                (rng.choice((v[1], 1, v[1] // 3)), addr[rng.choice(people)])
                                if what == ASK
                                else ()
                            ),
                        )
                tx = signed(p, who, number, fee, outputs, action, expires)
                before = {k: pool.get(k) for k in pool.keys()}
                try:
                    pool.add(tx, state, height)
                except Invalid:
                    self.assertEqual(
                        {k: pool.get(k) for k in pool.keys()}, before, "a refusal changed it"
                    )
                else:
                    accepted += 1
                    self.assertFairlyRemoved(before, pool, tx)
            else:
                block = mine(
                    chain.build_block(rng.choice(list(addr.values())), pool.payments()), 0, 10**7
                )
                if rng.random() < 0.2:  # another miner's block, with rivals of its own
                    rivals = [
                        signed(p, w, state.get(addr[w], (0, 0))[1], 3, [(addr[1], 10)])
                        for w in rng.sample(people, 2)
                    ]
                    block = mine(chain.build_block(MINER, rivals), 0, 10**7)
                chain.add_block(block)
                mined += len(block.txs)
                escrows += [H(b"escrow", t.txid) for t in block.txs if t.kind == LOCK]
                vaults += [H(b"vault", t.txid) for t in block.txs if t.kind == VAULT]
                self.done += Counter(t.kind for t in block.txs)
                tokens += [H(b"token", t.txid) for t in block.txs if t.kind == ISSUE]
                pool.recheck(chain.state(), chain.height + 1)
            pool.check(chain.state(), chain.height + 1)
            self.assertNoCrowdBehind(pool, chain.state())
            self.assertNobodyKillsOthers(pool, chain.state(), chain.height + 1, rng)
        return accepted, mined

    def assertNoCrowdBehind(self, pool, state):
        """What somebody else can make impossible has nothing behind it but
        settlements and rescues: whatever stood there would die with it, unpaid."""
        for sender in {t.sender for t in pool.payments()}:
            queue = pool.queue(sender, state.get(sender)[1])
            first = next((i for i, t in enumerate(queue) if t.kind in ON_VAULTS), len(queue))
            self.assertLessEqual({t.kind for t in queue[first + 1 :]}, {CLAIM, REFUND, RESCUE})

    def assertFairlyRemoved(self, before, pool, tx):
        """What went and was not the newcomer's own, nor settling the same
        escrow, was the end of a queue whose end paid less than it does."""
        gone = {}
        for sender, number in set(before) - set(pool.keys()):
            if sender != tx.sender:
                gone.setdefault(sender, []).append(number)
        for sender, numbers in gone.items():
            queue = [
                before[(sender, n)]
                for n in range(
                    min(n for s, n in before if s == sender),
                    max(n for s, n in before if s == sender) + 1,
                )
            ]
            if tx.kind in (CLAIM, REFUND) and any(
                t.kind in (CLAIM, REFUND) and t.action[1] == tx.action[1] for t in queue
            ):
                continue
            averages = [
                sum(t.fee for t in queue[i:]) / sum(len(t.encode()) for t in queue[i:])
                for i in range(len(queue))
            ]
            self.assertGreater(tx.fee / len(tx.encode()), min(averages))

    def assertNobodyKillsOthers(self, pool, state, height, rng):
        """Whatever others do: before each payment of a queue, everybody
        else empties every token entry they have. The queue must still be
        payable to its end. (What it settles may be settled by others. That
        costs somebody a whole escrow each time, and is left out here.)"""
        for sender in {t.sender for t in pool.payments()}:
            view = state.copy()
            for t in pool.queue(sender, state.get(sender)[1]):
                for key in [k for k in view.keys() if len(k) == 65 and not k.endswith(sender)]:
                    view.pop(key)
                # and opens every pool
                for key in [k for k in view.keys() if len(k) == 33 and k[0] == 1]:
                    if pool_key(key[1:]) not in view:
                        view[pool_key(key[1:])] = (10**6, 10**6, 10**6)
                try:
                    apply_tx(view, t, self.PARAMS, check_sig=False, height=height, later=[])
                except Invalid as why:
                    self.fail(f"others can kill a waiting {t.kind}, number {t.nonce}: {why}")

    def test_promises_hold(self):
        fast_signatures(self)
        totals, self.done = [0, 0], Counter()
        for limits in ((1000, 8 * 1024 * 1024), (5, 8 * 1024 * 1024), (1000, 60_000)):
            with (
                mock.patch.object(pool_module, "MAX_COUNT", limits[0]),
                mock.patch.object(pool_module, "MAX_BYTES", limits[1]),
            ):
                for seed in range(16):
                    accepted, mined = self.history(seed)
                    totals = [totals[0] + accepted, totals[1] + mined]
        self.assertGreater(totals[0], 1500, "too little was accepted for this to mean anything")
        self.assertGreater(totals[1], 500)
        for kind in (VAULT, *ON_VAULTS):
            self.assertGreater(self.done[kind], 5, kind)

    def test_the_test_notices_a_broken_pool(self):
        fast_signatures(self)
        self.done = Counter()
        breaks = {
            "others may stand behind what is done with a vault": mock.patch.object(
                pool_module, "HINDERS", pool_module.SETTLES
            ),
            "nobody ever makes room": mock.patch.object(Pool, "_make_room", lambda *a: []),
            "two may settle one escrow": mock.patch.object(Pool, "_rival", lambda *a: []),
            "tokens given to others cost nothing to spare": mock.patch.object(
                pool_module.Walk, "_entries", lambda *a: set()
            ),
            "shares of a pool that another may open first": mock.patch.object(
                pool_module, "share_key", lambda *a: bytes(65)
            ),
            "nothing rechecked after a block": mock.patch.object(Pool, "recheck", lambda *a: None),
        }
        for name, broken in breaks.items():
            with (
                broken,
                mock.patch.object(pool_module, "MAX_COUNT", 5),
                self.assertRaises((AssertionError, Invalid), msg=name),
            ):
                for seed in range(250):
                    self.history(seed)


class WalletAlways(unittest.TestCase):
    """**No payment the user asked for once is ever made twice; the wallet
    never says "mined" or "never" and is wrong; and once its nodes behave,
    it always works again.**

    The user has two nodes, the first their own. Either may drop what it is given while saying
    it took it, refuse while keeping a copy, take it and answer nothing,
    die and forget. Whatever a node ever saw, it may play back to the
    network at any later time. The user sends, bumps, cancels, and sends
    the same thing again whenever the wallet has not yet said how the first
    one ended. The second node may also make up blocks: ones in which the
    user's payments are mined, or their numbers used. And escrows are made
    for the user, who claims them, while strangers may claim them first. And
    now and then the last blocks are undone by a heavier branch that holds
    other payments, or none. The user's own node may be started afresh,
    with no blocks or old ones; the wallet's memory of the chain deleted or
    cut short; another copy of the key may pay somebody; and the user may
    stay away for longer than the wallet remembers headers. They pay in
    coin and in a token, and make locks, which they also repeat.
    """

    PARAMS = cli.cli_params("always-wallet", 4, 10)
    rescued = 0  # claims mined because they were given again

    def world(self, seed: int, steps: int = 40):
        rng, p = random.Random(seed), self.PARAMS
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        now = [p.genesis_time + 1000]

        def clock():
            now[0] += 1
            return now[0]

        network = Node(p, clock=clock)  # what is really mined
        views = [Node(p, clock=clock) for _ in range(2)]  # the two the user talks to
        key = os.path.join(folder.name, f"k{seed}")
        open(key, "w").close()  # the stand-in signer goes by its name
        me, shop = address(*sig.public_key(key)), bytes([0x51]) * 32
        home = os.path.join(folder.name, "home")
        seen = []  # every payment any node was ever shown

        funder, hashlock = 77, hashlib.sha256(bytes(32)).digest()
        funder_addr = address(1, funder.to_bytes(32, "big"))
        said_mined, said_dead, escrows = set(), set(), []

        def invent():
            """The made-up chain: real up to somewhere near the tip, then the liar's own."""
            lie = Chain(p, clock=clock)
            for h in network.chain.main[1 : len(network.chain.main) - rng.randrange(2)]:
                lie.add_block(network.chain.blocks[h], signatures_checked=True)
            for _ in range(rng.randrange(1, 5)):
                lie.add_block(
                    mine(lie.build_block(MINER, [t for t in seen if rng.random() < 0.6]), 0, 10**7)
                )
            node = Node(p, clock=clock)
            node.chain = lie
            return node

        def catch_up(node):
            for h in network.chain.main[1:]:
                with contextlib.suppress(Invalid, Orphan):
                    node.submit_block(network.chain.blocks[h], relay=False, earned=True)

        def give(block):
            network.submit_block(block, relay=False)
            for n in views:
                try:
                    n.submit_block(block, relay=False)
                except (Invalid, Orphan):  # it is behind; sooner or later it syncs
                    if rng.random() < 0.5:
                        catch_up(n)

        def next_block(*txs, miner=MINER):
            now[0] += p.block_seconds
            give(mine(network.chain.build_block(miner, txs), 0, 10**7))

        next_block(miner=me)
        next_block(miner=funder_addr)
        issue = signed(p, funder, 0, 900, (), (ISSUE, b"gold", 10**9))
        next_block(issue)
        gold = H(b"token", issue.txid)
        next_block(signed(p, funder, 1, 900, [(me, 10**8)], (TRANSFER, gold)))
        next_block(signed(p, funder, 2, 900, (), (DEPOSIT, gold, 10**7, 10**7, 1)))
        ground = network.chain.height  # what is below is never undone

        def restart_own_node():
            back = Chain(p, clock=clock)
            for h in network.chain.main[
                1 : rng.choice((1, max(1, len(network.chain.main) - rng.randrange(1, 9))))
            ]:
                back.add_block(network.chain.blocks[h], signatures_checked=True)
            views[0].stop()
            views[0] = Node(p, clock=clock)
            views[0].chain = back

        def hurt_the_memory():
            for name in os.listdir(home) if os.path.isdir(home) else ():
                if name.endswith(".view"):
                    if rng.random() < 0.5:
                        os.unlink(os.path.join(home, name))
                    else:
                        with open(os.path.join(home, name), "r+b") as f:
                            f.truncate(rng.randrange(0, 400))

        def another_copy_pays():
            pub = sig.public_key(key)[1]
            tx = Tx(
                p.chain_id,
                1,
                pub,
                network.chain.account(me)[1] + rng.randrange(2),
                900,
                ((MINER, 1234),),
            )
            seen.append(replace(tx, sig=fake_sig(1, pub, tx.signing_message())))

        mood, out_there = ["honest", "honest"], set()

        def http(method, url, payload=None, limit=None, connected=None):
            if connected is not None:
                connected()
            index = int(url.split("//n")[1][0])
            path = "/" + url.split("/", 3)[3]
            node, how = views[index], mood[index]
            if how == "inventor" and method == "GET":
                return lie[0].handle_get(path)
            if how == "dead" or (how == "flaky" and rng.random() < 0.3):
                raise OSError("no answer")
            if method == "GET":
                return node.handle_get(path)
            tx = Tx.decode(bytes.fromhex(payload["tx"]))
            seen.append(tx)
            if how in ("liar", "inventor"):  # says yes, does nothing (yet)
                out_there.add(tx.txid)
                return 200, {"txid": tx.txid.hex()}
            if index or how != "refuser":  # (what the user's own node turned down, nobody has)
                out_there.add(tx.txid)
            if how == "refuser":
                return 400, {"error": rng.choice(("no", pool_module.FULL, "bad signature"))}
            reply = node.handle_post(path, payload)
            if how == "mute":
                raise OSError("the answer was lost")
            return reply

        def command(*argv):
            out = io.StringIO()
            argv = [
                "hashchain",
                "--network",
                "always-wallet",
                "--bits",
                "4",
                "--memory",
                "0",
                *map(str, argv),
                "--trust-node",
                "http://n0",
                "--allow-stale",
            ]
            for i in rng.choice(((0,), (1,), (0, 1))):
                argv += ["--node", f"http://n{i}"]
            with mock.patch("sys.argv", argv), contextlib.redirect_stdout(out):
                try:
                    cli.main()
                    return out.getvalue(), None
                except SystemExit as stop:
                    self.assertNotIn("Traceback", str(stop.code))
                    return out.getvalue(), str(stop.code)

        def nap(seconds):  # while the wallet waits, time passes
            now[0] += max(1, int(seconds))
            if rng.random() < 0.15:
                next_block(*[t for t in seen if rng.random() < 0.7])

        asked, amount, lie, in_gold = set(), 1000, [None], set()
        with (
            patched(wallet, "http_json", http),
            patched(wallet, "DEAD_DEPTH", 5),
            mock.patch.object(files, "to_disk", lambda fd: None),
            mock.patch.object(files, "folder_to_disk", lambda path: None),
            mock.patch.dict(os.environ, {"HASHCHAIN_HOME": home}),
            patched(wallet, "time", mock.Mock(time=lambda: now[0], sleep=nap)),
            patched(wallet, "steady", lambda: now[0]),
            patched(cli, "time", mock.Mock(time=lambda: now[0], sleep=nap)),
            patched(cli, "steady", lambda: now[0]),
            mock.patch.object(light, "KEEP", 45),
        ):
            told = set()  # amounts the wallet has said are finished

            def do(*argv):
                out, stop = command(*argv)
                mined_ids = {
                    t.txid for h in network.chain.main for t in network.chain.blocks[h].txs
                }
                for tx in seen:
                    lines = [x for x in out.splitlines() if tx.txid.hex()[:16] in x]
                    for line in lines:
                        if "is settled: it was mined" in line:
                            self.assertIn(tx.txid, mined_ids, f"seed {seed}: false 'mined'")
                            said_mined.add(tx.txid)
                        elif "now never can be mined" in line:
                            said_dead.add(tx.txid)
                        else:
                            continue
                        if tx.outputs and tx.outputs[0][0] == shop:
                            told.add(tx.outputs[0][1])
                self.assertFalse(said_dead & mined_ids, f"seed {seed}: 'never', and then it was")
                return out, stop

            def pay(what):
                more = ["--token", gold.hex()] if what in in_gold else []
                if rng.random() < 0.15:
                    more += ["--wait", rng.choice((5, 40))]
                out, stop = do(
                    "send",
                    key,
                    cli.format_address(shop),
                    what,
                    "--expires-in",
                    rng.choice((3, 5, 30)),
                    *more,
                )
                sent = [
                    line.split("transaction id: ")[1][:64]
                    for line in out.splitlines()
                    if "transaction id: " in line
                ]
                if sent and "mined: this payment is in block" in out:
                    self.assertIn(
                        sent[0],
                        {
                            t.txid.hex()
                            for h in network.chain.main
                            for t in network.chain.blocks[h].txs
                        },
                        f"seed {seed}: false 'mined'",
                    )
                    told.add(what)
                if sent and stop and "never will be" in stop:
                    said_dead.add(bytes.fromhex(sent[0]))
                    told.add(what)

            for _ in range(steps):
                trouble = rng.random()
                if trouble < 0.03:
                    restart_own_node()
                elif trouble < 0.12:
                    catch_up(views[0])
                elif trouble < 0.14:
                    hurt_the_memory()
                elif trouble < 0.16:
                    another_copy_pays()
                elif trouble < 0.17:
                    for _ in range(60):
                        next_block()
                which = rng.randrange(2)
                mood[which] = rng.choice(
                    ("honest", "honest", "honest", "liar", "refuser", "mute", "dead", "flaky")
                    + (("inventor",) * 3 if which else ())
                )
                if mood[1] == "inventor":
                    lie[0] = invent()
                act = rng.random()
                if act < 0.45:  # something new to pay
                    amount += 1
                    asked.add(amount)
                    if rng.random() < 0.3:
                        in_gold.add(amount)
                    pay(amount)
                elif act < 0.5:  # a trade, one of a few, over and over
                    do(
                        "trade",
                        key,
                        gold.hex(),
                        rng.choice(("--sell-coin", "--sell-token")),
                        rng.randrange(20_000, 20_004),
                        "--expires-in",
                        rng.choice((3, 5, 30)),
                        "--yes",
                    )
                    if rng.random() < 0.5:  # and the price moves
                        count = network.chain.account(funder_addr)[1]
                        give(
                            mine(
                                network.chain.build_block(
                                    MINER,
                                    [
                                        signed(
                                            p,
                                            funder,
                                            count,
                                            900,
                                            (),
                                            (ORDER, gold, rng.random() < 0.5, 200_000, 1),
                                        )
                                    ],
                                ),
                                0,
                                10**7,
                            )
                        )
                elif act < 0.6 and asked - told:  # unsure, so the user repeats one
                    pay(rng.choice(sorted(asked - told)))
                elif act < 0.63:  # a lock, one of a few, over and over
                    do(
                        "lock",
                        key,
                        cli.format_address(funder_addr),
                        20_000,
                        "--hash",
                        bytes([rng.randrange(3)]).hex() * 32,
                        "--blocks",
                        rng.choice((12, 30)),
                    )
                elif act < 0.7:
                    out, _ = do("pending", key)
                    numbers = [
                        line.split()[1].rstrip(":")
                        for line in out.splitlines()
                        if line.startswith("number ")
                    ]
                    if numbers:
                        do(rng.choice(("bump", "cancel")), key, rng.choice(numbers))
                elif act < 0.75:
                    count = network.chain.account(funder_addr)[1]
                    lock = signed(
                        p,
                        funder,
                        count,
                        900,
                        (),
                        (
                            LOCK,
                            ZERO_HASH,
                            50_000,
                            me,
                            hashlock,
                            network.chain.height + rng.choice((15, 40)),
                        ),
                    )
                    give(mine(network.chain.build_block(MINER, [lock]), 0, 10**7))
                    escrows.append(H(b"escrow", lock.txid))
                elif act < 0.82 and escrows:
                    escrow = rng.choice(escrows)
                    do("claim", key, escrow.hex(), "00" * 32, "--wait", 0, "--force")
                    if rng.random() < 0.5:  # and a stranger gets there first
                        count = network.chain.account(funder_addr)[1]
                        network.pool.clear()
                        give(
                            mine(
                                network.chain.build_block(
                                    MINER,
                                    [
                                        signed(
                                            p, funder, count, 5000, (), (CLAIM, escrow, bytes(32))
                                        )
                                    ],
                                ),
                                0,
                                10**7,
                            )
                        )
                elif act < 0.86 and network.chain.height > ground + 2:
                    pace = [0]
                    branch = Chain(p, clock=lambda: pace[0] or now[0])
                    undone = min(rng.randrange(1, 5), network.chain.height - ground)
                    for h in network.chain.main[1:-undone]:
                        branch.add_block(network.chain.blocks[h], signatures_checked=True)
                    while network.chain.tip != branch.tip:
                        # mined in private, meanwhile
                        pace[0] = branch.headers[branch.tip].timestamp + 9
                        now[0] = max(now[0], pace[0])
                        block = mine(
                            branch.build_block(MINER, [t for t in seen if rng.random() < 0.4]),
                            0,
                            10**7,
                        )
                        branch.add_block(block)
                        give(block)
                    self.assertEqual(network.chain.tip, branch.tip)
                    catch_up(views[0])  # a node of one's own syncs in seconds
                elif act < 0.89:
                    victim = rng.choice(views)
                    victim.pool.clear()  # killed, and forgot
                else:
                    # A block. The miner may have heard of anything ever shown.
                    now[0] += p.block_seconds
                    offered = [t for t in seen if rng.random() < 0.7]
                    for t in offered + [t for v in views for t in v.pool.payments()]:
                        try:
                            network.pool.add(t, network.chain.state(), network.chain.height + 1)
                        except Invalid:
                            pass
                    give(mine(network.chain.build_block(MINER, network.pool.payments()), 0, 10**7))
                self.assertPaidOnce(network, shop, asked, seed)
            # The nodes come to their senses, and blocks are mined. Whatever
            # happened before, the wallet can pay again, long before the
            # escrows' deadlines.
            mood[:] = ["honest", "honest"]
            for v in views:
                catch_up(v)
            for _ in range(8):
                do("pending", key)
                amount += 1
                asked.add(amount)
                out, stop = do("send", key, cli.format_address(shop), amount, "--expires-in", 30)
                if stop is None:
                    break
                never_shown = re.search(r"its secret is still yours.*'cancel ([0-9]+)'", stop)
                if never_shown:  # a claim that may still be wanted: the user is asked, and says no
                    do("cancel", key, never_shown.group(1))
                waiting = views[1].pool.payments() or views[0].pool.payments()
                give(mine(network.chain.build_block(MINER, waiting), 0, 10**7))
            self.assertIsNone(stop, f"seed {seed}: the wallet is stuck: {stop}")
            # Whatever became of earlier tries, a claim whose secret is out is
            # mined if it is given again, as long as there is time.
            # One more is made now, and claimed while the nodes do their worst
            # with what they are sent; and another copy of the key may use its
            # number. (First what waits is mined: a claim is not sent behind it.)
            for _ in range(12):
                do("pending", key)
                waiting = views[1].pool.payments() + views[0].pool.payments()
                if not waiting:
                    break
                network.pool.clear()
                for t in waiting:
                    with contextlib.suppress(Invalid):
                        network.pool.add(t, network.chain.state(), network.chain.height + 1)
                next_block(*network.pool.payments())
            count = network.chain.account(funder_addr)[1]
            lock = signed(
                p,
                funder,
                count,
                900,
                (),
                (LOCK, ZERO_HASH, 50_000, me, hashlock, network.chain.height + 25),
            )
            next_block(lock)
            for v in views:
                catch_up(v)
            mood[:] = [rng.choice(("honest", "liar", "refuser", "mute")) for _ in views]
            do(
                "claim",
                key,
                H(b"escrow", lock.txid).hex(),
                "00" * 32,
                "--wait",
                rng.choice((0, 20)),
            )
            if rng.random() < 0.5:
                another_copy_pays()
                network.pool.clear()
                with contextlib.suppress(Invalid):
                    network.pool.add(seen[-1], network.chain.state(), network.chain.height + 1)
                next_block(*network.pool.payments())
            mood[:] = ["honest", "honest"]
            for v in views:
                catch_up(v)
            shown = {
                t.action[1]
                for t in seen
                if t.kind == CLAIM and t.sender == me and t.txid in out_there
            }
            for escrow in sorted(shown):
                found = network.chain.state().get(escrow_key(escrow))
                if not found or found[5] < network.chain.height + 6:
                    continue
                for _ in range(5):
                    out, stop = do("claim", key, escrow.hex(), "00" * 32, "--wait", 0)
                    waiting = views[1].pool.payments() or views[0].pool.payments()
                    give(mine(network.chain.build_block(MINER, waiting), 0, 10**7))
                    if escrow_key(escrow) not in network.chain.state():
                        self.rescued += 1
                        break
                self.assertNotIn(
                    escrow_key(escrow),
                    network.chain.state(),
                    f"seed {seed}: a claim whose secret is out is stuck: {stop}",
                )
            # At the end every payment ever signed is played at the network.
            for _ in range(4):
                for t in sorted(seen, key=lambda t: t.nonce):
                    with contextlib.suppress(Invalid):
                        network.pool.add(t, network.chain.state(), network.chain.height + 1)
                give(mine(network.chain.build_block(MINER, network.pool.payments()), 0, 10**7))
            self.assertPaidOnce(network, shop, asked, seed)
            mined_ids = {t.txid for h in network.chain.main for t in network.chain.blocks[h].txs}
            self.assertFalse(said_dead & mined_ids, f"seed {seed}: 'never', and then it was")
        paid = [
            a
            for h in network.chain.main
            for t in network.chain.blocks[h].txs
            for to, a in t.outputs
            if to == shop
        ]
        for n in [network] + views:
            n.stop()
        return len(asked), len(paid)

    def assertPaidOnce(self, network, shop, asked, seed):
        paid = [
            a
            for h in network.chain.main
            for t in network.chain.blocks[h].txs
            for to, a in t.outputs
            if to == shop
        ]
        self.assertEqual(len(paid), len(set(paid)), f"seed {seed}: something was paid twice")
        self.assertLessEqual(set(paid), asked)
        # The same lock twice is told apart by what the wallet still
        # remembers of the first, for EXPIRES_IN blocks after it is mined.
        locks = [
            (t.action[4], network.chain.headers[h].height)
            for h in network.chain.main
            for t in network.chain.blocks[h].txs
            if t.kind == LOCK and t.sender != address(1, (77).to_bytes(32, "big"))
        ]
        locks += [
            (t.action[:4], network.chain.headers[h].height)
            for h in network.chain.main
            for t in network.chain.blocks[h].txs
            if t.kind == ORDER and t.sender != address(1, (77).to_bytes(32, "big"))
        ]
        for one, first in locks:
            again = [
                at
                for other, at in locks
                if other == one and first < at <= first + wallet.EXPIRES_IN
            ]
            self.assertFalse(again, f"seed {seed}: one lock or trade was made twice")

    def test_nothing_is_ever_paid_twice(self):
        fast_signatures(self)
        asked = paid = 0
        for seed in range(40):
            a, b = self.world(seed)
            asked, paid = asked + a, paid + b
        self.assertGreater(asked, 400)
        self.assertGreater(paid, 150, "too little was paid for this to mean anything")

    def test_the_test_notices_a_wallet_that_forgets(self):
        """Break the wallet the way it was broken before: it drops a
        payment a node refuses, and the user repeats it. (It fails in other
        ways too, and which comes first is chance.)"""
        fast_signatures(self)
        noticed = []
        with mock.patch.object(wallet.Record, "save", lambda self: None):
            for seed in range(40):
                try:
                    self.world(seed)
                except AssertionError as error:
                    noticed.append(str(error))
        self.assertTrue(any("paid twice" in text for text in noticed), noticed)


class WatchingAlways(unittest.TestCase):
    """**One claim, started once and left alone, ends with the coin claimed,
    if its secret was ever let out. The secret is not first let out when too
    few blocks remain. And whoever was paid is not told otherwise.**

    (The worlds above run a claim again and again, as a careful user would.
    A review showed that the one that stays and watches, which is what most
    people run, took another way through the code and was lost there.)

    Up to ten blocks before the deadline anything happens: payments that
    were refused long ago are mined under the claim's number, blocks are
    undone, the user's own node is away or forgets what it held, whoever
    made the escrows settles the other one, and a stranger's node beside it
    lies. Then it is quiet, and miners take what the user's node holds.

    (`more`: what the fifteenth review found was missing. The user's node is
    too busy with others to look, takes the claim but slowly, or says no to
    one it was sent before; the disk stays full; and a claim started again
    is given a fee that cannot be paid.)"""

    PARAMS = cli.cli_params("always-watch", 4, 10)
    MARGIN = 8

    def world(self, seed: int, more: bool = False) -> str:
        rng, p, now = random.Random(seed), self.PARAMS, [self.PARAMS.genesis_time + 1000]
        extra = random.Random(-seed - 1)  # (so that the worlds of before stay what they were)

        def clock():
            now[0] += 0.001
            return int(now[0])

        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        own, other = nodes = [Node(p, clock=clock) for _ in range(2)]
        key = os.path.join(folder.name, f"w{seed}")
        open(key, "w").close()
        me, shop, secret = address(*sig.public_key(key)), bytes([0x51]) * 32, bytes(range(32))
        maker = 78
        maker_addr = address(1, maker.to_bytes(32, "big"))

        def block(txs=None, miner=MINER):
            now[0] += p.block_seconds
            new = mine(
                own.chain.build_block(miner, own.pool.payments() if txs is None else txs), 0, 10**7
            )
            for n in nodes:
                n.submit_block(new, relay=False)

        def undo(count):
            base = max(ground, own.chain.height - count)
            branch = Chain(p, clock=clock)
            for h in own.chain.main[1 : base + 1]:
                branch.add_block(own.chain.blocks[h])
            while branch.height <= own.chain.height:
                now[0] += p.block_seconds
                branch.add_block(mine(branch.build_block(MINER, []), 0, 10**7))
            for h in branch.main[base + 1 :]:
                for n in nodes:
                    n.submit_block(branch.blocks[h], relay=False)

        block(miner=me)
        block(miner=maker_addr)
        kept, shown, refusing, away = [], [], [True], [None]
        stranger = rng.choice(("honest", "taken", "refuse", "mute", "none"))

        def http(method, url, payload=None, limit=None, connected=None):
            if connected is not None:
                connected()
            index, path = int(url.split("//n")[1][0]), "/" + url.split("/", 3)[3]
            if method == "POST" and refusing[0]:
                kept.append(Tx.decode(bytes.fromhex(payload["tx"])))
                return 400, {"error": pool_module.FULL}
            if index == 0 and away[0] == "off":
                raise ConnectionRefusedError(61, "refused")  # nothing was sent
            if index == 0 and away[0] == "busy" and (method == "POST" or rng.random() < 0.1):
                if more and extra.random() < 0.5:
                    return 429, {"error": "node is busy checking signatures; try again"}
                return 503, rng.choice(({}, {"error": "cannot check signatures"}))
            if index == 0 and away[0] == "sour" and method == "POST":
                return 400, {"error": pool_module.FULL}
            lost = index == 0 and away[0] == "silent"
            if lost and rng.random() < 0.5:
                raise OSError("no answer")  # and it never got it
            if method == "POST" and payload["tx"].find(secret.hex()) >= 0:
                shown.append(own.chain.height)
            if lost:
                if method == "POST":
                    nodes[0].handle_post(path, payload)
                raise OSError("the answer was lost")
            if index == 1 and stranger == "mute":
                raise OSError("no answer")
            if index == 1 and method == "POST" and stranger != "honest":
                return (200, {}) if stranger == "taken" else (400, {"error": "no"})
            if more and index == 0 and method == "POST" and extra.random() < 0.2:
                reply = nodes[0].handle_post(path, payload)
                now[0] += extra.choice((6, 11, 19))  # it took it, in its own time
                if extra.random() < 0.3:
                    nodes[0].pool.clear()
                return reply
            return (
                nodes[index].handle_get(path)
                if method == "GET"
                else nodes[index].handle_post(path, payload)
            )

        def command(*argv):
            out = io.StringIO()
            argv = [
                "hashchain",
                "--network",
                "always-watch",
                "--bits",
                "4",
                "--memory",
                "0",
                *map(str, argv),
                "--trust-node",
                "http://n0",
                "--allow-stale",
                *(() if stranger == "none" else ("--node", "http://n1")),
            ]
            with mock.patch("sys.argv", argv), contextlib.redirect_stdout(out):
                try:
                    cli.main()
                    return out.getvalue(), None
                except SystemExit as stop:
                    return out.getvalue(), str(stop.code)

        naps, busy, slow, full, real_replace = [0], [True], [0], [False], files.replace

        def replace_file(path, *args, **kwargs):
            if full[0] and path.endswith("own-nodes.json"):
                raise OSError(28, "No space left on device")
            return real_replace(path, *args, **kwargs)

        calm = rng.choice((10, 10, 10, 1))  # blocks from the end at which all trouble stops
        dark = calm == 1 and rng.random() < 0.7  # and until then the user's node takes nothing
        if dark:
            stranger = rng.choice((stranger, "none", "none"))
        late = [False, rng.random() < 0.5]

        def there(escrow):
            return escrow_key(escrow) in own.chain.state()

        def nap(seconds):
            now[0] += max(0.01, seconds)
            if busy[0]:
                return
            busy[0], naps[0] = True, naps[0] + 1
            try:
                if slow[0]:
                    slow[0] -= 1
                elif naps[0] % 5 == 0:
                    block()
                    slow[0] = rng.choice((0,) * 12 + (5, 20))  # now and then one takes its time
                if own.chain.height >= deadline - calm:
                    away[0] = None
                    # One more payment refused long ago, just before the end,
                    # in a block that takes a minute to arrive.
                    if own.chain.height == deadline - 4 and late and late.pop():
                        for tx in kept:
                            if (
                                tx.nonce == own.chain.account(me)[1]
                                and own.chain.height < tx.expires
                            ):
                                block([tx])
                                now[0] += 60
                                break
                    return
                what = rng.random()
                if own.chain.height >= deadline - 10:  # dark to the end: nothing but that
                    away[0] = away[0] or rng.choice(("off", "busy"))
                    return
                if what > 0.985:
                    raise KeyboardInterrupt
                if what < 0.04 and kept:
                    tx = rng.choice(kept)
                    if tx.nonce == own.chain.account(me)[1] and own.chain.height < tx.expires:
                        block([tx])
                elif what < 0.07 and there(big):
                    undo(rng.choice((1, 2)))
                elif what < 0.10:
                    own.pool.clear()
                elif what < 0.14:
                    was, away[0] = away[0], rng.choice(
                        ("off", "busy") if dark else ("off", "silent", "busy")
                    )
                    if more and extra.random() < (0.7 if was == "silent" else 0.2):
                        away[0] = "sour"
                elif what < 0.30 and not dark:
                    away[0] = None
                elif what < 0.33 and there(small):
                    with contextlib.suppress(Invalid):
                        block(
                            [
                                signed(
                                    p,
                                    maker,
                                    own.chain.account(maker_addr)[1],
                                    900,
                                    (),
                                    (CLAIM, small, secret),
                                )
                            ]
                        )
            finally:
                busy[0] = False

        with (
            patched(wallet, "http_json", http),
            mock.patch.object(files, "to_disk", lambda fd: None),
            mock.patch.object(files, "folder_to_disk", lambda path: None),
            mock.patch.object(files, "replace", replace_file),
            mock.patch.dict(os.environ, {"HASHCHAIN_HOME": os.path.join(folder.name, "home")}),
            patched(wallet, "time", mock.Mock(time=lambda: now[0], sleep=nap)),
            patched(wallet, "steady", lambda: now[0]),
            patched(cli, "time", mock.Mock(time=lambda: now[0], sleep=nap)),
            patched(cli, "steady", lambda: now[0]),
            mock.patch.object(light, "time", mock.Mock(time=lambda: now[0])),
        ):
            for i in range(rng.choice((0, 1, 1, 2))):
                command(
                    "send",
                    key,
                    cli.format_address(shop),
                    5000 + i,
                    "--expires-in",
                    rng.choice((12, 14, 40)),
                )
            refusing[0] = False
            deadline = own.chain.height + 45
            locks = [
                signed(
                    p,
                    maker,
                    i,
                    900,
                    (),
                    (LOCK, ZERO_HASH, amount, me, hashlib.sha256(secret).digest(), deadline),
                )
                for i, amount in enumerate((20_000, 20_000_000))
            ]
            block(locks)
            small, big = (H(b"escrow", tx.txid) for tx in locks)
            for _ in range(rng.randrange(1, 8)):
                block()
            ground, force = own.chain.height, []
            what = rng.random()
            if what < 0.3:
                command(
                    "send",
                    key,
                    cli.format_address(shop),
                    9000,
                    "--expires-in",
                    rng.choice((12, 30)),
                )
                force = ["--force"]
            elif what < 0.5:
                command("claim", key, small.hex(), secret.hex(), "--wait", 0)
                force = ["--force"]
            away[0] = rng.choice(
                ("off", "busy", "busy") if dark else (None, None, None, "off", "busy")
            )
            out = stop = ""
            full[0] = more and extra.random() < 0.3
            for _ in range(50):
                busy[0] = False
                text, stop = command("claim", key, big.hex(), secret.hex(), *force)
                busy[0], out = True, out + text + f"\n[{own.chain.height}] {stop}\n"
                if stop is None or "interrupted" not in stop:
                    break
                if more and extra.random() < 0.3:
                    force = [
                        *(f for f in force if f == "--force"),
                        "--fee",
                        extra.choice((1, 10**12)),
                    ]
                # and is started again some time later
                for _ in range(rng.choice((0, 0, 1, 5, 25))):
                    if own.chain.height < deadline - 1:
                        block()
        story = (
            f"seed {seed}, stranger {stranger}, {force}, deadline {deadline}, shown {shown}\n{out}"
        )
        if shown:
            # Started again too late, or cut off to the last block, a claim
            # may fail. What may never happen is that its secret is first
            # shown when it is late.
            if calm == 10 and "interrupted" not in out:
                self.assertFalse(there(big), "the secret was out and the coin was lost: " + story)
                self.assertIsNone(stop, "paid, and told otherwise: " + story)
            self.assertNotIn("still yours alone", (stop or "")[-2000:], "it is not: " + story)
            if "--force" not in force:
                self.assertLessEqual(shown[0] + self.MARGIN, deadline, "shown too late: " + story)
        return "claimed" if shown else "kept"

    def test_a_claim_left_alone_ends_well(self):
        fast_signatures(self)
        for more in (False, True):
            ended = Counter(self.world(seed, more) for seed in range(60))
            self.assertGreater(ended["claimed"], 30 - 10 * more)

    def test_the_test_notices_a_claim_that_gives_up_or_stays_put(self):
        """The wallet as it was before the review, in two places."""
        fast_signatures(self)
        real = wallet.Nodes.offer

        def deaf(nodes, tx, limit=None, showing=None, sending=None):
            outcome, reason = real(nodes, tx, limit, showing, sending)
            nodes.own_said = None
            return ("taken" if outcome == "refused" else outcome), reason

        for name, broken in (("offer", deaf),):
            lost = 0
            with mock.patch.object(wallet.Nodes, name, broken):
                for seed in range(120):
                    try:
                        self.world(seed)
                    except AssertionError:
                        lost += 1
            self.assertGreater(lost, 0, name)

    def test_the_test_notices_a_secret_called_out_too_soon(self):
        """The wallet as it was before the fourteenth review: what it had
        signed it took for shown, and then no margin was kept."""
        fast_signatures(self)

        def signed_is_shown(sender, record, entry, new, still):
            sender.nodes.exposed = True
            record.learn(entry.tx.action, wallet.OUT)
            record.save()
            return sender.nodes.offer(entry.tx)

        late = 0
        with mock.patch.object(wallet.Sender, "_first_showing", signed_is_shown):
            for seed in (75, 257, 349, 445, 616, 666):
                try:
                    self.world(seed)
                except AssertionError as error:
                    late += "shown too late" in str(error)
        self.assertGreater(late, 0)


class SharedAlways(unittest.TestCase):
    """**An account of several owners pays nothing twice that was asked for
    once, and no owner's wallet ever calls a payment impossible, or mined,
    and is wrong**, though each has a machine of their own, sends what others
    sent already, and hears of it late.

    (First written by the twelfth reviewer. It found false answers in 6 of
    420 worlds.)
    """

    PARAMS = cli.cli_params("always-shared", 4, 10)

    def world(self, seed: int, steps: int = 60):
        rng, p = random.Random(seed), self.PARAMS
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        now, how, seen, dead, drafts, trail = [p.genesis_time + 1000], ["ok"], [], {}, [], []

        def clock():
            now[0] += 0.001
            return int(now[0])

        node = Node(p, clock=clock)
        owners, shop = [], bytes([0x51]) * 32
        for name in "abc":
            path = os.path.join(folder.name, f"{name}{seed}")
            open(path, "w").close()
            owners.append((path, os.path.join(folder.name, "home-" + name)))

        def http(method, url, payload=None, limit=None, connected=None):
            if connected is not None:
                connected()
            path = "/" + url.split("/", 3)[3]
            if method == "GET":
                return node.handle_get(path)
            seen.append(Tx.decode(bytes.fromhex(payload["tx"])))
            if how[0] == "mute":
                node.handle_post(path, payload)
                raise OSError("the answer was lost")
            if how[0] == "liar":
                return 200, {}
            return (400, {"error": "no"}) if how[0] == "refuse" else node.handle_post(path, payload)

        def mined():
            return {t.txid for h in node.chain.main for t in node.chain.blocks[h].txs}

        def do(who, *argv):
            out = io.StringIO()
            argv = [
                "hashchain",
                "--network",
                "always-shared",
                "--bits",
                "4",
                "--memory",
                "0",
                *map(str, argv),
            ]
            if argv[7] not in ("multisig-sign", "multisig-new"):
                argv += ["--trust-node", "http://n0", "--allow-stale"]
            stop = None
            with (
                mock.patch("sys.argv", argv),
                contextlib.redirect_stdout(out),
                mock.patch.dict(os.environ, {"HASHCHAIN_HOME": owners[who][1]}),
            ):
                try:
                    cli.main()
                except SystemExit as error:
                    stop = str(error.code)
            text = out.getvalue() + (stop or "")
            trail.append((node.chain.height, who, argv[7], text[-200:]))
            for tx in {t.txid: t for t in seen + drafts_txs()}.values():
                for line in text.splitlines():
                    if tx.txid.hex()[:16] in line and "never can be mined" in line:
                        dead.setdefault(tx.txid, f"by owner {who} at block {node.chain.height}")
                    if tx.txid.hex()[:16] in line and "is settled: it was mined" in line:
                        self.assertIn(tx.txid, mined(), f"seed {seed}: false 'mined'")
            return out.getvalue(), stop

        def drafts_txs():
            return [tx for tx, _ in drafts]

        def block(txs=()):
            now[0] += p.block_seconds
            node.submit_block(mine(node.chain.build_block(miner[0], txs), 0, 10**7), relay=False)

        with (
            patched(wallet, "http_json", http),
            patched(wallet, "LOOK_BACK", 3),
            mock.patch.object(files, "to_disk", lambda fd: None),
            mock.patch.object(files, "folder_to_disk", lambda path: None),
            patched(wallet, "steady", lambda: now[0]),
            patched(wallet, "time", mock.Mock(time=lambda: now[0], sleep=lambda s: None)),
        ):
            out, _ = do(
                0, "multisig-new", 2, *(f"1:{sig.public_key(path)[1].hex()}" for path, _ in owners)
            )
            policy, account = (
                out.split("policy:")[1].split()[0],
                out.split("address:")[1].split()[0],
            )
            miner = [cli.parse_address(account)]
            block()
            miner[0], amount = MINER, 7000
            for _ in range(steps):
                how[0] = rng.choice(("ok", "ok", "ok", "mute", "liar", "refuse"))
                act, who = rng.random(), rng.randrange(3)
                if act < 0.3:
                    if rng.random() < 0.6 or amount == 7000:
                        amount += 1
                        what = amount
                    else:  # an owner asks again for one, not having been told
                        what = rng.randrange(7001, amount + 1)
                    path = os.path.join(folder.name, f"{len(drafts)}.json")
                    pay = [cli.format_address(shop), what]
                    if rng.random() < 0.2:
                        pay = [
                            cli.format_address(shop),
                            3000,
                            cli.format_address(shop),
                            what - 3000,
                        ]
                    if what % 4 == 0:  # every fourth is asked for as a lock
                        _, stop = do(
                            who,
                            "multisig-lock",
                            policy,
                            path,
                            pay[0],
                            what,
                            "--hash",
                            "ab" * 32,
                            "--blocks",
                            rng.choice((15, 40, 2000)),
                        )
                    else:
                        _, stop = do(
                            who,
                            "multisig-draft",
                            policy,
                            path,
                            *pay,
                            "--expires-in",
                            rng.choice((15, 40, 2000)),
                        )
                    if stop is None:
                        drafts.append((cli._read_draft(path)[0], path))
                elif act < 0.6 and drafts:
                    do(who, "multisig-sign", owners[who][0], rng.choice(drafts[-4:])[1], "--yes")
                elif act < 0.8 and drafts:
                    do(who, "multisig-send", rng.choice(drafts[-6:])[1], "--yes")
                elif act < 0.86:
                    do(who, "multisig-pending", policy)
                elif act < 0.9:
                    node.pool.clear()
                else:
                    for _ in range(rng.choice((1, 1, 2, 15, 130))):
                        for tx in seen:
                            if rng.random() < 0.5:
                                with contextlib.suppress(Invalid):
                                    node.pool.add(tx, node.chain.state(), node.chain.height + 1)
                        block(node.pool.payments())
                false = set(dead) & mined()
                self.assertFalse(
                    false, f"seed {seed}: 'never', and it was: {[dead[t] for t in false]}"
                )
                paid = [
                    t.action[2] if t.kind == LOCK else sum(a for _, a in t.outputs)
                    for h in node.chain.main
                    for t in node.chain.blocks[h].txs
                ]
                self.assertEqual(
                    len(paid), len(set(paid)), f"seed {seed}: something was paid twice"
                )
        node.stop()
        return len(paid)

    def test_nothing_is_paid_twice_and_no_answer_is_false(self):
        fast_signatures(self)
        paid = sum(self.world(seed) for seed in range(60))
        self.assertGreater(paid, 20, "too little was paid for this to mean anything")

    def test_the_test_notices_an_owner_who_guesses(self):
        """As the wallet was: a payment first seen today cannot be older."""
        fast_signatures(self)
        real = wallet.Shared._remember

        def guessing(account, record, tx, state, since):
            entry = real(account, record, tx, state, since)
            if state == "waiting":
                entry.since = record.height
                record.save()
            return entry

        with (
            mock.patch.object(wallet.Shared, "_remember", guessing),
            self.assertRaisesRegex(AssertionError, "never|twice"),
        ):
            for seed in (651, 999, 1245):  # the ones in which it shows
                self.world(seed)


class NetworkAlways(unittest.TestCase):
    """**Whatever happens to them, honest nodes that can talk again end on one
    chain; and a node that is killed has, when it starts again, every block
    and every payment it had said yes to.**

    Real nodes with folders of their own. Messages are lost, the network is
    split, nodes are killed (sometimes in the middle of a write) and started
    again, a machine cannot check signatures for a while, and a miner
    publishes blocks that break a rule.
    """

    PARAMS = Params(name="always-network", difficulty_bits=4, entry_cost=50)

    def world(self, seed: int, steps: int = 60):
        rng, p, count = random.Random(seed), self.PARAMS, 4
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        clock = Clock()
        nodes, broken, split = [None] * count, [False] * count, [False]
        payers, seen, lies, tally = [11, 12, 13], [], set(), {}

        def note(what):
            tally[what] = tally.get(what, 0) + 1

        def check(suite, pubkey, message, given):
            if broken[at[0]]:
                raise sig.CannotCheck("cannot check signatures: made so")
            return given == fake_sig(suite, pubkey, message)

        at = [0]  # whose machine we are on

        def on(i, what, *args, **kwargs):
            before, at[0] = at[0], i
            try:
                return what(*args, **kwargs)
            finally:
                at[0] = before

        def start(i):
            nodes[i] = on(
                i,
                Node,
                p,
                os.path.join(folder.name, str(i)),
                clock=clock,
                peers=[f"http://n{j}" for j in range(count) if j != i],
            )

        def http(method, url, payload=None, *_, **__):
            me, to = at[0], int(url.split("//n")[1][0])
            if nodes[to] is None or (split[0] and (me < 2) != (to < 2)) or rng.random() < lossy[0]:
                raise OSError("no answer")
            path = "/" + url.split("/", 3)[3]
            if method == "GET":
                return on(to, nodes[to].handle_get, path)
            return on(to, nodes[to].handle_post, path, payload, f"10.0.0.{me}")

        lossy = [0.2]

        def give(i, path, thing, key):
            status, reply = on(
                i, nodes[i].handle_post, path, {key: thing.encode().hex()}, "10.9.9.9"
            )
            self.assertIn(status, (200, 400, 409, 429, 503), reply)
            return status

        def sync(i):
            for j in rng.sample(range(count), count):
                if j != i:
                    with contextlib.suppress(OSError, Invalid, Orphan, node_module._Ours):
                        on(i, nodes[i]._sync_from, f"http://n{j}")

        def kill(i):
            """As a crash would: nothing is told, saved or finished."""
            node, state = nodes[i], nodes[i].chain.state()
            had = node.chain.total_work, node.chain.tip, {t.txid for t in node.pool.payments()}
            node._running, node._stopped = False, True
            node._close_files()
            nodes[i], blocks = None, os.path.join(folder.name, str(i), "blocks.dat")
            if rng.random() < 0.4:  # it was in the middle of a write
                with open(blocks, "rb") as f:
                    marker = f.read()[len(store.FILE_TAG) :][: store.MARKER_LEN]
                with open(blocks, "ab") as f:
                    f.write(
                        (marker + rng.randbytes(rng.randrange(1, 300)))[: rng.randrange(1, 300)]
                    )
            return had

        def start_again(i, had):
            broken[i] = rng.random() < 0.3  # its self-test passed, and then it broke
            try:
                start(i)
            except RuntimeError as error:
                self.assertTrue(broken[i] and "cannot check" in str(error), error)
                note("start refused")
                broken[i] = False
                start(i)
            work, tip, payments = had
            self.assertEqual(
                nodes[i].chain.total_work, work, f"seed {seed}: blocks lost in a crash"
            )
            if nodes[i].chain.tip == tip:  # (of two equal tips it may keep the other)
                now = {t.txid for t in nodes[i].pool.payments()}
                self.assertFalse(payments - now, f"seed {seed}: payments lost in a crash")
            note("restart")

        def bad_block(on_node):
            """Properly mined, and wrong."""
            chain = on_node.chain
            tx = signed(p, 99, 0, 10, [(MINER, 5)])  # an account with nothing
            good = chain.build_block(MINER, on_node.pool.payments())
            how = rng.randrange(4)
            if how == 0:
                txs = good.txs + (tx,)
                bad = replace(good, header=replace(good.header, tx_root=tx_root(txs)), txs=txs)
                bad = replace(bad, header=replace(bad.header, wit_root=witness_commitment(bad)))
            elif how == 1:
                bad = replace(good, header=replace(good.header, state_root=rng.randbytes(32)))
            elif how == 2 and good.txs:
                txs = (replace(good.txs[0], sig=rng.randbytes(7856)),) + good.txs[1:]
                bad = replace(good, txs=txs)
                bad = replace(bad, header=replace(bad.header, wit_root=witness_commitment(bad)))
            else:
                bad = replace(
                    good, header=replace(good.header, timestamp=good.header.timestamp + 10**6)
                )
            return mine(bad, 0, 10**7)

        down = {}
        with (
            mock.patch.object(sig, "verify", check),
            mock.patch.object(node_module, "http_json", http),
            mock.patch.object(Node, "_self_test", lambda *_: None),
            mock.patch.object(Node, "_tell_peers", lambda *_: None),
            mock.patch.object(node_module, "BAD_BLOCK_SECONDS", 0),
            mock.patch.object(files, "to_disk", lambda fd: None),
            mock.patch.object(files, "folder_to_disk", lambda path: None),
        ):
            for i in range(count):
                start(i)
            for who in payers:
                block = mine(
                    nodes[0].chain.build_block(address(1, who.to_bytes(32, "big"))), 0, 10**7
                )
                for i in range(count):
                    self.assertEqual(give(i, "/block", block, "block"), 200)
            for step in range(steps):
                split[0] = steps // 3 < step < 2 * steps // 3
                up = [i for i in range(count) if nodes[i] is not None]
                i, act = rng.choice(up), rng.random()
                if act < 0.35:
                    clock.now += p.block_seconds
                    block = on(i, nodes[i].mine_one, bytes([i + 1]) * 32, 10**7)
                    if block:
                        note("mined")
                        for j in up:
                            if (
                                j != i
                                and rng.random() > 0.4
                                and not (split[0] and (i < 2) != (j < 2))
                            ):
                                give(j, "/block", block, "block")
                elif act < 0.6:
                    who = rng.choice(payers)
                    number = nodes[i].chain.account(address(1, who.to_bytes(32, "big")))[1]
                    tx = signed(
                        p,
                        who,
                        number + rng.randrange(3),
                        rng.randrange(900, 3000),
                        [(bytes([rng.randrange(1, 9)]) * 32, rng.randrange(1, 10**6))],
                    )
                    seen.append(tx)
                    for j in up:
                        if rng.random() < 0.6 and give(j, "/tx", tx, "tx") == 200:
                            note("taken")
                elif act < 0.75:
                    sync(i)
                elif act < 0.83 and len(up) > 1:
                    down[i] = kill(i)
                elif act < 0.92 and down:
                    j = rng.choice(sorted(down))
                    start_again(j, down.pop(j))
                elif act < 0.96:
                    broken[i] = not broken[i]
                    note("cannot check")
                else:
                    bad = bad_block(nodes[i])
                    lies.add(bad.hash)
                    for j in up:
                        self.assertNotEqual(
                            give(j, "/block", bad, "block"), 200, f"seed {seed}: a lie was taken"
                        )
                    note("lie")
            # The network heals.
            split[0], lossy[0], broken[:] = False, 0, [False] * count
            for i in sorted(down):
                start_again(i, down[i])
            broken[:] = [False] * count
            for _ in range(3):
                for i in range(count):
                    sync(i)
            clock.now += p.block_seconds  # one more block breaks a tie
            last = on(0, nodes[0].mine_one, MINER, 10**7)
            for i in range(count):
                give(i, "/block", last, "block")
                sync(i)
            self.assertEqual(len({n.chain.tip for n in nodes}), 1, f"seed {seed}: nodes disagree")
            chain = nodes[0].chain
            self.assertFalse([h for h in lies if h in chain.headers])
            for n in nodes:
                self.assertEqual(n.chain.state().root(), chain.headers[chain.tip].state_root)
            minted = sum(p.reward_at(h) for h in range(1, chain.height + 1))
            coin = sum(v[0] for k, v in dict(chain.state()).items() if len(k) == 32)
            there, burned = set(), 0  # each account that a payment opened burned coin, once
            for h in chain.main[1:]:
                new = {to for tx in chain.blocks[h].txs for to, _ in tx.outputs} - there
                burned += p.entry_cost * len(new)
                there |= new | {chain.headers[h].miner}
            self.assertEqual(coin + burned, minted, f"seed {seed}: coin created or lost")
            mined_txs = [t.txid for h in chain.main for t in chain.blocks[h].txs]
            self.assertEqual(len(mined_txs), len(set(mined_txs)), f"seed {seed}: a payment twice")
            tally["paid"], tally["height"] = len(mined_txs), chain.height
            for n in nodes:
                n.stop()
        return tally

    def test_they_end_on_one_chain_and_lose_nothing(self):
        total = {}
        for seed in range(60):
            for what, times in self.world(seed).items():
                total[what] = total.get(what, 0) + times
        for what, least in {
            "mined": 800,
            "taken": 200,
            "restart": 150,
            "cannot check": 100,
            "lie": 80,
            "start refused": 5,
            "paid": 70,
        }.items():
            self.assertGreater(total.get(what, 0), least, f"too little of '{what}': {total}")

    def test_the_test_notices_a_broken_node(self):
        """Three ways to break it, each of which must be seen."""
        real = Chain._set_tip
        breaks = {
            "accepted payments are not written down at once": (
                mock.patch.object(Node, "_note_payment", lambda *_: None),
                "payments lost",
            ),
            "a heavier branch is not followed": (
                mock.patch.object(
                    Chain,
                    "_set_tip",
                    lambda chain, new, height, branch: (
                        real(chain, new, height, branch) if len(branch) == 1 else None
                    ),
                ),
                "disagree|lost",
            ),
            # (Signatures are checked on arrival and once more when the block
            # is stored. Either check alone is enough, so both are broken.)
            "a check that cannot be made counts as passed": (
                mock.patch.multiple(chain_module, verify_tx=lambda tx: True),
                "a lie was taken",
            ),
        }
        for what, (patch, seen) in breaks.items():
            with (
                self.subTest(what),
                patch,
                mock.patch.object(
                    node_module, "verify_tx", lambda tx: (chain_module.verify_tx(tx))
                ),
                self.assertRaisesRegex(AssertionError, seen),
            ):
                for seed in range(60):
                    self.world(seed)


class FilesAlways(unittest.TestCase):
    """**A crash or damage at ANY byte of the block file loses nothing that
    was whole, and never stops the node from being started again** (or it
    says why, and deletes nothing)."""

    PARAMS = Params(name="files", difficulty_bits=4)

    def setUp(self):
        fast_signatures(self)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "blocks.dat")
        chain, s = self.open()
        for i in range(4):
            extra = [signed(self.PARAMS, 1, 0, 1, [(MINER, 5)])] if i == 2 else []
            chain.add_block(
                mine(chain.build_block(address(1, (1).to_bytes(32, "big")), extra), 0, 10**7)
            )
        self.ends = [sum(s.where(h)) + store.SEAL_LEN for h in chain.main[1:]]
        self.main = list(chain.main)
        s.close()
        with open(self.path, "rb") as f:
            self.good = f.read()

    def open(self):
        p = self.PARAMS
        s = store.DiskBlocks(
            self.path, lambda raw: Block.decode(raw, p.max_txs), network_id=p.chain_id
        )
        chain = Chain(p, Clock(), blocks=s)
        s.load(
            lambda block, sealed: (
                None
                if block.hash in chain.headers
                else chain.add_block(block, signatures_checked=sealed)
            )
        )
        return chain, s

    def write(self, data):
        with open(self.path, "wb") as f:
            f.write(data)

    def test_cut_at_every_byte(self):
        start = len(store.FILE_TAG) + store.MARKER_LEN + 32
        step = 1 if len(self.good) < 3000 else 7  # a signature is 7,856 dull bytes
        cuts = set(range(0, len(self.good), step)) | {
            e + d for e in self.ends for d in range(-60, 60)
        }
        for cut in sorted(c for c in cuts if 0 <= c <= len(self.good)):
            self.write(self.good[:cut])
            chain, s = self.open()
            whole = sum(1 for e in self.ends if e <= cut)
            self.assertEqual(chain.height, whole, cut)
            chain.add_block(mine(chain.build_block(MINER), 0, 10**7))  # and carries on
            tip = chain.tip
            s.close()
            chain, s = self.open()
            self.assertEqual((chain.tip, s.skipped), (tip, 0), cut)
            s.close()
            self.assertGreaterEqual(cut, 0 if whole == 0 else start)

    def test_damage_anywhere(self):
        rng = random.Random(5)
        for _ in range(400):
            position, data = rng.randrange(len(self.good)), bytearray(self.good)
            length = rng.choice((1, 1, 4, 40))
            data[position : position + length] = rng.randbytes(
                len(data[position : position + length])
            )
            if data == self.good:
                continue
            self.write(data)
            try:
                chain, s = self.open()
            except RuntimeError:  # it says why, and has touched nothing
                with open(self.path, "rb") as f:
                    self.assertEqual(f.read(), data)
                continue
            # Every block before the damage is there, and nothing false is.
            whole = sum(1 for e in self.ends if e <= position)
            self.assertGreaterEqual(chain.height, whole)
            self.assertEqual(chain.main[: whole + 1], self.main[: whole + 1])
            self.assertTrue(set(chain.main) <= set(self.main))
            s.close()

    def test_a_write_that_fails_part_way(self):
        """The disk fills up in the middle of a block, then has room again."""
        rng = random.Random(6)
        for _ in range(40):
            self.write(self.good)
            chain, s = self.open()
            real, armed = os.pwrite, [rng.randrange(0, 300)]

            def short(fd, data, offset):
                if armed:
                    return real(fd, data[: armed.pop()], offset)
                return real(fd, data, offset)

            block = mine(chain.build_block(MINER), 0, 10**7)
            with mock.patch.object(os, "pwrite", short), self.assertRaises(OSError):
                chain.add_block(block)
            self.assertEqual(chain.height, 4)
            chain.add_block(block)  # room again: the same block goes in
            chain.add_block(mine(chain.build_block(MINER), 0, 10**7))
            tip = chain.tip
            s.close()
            chain, s = self.open()
            self.assertEqual((chain.tip, chain.height), (tip, 6))
            s.close()


class RecordCodec(unittest.TestCase):
    def test_pool_file_survives_any_damage(self):
        fast_signatures(self)
        p = Params(name="files", difficulty_bits=4)
        with (
            tempfile.TemporaryDirectory() as folder,
            mock.patch.object(Node, "_self_test"),
            mock.patch.object(Node, "MIN_FEE_RATE", 0),
        ):
            n = Node(p, folder, clock=Clock())
            me = address(1, (1).to_bytes(32, "big"))
            n.submit_block(mine(n.chain.build_block(me), 0, 10**7), relay=False)
            for i in range(3):
                n.submit_tx(signed(p, 1, i, 1, [(MINER, 5)]))
            n.stop()
            path = os.path.join(folder, "pool.dat")
            with open(path, "rb") as f:
                good = f.read()
            self.assertEqual(struct.unpack(">I", good[40:44])[0], (len(good) - 24) // 3 - 20)
            rng = random.Random(8)
            for i in range(60):
                data = bytearray(good)
                if i % 2:
                    del data[rng.randrange(len(data)) :]
                else:
                    data[rng.randrange(len(data))] ^= 1 << rng.randrange(8)
                with open(path, "wb") as f:
                    f.write(data)
                n = Node(p, folder, clock=Clock())
                n.pool.check(n.chain.state(), n.chain.height + 1)
                self.assertLessEqual(len(n.pool), 3)
                n.stop()


if __name__ == "__main__":
    unittest.main()
