"""**Whatever the clocks say, a secret is not first let out when too few blocks
remain; with the clocks right it is not held back; and once it is out, the
coin is claimed.**

One true chain, with honest miners and some who date their blocks as late as
the rules allow. The user's own node follows it as it would over the network,
and either that node's clock or the wallet's, or both, may be wrong. (Reviews
sixteen and seventeen each found the wallet's guess about slow clocks wrong
in a new way. Now it counts, and here the count is tried.)"""

import contextlib
import os
import random
import unittest
from collections import Counter
from dataclasses import replace
from unittest import mock

from hashchain import light, wallet
from hashchain import node as node_module
from hashchain.networks import cli_params
from hashchain.chain import Invalid, Orphan, escrow_key, mine
from hashchain.node import Node
from .helpers import cli, patched
from tests.test_fourteenth_review import SECRET, Lab
from tests.test_pool import addr

MARGIN = 8


class ClocksAlways(Lab):
    def world(self, seed: int) -> str:
        """(The node's stop watch runs with the world from its first second:
        with the real one, what grows with time never grew here.)"""
        with mock.patch.object(node_module, "stopwatch", lambda: self.now[0]):
            return self.one_world(seed)

    def one_world(self, seed: int) -> str:
        rng = random.Random(seed)
        spacing = rng.choice((2, 3, 10, 10, 60))
        self.P = cli_params("lab", 4, spacing)
        self.nodes = own, true = [Node(self.P, clock=self.clock) for _ in range(2)]
        self.on_nap, self.last = None, None
        self.shown.clear()
        self.lock(rng.choice((20, 30, 45)))
        kind = rng.choice(
            ("right", "right", "wallet slow", "both slow", "both slow", "node slow", "wallet fast")
        )
        limit = self.P.max_future_seconds
        off = rng.choice(
            (spacing, limit // 2, limit + spacing, 2 * limit, 2 * limit, 3 * limit, 5 * limit)
        )
        wallet_off = {
            "wallet slow": -off,
            "both slow": -off,
            "wallet fast": min(off, 5 * spacing),
        }.get(kind, 0)
        node_off = -off if kind in ("both slow", "node slow") else 0
        odd, first = rng.choice((0, 0, 0.1, 0.3)), []
        own.chain._clock = lambda: int(self.now[0] + node_off)
        next_block, next_look = [self.now[0]], [self.now[0]]
        # What the eighteenth review added: a peer that shows the true chain
        # only up to the first block that is too early for the user's node
        # (it costs nothing), one that is slow itself, and one that goes away.
        short, silent_from = rng.choice((False, True)), rng.choice((0, 0, 0, 0, 40, 200))
        self.peers = ["http://true"] + ["http://short"] * short
        rng.shuffle(self.peers)
        own.peers = list(self.peers)

        def ask(method, url, payload=None, **_):
            who, path = url[len("http://") :].split("/", 1)
            if silent_from and self.now[0] >= away[0]:
                raise OSError("no answer")
            status, reply = true.handle_get("/" + path)
            if who == "short":
                allowed = own.chain._clock() + limit
                end = next(
                    (
                        h
                        for h in range(true.chain.height + 1)
                        if true.chain.headers[true.chain.main[h]].timestamp > allowed
                    ),
                    true.chain.height,
                )
                if path == "status":
                    reply = dict(reply, height=end, work=str(true.chain.work[true.chain.main[end]]))
                elif path.startswith("headers/from/"):
                    reply = {
                        "headers": reply["headers"][: max(0, end - int(path.split("/")[-1]) + 1)]
                    }
            return status, reply

        away = [float("inf")]

        def run():
            """What happens in the world up to now, in its order."""
            while min(next_block[0], next_look[0]) <= self.now[0]:
                present = self.now[0]
                self.now[0] = min(next_block[0], next_look[0])
                if next_block[0] <= next_look[0]:
                    next_block[0] += rng.expovariate(1 / spacing)
                    # passed on, as a node does
                    for tx in own.pool.payments() * (self.now[0] < away[0]):
                        true.handle_post("/tx", {"tx": tx.encode().hex()})
                    block = true.chain.build_block(addr(9), true.pool.payments())
                    if rng.random() < odd:
                        block = replace(
                            block,
                            header=replace(
                                block.header,
                                timestamp=max(block.header.timestamp, int(self.now[0]) + limit),
                            ),
                        )
                    # or this miner must wait
                    if block.header.timestamp <= int(self.now[0]) + limit:
                        block = mine(block, 0, 10**7)
                        true.submit_block(block, relay=False)
                        with contextlib.suppress(Invalid, Orphan):  # pushed, as nodes do
                            if self.now[0] >= away[0]:
                                raise Orphan
                            own.submit_block(block, relay=False)
                else:
                    next_look[0] += 2.0
                    with mock.patch.object(node_module, "http_json", ask):
                        for peer in self.peers:
                            own._sync_round(peer)
                self.now[0] = max(present, self.now[0])

        real_http = self.http

        drag = min(19, spacing * rng.choice((0, 0, 0, 0.5, 1.9)))  # some nodes take their time

        def http(method, url, payload=None, **more):
            self.now[0] += drag * rng.random() * (method == "GET")
            run()
            if payload and SECRET.hex() in payload.get("tx", "") and not first:
                first.append(self.deadline - true.chain.height)
            return real_http(method, url, payload, **more)

        # often just too late
        begin = rng.randrange(3, self.left() if rng.random() < 0.6 else MARGIN)
        while self.deadline - true.chain.height > begin:
            self.now[0] += spacing
            run()
        begin = self.deadline - true.chain.height
        if silent_from:
            # From here on nobody is heard: nothing can be claimed any more,
            # and what was known must not be forgotten.
            away[0] = self.now[0]
            self.now[0] += silent_from
            run()
            if self.deadline <= true.chain.height:
                return "too late to ask"
        with (
            patched(wallet, "http_json", http),
            patched(wallet, "steady", lambda: self.now[0]),
            patched(cli, "steady", lambda: self.now[0]),
            patched(
                wallet, "time", mock.Mock(time=lambda: self.now[0] + wallet_off, sleep=self.nap)
            ),
            patched(cli, "time", mock.Mock(time=lambda: self.now[0] + wallet_off, sleep=self.nap)),
            mock.patch.dict(
                os.environ, {"HASHCHAIN_HOME": os.path.join(self.folder, f"home{seed}")}
            ),
            mock.patch.object(light, "time", mock.Mock(time=lambda: self.now[0] + wallet_off)),
        ):
            self.on_nap = run
            # The stranger's node is not there: the user has one node.
            out, stop = self.run_it(
                "--spacing",
                spacing,
                "claim",
                self.key("me"),
                self.escrow.hex(),
                SECRET.hex(),
                "--wait",
                100 * spacing,
            )
        self.on_nap = None
        paid = self.escrow_gone(true)
        story = (
            f"seed {seed}: {kind} by {off} s, blocks of {spacing} s, {odd:.0%} odd, begun with "
            f"{begin} left, first shown with {first} left\n"
            f"{out}{stop}"
        )
        if first:
            # One block may come between the last look and the sending; and
            # the node looks for what its clock forbids every two seconds.
            # Cut off, nobody can count what comes meanwhile: only guess.
            slack = 6 if silent_from else 0
            self.assertGreaterEqual(
                first[0],
                MARGIN - 1 - {1: 4, 3: 3}.get(spacing, 0) - slack,
                "shown too late: " + story,
            )
            self.assertTrue(
                paid or silent_from, "the secret was out and the coin was lost: " + story
            )
        if kind == "right" and begin >= MARGIN + 8 and not silent_from and not drag:
            self.assertTrue(first, "held back for nothing: " + story)
        return kind + (": claimed" if first else ": kept")

    def key(self, name):  # each world has its own user
        return super().key(name + self.suffix if name == "me" else name)

    suffix = ""

    def escrow_gone(self, node):
        return node.chain.state().get(escrow_key(self.escrow)) is None

    def test_always(self):
        ended = Counter()
        for seed in range(200):
            self.suffix = str(seed)
            ended[self.world(seed)] += 1
        self.assertGreater(ended["right: claimed"], 8, ended)
        self.assertGreater(ended["both slow: claimed"] + ended["both slow: kept"], 5, ended)


for _name in [n for n in dir(Lab) if n.startswith("test_")]:
    if _name not in vars(ClocksAlways):
        setattr(ClocksAlways, _name, None)


if __name__ == "__main__":
    unittest.main()
