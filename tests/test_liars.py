"""A peer, or a node somebody named, that bends every answer it gives.

It has mined a few blocks of its own, dated ahead or marked as of later
rules, and shows what it likes: the same header again and again, a reply out
of order, cut short, doubled, of another height, with a field changed, of the
wrong type, far too long. (One block shown 500 times passed every review and
ten thousand random worlds, because none of them had a liar who repeats.)

Whatever it does, with K blocks of work of its own:
- the node keeps the best valid chain, and its count of blocks that are
  missing here grows by no more than those K blocks allow (twice, by rule);
- "others follow later rules" is not said for fewer than three;
- a wallet that asks both nodes is where the honest chain is."""

import random
import unittest
from collections import Counter
from dataclasses import replace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import node as node_module
from hashchain import history, light, relay, wallet
from hashchain.chain import Edition, Params, mine
from hashchain.node import Node
from hashchain.relay import pack, unpack
from .helpers import patched

P = Params(name="liars", difficulty_bits=5, retarget_window=4)
KINDS = (
    "honest",
    "same",
    "repeat",
    "double",
    "shuffle",
    "short",
    "empty",
    "shift",
    "field",
    "type",
    "long",
    "error",
    "loop",
    "mix",
)


LIED = Counter()  # answers with blocks that were bent, by kind


class Liar:
    """Answers for `node`, a node with a chain of the liar's own."""

    def __init__(self, node, rng):
        self.node, self.rng, self.kind = node, rng, "honest"

    def bend(self, items: list, height: int) -> object:
        rng = self.rng
        kind = rng.choice(KINDS[:-1]) if self.kind == "mix" else self.kind
        one = rng.choice(items) if items else None
        if not items:
            tip = self.node.chain.headers[self.node.chain.tip].encode().hex()
            return [tip] * 500 if kind in ("same", "loop") else []
        return {
            "same": lambda: [items[-1]] * 500,
            "repeat": lambda: [h for h in items for _ in range(rng.randrange(1, 4))][:500],
            "double": lambda: (items * 500)[:500],
            "shuffle": lambda: rng.sample(items, len(items)),
            "short": lambda: items[: rng.randrange(len(items) + 1)],
            "empty": lambda: [],
            "shift": lambda: items[rng.randrange(len(items)) :],
            "field": lambda: [self.changed(h) if h == one else h for h in items],
            "type": lambda: rng.choice(
                (None, 5, {"a": 1}, [None] * 3, [5], ["zz"], "".join(items), [""], [[]])
            ),
            "long": lambda: items + items * 600,
            "loop": lambda: self.tail(items),
        }.get(kind, lambda: items)()

    def tail(self, items):
        """Always the last ones, whatever height was asked for."""
        chain = self.node.chain
        return [chain.headers[h].encode().hex() for h in chain.main[-self.rng.randrange(1, 9) :]]

    def changed(self, raw: str) -> str:
        data = bytearray.fromhex(raw)
        data[self.rng.randrange(len(data))] ^= 1 << self.rng.randrange(8)
        return data.hex()

    def answer(self, path: str):
        kind = self.rng.choice(KINDS) if self.kind == "mix" else self.kind
        if kind == "error" and self.rng.random() < 0.5:
            raise self.rng.choice((OSError("gone"), ValueError("junk"), TimeoutError("slow")))
        status, reply = self.node.handle_get(path)
        if path == "/status" and kind != "honest":
            reply = dict(reply, work=str(int(reply["work"]) * self.rng.choice((1, 3, 10**9))))
        elif path.startswith("/headers/from/") and status == 200:
            reply = dict(reply, headers=self.bend(reply["headers"], int(path.rsplit("/", 1)[1])))
        elif (
            kind != "honest" and path.startswith(("/block/", "/proof/")) and self.rng.random() < 0.3
        ):
            reply = self.rng.choice(
                ({}, {"block": self.changed(reply["block"])} if "block" in reply else {"x": 1})
            )
        return status, reply

    def answer_post(self, path: str, payload: dict):
        """Many blocks in one answer: bent like the headers."""
        kind = self.rng.choice(KINDS) if self.kind == "mix" else self.kind
        if kind == "error" and self.rng.random() < 0.5:
            raise self.rng.choice((OSError("gone"), ValueError("junk"), TimeoutError("slow")))
        status, reply = self.node.handle_post(path, payload)
        if path == "/blocks" and reply.get("blocks"):
            LIED[kind] += 1
            bent = self.bend([unpack(text).hex() for text in reply["blocks"]], 0)
            if isinstance(bent, list) and all(isinstance(raw, str) for raw in bent):
                bent = [pack(bytes.fromhex(raw)) if raw != "zz" else raw for raw in bent]
            reply = {"blocks": bent}
        return status, reply


class Liars(unittest.TestCase):
    def world(self, seed: int, kind: str) -> None:
        rng = random.Random(f"{kind}{seed}")
        now = [10**6]
        marked = rng.random() < 0.5
        changes = ((rng.randrange(20, 26), 4),) if marked else ()
        nodes = {
            "mine": Node(P, clock=lambda: now[0]),
            "good": Node(P, clock=lambda: now[0]),
            "liar": Node(
                replace(P, changes=changes), clock=lambda: now[0] + (0 if marked else 9000)
            ),
        }
        for n in nodes.values():
            self.addCleanup(n.stop)
        liar = Liar(nodes["liar"], rng)
        liar.kind = kind

        def http(method, url, payload=None, **_):
            name, path = url.split("//")[1].split("/", 1)
            name = name.split(":")[0]
            answer = liar.answer if name == "liar" else nodes[name].handle_get
            return answer("/" + path)

        def block(*names, node="good"):
            made = mine(nodes[node].chain.build_block(bytes(32)), 0, 10**7)
            for name in names:
                nodes[name].submit_block(made, relay=False)

        shared = (changes[0][0] if changes else 24) - 1
        for _ in range(shared):
            now[0] += 10
            block("mine", "good", "liar")
        own = rng.randrange(0, 5)
        for _ in range(own):  # what the liar has mined
            block("liar", node="liar")
        with (
            mock.patch.object(node_module, "http_json", http),
            patched(wallet, "http_json", http),
            mock.patch.object(node_module, "SYNC_RETRIES", ()),
            patched(wallet, "_save_view", lambda *a: None),
            mock.patch.object(light, "KEEP", rng.choice((5000, 10))),
            patched(wallet, "steady", lambda: now[0]),
            patched(wallet, "time", mock.Mock(time=lambda: now[0])),
        ):
            for step in range(4):
                for _ in range(rng.randrange(3)):
                    now[0] += 10
                    block("good")
                order = ["http://liar", "http://good"]
                rng.shuffle(order)
                nodes["mine"]._rests.clear()
                for peer in order:
                    nodes["mine"]._sync_round(peer)
                ours, best = nodes["mine"].chain, nodes["good"].chain
                where = (
                    f"{kind} seed {seed} step {step}, {own} blocks of the liar's own, marked: "
                    f"{marked}"
                )
                # The liar's blocks dated ahead are no part of any chain yet; marked ones never are.
                self.assertEqual(ours.tip, best.tip, where)
                self.assertLessEqual(nodes["mine"].unseen(), 2 * own, where)
                if own < 3 or not marked:
                    self.assertEqual(nodes["mine"].newer(), 0, where)
                for urls in (order, order[::-1]):
                    client = wallet.open_view(
                        P, wallet.Nodes(urls), say=lambda text: None, allow_stale=True
                    )
                    if client.vouched:  # by both: as far as they agree
                        self.assertIn(client.hash_at(client.height), best.main, where)
                    self.assertLessEqual(client.unseen, 2 * own + len(best.main), where)
                    if own < 3 or not marked:
                        self.assertEqual(client.newer, 0, where)
                mine_first = wallet.open_view(
                    P,
                    wallet.Nodes(["http://liar", "http://mine"]),
                    [wallet.same_url("http://mine")],
                    say=lambda text: None,
                    allow_stale=True,
                )
                self.assertEqual(
                    (mine_first.hash_at(mine_first.height), mine_first.vouched),
                    (ours.tip, "your own node"),
                    where,
                )
                self.history(mine_first, ours, where)
                self.assertLessEqual(
                    wallet.blocks_unseen(mine_first, [wallet.same_url("http://mine")]),
                    2 * own,
                    where,
                )

    def history(self, client, chain, where) -> None:
        """What is listed is true and whole, or it says what is missing."""
        nodes = wallet.Nodes(["http://liar", "http://mine"], [])
        search = wallet.Search(nodes, P, client, bytes(32))
        headers, height = {}, client.height
        while height:
            headers[height] = search._header(
                height, headers[height + 1].prev if height + 1 in headers else None
            )
            self.assertEqual(headers[height].hash, chain.main[height], where)
            height -= 1
        events, missing = history.read(
            headers.__getitem__, lambda h: nodes.block(P, h, 60), P, bytes(32), 1, client.height
        )
        self.assertEqual(
            (missing, [(e.what, e.height, e.amount) for e in events]),
            ([], [("mined", h, P.reward) for h in range(1, client.height + 1)]),
            where,
        )

    def test_every_kind_of_lie(self):
        with mock.patch.dict(chain_module.EDITIONS, {4: Edition()}):
            for kind in KINDS:
                for seed in range(8):
                    self.world(seed, kind)

    def test_lies_about_many_blocks_at_once(self):
        """A node that starts from nothing, with a neighbour that has the true
        chain and bends each answer with many blocks in it."""
        now = [10**6]
        good = Node(P, clock=lambda: now[0])
        self.addCleanup(good.stop)
        for i in range(40):
            now[0] += 10
            good.submit_block(
                mine(good.chain.build_block(i.to_bytes(32, "big")), 0, 10**7), relay=False
            )
        whole = Counter()
        for kind in KINDS:
            for seed in range(6):
                new, liar = Node(P, clock=lambda: now[0]), Liar(
                    good, random.Random(f"{kind}{seed}")
                )
                self.addCleanup(new.stop)
                liar.kind = kind

                def http(method, url, payload=None, **_):
                    path = "/" + url.split("/", 3)[3]
                    if method == "POST":
                        return (liar.answer_post if "liar" in url else good.handle_post)(
                            path, payload
                        )
                    return good.handle_get(path)

                with (
                    mock.patch.object(node_module, "http_json", http),
                    mock.patch.object(node_module, "SYNC_RETRIES", (0,)),
                    mock.patch.object(node_module, "AHEAD_BLOCKS", 7),
                    mock.patch.object(relay, "AHEAD_BLOCKS", 7),
                ):
                    new._sync_round("http://liar")
                    whole[kind] += new.chain.height == 40
                    self.assertEqual(
                        new.chain.main, good.chain.main[: len(new.chain.main)], (kind, seed)
                    )
                    self.assertFalse(new.refused("liar"), kind)
                    new._rests.clear()
                    new._sync_round("http://good")
                    self.assertEqual(new.chain.tip, good.chain.tip, (kind, seed))
            self.assertGreater(LIED[kind], 0, kind)
        # What only repeats, cuts or leaves out costs questions, no blocks.
        for kind in ("honest", "short", "empty", "long", "type", "error"):
            self.assertEqual(whole[kind], 6, (kind, whole))


if __name__ == "__main__":
    unittest.main()
