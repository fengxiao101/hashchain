"""Work that needs memory (`effort.py`): the same rules for everybody, junk
that costs its sender more than us, and nothing done twice."""

import hashlib
import itertools
import os
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest import mock

from hashchain import chain as chain_module
from hashchain import effort, light, wallet
from hashchain import node as node_module
from hashchain.chain import (
    Chain,
    Header,
    Invalid,
    NO_WORK,
    Orphan,
    Params,
    compute_next_target,
    mine,
    work_of,
)
from hashchain.encoding import H
from hashchain.node import Node
from .helpers import patched
from tests import test_forget
from tests.helpers import Clock

P = Params(name="memory", difficulty_bits=4, block_seconds=10, memory_mb=1)


def block(node, miner=bytes(32), at=None):
    """The next one, or one that builds on `at`."""
    return mine(node.chain.build_block(miner), 0, 10**6, P.memory_mb, 4)


def lazy(node, miner=b"\1" * 32, parent=None):
    """Like an honest one in all but its work."""
    made = node.chain.build_block(miner)
    for nonce in range(1000):
        head = replace(made.header, nonce=nonce)
        if effort.number(head.encode(), head.hash, 1) > head.target:
            return replace(made, header=head)


@unittest.skipUnless(effort.available(), "this Python has no scrypt")
class Base(unittest.TestCase):
    def setUp(self):
        effort._good.clear()
        self.clock = Clock()

    def node(self, folder=None, **more):
        n = Node(P, folder, clock=self.clock, **more)
        self.addCleanup(n.stop)
        return n

    def count(self):
        """Every scrypt that is done from here on."""
        done, real = [], hashlib.scrypt

        def scrypt(*a, **k):
            done.append(k["n"])
            return real(*a, **k)

        patch = mock.patch.object(hashlib, "scrypt", scrypt)
        patch.start()
        self.addCleanup(patch.stop)
        return done


class Memory(Base):
    def test_what_a_try_is(self):
        """As written down, from RFC 7914 and SHA-256: whoever builds another
        miner needs no other word."""
        # The RFC's own example, so that this scrypt is that scrypt.
        self.assertEqual(
            hashlib.scrypt(
                b"password", salt=b"NaCl", n=1024, r=8, p=16, maxmem=2**26, dklen=64
            ).hex()[:32],
            "fdbabe1c9d3472007856e7190d01e9fe",
        )
        for size in effort.SIZES[1:4]:
            mixed = hashlib.scrypt(
                b"header", salt=b"hashchain work", n=1024 * size, r=8, p=1, maxmem=2**28, dklen=32
            )
            self.assertEqual(
                effort.number(b"header", b"n" * 32, size),
                int.from_bytes(H(b"work", b"n" * 32 + mixed), "big"),
            )
        self.assertEqual(effort.number(b"header", b"n" * 32, 0), int.from_bytes(b"n" * 32, "big"))

    def test_networks_that_were_there_stay_what_they_are(self):
        """Within one version of the rules: the parameters that came later
        are not in the id of a network that does not use them."""
        plain = Params(name="memory", difficulty_bits=4, block_seconds=10)
        self.assertEqual(
            plain.chain_id.hex(), "42584e8f2213b820f722e600376ca3a4f6586eb4074fa88f16224ac59b6e8043"
        )
        with mock.patch.object(chain_module, "RULES_VERSION", 4):
            self.assertEqual(
                plain.chain_id.hex(),
                "e01dda227fe1c6ade277a4ab513a282cdf97e21105d27febff93ea0a12a74ff9",
            )
        self.assertEqual(
            len({replace(plain, memory_mb=size).chain_id for size in effort.SIZES}),
            len(effort.SIZES),
        )
        for wrong in (3, -1, 128, 0.5, "2", None):
            with self.assertRaises(ValueError):
                Params(memory_mb=wrong)

    def test_a_chain_and_a_block_without_its_work(self):
        a, b = self.node(), self.node()
        for _ in range(5):
            made = block(a)
            self.assertTrue(a.submit_block(made, relay=False))
            self.assertTrue(b.submit_block(made, relay=False))
        for take in (a.submit_block, Chain(P, self.clock).add_block):
            with self.assertRaises((Invalid, Orphan)):
                take(lazy(a))
        with self.assertRaisesRegex(Invalid, NO_WORK):
            a.chain.add_block(lazy(a))
        # The plain hash below the target is no work here.
        plain = mine(a.chain.build_block(b"\2" * 32), 0, 10**6)
        for nonce in range(plain.header.nonce, 10**6):
            head = replace(plain.header, nonce=nonce)
            if head.hash[0] < 16 and not effort.enough(head, 1):
                break
        with self.assertRaisesRegex(Invalid, NO_WORK):
            a.submit_block(replace(plain, header=head))
        self.assertEqual(a.chain.tip, b.chain.tip)

    def test_each_header_costs_once(self):
        a, b = self.node(), self.node()
        blocks = []
        for _ in range(4):
            blocks.append(block(a))
            a.submit_block(blocks[-1], relay=False)
        effort._good.clear()
        done = self.count()
        for made in blocks:
            b.submit_block(made, relay=False)
        self.assertEqual(len(done), 4)
        light_one = light.LightClient(P, self.clock)
        light_one.sync(lambda height: [a.chain.headers[h].encode() for h in a.chain.main[height:]])
        self.assertEqual((light_one.height, len(done)), (4, 4))

    def test_a_restart_does_none_of_it_again(self):
        with tempfile.TemporaryDirectory() as folder:
            n = self.node(folder)
            for _ in range(5):
                n.submit_block(block(n), relay=False)
            tip = n.chain.tip
            n.stop()
            effort._good.clear()
            done = self.count()
            n = self.node(folder)
            self.assertEqual((n.chain.tip, len(done)), (tip, 0))
            n.stop()
            n = self.node(folder, full_check=True)  # unless that was asked for
            self.assertEqual((n.chain.tip, len(done)), (tip, 5))
            n.stop()
            os.unlink(os.path.join(folder, "blocks.dat.sealkey"))
            effort._good.clear()
            n = self.node(folder)  # and for a file from somebody else
            self.assertEqual((n.chain.tip, len(done)), (tip, 10))
            n.stop()

    def test_junk_costs_little_and_counts_against_its_sender(self):
        n = self.node()
        for _ in range(3):
            n.submit_block(block(n), relay=False)
        done = self.count()
        good = n.chain.build_block(b"\3" * 32)
        far = replace(good, header=replace(good.header, height=10**6))
        other = replace(good, header=replace(good.header, chain_id=bytes(32)))
        easy = replace(good, header=replace(good.header, target=good.header.target * 2))
        early = replace(good, header=replace(good.header, timestamp=1))
        orphan = replace(good, header=replace(good.header, prev=b"\5" * 32, height=10**6))
        for junk in (far, other, easy, early, orphan):  # wrong in what costs nothing to see
            n.handle_post("/block", {"block": junk.encode().hex()}, "192.0.2.1")
        self.assertEqual(len(done), 0)
        for at, path in enumerate(("/block", "/short", "/orphan")):
            source = f"192.0.2.{at + 2}"
            for again in range(node_module.STRIKES):
                self.assertFalse(n.refused(source))
                junk = lazy(n, bytes([at + 1, again]) * 16)
                if path == "/orphan":
                    junk = replace(junk, header=replace(junk.header, prev=b"\5" * 32))
                    while effort.enough(junk.header, 1):
                        junk = replace(
                            junk, header=replace(junk.header, nonce=junk.header.nonce + 1)
                        )
                before = len(done)
                message = (
                    {"header": junk.header.encode().hex(), "marks": []}
                    if path == "/short"
                    else {"block": junk.encode().hex()}
                )
                code, _ = n.handle_post("/block" if path == "/orphan" else path, message, source)
                self.assertIn(code, (400, 409), path)
                self.assertEqual(len(done) - before, 1, path)
            self.assertTrue(n.refused(source), path)
        # Such a one is still heard, one thing at a time.
        self.assertEqual(
            n.handle_post("/block", {"block": block(n).encode().hex()}, source),
            (200, {"new": True}),
        )

    def test_the_lock_is_free_while_the_work_is_checked(self):
        n = self.node()
        n.submit_block(block(n), relay=False)
        junk, real, held = lazy(n), hashlib.scrypt, []

        def scrypt(*a, **k):
            def look():
                held.append(not n.lock.acquire(timeout=1))
                if not held[-1]:
                    n.lock.release()

            other = threading.Thread(target=look)
            other.start()
            other.join()
            return real(*a, **k)

        with mock.patch.object(hashlib, "scrypt", scrypt):
            for path, message in (
                ("/block", {"block": junk.encode().hex()}),
                ("/short", {"header": junk.header.encode().hex(), "marks": []}),
            ):
                n.handle_post(path, message, "192.0.2.1")
            good = block(n)
            effort._good.clear()
            held.clear()
            self.assertTrue(n.submit_block(good, relay=False))
        self.assertEqual(held, [False])

    def test_a_machine_that_cannot_says_so_and_blames_nobody(self):
        n = self.node()
        good = block(n)
        effort._good.clear()
        for error in (MemoryError(), ValueError("memory limit exceeded")):
            with mock.patch.object(hashlib, "scrypt", side_effect=error):
                code, reply = n.handle_post("/block", {"block": good.encode().hex()}, "192.0.2.1")
            self.assertEqual(code, 503)
            self.assertIn("cannot check the work", reply["error"])
            self.assertFalse(n.refused("192.0.2.1"))
        self.assertEqual(
            n.handle_post("/block", {"block": good.encode().hex()}, "192.0.2.1")[0], 200
        )
        with (
            mock.patch.object(effort, "available", return_value=False),
            self.assertRaisesRegex(RuntimeError, "another Python"),
        ):
            Node(P)

    def test_nodes_and_a_wallet_over_the_line(self):
        a, b = self.node(mining_threads=2), self.node()
        for _ in range(30):
            self.assertIsNotNone(a.mine_one(bytes(32), max_tries=10**5))
        effort._good.clear()
        done = self.count()
        b._sync_round(f"http://127.0.0.1:{a.start()}")
        self.assertEqual((b.chain.tip, len(done)), (a.chain.tip, 30))

    def test_a_long_lie_costs_no_more_than_its_beginning(self):
        a, b = self.node(), self.node()
        for _ in range(3):
            a.submit_block(block(a), relay=False)
        heads, parent = [a.chain.headers[h] for h in a.chain.main], None
        parent = heads[-1]
        for i in range(400):  # all rules kept but the work
            parent = replace(
                parent,
                height=parent.height + 1,
                prev=parent.hash,
                timestamp=parent.timestamp + 10,
                nonce=i,
            )
            heads.append(parent)
        done, real = self.count(), a.handle_get

        def lie(path):
            if path.startswith("/headers/from/"):
                at = int(path.rsplit("/", 1)[1])
                return 200, {"headers": [h.encode().hex() for h in heads[at : at + 500]]}
            if path == "/status":
                return 200, dict(real(path)[1], work=str(10**9), height=len(heads) - 1)
            return real(path)

        a.handle_get = lie
        effort._good.clear()
        url = f"http://127.0.0.1:{a.start()}"
        begun = time.monotonic()
        b._sync_round(url)
        self.assertLessEqual(len(done), 4 * (os.cpu_count() or 1) + 8)
        self.assertLess(time.monotonic() - begun, 5)
        light_one = light.LightClient(P, self.clock)
        effort._good.clear()
        with self.assertRaisesRegex(Invalid, NO_WORK):
            light_one.sync(lambda height: [h.encode() for h in heads[height : height + 500]])
        self.assertLessEqual(len(done), 2 * (4 * (os.cpu_count() or 1) + 8))


class Easy:
    """A neighbour that shows five hundred headers for which nothing was
    done: they name a target that anything meets."""

    def __init__(self, node, good=0):
        self.headers, prev = [], node.chain.genesis.header
        for n in range(500):
            head = replace(
                prev,
                height=n + 1,
                prev=prev.hash,
                timestamp=prev.timestamp + 10,
                nonce=n,
                target=2**256 - 1,
            )
            self.headers.append(head)
            prev = head

    def http(self, method, url, payload=None, **more):
        if url.endswith("/status"):
            return 200, {"chain_id": P.chain_id.hex(), "work": str(10**9)}
        start = int(url.rsplit("/", 1)[1])
        return 200, {"headers": [h.encode().hex() for h in self.headers[start - 1 :]]}


@unittest.skipUnless(effort.available(), "this Python has no scrypt")
class SecondReview(Base):
    """The review of stage 21, before it was merged."""

    def test_headers_without_work_that_name_an_easy_target(self):
        n = self.node()
        far, done = Easy(n), self.count()
        with mock.patch.object(node_module, "http_json", far.http):
            for _ in range(3):
                self.assertFalse(n._sync_round("http://x"))
        self.assertEqual(done, [])
        self.assertGreater(n._rests["http://x"][0], time.monotonic() + 3)  # nor asked again at once

    def test_the_same_to_a_wallet(self):
        far, done = Easy(self.node()), self.count()
        client = light.LightClient(P, self.clock)
        with self.assertRaises(Invalid):
            client.sync(lambda at: [h.encode() for h in far.headers[at - 1 :]])
        self.assertEqual(done, [])

    def test_one_bad_header_far_down_costs_what_came_before_it(self):
        n = self.node()
        for _ in range(40):
            n.submit_block(block(n), relay=False)
        good = [n.chain.headers[h] for h in n.chain.main[1:]]
        effort._good.clear()
        done, bad = self.count(), good[:20] + [replace(good[20], target=2**255)] + good[21:]
        effort.ahead(bad, 1, chain_module.sound_but_for_work(P, n.chain._header))
        self.assertEqual(len(done), 20)

    def test_our_own_block_does_not_wait_behind_strangers(self):
        n = self.node()
        mined = block(n)  # (mining remembers its work)
        for _ in range(node_module.VERIFY_SLOTS):
            n._verify_slots.acquire()  # every place taken, for as long as you like
        took = threading.Thread(target=n.submit_block, args=(mined,), daemon=True)
        took.start()
        took.join(3)
        self.assertEqual(n.chain.tip, mined.hash)

    def test_old_ones_are_forgotten_one_at_a_time(self):
        with mock.patch.object(effort, "REMEMBERED", 5):
            for k in range(7):
                effort.remember(bytes([k]) * 32, 1)
            self.assertEqual(
                [effort.known(bytes([k]) * 32, 1) for k in range(7)], [False] * 2 + [True] * 5
            )
        self.assertFalse(effort.known(bytes([6]) * 32, 2))  # with another size it is another work

    def test_a_long_look_for_nothing_earns_a_long_rest(self):
        """However it ends: third review, 2 (one header dated a year ahead,
        or our own time running out, and it was asked again at once)."""
        for end in ("short", None, ValueError("junk")):
            self.assertGreaterEqual(self.rest(self.node(), end), 1000)

    def rest(self, n, end, work=100.0, waited=0.0, blocks=0):
        """How long a neighbour is left alone after a look that cost so much
        work of ours, and so much time in which nothing came."""

        def look(peer, tally=None):
            tally["headers"], tally["blocks"] = 5000, blocks
            effort._mine.spent = effort.spent() + work
            if isinstance(end, Exception):
                raise end
            return end

        clock = iter([0.0] * 2)
        with (
            mock.patch.object(n, "_sync_from", look),
            mock.patch.object(node_module.time, "monotonic", lambda: next(clock, 0.0) + waited),
        ):
            n._visit_once("http://x", 1.0)
        return n._rests.get("http://x", (waited, 0))[0] - waited

    def test_a_line_that_broke_is_forgiven_once(self):
        """Second review, 7: ten seconds without a line, just after the
        headers, and a newcomer left its only neighbour alone for a minute.
        Third review, 3: the same among the headers. But to hang up must not
        be the way around the rest."""
        n = self.node()
        self.assertLessEqual(self.rest(n, OSError("no route")), 2)
        self.assertGreaterEqual(self.rest(n, OSError("no route")), 1000)
        # it gave blocks: all is well again
        self.assertEqual(self.rest(n, OSError("no route"), blocks=5), 0)
        self.assertLessEqual(self.rest(n, OSError("no route")), 2)
        # we only waited: no work
        self.assertLessEqual(self.rest(self.node(), "short", work=0.0, waited=500.0), 2)

    def test_a_break_among_the_headers(self):
        """The real thing: a neighbour with a long chain, lighter than it says."""
        n, far = self.node(), self.node()
        for _ in range(60):
            far.submit_block(block(far), relay=False)
        heads = [far.chain.headers[h] for h in far.chain.main]
        for breaks, year in ((0, 0), (0, 1), (1, 0)):
            with self.subTest(breaks=breaks, year=year):
                shown = (
                    heads
                    + [
                        replace(
                            heads[-1],
                            height=61,
                            prev=heads[-1].hash,
                            timestamp=heads[-1].timestamp + 10**8,
                        )
                    ]
                    * year
                )

                def http(method, url, payload=None, **more):
                    if url.endswith("/status"):
                        return 200, {"chain_id": P.chain_id.hex(), "work": str(10**9)}
                    start = int(url.rsplit("/", 1)[1])
                    if breaks and start > 40:
                        raise OSError("no route")
                    return 200, {"headers": [h.encode().hex() for h in shown[start : start + 20]]}

                n._rests.clear(), effort._good.clear()
                with (
                    mock.patch.object(node_module, "http_json", http),
                    mock.patch.object(node_module, "SYNC_RETRIES", ()),
                    mock.patch.object(node_module, "SYNC_FREE_HEADERS", 10),
                    mock.patch.object(node_module, "SYNC_PAUSE_MAX", 0.001),
                    mock.patch.object(type(n.chain), "total_work", 10**8),
                ):
                    before = time.monotonic()
                    n._sync_round("http://x")
                    cost, left = (time.monotonic() - before) / 2, n._rests["http://x"][
                        0
                    ] - time.monotonic()
                if breaks:  # (the first time)
                    self.assertLess(left, 0.01)
                else:
                    self.assertGreater(left, 10 * cost)  # (at least half of the time was that work)

    def test_brothers_in_one_answer(self):
        """Second review, 4: a real block and then sixteen without work, all
        on its parent: each cost a scrypt, and that neighbour was asked again
        at once, for ever."""
        n = self.node()
        n.submit_block(block(n), relay=False)
        far, real = Easy(n), n.chain.headers[n.chain.tip]
        far.headers = [real] + [replace(real, nonce=k) for k in range(1000, 1016)]
        done = self.count()
        with mock.patch.object(node_module, "http_json", far.http):
            n._sync_round("http://x")
        self.assertLessEqual(len(done), 2)  # (the first of them could be good)
        self.assertGreater(n._rests["http://x"][0], time.monotonic() + 1)

    def test_a_full_check_looks_at_the_work_of_blocks_without_signatures(self):
        """In a folder from somebody else, who did none of it."""
        made = test_forget.Forget("test_the_same_chain_in_little_room")
        made.setUp()
        self.addCleanup(made.doCleanups)
        with mock.patch.object(test_forget, "P", P):
            # (Blocks without payments have nothing to forget, and are always checked: those are
            # honest.)
            with (
                mock.patch.object(effort, "enough", lambda header, memory_mb: True),
                mock.patch.object(
                    test_forget,
                    "mine",
                    lambda b, *a: mine(b, *a) if b.txs else mine(b, *a, P.memory_mb, 4),
                ),
            ):
                n = made.node()
                made.grow(n)
                self.assertGreater(n.forget_signatures(), 0)
                n.stop()
            n = made.node()
            self.assertEqual(n.chain.height, 40)  # (the seal is believed, unless asked)
            n.stop()
            n = made.node(full_check=True)
        # (one in sixteen is good by chance)
        self.assertTrue(0 < n.chain.height < 15, n.chain.height)

    def test_mining_with_no_threads_is_refused(self):
        for threads in (0, -1, 5000):
            with self.assertRaises(ValueError):
                Node(P, clock=self.clock, mining_threads=threads)


@unittest.skipUnless(effort.available(), "this Python has no scrypt")
class LongLooks(Base):
    """A chain that takes longer to look at than one command allows."""

    def setUp(self):
        super().setUp()
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        patch = mock.patch.dict(os.environ, {"HASHCHAIN_HOME": home.name})
        patch.start()
        self.addCleanup(patch.stop)
        self.now = time.time()
        for module in (wallet.view, light):
            clock = mock.patch.object(module.time, "time", lambda: self.now)
            clock.start()
            self.addCleanup(clock.stop)
        clock = patched(wallet, "steady", lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)
        self.far, self.slow, self.few, self.gone, self.made, self.began = (
            {},
            {},
            {},
            {},
            {},
            self.now,
        )
        served = patched(wallet, "http_json", self.http)
        served.start()
        self.addCleanup(served.stop)

    def chain(self, blocks, miner=bytes(32)):
        ticks = itertools.count(10**6, 5)
        chain = Chain(P, clock=lambda: next(ticks))
        for _ in range(blocks):
            chain.add_block(mine(chain.build_block(miner), 0, 10**6, 1, 4))
        self.made.update(chain.blocks)
        return [chain.headers[h] for h in chain.main]

    def http(self, method, url, payload=None, limit=None, **more):
        """Twenty headers an answer. It takes no time, unless said otherwise."""
        base, _, path = url.partition("/headers/from/")
        if not path:
            return 404, {}
        self.now += self.slow.get(base, 0)
        if self.now - self.began > self.gone.get(base, 10**9):
            raise OSError("no answer")
        few = self.few.get(base, 20)
        return 200, {
            "headers": [h.encode().hex() for h in self.far[base][int(path) : int(path) + few]]
        }

    def forget(self):
        for name in os.listdir(os.environ["HASHCHAIN_HOME"]):
            os.unlink(os.path.join(os.environ["HASHCHAIN_HOME"], name))

    def look(self, *urls, own=(), **more):
        said, self.began = [], self.now
        effort._good.clear()  # another run of the program
        try:
            view = wallet.open_view(
                P,
                SimpleNamespace(urls=list(urls)),
                own=list(own),
                allow_stale=True,
                say=said.append,
                **more,
            )
            return view.height, said
        except wallet.Stop as stop:
            return str(stop), said

    def dear(self):
        """Each header that is checked takes a second of our own."""
        count, real = [], light.check_header

        def one(*args, **more):
            count.append(1)
            self.now += 1
            return real(*args, **more)

        patch = mock.patch.object(light, "check_header", one)
        patch.start()
        self.addCleanup(patch.stop)
        return count

    def test_a_wallet_with_its_own_node_goes_on_until_it_is_done(self):
        """With one that answers, what counts is not how long our own work takes."""
        self.far["http://a"] = self.chain(400)
        done = self.dear()
        height, said = self.look("http://a", own=["http://a"])
        self.assertEqual(height, 400)
        self.assertLessEqual(len(done), 405)  # each once
        self.assertIn("blocks so far", said[0])

    def test_the_first_look_at_ones_own_node_is_short(self):
        """Its chain is the one to go by, whatever work is in it. To check
        that of a year took an hour before the first command answered."""
        self.far["http://a"] = self.far["http://b"] = self.chain(300)
        with mock.patch.multiple(light, AT_ONCE=50, RECENT=40, DRAWN=20):
            done = self.count()
            self.assertEqual(self.look("http://a", own=["http://a"])[0], 300)
            first = len(done)
            self.assertIn(first, range(45, 61))
            self.assertEqual(self.look("http://a", own=["http://a"])[0], 300)
            self.assertEqual(len(done), first)
        marks = light.Marks(wallet.view_path(P) + ".work")
        self.assertEqual(marks.names, set())  # it is not noted as checked
        self.forget()
        self.assertEqual(self.look("http://a", "http://b")[0], 300)  # nobody's own: all of it
        self.assertGreaterEqual(len(done), 340)

    def test_the_newest_of_it_are_checked(self):
        """What stands between the wallet and its node may show it anything."""
        real = self.chain(100)
        held = {h.hash: h for h in real}
        made = [real[-1]]
        while len(made) < 21:  # all rules kept but that the work is not done
            last = made[-1]
            h = Header(
                P.chain_id,
                last.height + 1,
                last.hash,
                *[bytes(32)] * 3,
                last.timestamp + 1,
                compute_next_target(P, last, held.get),
                bytes(32),
                0,
            )
            while effort.enough(h, P.memory_mb):
                h = replace(h, nonce=h.nonce + 1)
            held[h.hash] = h
            made.append(h)
        self.far["http://a"] = real + made[1:]
        self.assertIn("not enough proof-of-work", self.look("http://a", own=["http://a"])[0])
        self.assertIsNone(light.LightClient.load(P, wallet.view_path(P)))

    def test_nobody_claims_work_in_the_part_that_is_not_all_checked(self):
        """Somebody on the line, once: old blocks that claim a thousand times
        the work of the real chain, none of it done, and honest easy ones on
        top. Saved, that would be the heaviest chain for ever, and whoever
        asks two strangers from then on would never follow the real one."""

        def false(real, blocks, step, done=0, until=0):
            row, held = [*real], {h.hash: h for h in real}
            while blocks > 0 or row[-1].target < until:
                blocks, last = blocks - 1, row[-1]
                h = Header(
                    P.chain_id,
                    last.height + 1,
                    last.hash,
                    *[bytes(32)] * 3,
                    last.timestamp + step,
                    compute_next_target(P, last, held.get),
                    bytes(32),
                    0,
                )
                while 0 <= blocks < done and not effort.enough(h, P.memory_mb):
                    h = replace(h, nonce=h.nonce + 1)
                held[h.hash] = h
                row.append(h)
            return row

        real = self.chain(300)
        quick = false(real[:2], 500, 1)  # a second apart: ever harder, and not done
        # then slow ones until they are easy again
        slow = false(quick, 1, 40 * P.block_seconds, until=real[1].target)
        lies = false(slow, 20, 40 * P.block_seconds, done=20)  # and the newest are done
        with mock.patch.multiple(light, AT_ONCE=50, RECENT=20):
            self.far["http://a"] = lies
            self.assertGreater(
                sum(map(work_of, (h.target for h in lies))),
                100 * sum(work_of(h.target) for h in real),
            )
            self.assertTrue(all(effort.enough(h, P.memory_mb) for h in lies[-20:]))
            self.assertIn("not enough proof-of-work", self.look("http://a", own=["http://a"])[0])
            self.far["http://b"], self.far["http://c"] = real, real
            self.assertEqual(self.look("http://b", "http://c")[0], 300)
            # And if none of it is drawn. A little false work is easily missed, and a little is
            # enough.
            self.forget()
            with (
                mock.patch.object(light, "DRAWN", 1),
                mock.patch.object(light.Drawn, "show", lambda *a: None),
            ):
                self.assertEqual(self.look("http://a", own=["http://a"])[0], lies[-1].height)
                self.assertTrue(light.LightClient.load(P, wallet.view_path(P)).sampled)
                self.gone["http://a"] = -1  # that one is not there now
                height, said = self.look("http://b", "http://c", "http://a", own=["http://a"])
                self.assertEqual(height, 300)
                self.assertIn("only some were checked for their work", " ".join(said))
                self.assertIn("has been replaced", " ".join(said))
                self.assertFalse(light.LightClient.load(P, wallet.view_path(P)).sampled)

    def test_a_look_at_a_stranger_that_broke_off_does_not_hide_it(self):
        """One's own node shows a false block that no lot finds; a stranger
        goes on from there, and dies on the way. What is kept of that look
        has the false block below it, too."""
        real = self.chain(300)
        bad = replace(
            real[100],
            nonce=next(
                n
                for n in range(10**6)
                if not effort.enough(replace(real[100], nonce=n), P.memory_mb)
            ),
        )
        row, held = [*real[:100], bad], {h.hash: h for h in [*real[:100], bad]}
        for h in range(101, 500):
            header = Header(
                P.chain_id,
                h,
                row[-1].hash,
                *[bytes(32)] * 3,
                row[-1].timestamp + 2 * P.block_seconds,
                compute_next_target(P, row[-1], held.get),
                bytes(32),
                0,
            )
            while not effort.enough(header, P.memory_mb):
                header = replace(header, nonce=header.nonce + 1)
            held[header.hash] = header
            row.append(header)
        with (
            mock.patch.multiple(light, AT_ONCE=50, RECENT=20, DRAWN=1),
            mock.patch.object(light.Drawn, "show", lambda *a: None),
        ):
            self.far["http://a"], self.far["http://b"] = row[:300], row
            self.slow["http://b"], self.gone["http://b"] = 1, 4
            self.assertEqual(self.look("http://a", "http://b", own=["http://a"])[0], 299)
            self.gone["http://a"] = -1
            del self.gone["http://b"]
            self.far["http://c"] = real
            os.unlink(wallet.view_path(P))
            self.assertIn(
                "not enough proof-of-work", self.look("http://b", "http://a", own=["http://a"])[0]
            )

    def test_nothing_unchecked_becomes_known_as_checked(self):
        """A mark is for a block and all before it. One set by a stranger on
        top of what was not all checked vouched for that too."""
        real = self.chain(400)
        self.far["http://a"], self.far["http://b"] = real[:301], real
        with mock.patch.multiple(light, AT_ONCE=50, RECENT=20):
            self.look("http://a", "http://b", own=["http://a"])
            self.assertEqual(light.Marks(wallet.view_path(P) + ".work").names, set())
        self.forget()
        self.look("http://a", own=["http://a"])  # and if all of it is, it need not be again
        self.assertTrue(light.Marks(wallet.view_path(P) + ".work").names)
        done = self.count()
        os.unlink(wallet.view_path(P))
        self.assertEqual(self.look("http://a")[0], 300)
        self.assertLess(len(done), 5)

    def test_the_lot_falls_by_the_work_that_is_claimed(self):
        easy, hard = self.chain(200)[1:], []
        for i in range(10):
            # as much in ten as in the two hundred
            hard.append(replace(easy[i], target=easy[i].target // 20))
        for order in (easy + hard, hard + easy, easy[:100] + hard + easy[100:]):
            found = 0
            for _ in range(20):
                drawn = light.Drawn()
                for h in order:
                    drawn.show(h)
                self.assertEqual(len(drawn.kept), light.DRAWN)
                found += sum(h.target != easy[0].target for h in drawn.kept)
            self.assertAlmostEqual(found / 20 / light.DRAWN, 0.5, delta=0.05)

    def test_what_was_looked_at_lightly_counts_for_ones_own_only(self):
        self.far["http://a"], self.slow, self.gone = (
            self.chain(300),
            {"http://a": 1},
            {"http://a": 10},
        )
        with mock.patch.multiple(light, AT_ONCE=50, RECENT=20):
            self.assertIn("is kept", self.look("http://a", own=["http://a"])[0])
            self.slow, self.gone, done = {}, {}, self.count()
            self.assertEqual(self.look("http://a")[0], 300)
        self.assertGreaterEqual(len(done), 300)

    def test_but_not_for_ever(self):
        self.far["http://a"] = self.chain(300)
        done = self.dear()
        with patched(wallet, "OWN_LOOK_SECONDS", 100), patched(wallet, "LOOK_SECONDS", 50):
            answers = [self.look("http://a", own=["http://a"])[0] for _ in range(6)]
        self.assertIn("run the command again", answers[0])
        self.assertEqual(answers[-1], 300)
        self.assertLessEqual(len(done), 300 + 6 * 20)

    def test_one_that_gives_a_header_at_a_time_holds_nobody(self):
        """Second review, 2: any progress bought another turn, without end."""
        self.far["http://a"] = self.far["http://b"] = self.chain(200)
        self.few["http://a"], self.slow["http://a"] = 1, 4
        height, _ = self.look("http://a", "http://b", own=["http://a", "http://b"])
        self.assertEqual(height, 200)
        self.assertLess(self.now - self.began, 400)
        self.assertIn(
            "out of time", self.look("http://a", own=["http://a"], client=light.LightClient(P))[0]
        )
        self.assertLess(self.now - self.began, 400)

    def test_and_one_that_must_be_quick_goes_on_the_next_time(self):
        """Also when a liar was first, and the honest chain is weighed anew."""
        self.far["http://liar"], self.far["http://a"] = self.chain(80, b"\1" * 32), self.chain(300)
        for liar, own in ((0, 1), (1, 0), (1, 1)):
            with self.subTest(liar=liar, own=own), mock.patch.object(light, "KEEP", 30):
                self.forget()
                if liar:
                    self.assertEqual(self.look("http://liar")[0], 80)
                self.dear()
                answers = []
                for _ in range(8):
                    answers.append(
                        self.look("http://a", own=["http://a"] * own, deadline=self.now + 100)[0]
                    )
                    if answers[-1] == 300:
                        break
                self.assertEqual(answers[-1], 300, answers)
                self.assertGreater(len(answers), 1)

    def test_a_liar_s_chain_is_worked_through_once(self):
        """Second review, 6: also if one bad header stands at its end."""
        self.far["http://a"], lies = self.chain(200), self.chain(120, b"\1" * 32)
        for end in (
            [],
            [replace(lies[-1], height=121, prev=bytes(32))],
            [replace(lies[-1], height=121, prev=lies[-1].hash, target=2**252 - 1)],
        ):
            self.far["http://liar"] = lies + end
            self.forget()
            with mock.patch.object(light, "KEEP", 30):
                self.look("http://a", "http://liar", own=["http://a"])
                done = self.count()
                self.assertEqual(self.look("http://a", "http://liar", own=["http://a"])[0], 200)
            self.assertLessEqual(len(done), 5)

    def test_headers_out_of_order_end_no_command(self):
        """Second review, 1: one whose parent is among the oldest that the
        wallet holds raised an AttributeError, and a claim gave up."""
        real = self.chain(200)
        self.far["http://a"] = real
        with mock.patch.object(light, "KEEP", 60):
            self.assertEqual(self.look("http://a", own=["http://a"])[0], 200)
            tip = Header(
                P.chain_id,
                201,
                real[200].hash,
                *[bytes(32)] * 3,
                real[200].timestamp + 1,
                compute_next_target(P, real[200], {h.hash: h for h in real}.get),
                bytes(32),
                0,
            )
            at = light.LightClient.load(P, wallet.view_path(P)).base + 2
            old = replace(tip, height=at + 1, prev=real[at].hash, timestamp=real[at].timestamp + 1)
            self.far["http://liar"] = real + [tip, old]
            done = self.count()
            height, said = self.look("http://a", "http://liar", own=["http://a"])
        self.assertEqual(height, 200)
        self.assertIn("was not followed", said[0])
        self.assertLessEqual(len(done), 3)

    def test_that_the_chain_was_replaced_is_said_also_after_a_break(self):
        """Second review, 5: half of the new chain was kept as if it had
        been the wallet's all along. Without work that needs memory too."""
        old, new = self.chain(60, b"\1" * 32), self.chain(200)
        for keep in (5000, 30):  # (or so far ahead that no block of both is held)
            for own in ([], ["http://a"]):
                with self.subTest(keep=keep, own=own), mock.patch.object(light, "KEEP", keep):
                    self.forget()
                    self.far["http://a"], self.slow, self.gone = old, {}, {}
                    self.assertEqual(self.look("http://a", own=own)[0], 60)
                    self.far["http://a"], self.slow, self.gone = (
                        new,
                        {"http://a": 1},
                        {"http://a": 14},
                    )
                    self.assertIn(
                        "run the command again to go on", self.look("http://a", own=own)[0]
                    )
                    self.gone = {}
                    height, said = self.look("http://a", own=own)
                    self.assertEqual(height, 200)
                    self.assertTrue(any("has been replaced" in line for line in said), said)

    def test_a_long_chain_on_a_slow_line_is_seen_to_its_end(self):
        """Third review, 1: what replaces a known chain was not kept at all
        if the time ran out, so every command began again at the fork, and a
        wallet that had once been shown twenty blocks from scratch was lost."""
        few, many, real = self.chain(20, b"\1" * 32), self.chain(60, b"\1" * 32), self.chain(300)
        for urls, own in ((("http://a", "http://b"), ()), (("http://a",), ("http://a",))):
            # (the last: from further back than it remembers)
            for lies, keep in ((few, 5000), (few, 30), (many, 30)):
                with (
                    self.subTest(own=own, keep=keep, lies=len(lies)),
                    mock.patch.object(light, "KEEP", keep),
                ):
                    self.forget()
                    self.slow, self.far = {}, {
                        "http://a": lies,
                        "http://b": real,
                        "http://liar": lies,
                    }
                    self.assertEqual(self.look("http://a", own=own)[0], len(lies) - 1)
                    self.far["http://a"], self.slow = real, {"http://a": 20, "http://b": 20}
                    answers, warned = [], 0
                    for _ in range(4):
                        height, said = self.look(*urls, own=own, deadline=self.now + 260)
                        answers.append(height)
                        warned += sum("has been replaced" in line for line in said)
                        if isinstance(height, int):
                            break
                    # (Of strangers' nodes, as far as both show it: here an answer has 20 headers.)
                    self.assertGreaterEqual(answers[-1], 300 if own else 288, answers)
                    self.assertGreater(len(answers), 1)
                    self.assertEqual(warned, 1)  # once, when it goes by the other
                    self.assertFalse(
                        [n for n in os.listdir(os.environ["HASHCHAIN_HOME"]) if n.endswith(".part")]
                    )

    def test_a_liar_does_not_push_out_what_is_kept_of_an_honest_chain(self):
        real, lies = self.chain(300), self.chain(400, b"\1" * 32)
        self.far = {"http://a": real, "http://liar": lies}
        self.slow = {"http://a": 20, "http://liar": 5}
        with mock.patch.object(light, "KEEP", 30):
            for k in range(6):
                self.look("http://liar", deadline=self.now + 60)
                height, _ = self.look("http://a", own=["http://a"], deadline=self.now + 100)
                if height == 300:
                    break
                self.far["http://liar"] = self.far["http://liar"][:-1]
        self.assertEqual(height, 300)

    def test_a_chain_that_only_grew_is_not_called_another(self):
        """Third review, 4: a stranger's made-up blocks on top of the known
        tip, and the wallet that then went by the honest chain said that all
        the payments it knew might be undone."""
        real = self.chain(260)
        for keep in (5000, 20):
            for at in (40, 25):
                with self.subTest(keep=keep, at=at), mock.patch.object(light, "KEEP", keep):
                    self.forget()
                    self.far = {
                        "http://a": real[:41],
                        "http://b": real,
                        "http://liar": self.fork(real, at, 60),
                    }
                    self.assertEqual(self.look("http://a")[0], 40)
                    height, said = self.look("http://liar", "http://b")
                    self.assertEqual((height, said), (260, []))
                    self.forget()
                    self.assertEqual(self.look("http://a")[0], 40)
                    height, said = self.look("http://liar")
                    self.assertEqual(
                        (height, any("has been replaced" in line for line in said)),
                        (at + 60, at < 30),
                        said,
                    )

    def fork(self, real, at, blocks):
        """`real` up to `at`, and then so many of somebody else's."""
        ticks = itertools.count(real[at].timestamp + 5, 5)
        chain = Chain(P, clock=lambda: 10**9)
        for header in real[1 : at + 1]:
            chain.add_block(self.made[header.hash])
        chain._clock = lambda: next(ticks)
        for _ in range(blocks):
            chain.add_block(mine(chain.build_block(b"\2" * 32), 0, 10**6, 1, 4))
        return [chain.headers[h] for h in chain.main]

    def test_a_chain_too_short_to_compare_is_said_to_be_that(self):
        """Third review, 5: it ends below the oldest block that the wallet
        still holds, and nothing was said."""
        self.far["http://a"] = self.chain(200, b"\1" * 32)
        with mock.patch.object(light, "KEEP", 30):
            self.assertEqual(self.look("http://a", own=["http://a"])[0], 200)
            for chain in (self.chain(80), self.far["http://a"][:81]):
                self.look("http://a", own=["http://a"])
                kept, self.far["http://a"] = self.far["http://a"], chain
                height, said = self.look("http://a", own=["http://a"])
                self.assertEqual(height, 80)
                self.assertTrue(any("cannot be told" in line for line in said), said)
                self.far["http://a"] = kept

    def test_a_failed_look_changes_nothing_of_what_the_caller_holds(self):
        """Third review, 5: `--wait` looks again with the chain it had. Half
        of another was put into that, and so passed for the one it knew."""
        self.far["http://a"] = self.chain(40, b"\1" * 32)
        client = wallet.open_view(
            P, SimpleNamespace(urls=["http://a"]), allow_stale=True, say=lambda text: None
        )
        tip, self.far["http://a"] = client.tip, self.chain(200)
        self.slow, self.gone, self.began = {"http://a": 1}, {"http://a": 12}, self.now
        with self.assertRaises(wallet.Stop):
            wallet.open_view(
                P,
                SimpleNamespace(urls=["http://a"]),
                allow_stale=True,
                client=client,
                say=lambda text: None,
            )
        self.assertEqual(client.tip, tip)
        self.gone = {}
        height, said = self.look("http://a", client=client)
        self.assertEqual(height, 200)
        self.assertTrue(any("has been replaced" in line for line in said), said)

    def test_a_part_that_is_damaged_or_of_another_time_is_not_used(self):
        real, path = self.chain(60), os.path.join(os.environ["HASHCHAIN_HOME"], "x.part")
        client = light.LightClient(P)
        client.watch = 10
        with mock.patch.object(light, "KEEP", 20):
            client.sync(lambda at: [h.encode() for h in real[at : at + 7]], whatever_its_work=True)
        self.assertGreater(client.base, 20)
        self.assertEqual(client.watched, real[10].hash)
        client.save_part(path)
        load = lambda watch: light.LightClient.load_part(P, path, watch)  # noqa: E731
        self.assertEqual((load(10).tip, load(10).watched), (real[60], real[10].hash))
        self.assertEqual((load(50).watched, load(70).watched), (real[50].hash, None))
        self.assertIsNone(load(11))  # let go of, and not noted
        whole = open(path, "rb").read()
        for at in (3, 20, 60, 200, len(whole) - 1):
            with open(path, "wb") as f:
                f.write(whole[:at] + bytes([whole[at] ^ 1]) + whole[at + 1 :])
            self.assertIsNone(load(10), at)
        with open(path, "wb") as f:
            f.write(whole[:100])
        self.assertIsNone(load(10))

    def test_a_full_disk_costs_time_only(self):
        self.far["http://liar"], self.far["http://a"] = self.chain(80, b"\1" * 32), self.chain(200)
        with mock.patch.object(light, "KEEP", 30):
            self.look("http://liar")
            with (
                mock.patch.object(
                    light.files, "open_ordinary", side_effect=OSError(28, "No space left")
                ),
                mock.patch.object(light.files, "replace", side_effect=OSError(28, "No space left")),
            ):
                self.assertEqual(self.look("http://a", own=["http://a"])[0], 200)

    def test_what_was_kept_of_the_work(self):
        path = os.path.join(os.environ["HASHCHAIN_HOME"], "x.work")
        names = [bytes([k]) * 32 for k in range(10)]
        marks = light.Marks(path)
        for name in names[:4]:
            marks.add(name)
        marks.save()
        with open(path, "ab") as f:
            f.write(b"cut short")  # by a crash
        marks = light.Marks(path)
        self.assertEqual(marks.names, set(names[:4]))
        marks.add(names[5])
        marks.save()
        self.assertEqual(light.Marks(path).names, {*names[:4], names[5]})
        with mock.patch.object(light, "MARKS_MOST", 6 * 32):
            marks.add(names[6]), marks.add(names[7])
            marks.save()  # too many: it begins anew
        self.assertEqual(light.Marks(path).names, {names[6], names[7]})


if __name__ == "__main__":
    unittest.main()
