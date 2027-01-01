"""What two reviewers found in stages 21 to 23, each as it was done."""

import json
import os
import subprocess
import sys
import threading
import time
import unittest
from dataclasses import replace
from unittest import mock

from hashchain import effort, light, wallet
from hashchain import node as node_module
from hashchain.chain import CLAIM, Chain, Params, Tx, compute_next_target, mine, sign_tx, work_of
from hashchain.encoding import H
from hashchain.node import Node
from .helpers import cli, patched
from tests import test_shared_swap, test_undone, test_wallet
from tests.helpers import PARAMS as PLAIN
from tests.helpers import Clock, Key, fresh_wallet, key
from tests.test_wallet import MINER, PARAMS, mine_on, run

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
A, B = "http://127.0.0.1:1", "http://10.0.0.2:2"  # two hosts, as far as the wallet can tell


def grow(params, start, n, mark, step=10, edition=None):
    """`start`, and n more headers with their work done."""
    out, held = list(start), {h.hash: h for h in start}
    for _ in range(n):
        last = out[-1]
        h = replace(
            last,
            height=last.height + 1,
            prev=last.hash,
            timestamp=last.timestamp + step,
            miner=mark.ljust(32, b"\0"),
            nonce=0,
            edition=edition or params.edition_at(last.height + 1),
            target=compute_next_target(params, last, held.get),
        )
        while int.from_bytes(h.hash, "big") > h.target:
            h = replace(h, nonce=h.nonce + 1)
        held[h.hash] = h
        out.append(h)
    return out


class View(unittest.TestCase):
    """The wallet's view of the chain."""

    def setUp(self):
        fresh_wallet()
        self.shown = {}  # url -> what answers "from this height on"
        patch = patched(wallet, "http_json", self.http)
        patch.start()
        self.addCleanup(patch.stop)

    def http(self, method, url, payload=None, limit=None, **more):
        base, _, path = url.partition("/headers/from/")
        if not path:
            return 404, {}
        answer = self.shown[base](int(path))
        return (
            answer
            if isinstance(answer, tuple)
            else (200, {"headers": [h.encode().hex() for h in answer]})
        )

    def look(self, params, urls, own=(), stale=True, client=None):
        said = []
        try:
            return (
                wallet.open_view(
                    params,
                    wallet.Nodes(urls, list(own)),
                    list(own),
                    stale,
                    client,
                    say=lambda *x: said.append(x[0]),
                ),
                said,
            )
        except wallet.Stop as stop:
            return stop, said

    def parts(self):
        return [f for f in os.listdir(os.environ["HASHCHAIN_HOME"]) if f.endswith(".part")]

    def fork_in_two_steps(self, params, chain, forks_at):
        """B shows the beginning of a fork and hangs up; next time all of it,
        a little heavier than what A shows and we can follow."""
        fork, step, asked = grow(params, chain[:forks_at], 6, b"B", 1), [0], set()

        def b(at):
            if step[0]:
                return fork[at:]
            asked.add(at)
            if at > forks_at and min(asked) <= forks_at:
                raise OSError("hung up")
            return fork[at : forks_at + 1]

        self.shown = {A: lambda at: chain[at : at + 500], B: b}
        self.look(params, [A, B])
        self.assertEqual(len(self.parts()), 1)
        step[0] = 1
        return self.look(params, [A, B])[0]

    def test_a_look_that_goes_on_does_not_forget_later_rules(self):
        params = Params(name="t", difficulty_bits=4, genesis_time=int(time.time()) - 1300)
        common = grow(params, [Chain(params).genesis.header], 100, b"A")
        client = self.fork_in_two_steps(params, grow(params, common, 12, b"A", edition=99), 99)
        self.assertEqual(client.newer, 101)
        with self.assertRaises(wallet.Stop):
            wallet.need_vouched(client, "sending")

    def test_nor_that_this_clock_is_slow(self):
        params = Params(name="t", difficulty_bits=4)
        params = replace(params, genesis_time=int(time.time()) + params.max_future_seconds - 1000)
        chain = grow(params, [Chain(params).genesis.header], 160, b"A")
        client = self.fork_in_two_steps(params, chain, 99)
        self.assertGreater(client.unseen, 50)

    def test_an_outdated_node_of_ones_own_does_not_silence_a_new_one(self):
        params = Params(name="t", difficulty_bits=4, genesis_time=int(time.time()) - 1300)
        common = grow(params, [Chain(params).genesis.header], 100, b"A")
        old, new = grow(params, common, 2, b"O"), grow(params, common, 12, b"A", edition=99)
        self.shown = {A: lambda at: old[at:], B: lambda at: new[at:]}
        for own in ([A, B], [B, A]):
            client = self.look(params, own, own)[0]
            self.assertEqual((client.vouched, client.newer), ("your own node", 101))

    def test_a_busy_node_does_not_cost_what_was_looked_at(self):
        """Anybody can make a node busy. And a block that is replaced between
        two answers makes them not fit together."""
        params = Params(name="t", difficulty_bits=4)
        chain, trouble = grow(params, [Chain(params).genesis.header], 1500, b"A"), [None]
        other = grow(params, chain[:1498], 5, b"B")

        def show(at):
            if at >= 1000 and trouble[0] == "gone":
                raise OSError("gone")
            if at >= 1000 and trouble[0] == "busy":
                return 503, {}
            if trouble[0] == "short":
                raise ValueError("Expecting ',' delimiter")
            if trouble[0] == "changed" and at >= 1500:
                return other[at:]
            return chain[at : at + (100 if trouble[0] == "changed" else 500)]

        self.shown = {A: show}
        for own in ([], [A]):
            fresh_wallet()
            trouble[0] = "gone"
            self.assertIn("What was looked at is kept", str(self.look(params, [A], own)[0]))
            for trouble[0] in ("busy", "short", "changed"):
                stop, _ = self.look(params, [A], own)
                self.assertIsInstance(stop, wallet.Stop)
                self.assertEqual(len(self.parts()), 1, trouble)
            asked, trouble[0] = [], None
            self.shown = {A: lambda at: asked.append(at) or show(at)}
            self.assertEqual(self.look(params, [A], own)[0].height, 1500)
            # (the first is where the two chains part)
            self.assertGreaterEqual(sorted(asked)[1], 1000)
            self.assertEqual(self.parts(), [])

    def test_it_is_said_to_be_kept_only_if_it_is(self):
        params = Params(name="t", difficulty_bits=4)
        chain = grow(params, [Chain(params).genesis.header], 600, b"A")

        def show(at):
            if at >= 400:
                raise OSError("gone")
            return chain[at : at + 200]

        self.shown = {A: show}
        with mock.patch.object(light.files, "replace", side_effect=OSError("disk full")):
            stop = str(self.look(params, [A])[0])
        self.assertNotIn("is kept", stop)
        self.assertIn("is kept", str(self.look(params, [A])[0]))

    def test_a_chain_replaced_in_two_steps_is_told(self):
        """A node lost its disk, and comes back with the first half; then
        with another second half."""
        params = Params(name="t", difficulty_bits=4)
        known = grow(params, [Chain(params).genesis.header], 300, b"A")
        other, now = grow(params, known[:151], 250, b"B"), [known]
        self.shown = {A: lambda at: now[0][at : at + 500]}
        for keeps in (False, True):  # by commands one after the other, and by one that goes on
            fresh_wallet()
            now[0] = known
            client, _ = self.look(params, [A], [A])
            now[0] = known[:151]
            self.assertIsInstance(self.look(params, [A], [A], stale=False)[0], wallet.Stop)
            for again in range(2):
                client, said = self.look(params, [A], [A], client=client if keeps else None)
                self.assertEqual(client.height, 150)
                self.assertEqual("150 blocks so far" in " ".join(said), not (keeps and again))
            now[0] = other
            client, said = self.look(params, [A], [A], client=client if keeps else None)
            self.assertEqual(client.height, 400)
            self.assertIn("has been replaced", " ".join(said))

    def test_a_view_of_too_few_blocks_is_not_used(self):
        params = Params(name="t", difficulty_bits=4)
        chain = grow(params, [Chain(params).genesis.header], 300, b"A")
        self.shown = {A: lambda at: chain[at : at + 500]}
        for few in (1, 5, 18, 19):
            client = light.LightClient(params)
            client._set(chain[100 : 100 + few], sum(work_of(h.target) for h in chain[1:101]))
            client.save(wallet.view_path(params), True)
            self.assertEqual(self.look(params, [A], [A])[0].height, 300)


class Undone(test_undone.Undone):
    """(And all of its own once more.)"""

    def test_the_shops_payment_can_be_asked_for_by_name(self):
        """The thief puts others of his own in the blocks around it, more
        than any list holds, and undoes them too."""
        first = self.thief.pay(self.shop, 5000, 0)
        second = self.thief.pay(self.other.addr, 5000, 0)
        self.take(*self.grow(self.honest, 3, [first]))
        self.take(*self.grow(self.rival, 4, [second]))
        self.node.undone["gone"] |= {H(b"junk", bytes([n])): 9 for n in range(200)}
        status = self.node.handle_get("/status")[1]
        self.assertNotIn(first.txid.hex(), status["undone"])
        self.assertIn("/undone/ID", status["history_error"])
        self.assertEqual(
            self.node.handle_get("/undone/" + first.txid.hex()),
            (200, {"deep": 3, "waiting": False}),
        )
        self.assertEqual(self.node.handle_get("/undone/" + second.txid.hex())[1]["deep"], 0)

    def test_what_is_mined_after_all_is_not_named_any_more(self):
        first = self.paid_twice(3)
        self.assertIn(first.txid.hex(), self.said()[1])
        self.take(*self.grow(self.honest, 5))
        self.assertEqual(self.node.chain.state()[self.shop][0], 5000)
        self.assertNotIn(first.txid.hex(), self.said()[1])
        self.assertEqual(self.node.handle_get("/undone/" + first.txid.hex())[1]["deep"], 0)

    def test_the_deepest_are_watched_first(self):
        first = self.thief.pay(self.shop, 5000, 0)
        second = self.thief.pay(self.other.addr, 5000, 0)
        later = self.thief.pay(self.other.addr, 1, 1)
        self.take(*self.grow(self.honest, 1, [first]), *self.grow(self.honest, 3, [later]))
        with mock.patch.object(node_module, "UNDONE_WATCHED", 1):
            self.take(*self.grow(self.rival, 5, [second]))
        self.assertEqual(list(self.said()[1]), [first.txid.hex()])


class Rests(unittest.TestCase):
    def test_little_work_is_rested_for_too(self):
        """Four hundred headers at a time, each time new ones: under every
        limit, and a seventh of the miner's time."""
        n = Node(PLAIN, clock=Clock(2_000_000))
        self.addCleanup(n.stop)

        def look(peer, tally):
            tally["headers"] = 400
            effort._mine.spent = effort.spent() + 1.5
            return True

        with mock.patch.object(n, "_sync_from", look):
            self.assertTrue(n._visit_once("http://x", 1.0))
        self.assertGreater(n._rests["http://x"][0] - time.monotonic(), 13)
        with mock.patch.object(n, "_sync_from", lambda peer, tally: True):  # and none for no work
            n._rests.clear()
            n._visit_once("http://x", 1.0)
        self.assertEqual(n._rests, {})


class Costs(test_wallet.SwapTool):
    """What the wallet reckons before it signs. (Its base's tests are not run again.)"""

    def new(self, *numbers, amount=1000):
        return [x for n in numbers for x in (cli.format_address(H(b"nobody", bytes([n]))), amount)]

    def opens_four(self):
        out, stop = run(
            "send",
            self.alice.file,
            *self.new(1, 2, 3, 4),
            "--fee",
            2000,
            "--allow-high-fee",
            "--node",
            self.url_a,
        )
        self.assertIsNone(stop, out)
        return self.a.chain.account(self.alice.addr)[0] - 4 * 11_000 - 2000

    def test_what_waiting_payments_burn_is_not_spent_twice(self):
        left, bob = self.opens_four(), cli.format_address(MINER)
        mine_on(self.b)  # (nothing on A)
        for amount in (left - 10_000 - 2000 + 1, left):
            out, stop = run(
                "send",
                self.alice.file,
                bob,
                amount,
                "--fee",
                2000,
                "--allow-high-fee",
                "--node",
                self.url_a,
            )
            self.assertIn("insufficient balance", stop)
            self.assertIn("Nothing was sent", stop)
        out, stop = run(
            "send",
            self.alice.file,
            bob,
            left - 10_000 - 2000,
            "--fee",
            2000,
            "--allow-high-fee",
            "--node",
            self.url_a,
        )
        self.assertIsNone(stop, out)
        mine_on(self.a)
        self.assertEqual(self.a.chain.account(self.alice.addr), (0, 2))

    def test_those_that_are_opened_by_then_cost_nothing(self):
        left = self.opens_four()
        out, stop = run(
            "send",
            self.alice.file,
            *self.new(1, 2, 3, 4, amount=(left - 2000) // 4),
            "--fee",
            2000,
            "--allow-high-fee",
            "--node",
            self.url_a,
        )
        self.assertIsNone(stop, out)
        mine_on(self.a)
        self.assertLess(self.a.chain.account(self.alice.addr)[0], 4)

    def claimed(self, who, amount):
        out, stop = run(
            "lock",
            self.alice.file,
            cli.format_address(who.addr),
            amount,
            "--hash",
            cli.hashlib.sha256(self.SECRET).hexdigest(),
            "--blocks",
            100,
            "--node",
            self.url_a,
        )
        self.assertIsNone(stop, out)
        mine_on(self.a)
        self.escrow = out.split("escrow id: ")[1][:64]
        return run("claim", who.file, self.escrow, self.SECRET.hex(), "--node", self.url_a)

    def test_a_claim_is_raised_as_far_as_it_can_pay(self):
        """And then it says so, and signs nothing: the one that was sent stands."""
        for suite in (1, 3):
            who = Key(f"new{suite}", suite)
            out, stop = self.claimed(who, 31_000)
            self.assertIsNone(stop, out)
            self.assertIn(
                "besides the fee it costs 10000 coin, once: to open an account for this key", out
            )
            raised, fees = 0, [self.a.pool.payments()[0].fee]
            while True:
                out, stop = run("bump", who.file, 0, "--node", self.url_a)
                if stop:
                    break
                fees.append(self.a.pool.payments()[0].fee)
                raised += 1
            self.assertGreaterEqual(raised, 1)
            self.assertIn("at the most", stop)
            self.assertNotIn("refused", stop)
            self.assertEqual(self.a.pool.payments()[0].fee, fees[-1])
            self.assertIn(
                "at the most",
                run("bump", who.file, 0, "--fee", 40_000, "--allow-high-fee", "--node", self.url_a)[
                    1
                ],
            )
            mine_on(self.a)
            self.assertEqual(self.a.chain.account(who.addr), (21_000 - fees[-1], 1))

    def empty(self):
        who = Key("empty")
        run("send", self.alice.file, cli.format_address(who.addr), 3000, "--node", self.url_a)
        mine_on(self.a)
        run(
            "send",
            who.file,
            cli.format_address(self.alice.addr),
            1000,
            "--fee",
            2000,
            "--allow-high-fee",
            "--node",
            self.url_a,
        )
        mine_on(self.a)
        self.assertEqual(self.a.chain.account(who.addr), (0, 1))
        return who

    def test_an_empty_account_can_claim_and_be_empty_again(self):
        who = self.empty()
        out, stop = run(
            "lock",
            self.alice.file,
            cli.format_address(who.addr),
            1800,
            "--hash",
            "ab" * 32,
            "--blocks",
            100,
            "--node",
            self.url_a,
        )
        self.assertIn("the fee of their claim comes out of the escrow", stop)
        # (little is not locked for such a one, but others may do it)
        with patched(wallet, "CLAIM_ROOM", 0):
            out, stop = self.claimed(who, 1800)
        self.assertIsNone(stop, out)
        self.assertNotIn("besides the fee", out)
        mine_on(self.a)
        self.assertEqual(self.a.chain.account(who.addr)[1], 2)
        self.assertGreaterEqual(self.a.chain.account(who.addr)[0], 0)

    def test_a_claim_for_another_says_all_that_it_costs(self):
        out, stop = run(
            "lock",
            self.alice.file,
            cli.format_address(self.bob.addr),
            500_000,
            "--hash",
            cli.hashlib.sha256(self.SECRET).hexdigest(),
            "--blocks",
            100,
            "--node",
            self.url_a,
        )
        mine_on(self.a)
        out, stop = run(
            "claim",
            self.alice.file,
            out.split("escrow id: ")[1][:64],
            self.SECRET.hex(),
            "--node",
            self.url_a,
        )
        self.assertIsNone(stop, out)
        self.assertIn(
            "it costs 10000 coin, once: to open an account for "
            + cli.format_address(self.bob.addr),
            out,
        )
        self.assertIn("this key only pays the costs", out)


class SharedCosts(test_shared_swap.SharedSwap):
    def test_a_draft_counts_what_waiting_ones_burn(self):
        def draft(name, *pay):
            path = self.draft + name
            out, stop = run(
                "multisig-draft",
                self.policy,
                path,
                *pay,
                "--fee",
                40_000,
                "--allow-high-fee",
                "--node",
                self.url_b,
                base=self.BASE_B,
            )
            return path, out, stop

        def pays(numbers, amount=1000):
            return [
                x for n in numbers for x in (cli.format_address(H(b"nobody", bytes([n]))), amount)
            ]

        path, out, stop = draft("1", *pays(range(4)))
        self.assertIsNone(stop, out)
        for k in self.owners:
            out, stop = run(
                "multisig-sign", k.file, path, "--yes", "--allow-high-fee", base=self.BASE_B
            )
            self.assertIn(
                "10000 coin more for each of them that holds nothing yet: up to 40000", out
            )
        self.assertIsNone(run("multisig-send", path, "--node", self.url_b, base=self.BASE_B)[1])
        left = self.b.chain.account(self.shared)[0] - 4 * 11_000 - 40_000
        self.assertIn("insufficient balance", draft("2", *pays([9], left - 40_000 - 10_000 + 1))[2])
        self.assertIsNone(draft("2", *pays([9], left - 40_000 - 10_000))[2])
        self.assertIsNone(draft("3", *pays(range(5)))[2])  # four of them are there by then


# Only what is new here: the tests of the classes they build on run where they are written.
for made, base in (
    (Costs, test_wallet.SwapTool),
    (SharedCosts, test_shared_swap.SharedSwap),
    (Undone, test_undone.Undone),
):
    for name in dir(base):
        if name.startswith("test_"):
            setattr(made, name, None)
del made, base


class NodeReader(unittest.TestCase):
    """`checker.from_node`, shown other things than one chain that stays."""

    def serve(self, get):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                body = json.dumps(get(self.path)).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return subprocess.run(
            [
                sys.executable,
                "-W",
                "ignore",
                "-m",
                "checker.from_node",
                f"http://127.0.0.1:{server.server_port}",
                "--network",
                "reader",
                "--bits",
                "4",
                "--memory",
                "0",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def setUp(self):
        self.params = cli.cli_params("reader", 4, 10)
        self.long, self.short = Chain(self.params), Chain(self.params)
        for n in range(40):
            block = mine(self.long.build_block(MINER), 0, 10**6)
            self.long.add_block(block)
            if n < 30:
                self.short.add_block(block)
        for _ in range(5):  # another end, which loses
            self.short.add_block(mine(self.short.build_block(bytes(32)), 0, 10**6))

    @staticmethod
    def shows(chain, path, most=10):
        kind, last = path.split("/")[1], path.split("/")[-1]
        if kind == "status":
            return {"tip": chain.tip.hex()}
        if kind == "headers":
            return {
                "headers": [
                    chain.headers[h].encode().hex()
                    for h in chain.main[int(last) : int(last) + most]
                ]
            }
        return (
            {"block": chain.blocks[bytes.fromhex(last)].encode().hex()}
            if bytes.fromhex(last) in chain.blocks
            else {}
        )

    def test_an_honest_node_whose_last_blocks_change_meanwhile(self):
        asked = [0]

        def get(path):
            asked[0] += path.startswith("/headers")
            return self.shows(self.short if asked[0] < 5 else self.long, path, 8)

        done = self.serve(get)
        self.assertIn("40 blocks with 0 payments: every rule kept", done.stdout, done.stderr)
        self.assertIn(self.long.tip.hex(), done.stdout)
        self.assertEqual(done.returncode, 0)

    def test_nothing_shown_is_not_found_good(self):
        # none; the same two each time; and not up to its tip
        for show in ([], [1, 2], list(range(1, 20))):

            def get(path, show=show):
                if path.startswith("/headers"):
                    at = int(path.split("/")[-1])
                    shown = show if len(show) == 2 else [h for h in show if h >= at]
                    return {
                        "headers": [
                            self.long.headers[self.long.main[h]].encode().hex() for h in shown
                        ]
                    }
                return self.shows(self.long, path)

            done = self.serve(get)
            self.assertEqual(
                (done.returncode, "every rule kept" in done.stdout), (2, False), done.stdout
            )

    def test_a_node_that_goes_by_the_lighter_of_two(self):
        tip, shown = self.long.tip, set()

        def get(path):
            if path == "/status" and self.long.main[38].hex() in shown:
                return {"tip": self.long.main[20].hex()}
            shown.add(path.split("/")[-1])
            return self.shows(self.long, path)

        done = self.serve(get)
        self.assertEqual(done.returncode, 1, done.stdout)
        self.assertIn("a chain with more work: " + tip.hex(), done.stdout)


assert CLAIM and Tx and sign_tx and PARAMS

if __name__ == "__main__":
    unittest.main()
