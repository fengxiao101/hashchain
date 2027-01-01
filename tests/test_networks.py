"""A network that is said once: what is kept, what is typed, and what happens when they differ."""

import json
import os
import tempfile
import unittest
from unittest import mock

from hashchain import networks, wallet
from hashchain.node import Node

from .test_wallet import run
from .helpers import cli, patched

SHOP = ["--network", "shop-5f0c1d9a77e2b346", "--bits", "4", "--spacing", "2", "--memory", "0"]


class NetworksTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = os.path.join(folder.name, "home")
        patch = mock.patch.dict(os.environ, HASHCHAIN_HOME=self.home)
        patch.start()
        self.addCleanup(patch.stop)
        self.path = os.path.join(self.home, "networks.json")

    def say(self, *base, command=("network-use",)):
        return run(*command, base=list(base), trust=False)

    def params(self, *base, command=("status",)):
        """What a command with these words takes the network to be."""
        seen = []
        with patched(cli, "cmd_status", lambda args: seen.append(cli._params(args))):
            out, stop = run(*command, base=list(base), trust=False)
        return (seen[0] if seen else None), out, stop

    def test_said_once(self):
        whole, out, _ = self.params(*SHOP)
        self.assertEqual(out, "")
        out, stop = self.say(*SHOP)
        self.assertIsNone(stop)
        self.assertIn(whole.chain_id.hex()[:16], out)
        for words in ([], SHOP[:2], SHOP[2:4], SHOP[2:], SHOP):
            kept, out, stop = self.params(*words)
            self.assertEqual((kept.chain_id, stop), (whole.chain_id, None), words)
            self.assertEqual("the one you use here" in out, "--network" not in words)
        self.assertNotEqual(self.params("--network", "hashchain-dev")[0].chain_id, whole.chain_id)

    def test_the_words_for_the_others_give_the_same_network(self):
        out, _ = self.say("--network", "a 'b' $(c)", "--bits", "7", "--rules", "3", "--aggregate")
        line = next(l for l in out.split("\n") if l.startswith("for the others: ")).split(
            "-m hashchain "
        )[1]
        import shlex

        mine = networks.load()
        os.remove(self.path)
        again, stop = self.say(*shlex.split(line)[:-1])
        self.assertEqual((stop, networks.load()), (None, mine))
        self.assertEqual(out.split("number of")[1], again.split("number of")[1])

    def test_what_differs_stops_and_does_nothing(self):
        self.say(*SHOP)
        before = open(self.path).read()
        for words in (
            ["--bits", "5"],
            ["--spacing", "10"],
            ["--memory", "2"],
            ["--rules", "3"],
            ["--aggregate"],
        ):
            for name in ([], SHOP[:2]):
                for command in (("status",), ("network-use",), ("node",)):
                    with mock.patch.object(
                        Node, "start", side_effect=AssertionError("it was started")
                    ):
                        out, stop = run(*command, base=name + words, trust=False)
                    self.assertIn(
                        (
                            "you typed " + " ".join(words)
                            if name or command != ("network-use",)
                            else "which one"
                        ),
                        stop,
                    )
        self.assertEqual(open(self.path).read(), before)

    def test_a_name_that_is_not_kept(self):
        # (with none kept there is nothing to compare with)
        self.assertEqual(self.params("--network", "shpo")[1], "")
        self.say(*SHOP)
        kept, out, stop = self.params("--network", "shpo")
        self.assertIn("Is the name right?", out)
        self.assertEqual((kept.name, stop), ("shpo", None))

    def test_several(self):
        self.say(*SHOP)
        out, _ = self.say("--network", "other", "--memory", "0")
        self.assertIn("no more of 'shop-", out)
        self.assertEqual(self.params()[0].name, "other")
        self.say(*SHOP[:2])
        self.assertEqual((self.params()[0].name, self.params()[0].difficulty_bits), (SHOP[1], 4))
        self.assertIn("* shop-", self.say(command=("networks",))[0])
        self.say("--network", "other", command=("network-forget",))
        self.assertEqual(self.params()[0].name, SHOP[1])
        self.assertIn("which one", self.say(command=("network-forget",))[1])
        self.say("--network", "third", command=("network-keep",))
        self.assertEqual(self.params()[0].name, SHOP[1])  # (kept, and not gone by)
        self.assertIn("in every command", self.say(*SHOP[:2], command=("network-forget",))[0])
        kept, _, stop = self.params()
        self.assertIsNone(kept)  # not 'hashchain-dev' without a word
        self.assertIn("which network? You keep 'third'", stop)
        self.say(*SHOP)
        self.say("--network", "third", command=("network-forget",))
        self.assertIn(
            "speak of 'hashchain-dev'", self.say(*SHOP[:2], command=("network-forget",))[0]
        )
        self.assertEqual(self.params()[0].name, "hashchain-dev")
        self.assertIn("which one", self.say()[1])

    def test_a_file_that_cannot_be_read(self):
        """Not as if there were none: that would be another network."""
        self.say(*SHOP)
        good = json.load(open(self.path))
        bad = [
            "",
            "{}",
            "[]",
            '{"used": "x", "networks": {}}',
            '{"used": [], "networks": {}}',
            '{"used": null, "networks": []}',
            "[" * 100_000,
        ]
        for key, value in (
            ("bits", "4"),
            ("bits", True),
            ("bits", 256),
            ("spacing", 1),
            ("memory", 3),
            ("rules", 99),
            ("aggregate", 0),
        ):
            changed = json.loads(json.dumps(good))
            changed["networks"][SHOP[1]][key] = value
            bad.append(json.dumps(changed))
        for text in bad:
            with open(self.path, "w") as f:
                f.write(text)
            for words in ([], SHOP):
                kept, out, stop = self.params(*words)
                self.assertIsNone(kept, text[:80])
                self.assertIn("cannot be read", stop)
            self.assertIn("cannot be read", self.say(*SHOP)[1])
            self.assertEqual(open(self.path).read(), text)
            key = os.path.join(self.home, "k.pem")
            self.assertIsNone(run("wallet-new", key, "--no-passphrase", base=[], trust=False)[1])
            os.remove(key)

    def test_only_what_can_be_read_again_is_kept(self):
        for words in (["--bits", "256"], ["--bits", "-1"], ["--bits", "3"], ["--bits", "241"]):
            self.assertIn(
                "no network with this name and these settings",
                self.say("--network", "x", *words)[1],
            )
        self.assertFalse(os.path.exists(self.path))

    def test_no_name_is_no_name(self):
        """--network "$NET", and NET is not set."""
        for _ in range(2):
            for command in (("status",), ("network-use",)):
                self.assertIsNotNone(self.say("--network", "", command=command)[1])
            self.assertIn("was given no name", self.params("--network", "")[2])
            self.say(*SHOP)

    def test_a_name_that_cannot_be_written(self):
        self.assertIsNotNone(self.say("--network", "x\udcff")[1])
        self.assertFalse(os.path.exists(self.path))

    def test_a_name_that_could_change_what_is_shown(self):
        for name in ("x\r\x1b[2J", "caf\u00e9", "-x", " x", "x ", "x" * 201):
            self.assertIn("Nothing was kept", self.say(f"--network={name}")[1])
        self.assertFalse(os.path.exists(self.path))

    def test_to_keep_theirs_does_not_stop_whoever_goes_by_the_usual_one(self):
        whole = self.params()[0]
        out, _ = self.say("--network", "theirs", "--bits", "5", command=("network-keep",))
        self.assertIn("speak of 'hashchain-dev', as before", out)
        self.assertEqual(self.params()[0], whole)
        self.say("--network", "theirs", command=("network-use",))
        self.say("--network", "more", command=("network-keep",))
        self.assertEqual(self.params()[0].name, "theirs")

    def test_a_guard_that_cannot_begin_says_so(self):
        """A script waits for 3 or 4."""
        self.say(*SHOP)

        def guard():
            return run("vault-watch", "ab" * 32, base=[], trust=False)

        with open(os.path.join(self.home, "own-nodes.json"), "w") as f:
            f.write("{")
        out, stop = guard()
        self.assertIn("ALARM", out)
        self.assertEqual(stop, "4")
        with open(self.path, "w") as f:
            f.write("{")
        out, stop = guard()
        self.assertIn("ALARM", out)
        self.assertEqual(stop, "4")

    def test_a_rescue_without_time(self):
        """Files that say whom to believe are damaged. A rescue can pay nobody but its own key, so
        --force goes on; a claim does not."""
        self.say(*SHOP)
        for name in ("own-nodes.json", "networks.json"):
            with open(os.path.join(self.home, name), "w") as f:
                f.write("{")
        ask = ["--node", "http://127.0.0.1:1"]
        out, stop = run("vault-rescue", "k.pem", "ab" * 32, "--force", *ask, base=SHOP, trust=False)
        self.assertEqual(out.count("WARNING"), 2, out + str(stop))
        self.assertIn("127.0.0.1:1", stop)  # it got as far as asking
        for words, base in (
            (["vault-rescue", "k.pem", "ab" * 32, *ask], SHOP),
            (["vault-rescue", "k.pem", "ab" * 32, "--force", *ask], []),
            (["claim", "k.pem", "ab" * 32, "cd" * 32, "--force", *ask], SHOP),
        ):
            out, stop = run(*words, base=base, trust=False)
            self.assertIn("cannot be read", stop, words)
            self.assertNotIn("WARNING", out)

    def test_the_lock_is_not_waited_for_for_ever(self):
        self.say(*SHOP)
        with networks.changing(), mock.patch.object(networks, "LOCK_WAIT", 0.2):
            self.assertIn("another window", self.say("--network", "other")[1])

    def test_a_home_that_leads_nowhere(self):
        os.symlink(self.home + "-gone", self.home)
        self.assertIn("is no folder", self.params()[2])

    def test_a_home_that_is_no_folder(self):
        """Whoever needs no network goes on; the others say why not."""
        key = os.path.join(os.path.dirname(self.home), "k.pem")
        self.assertIsNone(run("wallet-new", key, "--no-passphrase", base=[], trust=False)[1])
        open(self.home, "w").close()
        self.assertIsNone(run("address", key, base=[], trust=False)[1])
        self.assertIn("is no folder", self.params()[2])

    def test_two_windows_at_once(self):
        import threading

        go = threading.Barrier(8)

        def keep(n):
            go.wait()
            with networks.changing() as (used, kept):
                networks.save(used, {**kept, f"n{n}": networks.fill({})})

        all_of = [threading.Thread(target=keep, args=(n,)) for n in range(8)]
        for t in all_of:
            t.start()
        for t in all_of:
            t.join()
        self.assertEqual(len(networks.load()[1]), 8)

    def test_words_for_later_name_the_network(self):
        args = mock.Mock(network="a b", bits=5, spacing=3, memory=0, rules=3, aggregate=True)
        whole = {key: getattr(args, key) for key in networks.OPTIONS}
        self.assertEqual(
            cli._on_this(args),
            "--network 'a b' --bits 5 --spacing 3 --memory 0 --rules 3 --aggregate ",
        )
        self.assertIn("--rules 3 --aggregate", cli._named(args))
        networks.save(None, {"a b": whole})
        self.assertEqual(cli._on_this(args), "--network 'a b' ")

    def test_nothing_is_written_by_asking(self):
        self.params(*SHOP)
        self.say(command=("networks",))
        self.assertFalse(os.path.lexists(self.home))

    def test_the_other_network_of_a_swap(self):
        self.say("--network", "theirs", "--bits", "6", "--spacing", "3", "--memory", "0")
        self.say("--network", "odd", "--aggregate")
        self.say(*SHOP)
        seen = []
        words = [
            "swap-respond",
            "k.pem",
            "5",
            "--their-escrow",
            "ab" * 32,
            "--their-node",
            "http://127.0.0.1:1",
        ]
        with patched(cli, "cmd_swap_respond", lambda args: seen.append(cli._their_params(args))):
            self.assertIsNone(run(*words, "--their-network", "theirs", base=[], trust=False)[1])
            self.assertIn(
                "you typed --their-bits 7",
                run(*words, "--their-network", "theirs", "--their-bits", "7", base=[], trust=False)[
                    1
                ],
            )
            self.assertIn(
                "no swaps", run(*words, "--their-network", "odd", base=[], trust=False)[1]
            )
        self.assertEqual(
            [(p.name, p.difficulty_bits, p.block_seconds, p.memory_mb) for p in seen],
            [("theirs", 6, 3, 0)],
        )

    def test_a_damaged_list_of_ones_own_nodes_is_no_empty_one(self):
        """To name one again would have thrown away those of all other networks."""
        params = self.params(*SHOP)[0]
        wallet.remember_own_nodes(params, ["http://127.0.0.1:1"])
        path = os.path.join(self.home, "own-nodes.json")
        for bad in ("{", "[]", '{"x": 5}', '{"x": ["no address"]}'):
            with open(path, "w") as f:
                f.write(bad)
            self.assertRaises(wallet.Stop, wallet.own_nodes, params)
            self.assertRaises(
                wallet.Stop, wallet.remember_own_nodes, params, ["http://127.0.0.1:2"]
            )
            self.assertIn("cannot be read", run("status", base=SHOP, trust=False)[1])
            with open(path) as f:
                self.assertEqual(f.read(), bad)

    def test_what_was_named_for_a_network_is_there_again(self):
        self.say(*SHOP)
        params = self.params()[0]
        wallet.remember_own_nodes(params, ["http://127.0.0.1:1"])
        self.say(*SHOP[:2], command=("network-forget",))
        self.assertEqual(wallet.own_nodes(self.params()[0]), [])
        self.say(*SHOP)
        self.assertEqual(wallet.own_nodes(self.params()[0]), ["http://127.0.0.1:1"])


if __name__ == "__main__":
    unittest.main()
