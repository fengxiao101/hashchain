"""What the wallet knows of a secret is kept in one table, on disk, and is
never behind what has happened: at whatever moment the wallet is killed, the
table says at least as much as anybody else could know.

Every sequence of what two nodes can do to two runs of one claim is played,
and after each message to a node the file is read as a wallet started just
then would read it."""

import contextlib
import itertools
import json
import os
import unittest
from unittest import mock

from hashchain import files, wallet
from tests.test_fourteenth_review import SECRET, Lab

OWN = ("takes", "refuses", "busy", "gone", "lost", "took, no answer")
OTHER = ("takes", "gone")
RANK = {None: 0, "maybe": 1, "out": 2}


class EveryWay(Lab):
    def on_disk(self):
        with open(self.key("me") + ".sent") as f:
            known = list(json.load(f)["secrets"].values())
        return known[0] if known else None

    def play(self, runs):
        """`runs`: what the two nodes do in each."""
        self.lock(60)
        truth = [None]

        def knows(what):
            truth[0] = max(truth[0], what, key=RANK.get)

        def own(method, path, payload):
            if method != "POST" or SECRET.hex() not in payload["tx"]:
                return None
            # Before it hears of it, the file must say that it may.
            self.assertIsNotNone(self.on_disk(), runs)
            if way[0] == "gone":
                raise ConnectionRefusedError(61, "refused")
            if way[0] == "busy":
                return 503, {}
            if way[0] == "refuses":
                return 400, {"error": "no"}
            if way[0] == "lost":
                knows("maybe")
                raise OSError("no answer")
            self.nodes[0].handle_post(path, payload)
            if way[0] == "takes":
                knows("out")
                return 200, {}
            knows("maybe")  # it is out, but the wallet cannot know
            raise OSError("no answer")

        def other(method, path, payload):
            if method == "CONNECT" and way[1] == "gone":
                self.assertEqual(self.on_disk(), truth[0] or "maybe", runs)  # and not yet "out"
                raise ConnectionRefusedError(61, "refused")
            if method != "POST" or SECRET.hex() not in payload["tx"]:
                return None
            self.assertEqual(self.on_disk(), "out", runs)
            if way[1] == "gone":
                raise ConnectionRefusedError(61, "refused")
            knows("out")
            return 200, {}

        self.mood[:] = [own, other]
        for way in runs:
            out, stop = self.claim("--wait", 0, stranger=True)
            said, story = out + (stop or ""), (runs, way, out, stop)
            known = self.on_disk()
            # Neither less than is so, nor more: more would end the checks
            # that must come before a secret is first shown.
            self.assertEqual(known, truth[0], story)
            if "still yours alone" in said or "Nobody has seen it" in said:
                self.assertIsNone(truth[0], story)
            if known != "out":
                self.assertIsNotNone(stop, story)
        self.mood[:] = [None, None]
        for n in self.nodes:
            n.pool.clear()

    def test_every_way(self):
        ways = list(itertools.product(OWN, OTHER))
        cases = [(a, b) for a in ways for b in ways]
        for i, runs in enumerate(cases):
            self.suffix = str(i)
            with self.subTest(runs):
                self.play(runs)

    def test_killed_or_the_disk_full_at_each_save(self):
        """The nineteenth review, 5: nobody was there to be sent it, and the
        file said that the secret was out. With one block left it then was."""

        class Killed(BaseException):
            pass

        def away(method, path, payload):
            if method != "GET":
                raise ConnectionRefusedError(61, "refused")

        real = files.replace
        for trouble in (Killed(), OSError(28, "No space left on device")):
            for at in range(1, 7):
                with self.subTest((type(trouble), at)):
                    self.suffix = f"{type(trouble).__name__}{at}"
                    self.lock()
                    self.mood[:], saves = [away, away], [0]

                    def replace_file(path, *args, **kwargs):
                        if path.endswith(".sent"):
                            saves[0] += 1
                            if saves[0] == at:
                                raise trouble
                        return real(path, *args, **kwargs)

                    with (
                        mock.patch.object(files, "replace", replace_file),
                        contextlib.suppress(Killed),
                    ):
                        self.claim("--wait", 0, stranger=True)
                    self.mood[:] = [None, None]
                    self.assertGreaterEqual(saves[0], min(at, 3))
                    if os.path.exists(self.key("me") + ".sent"):
                        self.assertNotEqual(self.on_disk(), "out")
                    self.block([], count=self.left() - 1)
                    self.claim("--wait", 0, stranger=True)
                    self.assertEqual(self.shown, [])

    def test_the_own_node_alone_is_never_out(self):
        """Killed while the user's own node kept it waiting: it may have it,
        and nobody else can. (My first fix for the twentieth review's second
        finding put it on record as out when the own node took the call.)"""

        class Killed(BaseException):
            pass

        for how in ("silent", "busy", "refused"):
            with self.subTest(how):
                self.suffix = "own" + how
                self.lock()
                seen = []

                def own(method, path, payload):
                    if method == "POST":
                        seen.append(self.on_disk())
                        if how == "silent":
                            raise OSError("no answer")
                        return (503, {}) if how == "busy" else (400, {"error": "no"})

                def next_one(method, path, payload):
                    if method == "CONNECT":
                        raise Killed

                self.mood[:] = [own, next_one]
                saves, real = [], files.replace

                def replace_file(path, *args, **kwargs):
                    done = real(path, *args, **kwargs)
                    if path.endswith(".sent"):
                        saves.append(self.on_disk())
                    return done

                with mock.patch.object(files, "replace", replace_file), contextlib.suppress(Killed):
                    self.claim("--wait", 0, stranger=True)
                self.mood[:] = [None, None]
                self.assertEqual(seen[:1], ["maybe"])
                self.assertNotIn("out", saves)

    def test_a_record_of_before(self):
        """Written by stage 14 or earlier: each claim had its own marks, and
        there was a list, or none."""
        for marks, listed, known in (
            ({}, None, "out"),
            ({"out": False}, [], None),
            ({"out": False, "maybe": True}, [], "maybe"),
            ({"out": False}, "it", "out"),
            ({}, [], "out"),
        ):
            with self.subTest((marks, listed)):
                self.suffix = f"{marks}{listed}"
                self.lock()
                self.mood[0] = lambda method, *_: (503, {}) if method == "POST" else None
                self.claim("--wait", 0)
                self.mood[0] = lambda method, *_: self.lost() if method == "POST" else None
                self.claim("--wait", 0)
                self.mood[0] = None
                path = self.key("me") + ".sent"
                with open(path) as f:
                    whole = json.load(f)
                self.assertEqual(list(whole["secrets"].values()), ["maybe"])
                hashed = list(whole.pop("secrets"))
                whole.pop("sum")
                whole["sent"][-1].update(marks)
                if listed is not None:
                    whole["secrets"] = hashed if listed else []
                with open(path, "w") as f:
                    json.dump(whole, f)
                with wallet.Record(self.key("me"), self.P.chain_id, self.addr("me")) as record:
                    action = record.entries[-1].tx.action
                    self.assertEqual(record.known(action), known)
                    record.save()
                self.assertEqual(self.on_disk(), known)

    def lost(self):
        raise OSError("no answer")

    suffix = ""

    def key(self, name):  # each case has its own user
        return super().key(
            name + "".join(c for c in self.suffix if c.isalnum()) if name == "me" else name
        )


for _name in [n for n in dir(Lab) if n.startswith("test_")]:
    if _name not in vars(EveryWay):
        setattr(EveryWay, _name, None)


if __name__ == "__main__":
    unittest.main()
