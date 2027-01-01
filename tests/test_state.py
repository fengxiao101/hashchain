"""The state tree: same answers as a dictionary, one root per set of entries,
and proofs that cannot be forged."""

import copy
import gc
import os
import random
import tracemalloc
import unittest

from hashchain.encoding import H
from hashchain.state import (
    DEPTH,
    EMPTY,
    PACK,
    Invalid,
    State,
    _Branch,
    _bit,
    _key,
    _path,
    _unpack,
    account_key,
    decode_value,
    encode_value,
    escrow_key,
    token_balance_key,
    token_key,
    verify_account_proof,
    verify_entry_proof,
)


def addr(i: int) -> bytes:
    return H(b"test-addr", i.to_bytes(8, "big"))


def random_entry(rng):
    kind = rng.randrange(4)
    a, b = addr(rng.randrange(400)), addr(rng.randrange(400))
    if kind == 0:
        return a, (rng.randrange(10**9), rng.randrange(100))
    if kind == 1:
        return token_key(a), (b, rng.randrange(1, 10**9), b"tok")
    if kind == 2:
        return token_balance_key(a, b), rng.randrange(1, 10**9)
    return escrow_key(a), (b, 5, a, b, a, rng.randrange(1000))


def shape_ok(node, depth=0, prefix=0):
    """How it is kept: every entry on its own path, no pack too large, and
    no branch above so few that they should be one pack."""
    if not isinstance(node, _Branch):
        entries = _unpack(node or b"")
        assert node is None or 1 <= len(entries) <= PACK
        assert all(_path(_key(e)) >> (DEPTH - depth) == prefix for e in entries if depth)
        return len(entries)
    count = shape_ok(node.left, depth + 1, prefix << 1) + shape_ok(
        node.right, depth + 1, (prefix << 1) | 1
    )
    assert count > PACK // 2, "a branch above too few entries"
    return count


def plain_root(entries: dict) -> bytes:
    """The root as docs/spec.md defines it, straight from a dictionary."""

    def part(leaves, bits):
        if len(leaves) < 2:
            return H(b"state-leaf", leaves[0][1]) if leaves else bytes(32)
        return H(
            b"state-node",
            part([e for e in leaves if e[0][bits] == "0"], bits + 1)
            + part([e for e in leaves if e[0][bits] == "1"], bits + 1),
        )

    leaves = []
    for key, value in entries.items():
        key = account_key(key) if len(key) == 32 else key
        leaves.append(
            (
                f"{int.from_bytes(H(b'state-path', key), 'big'):0256b}",
                key + encode_value(key, value),
            )
        )
    return H(b"state", len(leaves).to_bytes(8, "big") + part(leaves, 0))


class TestAgainstDictionary(unittest.TestCase):
    def test_random_writes_and_deletes_match_a_dictionary(self):
        rng = random.Random(1)
        state, plain = State(), {}
        for step in range(3000):
            key, value = random_entry(rng)
            if rng.random() < 0.35:
                self.assertEqual(state.pop(key), plain.pop(key, None))
            else:
                state[key] = value
                plain[key] = value
            if step % 250 == 0:
                self.assertEqual(len(state), len(plain))
                self.assertEqual(dict(state.items()), plain)
                self.assertEqual(shape_ok(state._tree), len(plain))
                self.assertEqual(state.root(), State(plain).root())
                self.assertEqual(state.root(), plain_root(plain))
        for key, value in plain.items():
            self.assertEqual(state[key], value)
            self.assertIn(key, state)
        self.assertNotIn(addr(10**6), state)
        self.assertEqual(state.get(addr(10**6), "x"), "x")
        with self.assertRaises(KeyError):
            state[addr(10**6)]

    def test_root_does_not_depend_on_order_or_history(self):
        rng = random.Random(2)
        entries = dict(random_entry(rng) for _ in range(300))
        items = list(entries.items())
        roots = set()
        for _ in range(5):
            rng.shuffle(items)
            state = State()
            for key, value in items:
                state[key] = value
            # Add and remove extra entries: the root must return exactly.
            extra = [(addr(10**6 + i), (i, i)) for i in range(50)]
            for key, value in extra:
                state[key] = value
            for key, _ in extra:
                state.pop(key)
            roots.add(state.root())
        self.assertEqual(len(roots), 1)

    def test_any_change_changes_the_root(self):
        state = State({addr(i): (i, 0) for i in range(50)})
        root = state.root()
        changed = state.copy()
        changed[addr(7)] = (8, 0)
        self.assertNotEqual(changed.root(), root)
        removed = state.copy()
        removed.pop(addr(7))
        self.assertNotEqual(removed.root(), root)
        self.assertEqual(state.root(), root)  # the copies did not touch the original

    def test_empty_state(self):
        self.assertEqual(len(State()), 0)
        self.assertEqual(State().root(), State({}).root())
        self.assertNotEqual(State().root(), State({addr(1): (0, 0)}).root())

    def test_copy_is_independent(self):
        a = State({addr(i): (i, 0) for i in range(20)})
        b = a.copy()
        b[addr(99)] = (1, 1)
        b.pop(addr(3))
        self.assertEqual(len(a), 20)
        self.assertIn(addr(3), a)
        self.assertNotIn(addr(99), a)

    def test_entries_whose_paths_share_a_long_prefix(self):
        # Find two keys whose paths agree for 12 bits; they must sit deep
        # under a chain of one-sided branches, and removing one must fold
        # the other back up.
        seen = {}
        for i in range(100_000):
            prefix = _path(account_key(addr(i))) >> (DEPTH - 12)
            if prefix in seen:
                a, b = addr(seen[prefix]), addr(i)
                break
            seen[prefix] = i
        state = State({a: (1, 0), b: (2, 0)})
        self.assertGreaterEqual(len(state.prove(account_key(a))["siblings"]), 12)
        self.assertEqual(state.root(), plain_root({a: (1, 0), b: (2, 0)}))
        state.pop(a)
        self.assertEqual(state.prove(account_key(b))["siblings"], [])
        self.assertEqual(state.root(), State({b: (2, 0)}).root())

    def test_more_side_by_side_than_a_pack_holds(self):
        """An attacker who seeks keys that begin alike: they come to lie deep
        down, under branches with one side, and go again."""
        alike = [a for a in map(addr, range(60_000)) if _path(account_key(a)) >> (DEPTH - 11) == 5][
            : PACK + 8
        ]
        self.assertGreater(len(alike), PACK)
        plain = {a: (n, 0) for n, a in enumerate(alike)}
        for order in (alike, alike[::-1]):
            state = State({a: plain[a] for a in order})
            self.assertEqual((state.root(), shape_ok(state._tree)), (plain_root(plain), len(plain)))
            for n, a in enumerate(order):
                proof = state.prove(account_key(a))
                self.assertGreaterEqual(len(proof["siblings"]), 11 if n + 1 < len(order) else 0)
                self.assertEqual(verify_account_proof(state.root(), a, proof), plain[a])
                state.pop(a)
                self.assertEqual(state.root(), plain_root({k: plain[k] for k in order[n + 1 :]}))
                shape_ok(state._tree)
            self.assertIsNone(state._tree)

    def test_the_hashes_kept_are_those_of_what_is_there(self):
        """Each branch remembers the hashes of its sides, also across copies
        that went different ways."""
        rng, states = random.Random(9), [(State(), {})]
        for step in range(1500):
            state, plain = states[rng.randrange(len(states))]
            if rng.random() < 0.1 and len(states) < 8:
                state, plain = state.copy(), dict(plain)
                states.append((state, plain))
            key, value = random_entry(rng)
            key = rng.choice(list(plain)) if plain and rng.random() < 0.5 else key
            if rng.random() < 0.4:
                self.assertEqual(state.pop(key), plain.pop(key, None))
            elif len(key) == 32:
                state[key] = plain[key] = (step, 1)
            else:
                state[key] = plain[key] = plain.get(key, value)
            if rng.random() < 0.3:
                self.assertEqual(state.root(), plain_root(plain))
        for state, plain in states:
            self.assertEqual((state.root(), dict(state.items())), (plain_root(plain), plain))

    def test_an_entry_takes_little_room(self):
        """O59: 570 bytes at first."""
        rng, state = random.Random(8), State()
        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        for _ in range(20_000):
            state[rng.randbytes(32)] = (1000, 0)
        state.root()
        gc.collect()
        self.assertLess(tracemalloc.get_traced_memory()[0] / 20_000, 110)

    def test_malformed_keys_are_refused(self):
        state = State()
        for key in (b"", b"\x00" * 31, b"\x09" + bytes(32), b"\x02" + bytes(32)):
            with self.assertRaises(ValueError):
                state[key] = (0, 0)


class TestProofs(unittest.TestCase):
    def setUp(self):
        rng = random.Random(3)
        self.entries = dict(random_entry(rng) for _ in range(200))
        self.state = State(self.entries)
        self.root = self.state.root()

    def full(self, key):
        return account_key(key) if len(key) == 32 else key

    def test_presence(self):
        for key, value in self.entries.items():
            key = self.full(key)
            raw = verify_entry_proof(self.root, key, self.state.prove(key))
            self.assertEqual(decode_value(key, raw), value)

    def test_absence(self):
        for i in range(1000, 1200):
            key = account_key(addr(i))
            self.assertIsNone(verify_entry_proof(self.root, key, self.state.prove(key)))
            self.assertEqual(
                verify_account_proof(self.root, addr(i), self.state.prove(key)), (0, 0)
            )

    def test_absence_in_tiny_states(self):
        key = account_key(addr(5))
        empty = State()
        self.assertIsNone(verify_entry_proof(empty.root(), key, empty.prove(key)))
        one = State({addr(1): (3, 4)})
        self.assertIsNone(verify_entry_proof(one.root(), key, one.prove(key)))
        self.assertEqual(
            verify_account_proof(one.root(), addr(1), one.prove(account_key(addr(1)))), (3, 4)
        )

    def test_a_present_entry_cannot_be_proved_absent(self):
        # The attacker holds the whole state and tries every honest proof,
        # and every cut-down version of the right one, as a proof of absence.
        victim = self.full(next(iter(self.entries)))
        honest = self.state.prove(victim)
        attempts = [self.state.prove(self.full(k)) for k in self.entries if self.full(k) != victim]
        attempts += [self.state.prove(account_key(addr(i))) for i in range(2000, 2100)]
        for cut in range(len(honest["siblings"]) + 1):
            for leaf in (None, honest["leaf"]):
                attempts.append({**honest, "siblings": honest["siblings"][:cut], "leaf": leaf})
            attempts.append({**honest, "siblings": honest["siblings"][cut:], "leaf": None})
        for proof in attempts:
            try:
                result = verify_entry_proof(self.root, victim, proof)
            except Invalid:
                continue
            self.assertIsNotNone(result, "a present entry was proved absent")

    def test_an_absent_entry_cannot_be_proved_present(self):
        key = account_key(addr(5000))
        honest = self.state.prove(key)
        forged_leaf = (key + bytes(7) + b"\x64" + bytes(8)).hex()  # balance 100
        for siblings in (honest["siblings"], honest["siblings"][:-1], []):
            with self.assertRaises(Invalid):
                verify_entry_proof(
                    self.root, key, {**honest, "siblings": siblings, "leaf": forged_leaf}
                )

    def test_a_value_cannot_be_altered(self):
        key = self.full(next(iter(self.entries)))
        proof = self.state.prove(key)
        leaf = bytearray(bytes.fromhex(proof["leaf"]))
        leaf[-1] ^= 1
        with self.assertRaises(Invalid):
            verify_entry_proof(self.root, key, {**proof, "leaf": bytes(leaf).hex()})

    def test_another_entry_elsewhere_is_not_evidence_of_absence(self):
        # An entry that really is in the tree, but not on the way to the key
        # asked about, must not be accepted as "the place is taken".
        victim = self.full(next(iter(self.entries)))
        for other in list(self.entries)[1:40]:
            other = self.full(other)
            proof = self.state.prove(other)  # valid for `other`
            if _path(other) >> (DEPTH - len(proof["siblings"])) == _path(victim) >> (
                DEPTH - len(proof["siblings"])
            ):
                continue
            with self.assertRaises(Invalid):
                verify_entry_proof(self.root, victim, proof)

    def test_inner_node_cannot_pass_as_an_entry(self):
        # Present the two hashes under the root as if they were an entry.
        tree = self.state._tree
        left, right = tree.hashes
        fake = account_key(left) + right[:16]
        proof = {
            "count": len(self.state),
            "tree_root": H(b"state-node", left + right).hex(),
            "siblings": [],
            "leaf": fake.hex(),
        }
        with self.assertRaises(Invalid):
            verify_entry_proof(self.root, account_key(left), proof)

    def test_wrong_count_or_root(self):
        key = self.full(next(iter(self.entries)))
        proof = self.state.prove(key)
        for bad in ({**proof, "count": proof["count"] + 1}, {**proof, "tree_root": EMPTY.hex()}):
            with self.assertRaises(Invalid):
                verify_entry_proof(self.root, key, bad)
        with self.assertRaises(Invalid):
            verify_entry_proof(H(b"x", b""), key, proof)

    def test_malformed_proofs_raise_only_invalid(self):
        key = self.full(next(iter(self.entries)))
        good = self.state.prove(key)
        junk = [
            None,
            [],
            "x",
            5,
            {},
            {**good, "count": "5"},
            {**good, "count": True},
            {**good, "count": -1},
            {**good, "count": 2**64},
            {**good, "count": 1.0},
            {**good, "tree_root": "zz"},
            {**good, "tree_root": "00"},
            {**good, "siblings": None},
            {**good, "siblings": ["00"]},
            {**good, "siblings": [5]},
            {**good, "siblings": good["siblings"] * 300},
            {**good, "leaf": ""},
            {**good, "leaf": "09" + "00" * 40},
            {**good, "leaf": "00" * 33},
            {**good, "leaf": 7},
            {**good, "leaf": "0"},
        ]
        for proof in junk:
            with self.assertRaises(Invalid):
                verify_entry_proof(self.root, key, proof)
        for bad_key in (b"", b"\x00", b"\x07" + bytes(32), bytes(32)):
            with self.assertRaises(Invalid):
                verify_entry_proof(self.root, bad_key, good)

    def test_random_damage_never_verifies_to_a_different_answer(self):
        rng = random.Random(4)
        keys = [self.full(k) for k in list(self.entries)[:20]] + [
            account_key(addr(i)) for i in range(3000, 3020)
        ]
        for key in keys:
            good = self.state.prove(key)
            truth = verify_entry_proof(self.root, key, good)
            for _ in range(40):
                bad = copy.deepcopy(good)
                field = rng.choice(["tree_root", "leaf", "siblings", "drop", "add"])
                if field == "siblings" and bad["siblings"]:
                    i = rng.randrange(len(bad["siblings"]))
                    raw = bytearray(bytes.fromhex(bad["siblings"][i]))
                    raw[rng.randrange(32)] ^= 1 << rng.randrange(8)
                    bad["siblings"][i] = bytes(raw).hex()
                elif field == "drop" and bad["siblings"]:
                    del bad["siblings"][rng.randrange(len(bad["siblings"]))]
                elif field == "add":
                    bad["siblings"].insert(
                        rng.randrange(len(bad["siblings"]) + 1), os.urandom(32).hex()
                    )
                elif field == "leaf" and bad["leaf"]:
                    raw = bytearray(bytes.fromhex(bad["leaf"]))
                    raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
                    bad["leaf"] = bytes(raw).hex()
                else:
                    raw = bytearray(bytes.fromhex(bad["tree_root"]))
                    raw[rng.randrange(32)] ^= 1
                    bad["tree_root"] = bytes(raw).hex()
                if bad == good:
                    continue
                try:
                    result = verify_entry_proof(self.root, key, bad)
                except Invalid:
                    continue
                self.assertEqual(result, truth)

    def test_bits_read_from_the_top(self):
        self.assertEqual(_bit(1 << 255, 0), 1)
        self.assertEqual(_bit(1, 255), 1)
        self.assertEqual(_bit(1, 0), 0)


if __name__ == "__main__":
    unittest.main()
