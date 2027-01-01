"""The compact index must be, in all it does, the dictionary and the list
that it stands for."""

import random
import threading
import unittest

from hashchain.index import Column, Hashes, Path


class SameAsBefore(unittest.TestCase):
    def test_a_dictionary_and_a_list(self):
        for seed in range(6):
            rng = random.Random(seed)
            hashes = Hashes()
            one, two, path = Column(hashes, 8), Column(hashes, 33), Path(hashes)
            real_one, real_two, real_path = {}, {}, []
            keys = [rng.randbytes(32) for _ in range(3000)]
            # Some that all begin at one place of the table, at its very end.
            keys += [rng.randbytes(24) + b"\xff" * 8 for _ in range(60)]
            rng.shuffle(keys)
            for step in range(9000):
                key = rng.choice(keys)
                which = rng.randrange(8)
                if which < 3:
                    one[key] = real_one[key] = rng.choice((0, rng.randrange(2**63)))
                elif which < 5:
                    two[key] = real_two[key] = rng.choice((0, rng.randrange(2**256), 2**256 - 1))
                elif which == 5:
                    path.append(key)
                    real_path.append(key)
                elif which == 6 and real_path:
                    at = max(0, len(real_path) - rng.randrange(6))
                    more = rng.sample(keys, 3)
                    self.assertEqual(path[at:], real_path[at:])
                    del path[at:], real_path[at:]
                    path.extend(more)
                    real_path.extend(more)
                elif key in real_one:
                    del one[key], real_one[key]
                self.assertEqual(
                    (one.get(key), key in two, len(one)),
                    (real_one.get(key), key in real_two, len(real_one)),
                )
            self.assertEqual((dict(one), dict(two), list(path)), (real_one, real_two, real_path))
            self.assertEqual(
                (path, path[-1], path[5:9], path[10**6 :]),
                (real_path, real_path[-1], real_path[5:9], []),
            )
            self.assertNotEqual(path, real_path[:-1])

    def test_what_does_not_fit(self):
        one = Column(Hashes(), 8)
        for key, value in ((b"short", 1), ("x" * 32, 1), (bytes(32), -1), (bytes(32), 2**64 - 1)):
            with self.assertRaises((ValueError, OverflowError)):
                one[key] = value
        self.assertEqual(
            (len(one), list(one), one.get(b"short"), one.get(None)), (0, [], None, None)
        )
        with self.assertRaises(KeyError):
            one[bytes(32)]
        with self.assertRaises(KeyError):
            del one[bytes(32)]

    def test_reading_while_it_grows(self):
        """Strangers' requests read it without the node's lock."""
        one, wrong, stop = Column(Hashes(), 8), [], threading.Event()
        keys = [random.Random(i).randbytes(32) for i in range(40_000)]

        def read():
            rng = random.Random(1)
            while not stop.is_set():
                i = rng.randrange(len(keys))
                if one.get(keys[i], i) != i:
                    wrong.append(i)

        readers = [threading.Thread(target=read) for _ in range(3)]
        for t in readers:
            t.start()
        for i, key in enumerate(keys):
            one[key] = i
        stop.set()
        for t in readers:
            t.join()
        self.assertEqual(wrong, [])
        self.assertEqual(len(one), len(keys))

    def test_it_takes_little_room(self):
        import tracemalloc

        tracemalloc.start()
        self.addCleanup(tracemalloc.stop)
        before = tracemalloc.get_traced_memory()[0]
        hashes = Hashes()
        one, two, path = Column(hashes, 8), Column(hashes, 33), Path(hashes)
        for i in range(20_000):
            key = random.Random(i).randbytes(32)
            one[key], two[key] = i, i
            path.append(key)
        self.assertLess((tracemalloc.get_traced_memory()[0] - before) / 20_000, 110)


if __name__ == "__main__":
    unittest.main()
