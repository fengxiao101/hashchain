"""May this secret go out now? One function decides, and here is every case.

Review after review found `claim` one case short, for the question was
answered in five places."""

import itertools
import unittest

from hashchain.wallet import objection

MARGIN = 8
CASES = list(
    itertools.product(
        (False, True), (False, True), range(-3, 16), (90, 99, 100, 101), range(4), range(3)
    )
)


class EveryCase(unittest.TestCase):
    def each(self):
        for out, forced, left, height, rivals, waiting in CASES:
            yield (out, forced, left, height, rivals, waiting), objection(
                out, forced, left, MARGIN, height, 100, rivals, waiting
            )

    def test_a_secret_first_goes_out_only_when_all_is_well(self):
        for (out, forced, left, height, rivals, waiting), why in self.each():
            if why is None and not out:
                self.assertLess(height, 100)
                self.assertGreaterEqual(left, 1)
                if not forced:
                    self.assertGreaterEqual(left, MARGIN + rivals)
                    self.assertFalse(waiting)

    def test_once_it_is_out_only_the_deadline_stops_the_claim(self):
        for (out, forced, left, height, rivals, waiting), why in self.each():
            if out:
                self.assertEqual(why, "over" if height >= 100 else None)

    def test_it_is_not_held_back_for_nothing(self):
        for (out, forced, left, height, rivals, waiting), why in self.each():
            if height < 100 and left >= MARGIN + rivals and not waiting:
                self.assertIsNone(why)

    def test_final_only_if_no_block_can_take_it(self):
        """Any other answer may change, and is asked for again."""
        for (out, forced, left, height, rivals, waiting), why in self.each():
            if why == "over":
                self.assertTrue(height >= 100 or left < 1)

    def test_waiting_never_makes_it_better(self):
        for (out, forced, left, height, rivals, waiting), why in self.each():
            if why is not None:
                for less in range(-3, left):
                    self.assertIsNotNone(
                        objection(out, forced, less, MARGIN, height, 100, rivals, waiting)
                    )


if __name__ == "__main__":
    unittest.main()
