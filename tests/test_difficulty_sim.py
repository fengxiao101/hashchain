"""The difficulty rule against changing computing power and miners who lie
about the time. Uses the model in tests/difficulty_sim.py; no hashing."""

import unittest

from hashchain.chain import Params, work_of
from tests.difficulty_sim import blocks_between, simulate

P = Params(name="sim", difficulty_bits=20)
FAIR = work_of(P.initial_target) / P.block_seconds  # power that gives 10 s blocks at the start
HOUR = 3600
CAP = P.max_future_seconds


def share_of_intended(result, begin, end):
    return blocks_between(result, begin, end) / ((end - begin) / P.block_seconds)


class DifficultySimulation(unittest.TestCase):
    def test_future_limit_is_twelve_intervals(self):
        self.assertEqual(CAP, 120)
        self.assertEqual(Params(name="x", block_seconds=2).max_future_seconds, 60)
        self.assertEqual(Params(name="x", block_seconds=600).max_future_seconds, 7200)

    def test_steady_power_gives_the_intended_spacing(self):
        for seed in range(3):
            result = simulate(P, 8 * HOUR, lambda t: FAIR, CAP, seed=seed)
            self.assertAlmostEqual(share_of_intended(result, 0, 8 * HOUR), 1.0, delta=0.05)

    def test_recovers_from_power_twenty_times_too_high_or_low(self):
        for factor in (20, 1 / 20):
            for seed in range(3):
                result = simulate(P, 10 * HOUR, lambda t: FAIR * factor, CAP, seed=seed)
                self.assertAlmostEqual(
                    share_of_intended(result, 4 * HOUR, 10 * HOUR),
                    1.0,
                    delta=0.08,
                    msg=f"factor {factor} seed {seed}",
                )

    def test_recovers_from_a_sudden_change_in_power(self):
        for factor in (10, 1 / 10):

            def power(elapsed):
                return FAIR * (factor if elapsed > 2 * HOUR else 1)

            result = simulate(P, 10 * HOUR, power, CAP, seed=1)
            self.assertAlmostEqual(
                share_of_intended(result, 6 * HOUR, 10 * HOUR),
                1.0,
                delta=0.08,
                msg=f"factor {factor}",
            )

    def test_miners_who_date_blocks_ahead_cannot_slow_or_speed_the_chain(self):
        """Any share of the power, any lead up to the limit."""
        for share in (0.01, 0.05, 0.3, 0.6, 1.0):
            for lead in (30, None):  # None: as far ahead as allowed
                result = simulate(
                    P,
                    6 * HOUR,
                    lambda t: FAIR,
                    CAP,
                    attacker_share=share,
                    attacker_lead=lead,
                    seed=7,
                )
                got = share_of_intended(result, 0, 6 * HOUR)
                self.assertGreater(got, 0.92, f"share {share} lead {lead}: chain slowed")
                self.assertLess(got, 1.08, f"share {share} lead {lead}: extra blocks minted")

    def test_why_two_hours_was_too_loose(self):
        """The limit this chain had before: one miner in a hundred dating
        blocks two hours ahead cuts the block rate by more than half."""
        worst = min(
            share_of_intended(
                simulate(P, 6 * HOUR, lambda t: FAIR, 7200, attacker_share=0.01, seed=seed),
                0,
                6 * HOUR,
            )
            for seed in range(3)
        )
        self.assertLess(worst, 0.5)


if __name__ == "__main__":
    unittest.main()
