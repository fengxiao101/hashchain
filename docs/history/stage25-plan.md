# Stage 25: the safe setting is the one you get

## The gap

Since stage 21 a network can ask for memory with each try at a block. It had to be
asked for. Who started a network as the guide begins got plain SHA-256, where one
graphics card out-mines thousands of nodes (O58, High). **A protection that must be
switched on protects those who know already.**

## What kept it off

| Reason | Now |
|---|---|
| Networks that exist would be others | They are already: stage 23 changed the rules. So now, not later. |
| A Python without scrypt | Apple's own, 3.9. This project needs 3.10. It is said, and by whom to get another. |
| A wallet's first look at a year of blocks: an hour | See below. |
| Tests take longer | They say `--memory 0`. |

## A short first look

The wallet goes by the chain of the user's own node whatever work is in it, and
says so. To check all that work proves nothing that it acts on. So for such a node
it checks the newest 2,000 blocks and 500 of the older ones if there are more than
10,000 to look at, which takes two seconds, and every other rule for all of them. For strangers it checks all, as before.

What was looked at lightly must not pass for checked. It is not noted among the
headers whose work is known, and what is kept of a look that broke off is kept
apart from that of the same node as a stranger.

**What it must not be used for.** How much work a block stands for is what it says of
itself. Somebody on the line between a wallet and its node on another machine, once,
could show old blocks that claim work never done, and easy ones on top. Saved as the
heaviest chain known, that would shut out every stranger's from then on.

The first draft had no answer to that. The second drew 500 of the older blocks by lot,
each as likely as the work it claims, and I took a tenth of false work for the least that
could be of use. A reviewer showed that a thousandth is enough, and that the lot misses
that more often than not. **More draws would only have moved the number.** So:

- What was only sampled is marked as such, also on disk, and **outweighs nobody**. It is
  good for looking at one's own node, which is believed in any case. If that node is
  away, all is checked from the start.
- Nothing above it is marked as checked.
- Up to 10,000 new blocks (a day) are all checked. So only a wallet that first meets an
  old network, or was away for longer, holds a sampled chain.
- The 500 stay: they find gross lies at once, and cost a second.

## What it does not do

Somebody on that line could still show a false chain for the price of its easy blocks,
as before this stage. The answer is the same: a node on the same machine, or a line
that is protected (O6).

## A review, and what it changed

Eight faults, none High (C402 to C408), and one more from two sessions that ran the
program between real machines (C409). The largest was in my own fix of the day before.
The most telling: for the fifth time the wallet's sums were not the node's. **When two
places must agree, and have failed to five times, there should be one place.** Now the
wallet runs the node's own check before it signs.
