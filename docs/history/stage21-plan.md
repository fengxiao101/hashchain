# Stage 21: work that a graphics card does not do ten thousand times faster

## The gap (O58)

The work of this chain was plain SHA-256. This node's miner makes 1.9 million
tries a second on one core of an M1. A graphics card for games makes about 22
billion (published figures of hashcat for an RTX 4090, not measured here).
**One such card outvotes some ten thousand of our nodes.** Gap O1 names what a
share of 30% can do, and had not said how cheaply anybody gets it. This had
been true since the first stage, and twenty-two reviews did not say it.

## What to build

**Work that needs memory.** Each try is one scrypt (RFC 7914: SHA-256 and a
mixing step, in OpenSSL and in Python's own library) over the header, with 2 MB
of memory; its result goes through SHA-256 and must lie below the target.

- Nothing else changes its footing. A block's name, and all that links to it,
  stays SHA-256 of the header. Were scrypt broken, mining would be easier for
  whoever knows how, and nothing could be forged.
- A setting of the network (`memory_mb`, part of its identity), so networks
  that exist go on as they are.

| Memory for a try | One try here | A year of headers, 8 cores |
|---|---|---|
| none | 0.0005 ms | seconds |
| 1 MB | 2.0 ms | 0.4 hours |
| **2 MB** | 4.1 ms | 0.8 hours |
| 4 MB | 7.9 ms | 1.6 hours |
| 16 MB | 33 ms | 6 hours |

More memory hinders cards more, and each node pays for it once for each header.

## What follows from it

| Thing | Then |
|---|---|
| A header costs 4 ms to check, and junk costs nothing to make | All cheap rules first; the first bad one ends the message and counts against its sender, as a bad signature does. |
| Each header is checked in several places | Remembered, as signatures are. |
| A restart would check a year of headers for an hour | A sealed block's work was checked before it was sealed. |
| Joining | Headers checked on all cores. |
| A wallet that reads headers | Must remember what it has checked, and say how long it takes. |
| Mining | On several threads; the number is the owner's to choose. |

## What it does not do

A card stays faster than a processor, and special machines were built for
scrypt with little memory. How much faster at 2 MB was not measured: there is
no such card here. And whoever has most of the machines still decides (O1).

## The review before release

No shortcut was found in the work itself. Eight faults around it, two of them
high (C356 to C361), and nearly all of one kind: a check that costs four
thousand times what it did makes every old "it costs nothing to look" wrong.
**When something becomes dear, ask of every place that does it: who can make me
do this, how often, and does it count if I stop half-way?** `--full-check` on
such a network uses one core: some three and a half hours for a year of blocks.

## The second review: the cure was worse

Of the eight fixes four had made new faults, three of them high (C362 to C367).
They had one cause. Each fix kept half-done work in a way of its own: a file for
each node, turns, half a chain saved as if it were the wallet's. Now one thing
alone is kept, *which headers have done their work*, because that is all that is
dear. It says nothing about which chain to follow, so it cannot mislead.
**Keep what is dear to find out, never what is still undecided.**

All 875 tests had passed, under two Pythons, with those three in the code.

## The third review: one file for two things

Five findings, one High (C371 to C373), four of them made by the fixes of the
second. The marks held: 932 looks at them under attack, none wrong.

The wallet's file had two duties: *what I go by, and have told my user of*, and
*how far I got*. Each earlier fix favoured one and broke the other. Kept too
early, the warning was lost; not kept, a slow line never got to the end. Now they
are two files, and the second is one for each node, so that no node can spoil what
another showed. The code became shorter by that.

In the same way, a neighbour's rest hung on *how its chain ended*, and there was
always one more way to end. Now it hangs on what the look cost us.

**If each fix of a thing breaks something else, count the things it stands for.**
