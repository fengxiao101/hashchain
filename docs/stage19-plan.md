# Stage 19 plan: room for years

## The weakness

A signature made of hashes is 8 to 30 KB; the payment it signs is about 150
bytes. Stage 18 dealt with what that costs between nodes. This one deals with
what it costs on disk, which no page here had said:

- Full blocks are 1 MB, one each ten seconds: **8.6 GB a day, 3.1 TB a year**,
  98% of it signatures that were checked once and are never read again.
- To fill them costs 100,000 units a block in fees at the least rate, 0.2% of
  a block's reward. So anybody can make every node keep 8.6 GB a day for good.

Whoever runs out of disk stops, and what is left is a network of the few who
can afford it. That is a loss of security like any other.

## What is not done, and why

- **No rule changes.** A rule that blocks may lack signatures would have
  newcomers trust the work instead of checking. Whoever starts from nothing
  goes on checking every signature there ever was, so somebody must keep them.
- **Not by default.** Were all nodes to forget, no newcomer could check.
- **No holes punched into the file.** They come in pages of 4 or 16 KB, save
  half at best, and differ between systems.

## What is built

1. **The block file in pieces** of a size that can be rewritten: `blocks.dat`
   goes on as the first of them, and nothing is converted.
2. **`--keep-signatures N`**: a piece whose blocks are all more than N deep is
   written again without signatures, 32 bytes in place of each (its hash, to
   which the header commits), sealed like every record, and put in the
   place of the old one in one step. After a crash there is the old one or
   the new one. N is at least 1,000.
3. Such a node says so (`/status`), answers "not found" for whole old blocks,
   and gives them without signatures at `/block/slim`. A wallet reads its
   history from those: it checks the same roots as before (it never checked
   the signatures in blocks, O3), and needs a fiftieth of the bytes.
4. A newcomer whose neighbours have all forgotten is told that.

## How it could go wrong, each to be a test

| Danger | Must be |
|---|---|
| A block without signatures comes from outside | Refused: only our own store makes them, and `encode` refuses to pass one on as whole. |
| A slim record changed on disk, or a file from elsewhere | Not covered by a seal: not taken. |
| A crash at any byte of the rewriting | The same chain at the next start. |
| Full disk during the rewriting | The old piece stays, the node goes on. |
| Somebody reads a block while its piece is replaced | Gets the block. |
| A fork deeper than N | Followed; payments that lost their signatures cannot go back to the pool, and are not put there. |
| `--full-check` | Says how many signatures are no longer there to check. |
| Damage in an old piece | Mended from a neighbour that has the block whole, without its signatures being written again. |
| Turned off again | What is forgotten stays forgotten, and nothing breaks. |

## Measured (`bench/forget.py`)

A block of 120 payments is 959 KB with signatures and 20 KB without. A year of
them: 3.0 TB or 63 GB. A file of 512 MB takes a few seconds to write again,
without the node's lock except for the last moment.

## The review before release

It found nine faults (C344 to C349 in `gaps.md`), one of them high: a damaged
block could not be mended any more once the first file had been written again.
The test for mending had only tried files without signatures. **When something
comes in two forms, each old test has to be run with both.**

A second review, of those fixes, found five more. `--full-check` left out what
it could not check, and the next ordinary start believed it again: a refusal
must outlast the run that made it. And the room kept free on the disk was ten
times what was needed, so that a nearly full disk was never helped.
