# Stage 27: what happens to the people who were here before

Asked for: another round of strengths, weaknesses, new gaps and fixes.

## Where it stands

**Strong.** Stages 21 to 26 ran between a Mac and two Linux machines, in another
session: 36 payments in a row on a bad line, a split with a double spend, power cuts,
clocks five minutes wrong, all right. A second program judges every block.

**Weak.** Everything so far asked what an attacker does, or what a user does with one
version. Nobody had asked what the *change* to a new version does. And the program is
public now, so somebody may be running the old one.

## What came of asking

I started the old version, gave it a wallet and a payment, then started the new one on
the same folder, and let an old and a new node name each other.

| What | Before | Now |
|---|---|---|
| An old and a new node name each other | **Neither says a word. Each mines alone, and its owner takes it for one of the network.** A typing mistake in `--bits` does the same. | The new one names the neighbour and the likely reasons |
| All named neighbours are gone | Nothing is said, except during a claim | A warning after six minutes, or one minute after a start |
| A wallet at such a node | "mined, 6 blocks deep" | The same, and that the node is alone |
| The old folder | "check --bits, --spacing...", none of which can help | It says what it is, and that it was left alone |

The first is the one that costs money: whoever is paid on a chain of one node is paid
nothing.

What is *not* said: that a node was given no neighbours at all. The first node of a
network has none, and is meant to.

## A review as a stranger on the first day

An independent reviewer was given one part to play: a stranger with a cheap server and
a few addresses, on the first day of a public network with the default settings. Both
things found are High, and both had been there from the start.

1. **A chain made before the network began** (C416). The name was the hole: everything
   else in the first block is public. Its proposal, to refuse a change of chain that goes
   deep, was not taken: two halves of a network that were apart for an hour would then
   stay apart for good. A name nobody could know costs nothing.
2. **Six slow machines shut a node** (C417). An older fix had been tested with one
   address, because this Mac has one. *A test that cannot play the attack should say so.*
   The new tests pretend to have many.

Then I attacked my own fix, and got past it in ten minutes (C418): the places that could
not be taken were those where the node "works", and one kind of work was waiting in line.

## What is still open

The youngest hours of any chain (O60), and plain floods (O61).
