# Stage 30: a block that you know to be right

## The gap

O1 and O60: whoever has more computers than everybody else can write history anew, and a new node
follows the heavier history, because it has nothing else to go by. No rule of a chain can end that.
But people know things that a chain does not: "block 5,000 was this one, I saw it".

## What to build

**An anchor**: a height and a hash, from somebody the user trusts. No chain without that block is
followed past it, however much work is in it.

- `anchor` shows one, 100 blocks deep, out of a chain that the wallet has reason to believe.
- `--anchor HEIGHT:HASH` is said once, and holds for the node and the wallet from then on.
- It is not a rule of the network. Who has none, or another one, is on the same network.

## Decided, and why

- **A chain with the anchor comes before any without it, whatever the work.** To refuse a false
  block at that height is not enough: a false chain that ends below it breaks no rule, can be
  heavier, and a node would stay on it for ever.
- **Before a node has got to the anchor it says so, does not mine, and fetches no block of a chain
  that has not shown the anchor in its headers.**
- **A wallet believes nobody below the anchor**, not even its own node.
- **Another hash for the same height is an error**, not a change: one of the two is wrong, and only
  a person can know which. `--anchor none` first.
- **If the file that remembers it cannot be read, everything stops.** A protection that is gone
  must not look like one that holds.
- **The way to it is learnt backwards.** A header names the one before it by its hash, so from the
  anchor down each header is right or wrong at a glance, without a look at its work, whoever shows
  it. What is learnt stays learnt, and another neighbour can go on from there.
- **It is never set by itself.** A node that fixed its own past would split from the others for good
  after a long cut of the line, and whoever could cause such a cut could split a network with it.

## What it does not do

It says nothing about blocks after it: there, work decides as ever. It is worth what the person
is worth who gave it, and the way on which it came. One given too early, and then undone, keeps its
user off the real chain, with a message that says so.

## How it went

- **Played with real programs:** a rival mined a chain of its own with more work, on two real nodes. A new
  node without an anchor went over to the rival. One with an anchor stayed on the real chain.
- **My first draft would have been useless on a long chain.** A new node read every header up to the
  anchor, with its work, and did so again for each 5,000 blocks that it fetched; and since such a
  look may take half an hour at most, a node far enough behind would never have fetched one
  block. All tests passed, for their chains have 30 blocks. Reading backwards, 300,000 headers
  take 1.4 seconds to check and 9.6 MB to remember.
- **A reviewer found no way past an anchor, and nine faults around it.** The worst: a false chain that
  is not followed could still stop the mining and all payments, by what its last block *said*
  (C435). I had asked "which chain is followed?" and not "what else is believed of the others?".
  The most ordinary: whoever says `--anchor` before their very first command, `wallet-new`, lost it
  without a word (C438).
- **Planted mistakes:** 50. Those that no test noticed got one, or were lines that did nothing (one).
