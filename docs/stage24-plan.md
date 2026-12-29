# Stage 24: less to carry, and a window on the chain

## The gap

O59: what a node must hold grows for ever. Stage 23 put a price and a limit on
it. What is left is how much each entry takes in memory.

## What was measured

An account is 49 bytes. It took 570, then 290 (stage 23): the rest was Python's
own, an object for each entry and one for the branch above every two.

## What to build

Up to twelve entries that lie side by side are kept as one string of bytes.
The tree of hashes above them is worked out when it is asked for. **How it is kept
is not what it is:** roots and proofs stay as `spec.md` has them, so nothing
changes for others.

- 85 bytes an entry; ten million entries in 0.9 GB instead of 2.9.
- A change hashes the pack anew, some twenty hashes more. The worst block, 2,048
  changes, takes 0.19 s instead of 0.10.

## A window: `explore`

Until now the chain could be seen only through commands. Pages in a browser are
easier to read, and also a new way in: names of tokens are written by strangers.

- **A program of its own, not a part of the node.** A node that served pages would
  have more that anybody could attack. This one uses the wallet's own checks, so
  a node that lies is not repeated.
- One function makes every tag and escapes whatever is not a tag already. The
  browser is also told to run no script at all.
- It listens to this machine alone, only under its own name, and refuses what
  another web site asks for.
- The wallet's warnings (a chain that was replaced, an outdated program) are said
  once, in a terminal. On the page they stay.

## Not chosen

A database on disk (SQLite). It would end the growth in memory, but each of the
last 320 states must stay readable for the time that blocks can still be undone,
and a crash in the middle of a write must not leave half a state. That is
machinery many times the size of this, for a case that costs an attacker
2,200 rewards a gigabyte. It waits until somebody needs it.

## Done means

The root is compared with one made straight from the definition, after thousands
of random changes, across copies that went different ways, and with keys chosen
to lie side by side. The two judges agree. Twelve mistakes planted in the
pages (no escaping, any host, a green sign for an unknown chain) are all caught.

## A review

One reviewer found eight faults here and in the fixes before it, none of them High
(C390 to C397). The state held: 24 runs of 6,000 random changes each gave the same
roots and proofs as before. No text from the chain got into a page as anything but
text. What failed was what the pages leave out: a warning pushed off, a payment not
named. **A page that shows only what was checked must also say what was not.**
