# Stage 17 plan: rules that can change, and what comes next

## Where it stands

**Strong.** Signatures and commitments rest on hashes alone. No open gap lets
a stranger take money at the default settings, as far as nine tenths of the
work on this project, which was attacks on it, could find. A wallet takes no
node's word. Every closed gap has a test that failed on the code before it.

**Weak.**

- One program, written and attacked by one author (with reviewers who are
  copies of that author). Nobody outside has looked. That is the largest
  risk here, and no stage of this kind lowers it.
- Python: about as many payments a second as signatures it can check.
- A wallet trusts proof-of-work for what is in blocks (O3).
- Money features draw the faults now. In stage 16 the consensus rule had one
  serious fault; the wallet's words and stops had eleven.

**Mistakes of the last round, and what is done differently.**

| Mistake | From now on |
|---|---|
| A sentence in a plan ("an order that is left out has no effect on anybody") had a test that removed all such orders at once, and so could not fail. | Each claim is tested one element at a time as well as all at once. |
| A limit ("least shares") was trusted to limit a loss it does not bound. | For each number a user names: play the worst case that it allows, and print that. |
| A fix for lost payments (C282) opened two new gaps (C290, C291). | Whatever is kept needs, on the day it is written: a bound, who can fill it, and what they pay. |
| No review asked what happens when a disk dies (C293). | Once a round, walk through the life of a user and of an operator, not of an attacker. |

## New gaps found by that walk

| # | Gap | Severity |
|---|---|---|
| N1 | **No rule can ever be changed.** The version of the rules is part of the network's id, so any change is another network, and every coin on the old one is stranded. If a flaw is found in SLH-DSA, or in these rules, there is no way out. | High, and only cheap to close before anybody uses it |
| N2 | A node that meets blocks made by newer rules calls them invalid and turns from its peers. Its operator and its wallets are told nothing, and go on being paid on a dead branch. | High once N1 is closed |
| N3 | The index of blocks lives in memory: 1 GB for each year (O20). | Medium |
| N5 | Nothing shows who paid an address. | Medium: people would believe a node's word for it |
| N4 | An operator learns of trouble only by reading `/status`. | Low |

## 1. Rules that change at a height (N1, N2)

- The first byte of a header says which **edition** of the rules the block
  follows. The network's id stays what it was at the start.
- Each release holds a schedule: from height H on, edition E. A block of
  another edition than the schedule says is not valid, for nodes and for
  light clients alike.
- A block of an edition **later than any this software knows**, with the work
  its height demands, is neither valid nor a fault. The peer is not left
  alone for it. The node keeps its own chain and says loudly that others have
  gone on. It stops mining, and wallets that ask it are told not to rely on
  a payment, once that branch has more work than its own.
- What it must not become: a way to stop nodes with one odd block. The alarm
  needs more work than our own chain has, which is what replacing the chain
  would need as well.
- Tried with a second edition on a test network: old and new nodes together,
  through the change, with payments waiting across it; a lone attacker who
  makes blocks of an unknown edition; a wallet with an old release.

## 2. Who paid me? (N5)

Found while 1 was being reviewed: a wallet could send, trade and swap, and
had no way to show who had paid its owner. `balance` gives a sum. A shop
cannot work with that, and asking a node would mean believing it.

`history ADDRESS` reads whole blocks and checks each against a header that
the wallet has checked. What it lists is tested against the balances that the
chain keeps, over random chains with every kind of payment.

## 3. The block index in less memory (N3)

Measured: 265 bytes for each block, of which 77 are needed. Now it is 101.

What takes the room is Python's objects, so arrays of bytes will do, and no
second file on the disk that could disagree with the first after a crash.

## Order

1 and its review come first and are merged alone. 2 and 3 follow together.
