# Stage 18 plan: send only what is lacking

## Where we stand

**Strong.** Signatures rest on SHA-256 alone. Every balance is provable from
headers. Every kind of liar tried so far loses, and each test for it fails on
the code without the check. Rules can change without a split.

**Weak.** Hash-based signatures are large (8 to 30 KB against 64 bytes), and
until now nothing was done about what that costs *between* nodes. All network
tests ran inside one machine, where a line has no width.

**A mistake of the past.** `bench/soak.py` was called a network test. It never
had a slow line in it. `bench/lines.py` has: 0.2 s of delay, 250 KB/s, 3% of
the connections broken in the middle, and the network cut in two for a time.

## What the first look showed

Every node sent every block and payment, whole and in hex, to all its
neighbours, those who had it too. Five nodes carried 799 MB for 9.4 MB of
blocks; 41% of what was mined was lost to blocks that came first. On a line
narrower than about 100 KB/s a node **could never get a full block at all**:
it did not fit in the 20 seconds an exchange may last, and each try began
from the start.

That is a question of security, not of comfort: work lost to delay is work
that does not protect the chain, and it favours whoever has the best line.

## What is built

1. A block goes as its header and the marks of its payments (a mark names
   the exact bytes, signature included). Who lacks some asks for them.
2. Payments are offered by mark, and sent on request.
3. Catching up near the tip works the same way, in parts that get smaller
   until the line can carry them; what came is kept.
4. A block that comes from several sides at once is asked for once. Whoever
   asks to be asked and then stays silent can delay it once, by 0.05 s for
   each payment that is lacking, a tenth of the block time at most (O55).
5. Older releases know none of this and get everything whole.

Nothing of it is believed: a block put together goes through the same door as
one that came whole. `tests/test_relay.py` has the liars, and each check was
taken out once to see that a test notices.

## What the review of it found

Six faults (C333 to C338), one of them high: *having seen* a payment was
taken for *having* it. Two came from the same habit: an answer of "fine" that
did not say how much of the message had been dealt with. All were found
before release, by somebody who had not written it.

A second review, of the fixes, found four more (C339 to C342), three of them
high. Three came from one rule added in between, "ask for each payment from
one neighbour at a time". Measured, it had saved next to nothing. It was taken
out, not mended: **what does not earn its place is a place for faults.**

## Next

- Done as well: liars for `/peers` and `/hello` (`tests/test_liars_peers.py`).
- Start-up time (O20): 0.12 ms for each empty block, six minutes for a year.
  Not worth a risk now.

# Carried over from the plan before: whatever strangers show

## What stage 17 taught

- The worst fault of the round (C306, one block shown 500 times) was in code
  that three reviews had passed and that was already merged. It was found by
  writing a test for something else. The random worlds had liars, but none
  who repeated themselves.
- So: **for each kind of thing a stranger can send, a machine tries every way
  of bending it**, and what it may achieve is written down as a number that
  follows from the work or the money it spent. `tests/test_liars.py` does
  this for headers, blocks and `/status`, and breaks the code of that morning
  in 21 of 140 worlds.

## The same for the rest

| What strangers send | What the most is that it may do |
|---|---|
| Payments (`POST /tx`) | Cost us one signature check each, and only up to the strike limit; hold no place in the pool that was not paid for. |
| Blocks (`POST /block`) | The same work as sync allows; nothing kept of what is refused. |
| Proofs (`/proof`) | Nothing. A bad one is refused, another node is asked. |
| Fees (`/fees`) | Move the fee between the wallet's own least and most. |
| Addresses (`/peers`, `/hello`) | Fill their own share of the table (O28). |
| Kept signatures (`/witness`, experimental) | Nothing but a failed audit that says so. |
| Drafts and paper sheets, read from a file | A clear refusal. |

Each becomes a kind of liar with its limit asserted, and each must break the
code when one of its checks is taken out. That is how a liar is known to be
worth something.

## Then

- A first run by somebody who has never seen this: install, start, pay, look
  at the history, back up, restore, all from the README alone, on a clean
  copy. What is not clear there is a fault like any other.
- Start-up time (O20): 0.1 to 0.4 ms for each block. A year takes minutes.
