# Stage 23: what a block may leave behind for ever

## Where we stand

Strong: signatures, blocks, forks, restarts, swaps; two judges that agree on
the rules. Weak: what each node must hold for ever grows as fast as somebody
likes, and almost for nothing (O59). Measured: 550 bytes for an account, 2,048
accounts in a block for 4% of its reward, 9.7 GB a day on every node.

## The gap, thought through

A price alone does not bound growth: whoever mines has coin. So a price and a
limit, and less memory for each.

1. **A new account costs what any other new entry does.** `entry_cost` is burned
   for it, by whoever sends the payment, claim or refund that makes it. A miner's
   own account stays free: it takes a whole block to make one.
2. **A limit.** It took three forms to find one that cannot be abused:
   - *So many new entries in a block.* Two payments of 32 use it up for 1.3% of a
     reward, and nobody else can open an account or lock anything.
   - *So many new entries for each transaction.* Those who are to get tokens can
     empty their entries first and so make somebody else's gift impossible;
     so can whoever sends the giver one token.
   - *One payment opens at most four accounts; one gift of tokens goes to at most
     four others, whatever they hold.* The first can only become truer, the
     second does not depend on the state at all.
3. **Half the memory for each.** An entry is held as its bytes alone, not as
   bytes, numbers, path and hash side by side: 290 bytes for 570.

Together: from 9.7 GB a day to 0.6 at most. A gigabyte took some 36 block
rewards, which stayed the attacker's own; now it takes some 700, and they are
burned. It still grows, for ever:
the end of that is a state on disk, which is another stage (O59).

**A limit is a thing that somebody can use up. Ask who, and whom it then stops.**

## What it changes for others

- These are different rules, so `RULES_VERSION` rises and the network is another
  one. A folder from before is refused, not misread.
- The wallet says that a payment opens an account and what that costs, and counts
  it wherever it asks "can this be paid?", swaps above all: an escrow for
  somebody without an account must hold enough for them to claim it.
- `docs/spec.md` first, then the checker by its own author from the text, then
  the two judges.

## Done means

The attack is played under the rules of before and of after, with the entries and
the coin counted. Nobody but the sender can end what the limit allows.
The two judges agree, and planted slips in the new rules are found.

## Two reviews of stages 21 to 23

They found nothing in the rules, the state or the pool: no way to cheap growth,
no coin from nothing, no payment that others can block. In the wallet, the node's
warnings and the second judge's tools they found sixteen faults, none High (C374
to C389), four of them older than these stages.

**What they have in common: a new cost was put into the rules, and not everywhere
where costs are counted.** Payments that wait, drafts, claims, higher fees for a
claim, what is said to the user, the last check of the long run: each had its own
sum. When a rule gets a new term, look for every place that adds up the old ones.

And a tool that judges must say "I cannot tell" when it cannot. `from_node` found
nothing wrong with a node that showed nothing.
