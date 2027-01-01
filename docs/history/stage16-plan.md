# Stage 16 plan: an exchange on the chain

Reviews seventeen to twenty found nothing high. That was the condition.

## What it is for

Coin for a token without finding somebody who wants the opposite. Today it
takes two escrows and a counterparty.

## What usually goes wrong with these, and what is done about it

| Attack elsewhere | Here |
|---|---|
| A miner puts a purchase before yours and a sale after it ("sandwich"). It is what users of such exchanges lose most by. | **Everybody in a block trades at one price.** The order of payments in a block changes nothing, so within one there is no before and after. Across two blocks it can still be done, for at most what the user's limit allows (O51). |
| An order whose price has moved away fails, is never mined, and has held its place in the queue for nothing. (Our own rule since C70: no crowd that can only partly be paid.) | An order is valid whatever the price. If its limit is not met it is mined, pays its fee, and gives everything else back. |
| A pool is opened, or its price pushed, just before somebody looks, and set right after they traded. No limit helps, for it is reckoned from the false price. | The wallet looks at the pool of up to 60 blocks ago too, and asks if the price has moved by more than 3%. A deposit must fit the pool's price, and `--open` opens or does nothing. |
| Rounding, a little at a time, takes the reserves away. | Every division rounds toward the pool. What the two reserves multiply to, per share, never falls. Tried for all small cases. |
| Who opens a pool gives themselves one share, makes it dear by a gift, and the next one's deposit rounds to nothing. | Nobody can give a pool anything but by a deposit. The first 1,000 shares belong to nobody, for ever. A deposit names the least it accepts. |
| The pool is used as a price for loans, and pushed for one block. | Nothing on this chain reads the price. |
| A pool emptied to nothing, and dividing by it. | It cannot be: those 1,000 shares stay. |
| A reserve that is not what the pool holds. | The soak and the random histories add up every coin and every token, pools included. |

## The price

A pool holds X coin and Y of a token. In one block A coin and B tokens are
offered to it (after the fee of 0.3%, which stays in the pool). All trade at

    price = (X + A) / (Y + B)      coin for a token

That leaves X·Y exactly what it was, whatever A and B are, and buyers and
sellers in one block trade with each other first. An order says the least it
accepts for the whole; that makes a limit to the price. Raise the price and
fewer buyers and more sellers stay, which lowers the price above: the two
meet in one place. That is the block's price, and there is only one.

If they meet on somebody's very limit, there is room for a part of those who
named it. The smallest go first, then by address; the last may trade in part,
and what it did not use comes back.

**What the first review found.** At first orders were all or nothing, and
those on the limit were left out together. So a huge order with the victim's
limit, which got all of it back, kept the victim out for one fee. "An order
that is left out has no effect on anybody" was written here, and my test of
it took all the idle orders away at once, never the one that had pushed the
other out. Now each is taken away alone. (Whole units spoil this in pools of
less than about 100,000 units: O53.)

What stays possible, and is said to the user: a miner sees the orders and may
leave one out; and anybody may trade in the block before or the same one, and
back in the next (O51). A user never gets a worse price than they named.

## Rules

- One pool for each token, coin on the other side. Never deleted.
- Three actions: ORDER (sell coin or the token, the least accepted), DEPOSIT
  (coin, tokens, least shares), WITHDRAW (shares, least of each).
- Each takes what it offers from its sender when its turn comes, and is
  settled after the last payment of the block: orders at one price, then
  withdrawals, then deposits. No order among them can matter.
- The storage cost of an entry that the settlement may open is set aside
  with the rest, burned if it was needed and given back if not.
- `RULES_VERSION` 4: another network.

## Steps

| # | Step | Done when |
|---|---|---|
| 1 | `exchange.py`: the price and the shares, whole numbers only, nothing else in it | every small case tried; an independent, slow, obviously right version agrees |
| 2 | State entry, actions, settlement in `chain.py` | supply exact in random histories; order in the block changes nothing |
| 3 | The queue: an order can always be paid | `pool.check` in `test_always` |
| 4 | Light client and wallet: `pool`, `order`, `deposit`, `withdraw`; the wallet works out itself what an order got, from proofs | a lying node is caught |
| 5 | The soak trades | supply exact after kills |
| 6 | Reviews until one finds nothing high | |
