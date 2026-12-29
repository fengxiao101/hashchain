# The rules of a hashchain network

What makes a block valid, down to the byte. It is written so that a checker
can be made from this text alone, by somebody who has not seen the program;
`checker/` holds one that was. Where the two disagree, one of three is wrong:
the program, the checker or this text, and that is worth knowing.

Left out: the experimental networks (`--aggregate`), and all that is a node's
own choice (which payments it keeps, whom it asks, when it says that a block is
dated too far ahead).

## 1. Notation

- `u8`, `u32`, `u64`: unsigned, big-endian, 1, 4 and 8 bytes. `||` joins bytes.
- "32 bytes" of anything are written as they are.
- `H(label, data) = SHA-256("hashchain/v1/" || label || 0x00 || data)`, labels
  in ASCII.
- `/` with `floor` is exact division of whole numbers, rounded down (toward
  minus infinity, where a number can be negative).
- All that is read must be read to the end: bytes left over make it invalid, and
  so does anything too short.
- **Merkle root** of a list of byte strings: of none, `H("merkle-empty", "")`;
  of one, `H("merkle-leaf", x)`; of `n > 1`, with `k` the largest power of two
  smaller than `n`, `H("merkle-node", root(first k) || root(the rest))`.

## 2. A network

| Name | Range | Command line |
|---|---|---|
| `name` | UTF-8 text, of any length, with any characters | `--network` |
| `difficulty_bits` | 4 to 240 | `--bits`; 12, or 20 without memory |
| `block_seconds` | 2 to 86,400 | `--spacing`; 10 |
| `retarget_window` | 2 to 1000 | 17 |
| `reward` | 0 to 2^53 | 50,000,000 |
| `halving_interval` | 1 to 2^32 | max(1, floor(126,230,400 / block_seconds)) |
| `max_txs` | 0 to 10,000 | 64 |
| `min_new_account` | 0 to 2^53 | 1,000 |
| `entry_cost` | 0 to 2^53 | 10,000 |
| `max_new` | 0 to 32 | 4 |
| `genesis_time` | 0 to 2^40 | 1,798,243,200 |
| `memory_mb` | 0, 1, 2, 4, 8, 16, 32, 64 | `--memory`; 2 |
| `rules` | 3 or 4 | `--rules`; 4 |

`rules` is the edition of the rules that the network goes by. Edition 4 has vaults
(section 8). Otherwise the two differ in the network's id and the first byte of a header only.

`2 * reward * halving_interval` must be below 2^64.

    chain_id = H("chain", u32(5) || name || 0x00 || u32(difficulty_bits)
                 || u32(block_seconds) || u32(retarget_window) || u64(reward)
                 || u64(halving_interval) || u32(max_txs)
                 || 0x02 "min-new-account" u64(min_new_account)     if not 0
                 || 0x03 "entry-cost" u64(entry_cost)               if not 0
                 || 0x04 "genesis-time" u64(genesis_time)           if not 0
                 || 0x05 "memory-mb" u64(memory_mb)                 if not 0
                 || 0x06 "max-new" u64(max_new)                     if not 0
                 || 0x07 "rules" u64(rules)                         if not 3)

    initial_target = 2^(256 - difficulty_bits) - 1
    easiest_target = min(2^252 - 1, 2^(264 - difficulty_bits) - 1)

## 3. Keys and addresses

| Suite | Signature | Public key | Signature |
|---|---|---|---|
| 1 | SLH-DSA-SHA2-128s | 32 bytes | 7,856 bytes |
| 2 | SLH-DSA-SHA2-192s | 48 | 16,224 |
| 3 | SLH-DSA-SHA2-256s | 64 | 29,792 |
| 5 | several of the above | a policy | see below |

FIPS 205, pure (not prehashed), with an empty context. Suite 4 is refused here.

A **policy**: `u8(m) || u8(n)`, then `n` times `u8(suite) || public key`, with
`1 <= m <= n <= 8`, suites 1 to 3 only, and the entries (suite byte and key,
compared as bytes) strictly rising. Its signature data is exactly `m` times
`u8(position) || signature`, positions counted from 0 in the policy and strictly
rising, each signature as long as that member's suite says.

    address = H("address", u8(suite) || public key or policy)

## 4. A transaction

    body = u8(2) || chain_id || u8(suite) || public key or policy
           || u64(nonce) || u64(fee) || u64(expires)
           || u8(number of outputs, at most 32)
           || for each output: 32-byte address || u64(amount)
           || action
    transaction = body || signature data

| Action | Bytes |
|---|---|
| none | `0x00` |
| issue | `0x01 u8(length, at most 16) name u64(supply)` (any bytes, also none, make a name) |
| transfer | `0x02 token` |
| lock | `0x03 asset u64(amount) recipient hashlock u64(deadline)` |
| claim | `0x04 escrow 0x20 secret` (the secret is 32 bytes) |
| refund | `0x05 escrow` |
| order | `0x06 token u8(side: 0 or 1) u64(amount) u64(least)` |
| deposit | `0x07 token u64(coin) u64(tokens) u64(least)` |
| withdraw | `0x08 token u64(shares) u64(least coin) u64(least tokens)` |
| vault | `0x09 asset u64(amount) rescuer u64(delay)` |
| ask | `0x0A vault u64(amount) to` |
| pay | `0x0B vault` |
| rescue | `0x0C vault` |

Tokens, escrows, vaults, assets, recipients, rescuers, `to` and hashlocks are 32 bytes; an asset of 32
zero bytes is coin. Side 1 sells coin, side 0 sells the token.

    txid    = H("tx", body)
    signed  = "hashchain/v1/txsig" || 0x00 || body
    sender  = address(suite, public key or policy)

It is authorised if every signature in it is good for `signed` under its key.

## 5. A block

    header = u8(rules) || chain_id || u64(height) || previous block's hash
             || tx_root || wit_root || state_root || u64(timestamp)
             || target (32 bytes, big-endian) || miner's address || u64(nonce)
    block  = header || u32(number of transactions) || the transactions

    hash     = H("block", header)
    tx_root  = Merkle root of the txids
    wit_root = Merkle root of H("witness", signature data) of each transaction

**The first block** (height 0) is not mined: previous hash and miner are zeros,
no transactions, `state_root` of the empty state, timestamp `genesis_time`,
target `initial_target`, nonce 0.

Every other block is valid if its parent is, and:

1. It is at most 1,000,000 bytes long and has at most `max_txs` transactions.
2. Its first byte is the network's `rules` and its chain id is the network's. (No network
   changes its rules on the way yet. When one does, the new ones begin at a height.)
3. `height` is the parent's plus one, `timestamp` is greater than the parent's.
4. `target` is the one that section 6 gives, and the work is done.
5. Both roots are those of its transactions.
6. Its transactions, applied in order as section 8 says, are all valid, then
   the trades are settled, then the miner is paid, and `state_root` is the root
   of what results.

A block is its header: its hash covers nothing else, and both roots tie the
rest to it. Bytes that begin with a known block's header and go on differently
are no block. When a block may be dated too far ahead is each node's own rule,
not one of these; a block dated 2^64 - 1 can have no child.

The chain that counts is the valid one with the most work, the sum over its
blocks after the first of `floor(2^256 / (target + 1))`. Of two with the same,
a node stays with the one it had first.

## 6. Work and difficulty

Without memory the work of a block is done if its hash, as a big-endian number,
is at most `target`. With `memory_mb = M` it is this number instead:

    mixed  = scrypt(password = header, salt = "hashchain work",
                    N = 1024 * M, r = 8, p = 1, 32 bytes)       (RFC 7914)
    number = H("work", hash || mixed)

(`damped` never comes near `expected / 2`: blocks are at least a second apart,
and only a quarter of the difference counts. With `block_seconds` = 1,
`actual` could never be below `expected`, and the difficulty never rise. So
`block_seconds` is at least 2.)

The target of a block whose parent has height at most `W = retarget_window` is
`initial_target`. Otherwise, over the parent and the `W - 1` blocks before it:

    total    = the sum of their W targets
    actual   = parent's timestamp - timestamp of the block W before the parent
    expected = W * block_seconds
    damped   = expected + floor((actual - expected) / 4)
    damped   = max(floor(expected / 2), min(2 * expected, damped))
    target   = max(1, min(easiest_target, floor(floor(total / W) * damped / expected)))

## 7. The state

A set of entries. Each has a key, whose first byte says what it is, and a value.

| Entry | Key | Value |
|---|---|---|
| account | `0x00 address` | `u64(balance) u64(nonce)` |
| token | `0x01 token` | `issuer u64(supply) u8(length) name` |
| token balance | `0x02 token holder` | `u64(amount)` |
| escrow | `0x03 escrow` | `asset u64(amount) locker recipient hashlock u64(deadline)` |
| pool | `0x04 token` | `u64(coin) u64(tokens) u64(shares)` |
| pool shares | `0x05 token holder` | `u64(shares)` |
| vault | `0x06 vault` | `asset u64(amount) owner rescuer u64(delay) u64(asked) to u64(ready)` |

Token balances and pool shares of zero are not in the state: an entry that comes
to zero is removed. An account, once there, stays, also with nothing in it.

**The root.** Each entry has a path, `H("state-path", key)`, 256 bits read from
the highest. The hash of a set of entries at a depth `d` (from 0):

- of none: 32 zero bytes;
- of one: `H("state-leaf", key || value)`, whatever the depth;
- of more: `H("state-node", left || right)`, where `left` is the hash, at depth
  `d + 1`, of those whose bit `d` is 0, and `right` of those where it is 1.

    state_root = H("state", u64(number of entries) || hash of all at depth 0)

## 8. A transaction in a block

Let `height` be the block's. "There" means: in the state as the transactions
before this one in the block have left it (so a pool that one of them opened is there). If any rule
fails the block is invalid. No amount that is written into the state, here or in
section 9 and 10, may pass 2^64 - 1; one that would makes the block invalid.
Sums on the way there may be of any size.

**All of them.**

- `chain_id` is the network's; suite 1, 2, 3 or 5; the signature data is good.
- With no action, or a transfer: at least one output. With another action: none.
- Every output's amount is at least 1.
- `expires` is 0 or at least `height`.
- `nonce` equals the sender's account's (0 if there is no account there).
- `income`: for a claim, refund, pay or rescue that pays coin to the sender, that amount; else 0.
- The sender has an account there, or `income` is above 0.
- `spent` = fee + (with no action: the sum of the outputs) + (locking coin, or
  putting it in a vault: the amount). `spent <= balance + income`.
- If the sender has no account there, `income - spent >= min_new_account + entry_cost`.
- The sender's account becomes `(balance + income - spent, nonce + 1)`.

Then, by kind:

**Payment (no action).** Each output is added to its address's account, in
order. If that address had no account there and no earlier output of this
transaction went to it, the amount must be at least `min_new_account`.

**Issue.** Supply at least 1. The token is `H("token", txid)`. New entries: the
token `(sender, supply, name)`, and a token balance of the whole supply for the
sender.

**Transfer.** The token is there. The sum of the outputs leaves the sender's
balance of the token, which must hold it; each output is added to its address's.

**Lock.** Amount at least 1, `deadline > height`. If the asset is a token, it is
there, and the amount leaves the sender's balance of it. If it is coin, the
recipient has an account there or the amount is at least `min_new_account +
entry_cost`. New entry: escrow `H("escrow", txid)` with `(asset, amount, sender, recipient,
hashlock, deadline)`.

**Claim.** The escrow is there, `SHA-256(secret)` (plain, with no label) is its
hashlock, `height <= deadline`. The amount goes to the recipient, whoever sent
the claim. **Refund.** The escrow is there, `height > deadline`. The amount goes
to the locker. In both the escrow is removed; coin that goes to the sender is
the `income` above and not added again; `min_new_account` is not asked of an
account that this opens for somebody other than the sender.

**Vault, ask, pay, rescue.** Only if `rules` is 4; with 3 a transaction with one of these is not
valid.

- *Vault.* Amount at least 1, `1 <= delay <= 2^32`, and the rescuer is not the sender. If the asset
  is a token, it is there, and the amount leaves the sender's balance of it. If it is coin, the
  amount is at least `min_new_account + entry_cost`, whether or not the rescuer has an account. If
  it is a token, the rescuer has an account there. New entry: vault `H("vault", txid)` with
  `(asset, amount, owner = sender, rescuer, delay, asked = 0, to = zeros, ready = 0)`.
- *Ask.* The vault is there and the sender is its owner. The amount is at most what the vault
  holds. It is 0 if and only if `to` is 32 zero bytes. (An ask of 0 is valid also when nothing was
  asked.) If the asset is coin and the amount is not 0: when `to` has no account there, the amount is
  at least `min_new_account`; and what the vault holds less the amount is 0 or at least
  `min_new_account + entry_cost`. A token may be asked for in any amount. The vault's `asked` and `to` become these,
  whatever they were, and its `ready` becomes `height + delay`, or 0 if the amount is 0.
- *Pay.* The vault is there, the sender is its owner, `asked` is not 0, `height >= ready`. That
  amount goes to `to`, and leaves the vault.
- *Rescue.* The vault is there and the sender is its rescuer. All it holds goes to the sender.

For pay and rescue: coin that goes to the sender is the `income` above and not added again; coin
for somebody else is added to their account, and `min_new_account` is not asked of one that this
opens; a token is added to the receiver's balance. A vault that then holds nothing is removed. Of
one that holds some still, `asked`, `to` and `ready` become zeros.

**Order, deposit, withdraw.** The token is there. An order: amount and least at
least 1. A deposit: coin and tokens at least 1. A withdrawal: shares at least 1.

- *If the token has no pool there*, only a deposit is valid. With
  `s = floor(sqrt(coin * tokens))`: `s > 1000`, and `s - 1000 >= max(1, least)`.
  Coin and tokens leave the sender. New entries: the pool `(coin, tokens, s)`,
  and `s - 1000` pool shares for the sender. This deposit is done, and has no
  part in section 9.
- *Otherwise*, what is offered leaves the sender at once: an order's coin or
  tokens, a deposit's both, a withdrawal's shares. The sender must have it. Of
  the entries that settling may have to make for the sender (the token balance;
  for a deposit or withdrawal also the pool shares), those that are not there,
  before this transaction, are its *new* ones: `entry_cost` for each is set
  aside from the sender's coin, which must hold that as well.

**The cost of entries.** Last, comparing the state before and after the whole
transaction (all of a token sent to oneself makes nothing new), for each entry
of any kind, accounts too, that this transaction puts in the state and that was
not there before it, `entry_cost` leaves the sender's balance and goes to
nobody. The balance, as all the above has left it, must hold that. (What is set
aside for a trade is not this: it is used or given back in section 9.)

**How many accounts, how many others.** If `max_new` is not 0: the different
addresses that a payment (no action) pays and that have no account there may be
at most `max_new`; and so may the different addresses, other than the sender's,
to which a transfer gives the token, whether or not they hold any. (All other
kinds add at most two entries. An account is never removed, so on one chain
nobody but the sender can make a transaction break this rule that did not.)

## 9. Settling the trades

After the last transaction, for each token traded in the block: first all its
orders, then all its withdrawals from the pool that leaves, then all its deposits
to the pool that leaves. Write the pool as `(C, T, S)`.

**Orders.** Sort them by sender's address, then side (0 before 1), then amount,
then least; this place in the list decides between equals below. (Two alike in
all four come to the same whichever is first.) An order
*brings* `b = floor(amount * 997 / 1000)`. One with `b = 0` does not trade. A
buyer (sells coin) has the limit `b / least`, a seller `least / b`: exact
fractions, coin for one token.

Repeat, with the orders that are still in:

1. If none are in, nobody trades and the pool stays as it was. Stop.
2. For a price `x` let `f(x) = (C + sum of b of buyers with limit >= x) /
   (T + sum of b of sellers with limit <= x)`. Take the distinct limits in
   rising order. Let `over` be the first with `over >= f(over)`, and `under` the
   one before it. Either may be missing.
3. If there is an `over` and `f(over) = over`: the price is `over`; the buyers
   with limit `>= over` and the sellers with limit `<= over` trade whole; nobody
   is on the edge.
4. Else the buyers with limit `>= over` (none if it is missing) and the sellers
   with limit `<= under` (none if missing) trade whole. Let `p = (C + b of those
   buyers) / (T + b of those sellers)`.
   - If there is an `under` and `p < under`: the price is `under`, and the buyers
     whose limit is `under` are on the edge.
   - Else if there is an `over` and `p > over`: the price is `over`, and the
     sellers whose limit is `over` are on the edge.
   - Else the price is `p` and nobody is on the edge.
5. With somebody on the edge, let `C'` and `T'` be C and T plus what those who
   trade whole bring. The room is `floor(T' * price) - C'` for buyers,
   `floor(C' / price) - T'` for sellers. Go through the edge by rising `b`, then
   by place:
   - if nobody has traded in part yet and `b <= room`: it trades whole, and the
     room shrinks by `b`;
   - else if nobody has traded in part yet, and the room is not 0, and with
     `got = floor(room * least / b)` and `used = floor(got * amount / least)` it
     is true that `got >= 1` and `used * least >= got * b`: it trades in part,
     gives `used` and gets `got`;
   - else it is too late.
6. Who trades whole gives the whole amount and gets `floor(b / price)` tokens or
   `floor(b * price)` coin.
7. Let `C''`, `T''` be C and T plus all that is given, less all that is got.
   - If nobody was too late, and `C'' >= 1`, `T'' >= 1` and `C'' * T'' >= C * T`:
     that is the outcome, and the pool is `(C'', T'', S)`. Stop.
   - If nobody was too late but that does not hold, the one who traded in part is
     taken out (there is one: without a trade in part, step 7 always holds).
     Otherwise all who were too late are. Begin again at 1.

What an order did not use goes back to its sender; one that did not trade gets
back all.

**Withdrawals.** Each of `s` shares, all reckoned from the same pool, comes to
`floor(s * C / S)` coin and `floor(s * T / S)` tokens. If either is less than it
named, or both are 0, its shares go back. The others' coin, tokens and shares
leave the pool.

**Deposits.** Each of `c` coin and `t` tokens, all reckoned from the same pool,
makes `m = min(floor(c * S / C), floor(t * S / T))` shares. If `m < max(1,
least)`, all goes back. Else it takes `ceil(m * C / S)` coin and
`ceil(m * T / S)` tokens, and the rest goes back. The others' takings and shares
are added to the pool.

**Paying out.** In the order the trades have in the block, of whatever token, each
sender gets the
coin, tokens and shares that came of it and came back. If that makes an entry
which is not in the state at that moment and was one of this trade's *new* ones,
it costs `entry_cost`. (An entry that was there, was emptied and is made again
costs nothing: it was not new.) What was set aside for it, less that, is added to the
sender's coin.

## 10. The miner

Last, `floor(reward / 2^floor(height / halving_interval))` (0 from 64 halvings
on) and all fees are added to the account of the miner's address, which is made
if it is not there, even with nothing.
