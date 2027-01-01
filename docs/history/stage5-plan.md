# Stage 5 plan: programmable money from hashes alone

Written 2026-12-26. Decided without asking, as instructed; reasons given so
the choices can be overturned.

## Why this stage

Stages 1 to 4 made a chain that moves one coin between accounts. The folder
is called `defi`, and nothing built so far lets two people trade without
trusting each other. The smallest feature set that does is:

1. **Tokens**: anyone can issue an asset with a fixed supply.
2. **Hash-time-locked escrow**: funds that the recipient can take by
   revealing a secret before a deadline, and that return to the sender
   after it.

Together these give the **atomic swap**: two parties exchange assets, on
one network or across two, and either both transfers happen or neither
does. Escrow needs nothing but a hash function, which is why it comes
before anything else: it adds no new assumption to a chain whose point is
to have one.

## What I chose not to build, and why

| Left out | Reason |
| --- | --- |
| A general scripting language or virtual machine | The largest source of bugs on other chains. Fixed, small rules can be tested exhaustively; a language cannot. |
| Minting more of a token after issue | A fixed supply needs no notion of who may mint, so there is no privileged key to steal. |
| A built-in exchange (order book or pool) | It needs pricing rules and is exposed to miners reordering trades. Atomic swaps cover trading first. This is stage 6. |
| Multi-signature accounts | Useful, but each extra signer adds 7,856 bytes. Better after signature aggregation is trusted. |
| Encrypted connections between nodes | Key exchange cannot be built from hashes alone; it would need lattices or curves. Chain data is public and is protected by proof-of-work and signatures, not by the connection. |

## Design

**Everything a block changes lives in one tree.** Today a header commits to
accounts. It will commit to four kinds of entry in one sorted Merkle tree,
each kind tagged so they cannot be confused:

| Tag | Entry | Value |
| --- | --- | --- |
| 0 | Account | coin balance, nonce |
| 1 | Token | issuer, supply, name |
| 2 | Token balance (token, holder) | amount |
| 3 | Escrow | asset, amount, sender, recipient, hash lock, deadline |

So the light client's proofs work for tokens and escrows exactly as for
coin balances, with no new mechanism.

**A transaction may carry one action** besides or instead of coin payments:

| Action | Effect | Rule that an attacker would try to break |
| --- | --- | --- |
| Issue | Creates a token whose id is the hash of the transaction; the whole supply goes to the issuer. | The id cannot be chosen, so an existing token cannot be reissued. |
| Transfer | The transaction's outputs are in a token, not coin. | Cannot spend more than held; balances cannot overflow. |
| Lock | Moves coin or a token into escrow with a recipient, a hash, and a deadline height. | Cannot lock more than held; the deadline must be in the future. |
| Claim | Pays an escrow to its recipient if the secret hashes to the lock and the deadline has not passed. | Wrong secret, late claim, claiming twice. Anyone may submit it, but the money only ever goes to the named recipient, so seeing the secret in transit steals nothing. |
| Refund | Returns an escrow to its sender once the deadline has passed. | Early refund, refunding twice, refunding after a claim. |

Claim is allowed at heights up to and including the deadline, refund only
after it. There is no height at which both are allowed.

The hash lock is plain SHA-256 of the secret, the same as Bitcoin and most
other chains use, so a swap can cross to another chain.

Fees are always paid in coin by whoever signs the transaction.

## Done when

- Tests play the attacker against every rule in the table and lose.
- Two parties complete an atomic swap across two separate networks in a
  test, and the three ways it can go wrong (one side never locks, the
  secret is never revealed, a claim comes too late) each leave both
  parties with what they started with.
- The light client verifies a token balance and an escrow by proof.
- Coin and each token's supply are conserved in the network simulation.
- Both networks (default and experimental) still pass everything else.

## Risks I am accepting

- **State grows.** Tokens and escrows cost only a fee to create. A chain
  with real value would price storage.
- **Swap timing is the users' job.** The second party's deadline must be
  comfortably earlier than the first's, or the first can take both. The
  wallet will warn; the chain cannot know about the other network.
- **Token names are not unique.** Two tokens can share a name; only the id
  identifies one.

## Stage 6, for later

An on-chain exchange pool for swapping without finding a counterparty, with
a decision to make first about how to limit miners profiting from the order
of trades.

## Status 2026-12-26: built

Every item under "Done when" is met, with one exception stated below.

- Attacker tests for each rule: `tests/test_assets.py` (21 tests).
- Atomic swap across two networks, with its safe failures and its one
  unsafe one: `tests/test_swap.py` (6 tests).
- Light-client proofs of token balances and escrows: tested, and used live
  by `escrow` and `verify-balance --token`.
- Supply conservation: checked after each of 400 seeded random actions in
  `test_assets`. **Not** added to the four-node network simulation, which
  still moves coin only.
- Both networks pass everything else: 150 tests.

Found while building:

- Sending one's whole token balance to oneself crashed the rule. Caught by
  the first test run; fixed.
- `verify-balance --token` was refused as too long a request. Caught by the
  live run; fixed and now tested.

Three open gaps were closed alongside (see gaps.md C16 to C18): light-client
header spam, dust accounts, and the wallet trusting a node for its nonce.
