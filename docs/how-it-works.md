# How it works

## The signature

**The exact method** is SLH-DSA-SHA2-128s, defined in
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) and previously known as
SPHINCS+. `SHA2` means it uses SHA-256, `128` is the security level, and `s` is the
version with smaller signatures.

OpenSSL does all the signing and checking, so this project contains no homemade
cryptography.

An SLH-DSA key is not one key but 2^63 small ones, all generated from a single
secret and tied together by trees of hashes. The public key is only 32 bytes and
contains the hash at the very top.

```mermaid
flowchart LR
    P["Hash of<br/>the payment"] --> K["Picks 1 of 2^63<br/>small keys"]
    K --> R["Reveals 14 of its<br/>57,344 secrets"]
    R --> L["Hashes up through<br/>7 layers of trees"]
    L --> T["Top hash must match<br/>the public key"]
```

1. **Pick.** The wallet hashes the payment. The result decides which small key is
   used, and which 14 of its secrets.
2. **Reveal.** The signature contains those 14 secrets, plus the hashes needed to get
   from them to the top.
3. **Check.** Anyone can redo the hashing. If it ends at the hash in the public key,
   the signature is valid.

**Why it is hard to forge:** a different payment picks different secrets, and an
attacker can only know their hashes. Finding the secrets would mean running SHA-256 backwards.

**Why the wallet keeps no records:** each small key is safe to use a few times. With
2^63 to pick from, using one too often is extremely unlikely.

**Why it is large:** the 14 secrets and their paths take 2,912 bytes, the 7 layers of
trees take 4,928, and a random value takes 16. That makes 7,856.

## A payment, step by step

A payment contains the network's ID, the sender's public key, a counter, the fee, the
last block it may be mined in, and the recipients. The signature covers all of it.

1. **The wallet** gets the sender's balance and counter, sets the last block (120
   blocks ahead by default), and signs.
2. **A node** does the cheap checks first: the right network, not expired, the right
   counter, enough coins. It checks the signature last, so junk payments cost it
   little. Then it passes the payment on.
3. **A miner** chooses payments by fee, applies them, puts the hash of the new
   balances in the block header, and starts mining.
4. **Every other node** applies the same payments itself. It rejects the block unless
   it gets exactly the same balances.
5. **The wallet** finds the payment in a block. If the last block passes without it,
   the payment can never be mined, so it is safe to pay again.

The counter stops a payment from being used twice, and the network ID stops it from
being copied to another network.

## What a block commits to

```mermaid
flowchart LR
    P["Previous block"] --> H["Block header<br/>+ proof of work"]
    H --> T["Transactions"]
    H --> S["Signatures"]
    H --> B["All balances<br/>(kept by each node)"]
```

The header holds a separate hash for each of the three parts on the right.
**Signatures** are separate so that a node can delete old ones and the chain still
checks out. **Balances** are in a sparse Merkle tree, so a wallet can check one with
only the block headers and a short proof.

## How nodes agree

- **Which chain wins:** the one with the most total mining work. Payments from blocks
  that lose go back to waiting.
- **Mining** needs 2 MB of memory for every try, which takes away most of a
  graphics card's advantage over an ordinary computer.
- **Difficulty** is adjusted at every block, based on how long the last 17 took. Each
  change is limited, so luck or false times cannot move it far.
- **Block times** may be at most 2 minutes ahead of a node's clock.
- **Rewards** start at 50,000,000 units per block and halve every four years.

## How the program fits together

```mermaid
flowchart LR
    W["Wallet"] <--> N["Node"]
    O["Other nodes"] <--> N
    N --> C["Chain rules<br/>and balances"]
    N --> Q["Waiting payments"]
    N --> D["Blocks on disk"]
```

The chain rules are separate from the networking code, so they can be tested without
running a node.
Everything that arrives from outside is treated as hostile and checked in full.

## Every feature

| Feature | In short |
| --- | --- |
| **Payments** | Send coins to up to 32 people with one signature (at most 4 of them new to the network). |
| **Tokens** | Create your own token with a fixed supply. |
| **Exchange** | Trade coins for tokens, and back. All trades of a token in the same block get the same price. |
| **Escrow and swaps** | Lock funds that the other person claims with a secret, or that return to you after a deadline. This also allows swaps between two networks. |
| **Shared accounts** | Require, say, 2 of 3 people to approve a payment. |
| **Vaults** | A stolen key can only ask for the coins and must wait. A second key, kept offline, takes them all back at once. |
| **Notaries** | Name a few people you trust. Once enough of them have signed a block, no amount of mining power makes your node or wallet go back behind it. They cannot take coins or stop a payment. |
| **Names** | Save an address under a name and pay `bob`. The wallet warns you about an address that only looks like one you know. |
| **Moving to a new computer** | Your key comes back from paper. A copy signed with your key brings back your networks, notaries and saved names. |
| **Checking downloads** | A publisher can sign a release, and users can check it. This project's own releases are not signed yet. |
| **Balance proofs** | Check a balance against the block headers, instead of trusting the number a node gives you. |

## Keeping blocks fast as accounts grow

Every block needs a new hash of all balances. Recalculating it from scratch took 584 ms
with 200,000 accounts. The tree recalculates only the parts that changed, which takes
3.7 ms, and barely slows down as accounts are added. (Measured on an Apple M1, changing
200 balances.)

## Living with large signatures

Signatures make up about 98% of a full block. That affects the disk, the network
and how long a new node takes to join.

| Problem | Solution | Result |
| --- | --- | --- |
| **Disk:** full blocks add up to about 3 TB a year. | The block header stores the hash of the signatures separately from the transactions, so a node can delete old signatures and the chain still checks out. | About 63 GB a year |
| **Network:** nodes sent every block in full to every neighbor. Five nodes used 799 MB to share 9.4 MB of blocks. | A node sends the header and a list of transactions. The receiver asks only for the ones it does not have. | Full blocks now get through on slow, unreliable connections |
| **Joining:** a new node fetched and checked one block at a time. | Blocks are fetched in batches, and each signature check takes 0.25 ms instead of 12 ms. | A year of empty blocks takes about 5 hours instead of 12 days, 50 minutes of it to check the mining |

An [experimental mode](guide.md#experimental-one-proof-per-block), off by default,
replaces up to 512 signatures with one proof. That cuts a payment to about 600 bytes,
but relies on newer, less tested cryptography.

## Swapping between two networks

Alice has coins on network A, Bob has coins on network B, and neither wants to pay
first. One secret unlocks both payments:

```mermaid
sequenceDiagram
    participant A as Network A
    participant Alice
    participant Bob
    participant B as Network B
    Note over Alice: Makes a secret
    Alice->>A: Locks coins for Bob (long deadline)
    Bob->>B: Locks coins for Alice (short deadline)
    Alice->>B: Claims Bob's coins, which reveals the secret
    B-->>Bob: Bob reads the secret
    Bob->>A: Claims Alice's coins with it
```

The hard part is timing. If a wallet reveals the secret too close to the deadline,
it can lose both sides. It has to get this right even when a node lies, a clock is
wrong, blocks are slow or the program crashes halfway. One function makes that
decision, and it is tested against 3,648 combinations of conditions.
