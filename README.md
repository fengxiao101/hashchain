# hashchain

**A small, working blockchain with quantum-resistant signatures.**

Most blockchains sign payments with elliptic curves. A large enough quantum
computer could break those, and AI is now finding new ways to attack them too.
hashchain uses **SLH-DSA** instead, a NIST standard built only from hash functions,
and is designed around the much larger signatures that come with it.

> [!WARNING]
> This is for learning and testing. It has had no outside security audit.
> Do not put anything of value on it.

![Terminal demo: Alice pays Bob 1,234 coins and the payment arrives](docs/images/demo.svg)

*Output from a real run, shortened and tidied for reading.*

**Highlights**

- **A new node joins nearly 60 times faster:** 5 hours instead of 12 days for a year of
  empty blocks.
- **A fair on-chain exchange:** all trades of a token in a block get the same
  price, so miners gain nothing by reordering them.
- **Four commands for everyday use:** `start`, `receive`, `pay` and `money`. The paper
  backup is checked by having you type it back.
- **Tested by attack:** more than 500 weaknesses found and fixed, each with a test
  that carries out the attack.

[The hard parts](#the-hard-parts) explains how these work.

## Why change the signatures?

In a blockchain, a signature is the only thing protecting your coins. Anyone who
can forge yours can spend your money, and no bank can reverse it.

Elliptic curve signatures are safe only while nobody can work out a private key
from its public key. That is now under pressure from two sides:

- **Quantum computers** could do it with Shor's algorithm. No machine today is large
  enough, but the estimates are falling: in 2026, researchers estimated that [fewer
  than 500,000 physical qubits](https://arxiv.org/abs/2603.28846) could do it in
  minutes.
- **AI** is speeding up the search for better attacks that run on ordinary computers.
  In December 2026, a mostly AI-written paper claimed [a faster method against every
  elliptic curve](https://hexagonmath.org/2612.02490v1). It is too slow to
  threaten real keys today, and people have not fully checked it yet.

Quantum computers have to be built, so there is some warning. A better attack found
by AI could arrive with none.

Blockchains are especially exposed. Public keys stay visible forever ([more than 34%
of all bitcoin](https://github.com/bitcoin/bips/blob/master/bip-0361.mediawiki) had
one showing by March 2026), and switching means every owner has to move their coins.
That makes it risky to wait for a real break. NIST planned to [phase out elliptic
curve signatures between 2030 and 2035](https://csrc.nist.gov/pubs/ir/8547/final),
and after the recent AI results it said it would [move faster than
that](https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security).
hashchain explores what a blockchain looks like if it never depends on elliptic
curves at all.

## Why hash-based signatures?

Resisting quantum computers is not enough. The replacement also has to hold up as AI
gets better at finding flaws in math. These were the main options:

| Option | Signature size | Why it was or was not chosen |
| --- | --- | --- |
| Lattices (ML-DSA) | 2,420 bytes | Smaller, and NIST's main choice. But it relies on newer, highly structured math, where AI has already found [a theoretical quantum attack](https://github.com/anthropics/formal-math/tree/main/lattices) and [weakened a related signature, HAWK](https://www.anthropic.com/research/discovering-cryptographic-weaknesses). ML-DSA itself is not broken. |
| Isogenies | Very small | A leading isogeny scheme, SIKE, was [broken in 2022](https://eprint.iacr.org/2022/975) in about ten minutes on one processor core. |
| Older hash-based (XMSS) | About 2,500 bytes | The wallet must never use the same one-time key twice. Restoring an old backup could break that rule. |
| **Hash-based (SLH-DSA)** | **7,856 bytes** | **Chosen.** Relies only on hash functions, and the wallet has nothing to keep track of. |

The deciding reason was to **give attackers as little as possible to work with**:

- **Less structure to exploit.** Attacks on elliptic curves and lattices, whether by
  people, AI or quantum computers, use patterns in the math behind them. Hash
  functions are designed to have as few patterns as possible.
- **Fewer things that can break.** A proof-of-work blockchain already depends on its
  hash function. With SLH-DSA, the signatures depend on that same function, SHA-256,
  so there is no second math problem to trust.

NIST standardized SLH-DSA for a similar reason, as a [backup in case ML-DSA proves
vulnerable](https://www.nist.gov/news-events/news/2024/08/nist-releases-first-3-finalized-post-quantum-encryption-standards).

This does not make hashchain AI-proof. Someone could still find a flaw in SHA-256 one
day. So the rules can also be changed from a chosen block onward, for example to
retire a broken kind of key, without starting a new chain.

**The exact method** is SLH-DSA-SHA2-128s, defined in
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) and previously known as
SPHINCS+. `SHA2` means it uses SHA-256, `128` is the security level, and `s` is the
version with smaller signatures.

OpenSSL does all the signing and checking, so this project contains no homemade
cryptography.

## What it can do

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

## How it works

### The signature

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

### A payment, step by step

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

### What a block commits to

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

### How nodes agree

- **Which chain wins:** the one with the most total mining work. Payments from blocks
  that lose go back to waiting.
- **Mining** needs 2 MB of memory for every try, which takes away most of a
  graphics card's advantage over an ordinary computer.
- **Difficulty** is adjusted at every block, based on how long the last 17 took. Each
  change is limited, so luck or false times cannot move it far.
- **Block times** may be at most 2 minutes ahead of a node's clock.
- **Rewards** start at 50,000,000 units per block and halve every four years.

### How the program fits together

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

## Try it

You need **Python 3.10+** and **OpenSSL 3.5+**. It has been tested on macOS;
Windows is not supported. On a Mac with [Homebrew](https://brew.sh):

```bash
brew install python openssl@3
```

Download the project and open its folder. There are no Python packages to install.

```bash
git clone https://github.com/fengxiao101/hashchain.git
```

```bash
cd hashchain
```

If you get an error about OpenSSL, set `HASHCHAIN_OPENSSL` to the full path of the
`openssl` program you want to use.

**1. Make your key.** This asks for a new passphrase and then offers to show the key,
so you can copy it onto paper. If you are only trying things out, type `later`. Your
address is printed at the end.

```bash
python3 -m hashchain start
```

**2. Start a node** that mines coins for you. Put your address in place of
`YOUR_ADDRESS`, and leave it running.

```bash
python3 -m hashchain node --data data1 --mine YOUR_ADDRESS
```

**3. See your coins** from a second terminal in the same folder, once a few blocks have
been mined. `--trust-node` tells the wallet that this node is yours. You only need to
say it once.

```bash
python3 -m hashchain money --trust-node http://127.0.0.1:8001
```

**4. Pay somebody.** Make a second key to play the other person, and use its address in
place of `BOB_ADDRESS`. The first time you pay an address, the wallet asks you to compare
it. Then `pay` shows who gets the coins, the fee and what you have left, and sends only
if you type `yes`. It waits until the payment is in a block.

```bash
python3 -m hashchain wallet-new bob.pem
```

```bash
python3 -m hashchain pay BOB_ADDRESS 1234
```

**5. See the payment arrive.** Look for `RECEIVED  1234 coin`.

```bash
python3 -m hashchain history BOB_ADDRESS
```

To be paid yourself, `receive` shows your address. Your key is in the folder `.hashchain`
in your home folder, so do not delete that folder. Before the key holds anything you want
to keep, run `start` again and finish the paper copy: it is the only backup.

The [full guide](docs/guide.md) covers running several nodes, tokens, trading,
swaps, shared accounts, offline keys, and the longer commands for using several keys.

## The hard parts

### 1. Living with very large signatures

Signatures make up about 98% of a full block. That affects the disk, the network
and how long a new node takes to join.

| Problem | Solution | Result |
| --- | --- | --- |
| **Disk:** full blocks add up to about 3 TB a year. | The block header stores the hash of the signatures separately from the transactions, so a node can delete old signatures and the chain still checks out. | About 63 GB a year |
| **Network:** nodes sent every block in full to every neighbor. Five nodes used 799 MB to share 9.4 MB of blocks. | A node sends the header and a list of transactions. The receiver asks only for the ones it does not have. | Full blocks now get through on slow, unreliable connections |
| **Joining:** a new node fetched and checked one block at a time. | Blocks are fetched in batches, and each signature check takes 0.25 ms instead of 12 ms. | A year of empty blocks takes about 5 hours instead of 12 days, 50 minutes of it to check the mining |

An [experimental mode](docs/guide.md#experimental-one-proof-per-block), off by default,
replaces up to 512 signatures with one proof. That cuts a payment to about 600 bytes,
but relies on newer, less tested cryptography.

### 2. An exchange where trade order does not matter

On many exchanges of this kind, a miner can profit by placing their own trades
just before and after yours (a "sandwich attack"). Here, all trades of a token in
a block are settled together at one price:

```
price = (coins in the pool + coins offered) / (tokens in the pool + tokens offered)
```

Moving a trade earlier or later in the block changes nothing. Each trade also
names the least it will accept, so you never get a worse price than you agreed to.
Someone can still trade against you across two different blocks, but that cannot
cost you more than the limit you set.

### 3. Swapping between two networks without trusting the other person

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

### 4. A wallet that does not trust a chain just because it is valid

A wallet that reads only block headers normally trusts the chain with the most
work. On a small network that is not safe: at the default difficulty, one laptop
makes a valid seven-block chain in under a minute. So the wallet will not send money
unless the chain comes from your own node, or two nodes on different computers
agree on it.

### 5. Keeping blocks fast as accounts grow

Every block needs a new hash of all balances. Recalculating it from scratch took 584 ms
with 200,000 accounts. The tree recalculates only the parts that changed, which takes
3.7 ms, and barely slows down as accounts are added. (Measured on an Apple M1, changing
200 balances.)

## How it is tested

- **1,712 automated tests** cover forged signatures, double spends, lying nodes, crashes
  and damaged files. NIST's official test cases for checking signatures also pass.
- **More than 20 rounds of attack reviews** were done by AI agents, not by human
  security experts. A weakness counts as fixed only when a test carries out the attack
  and the attack fails.
- **Thousands of simulated networks** combine lying nodes, wrong clocks and lost
  messages. One simulation showed that a miner with 1% of the power could cut the
  block rate to less than half with false block times, so the rule was changed.
- **Real programs in bad weather.** Nodes, notaries and wallets run through power cuts,
  full disks, frozen programs and clocks that jump. Afterwards they must all agree, and
  nobody may have been paid twice.
- **Real nodes still found more.** After 14 reviews and 10,000 random simulations, the
  first swap between live nodes failed. Two miners that started together had each
  stayed on their own chain.

Run the tests yourself (up to an hour):

```bash
python3 -m unittest discover -s tests -t .
python3 -m unittest discover -s checker -t .
```

## Main limits

- **A small network is easy to attack.** Whoever has most of the mining power can
  undo recent payments, and on a small network that takes little computing power. If you know a few
  people you trust, name them as [notaries](docs/guide.md#a-network-with-other-people): once enough of them have signed a
  block, your node and wallet never go back behind it.
- **Nothing is private.** Every balance and payment is public. Your wallet, your node and your friends' nodes
  can talk over [encrypted links](docs/guide.md#your-node-on-another-machine), which hide what you ask and send, not what ends up on the chain.
  Those links are the one place that uses more than hash functions: TLS 1.3, with the ChaCha20 cipher and
  a key exchange that joins ML-KEM and an elliptic curve. No coins depend on it.
- **It can need a lot of disk.** If every block were full, a node would store
  about 3 TB a year. It can delete old signatures to cut that to about 63 GB, but
  some nodes must keep them so that new nodes can check the whole chain.
- **The data format may change.** A newer version may not be able to load your
  existing chain.

Every known weakness, fixed or not, is listed in the [gaps log](docs/gaps.md).

## Find your way around

- [`hashchain/`](hashchain): the program
- [`checker/`](checker): a second, separate program that checks a whole chain by the same rules
- [`tests/`](tests) and [`bench/`](bench): tests and measurements
- [`docs/`](docs): the [full guide](docs/guide.md), [gaps log](docs/gaps.md) and design notes
- [`vendor/`](vendor): NIST's test cases

## License

Copyright © 2026 Grace Lee. Licensed under
[PolyForm Noncommercial 1.0.0](LICENSE.md).

- **Noncommercial use is free.** You may run, study, change and share it.
- **Commercial use needs permission** from Grace Lee. To ask, open an
  [issue](https://github.com/fengxiao101/hashchain/issues).

This is not an open source license, because it limits commercial use. The test
data in [`vendor/`](vendor) was made by NIST and keeps its own terms.
