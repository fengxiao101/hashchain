# Straightchain

**A small, working blockchain with quantum-resistant signatures.**

Most blockchains sign payments with elliptic curves, which a large quantum
computer could break. Straightchain uses signatures built from SHA-256 instead, the
same hash function that Bitcoin uses for mining. No known quantum attack breaks
them. The name comes from that: a chain with no curves.

> [!WARNING]
> This is for learning and testing. It has had no outside security audit.
> Do not put anything of value on it.

## What it can do

| Feature | In short |
| --- | --- |
| **Payments** | Send coins to up to 32 people with one signature. |
| **Tokens** | Create your own token with a fixed supply. |
| **Exchange** | Trade coins for tokens, and back. All trades of a token in the same block get the same price. |
| **Escrow and swaps** | Lock funds for someone. They claim them with a secret, or you get them back after a deadline. Two people can use this to swap coins between two networks. |
| **Shared accounts** | Require, say, 2 of 3 people to approve a payment. |
| **Balance proofs** | Check a balance against the block headers, instead of trusting the number a node gives you. |

## How it works

```mermaid
flowchart LR
    A["1. Wallet<br/>signs a payment"] --> B["2. Node<br/>checks it and<br/>passes it on"]
    B --> C["3. Miner<br/>adds it to a block"]
    C --> D["4. Every node<br/>checks the block"]
    D --> E["5. Wallet<br/>sees it in a block"]
```

A new block arrives about every 10 seconds.

## What it is built from

| Part | Choice |
| --- | --- |
| Signatures | SLH-DSA-SHA2-128s, a NIST standard (FIPS 205), created and checked by OpenSSL |
| Everything else in the chain | SHA-256: addresses, blocks, mining, balance proofs |
| Code | Python, with no packages to install |

**The trade-off is size.** Each signature is 7,856 bytes, about 120 times larger
than Bitcoin's. To keep blocks small, a block holds at most 64
transactions. [The hard parts](#the-hard-parts) explains how the rest of the
design copes with this.

## Try it

You need **Python 3.10+** and **OpenSSL 3.5+**. It has been tested on macOS;
Windows is not supported. Run every command from the project folder. If you get
an error about OpenSSL, set `HASHCHAIN_OPENSSL` to the full path of the `openssl`
program you want to use.

The program itself is called `hashchain`, the project's first name.

**1. Make two wallets.** Each command asks for a new password and prints an
address.

```bash
python3 -m hashchain wallet-new alice.pem
```

```bash
python3 -m hashchain wallet-new bob.pem
```

**2. Start a node** that mines coins for Alice. Use her address in place of
`ALICE_ADDRESS`, and leave it running.

```bash
python3 -m hashchain node --data data1 --mine ALICE_ADDRESS
```

**3. Pay Bob** from a second terminal, once a few blocks have been mined. Use his
address in place of `BOB_ADDRESS`. `--trust-node` tells the wallet that this node
is yours, and `--wait 60` waits up to 60 seconds for the payment to be mined.

```bash
python3 -m hashchain send alice.pem BOB_ADDRESS 1234 --trust-node http://127.0.0.1:8001 --wait 60
```

**4. See the payment arrive.** Look for `RECEIVED  1234 coin`.

```bash
python3 -m hashchain history BOB_ADDRESS
```

The [full guide](docs/guide.md) covers running several nodes, tokens, trading,
swaps, shared accounts and offline keys.

## How it is tested

- **853 automated tests.** Many act as an attacker or cause a failure: forged
  signatures, double spends, lying nodes, crashes and damaged files.
- **NIST's official test cases** for checking this kind of signature all pass.
- **Every known weakness is listed** in the [gaps log](docs/gaps.md), whether it
  has been fixed or not.

Run the tests yourself (about 20 minutes):

```bash
python3 -m unittest discover -s tests -t .
```

## Main limits

- **A small network is easy to attack.** Whoever has most of the mining power can
  undo recent payments, and on a small network that takes little computing power.
- **Nothing is private.** Every balance and payment is public.
- **It can need a lot of disk.** If every block were full, a node would store
  about 3 TB a year. It can delete old signatures to cut that to about 63 GB, but
  some nodes must keep them so that new nodes can check the whole chain.
- **The data format may change.** A newer version may not be able to load your
  existing chain.

## The hard parts

These were the most difficult problems in building Straightchain, and how each one
was solved.

### 1. Living with very large signatures

Signatures make up about 98% of a full block. That affects the disk, the network
and how long a new node takes to join.

| Problem | Solution | Result |
| --- | --- | --- |
| **Disk:** full blocks add up to about 3 TB a year. | The block header stores the hash of the signatures separately from the transactions, so a node can delete old signatures and the chain still checks out. | About 63 GB a year |
| **Network:** nodes sent every block in full to every neighbor. Five nodes used 799 MB to share 9.4 MB of blocks. | A node sends the header and a list of transactions. The receiver asks only for the ones it does not have. | Full blocks now get through on slow, unreliable connections |
| **Joining:** a new node fetched and checked one block at a time. | Blocks are fetched in batches, and each signature check takes 0.25 ms instead of 12 ms. | A year of empty blocks takes 4 hours instead of 12 days |

An experimental mode, off by default, goes further: it replaces up to 512
signatures in a block with one proof. That cuts a payment from about 6,900 bytes
to about 600, but relies on newer, less tested cryptography. See
[the guide](docs/guide.md#experimental-one-proof-per-block).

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

### 3. Swapping between two networks without trust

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

### 4. A wallet that cannot be fooled by a fake chain

A wallet that reads only block headers normally trusts the chain with the most
work. On a small network that is not safe: at the default difficulty, one laptop
made a valid seven-block chain in 9 seconds. So the wallet will not send money
unless the chain comes from your own node, or two nodes on different computers
agree on it.

### 5. Keeping blocks fast as accounts grow

Every block header includes a hash of all balances. Recalculating that from
scratch gets slower with every new account. Straightchain keeps balances in a sparse
Merkle tree, so it recalculates only the parts that changed.

| Accounts | Recalculating everything | With the tree |
| --- | --- | --- |
| 10,000 | 46 ms | 2.8 ms |
| 200,000 | 584 ms | 3.7 ms |

*Time to update 200 balances, measured on an Apple M1.*

### 6. Finding the bugs that normal tests miss

- **Attack, fix, repeat.** The code went through more than 20 rounds of review
  from an attacker's point of view. These reviews were done by AI agents, not by
  human security experts. A weakness counts as fixed only when a test carries out
  the attack and the attack fails. More than 350 have been fixed so far.
- **Random worlds.** Thousands of simulated networks combine lying nodes, wrong
  clocks, crashes and lost messages, then check that nothing was paid twice.
- **Simulations changed the rules.** One showed that a miner with 1% of the power
  could cut the block rate to less than half by putting false times on blocks. The
  limit on future block times is now 2 minutes instead of 2 hours.
- **Running it for real still mattered.** After 14 reviews and 10,000 random
  worlds, the first swap between live nodes failed. Two miners that started
  together had each stayed on their own chain.

## Find your way around

| Folder | What is in it |
| --- | --- |
| [`hashchain/`](hashchain) | The blockchain: rules, node, wallet and command line |
| [`tests/`](tests) | The tests |
| [`bench/`](bench) | Speed, size and reliability measurements |
| [`docs/`](docs) | The [full guide](docs/guide.md), [gaps log](docs/gaps.md) and design notes |
| [`vendor/`](vendor) | NIST's test cases |

## License

Copyright © 2026 Grace Lee. Licensed under
[PolyForm Noncommercial 1.0.0](LICENSE.md).

- **Noncommercial use is free.** You may run, study, change and share it.
- **Commercial use needs permission** from Grace Lee.

This is not an open source license, because it limits commercial use. The test
data in [`vendor/`](vendor) was made by NIST and keeps its own terms.
