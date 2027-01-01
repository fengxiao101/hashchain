# hashchain

**A working blockchain that signs payments with hash functions only, designed so that neither
a quantum computer nor a breakthrough against elliptic curves can forge one.**

Most blockchains sign with elliptic curves. hashchain uses **SLH-DSA**, a NIST standard
built only from hash functions. The price is a signature more than 120 times larger (7,856
bytes instead of 64), and most of the work here went into making a chain practical with that:
mining, syncing, a wallet, tokens, an exchange and swaps between networks. It is written in
Python, with no packages to install.

> [!WARNING]
> This is for learning and testing. It has had no outside security audit.
> Do not put anything of value on it.

![Terminal demo: a key is made, a node mines, and a payment of 1,234 coins arrives](docs/images/demo.svg)

*Output from a real run, shortened and tidied for reading.*

## What building it showed

- **Fixes are the dangerous part.** In one review of the code, the three serious faults were
  all in fixes made the same day: each had cured one case and opened another. Since then
  fixes get a review of their own.
- **Simulations miss what they do not imagine.** After 14 reviews and 10,000 random
  simulations, the first swap between real nodes failed. Two miners that had started together
  had each stayed on their own chain. Now real programs also run through power cuts, full disks
  and clocks that jump.
- **"Not known" is not "none".** The three worst findings of another review were one mistake:
  a program that could not count how many blocks it was missing went on as if it missed none.
- **Small rules have large effects.** With the first rule for block times, a miner with 1% of
  the power could cut the block rate to less than half by giving false times. A simulation
  found it, and the rule was changed.

All 582 weaknesses found and fixed so far, and the 66 that are still open, are in the
[gaps log](docs/gaps.md), each with what an attacker would do.

## Why hash-based signatures?

A signature is the only thing that protects your coins, and public keys stay on the chain for
ever. If a way is found to work out private keys from them, every owner has to move their coins
in time. So it is risky to wait for a real break, and there are two ways it could come:

- **Quantum computers** can do it with Shor's algorithm. None is large enough today, but in 2026
  researchers estimated that [fewer than 500,000 physical qubits](https://arxiv.org/abs/2603.28846)
  could do it in minutes. NIST planned to [phase out elliptic curve signatures between 2030 and
  2035](https://csrc.nist.gov/pubs/ir/8547/final).
- **Better attacks on ordinary computers**, which AI is now helping to look for. They could come
  without warning. A mostly AI-written paper of December 2026 [claims
  one](https://hexagonmath.org/2612.02490v1); it is too slow to matter today, and people have not
  fully checked it yet.

| Option | Signature size | Why it was or was not chosen |
| --- | --- | --- |
| Lattices (ML-DSA) | 2,420 bytes | Smaller, and NIST's main choice. But it relies on newer, highly structured math, where AI has already found [a theoretical quantum attack](https://github.com/anthropics/formal-math/tree/main/lattices) and [weakened a related signature, HAWK](https://www.anthropic.com/research/discovering-cryptographic-weaknesses). ML-DSA itself is not broken. |
| Isogenies | Very small | A leading isogeny scheme, SIKE, was [broken in 2022](https://eprint.iacr.org/2022/975) in about ten minutes on one processor core. |
| Older hash-based (XMSS) | About 2,500 bytes | The wallet must never use the same one-time key twice. Restoring an old backup could break that rule. |
| **Hash-based (SLH-DSA)** | **7,856 bytes** | **Chosen.** Relies only on hash functions, and the wallet has nothing to keep track of. |

The deciding reason was to **give attackers as little as possible to work with**. Attacks on
elliptic curves and lattices use patterns in the math behind them, and hash functions are
designed to have as few patterns as possible. A proof-of-work chain depends on its hash function
anyway, so there is no second math problem to trust. OpenSSL does all the signing and checking:
there is no homemade cryptography here.

Someone could still find a flaw in SHA-256 one day. So the rules can change from a chosen block
onward, for example to retire a broken kind of key, without starting a new chain.

## How it was built

Each part has one job, and nothing that arrives from outside is believed until it is checked.

```mermaid
flowchart LR
    W["Wallet"] <--> N["Node"]
    O["Other nodes"] <--> N
    N --> C["Rules"]
    N --> Q["Waiting payments"]
    N --> D["Blocks on disk"]
    C --> S["Signature check<br/>(OpenSSL)"]
    C --> B["Tree of balances"]
```

| Part | How it is built | Why |
| --- | --- | --- |
| **Signatures** ([`sig.py`](hashchain/sig.py)) | OpenSSL signs and checks. Any error or timeout counts as "not valid". | If a check fails to run, the payment is refused, not let through. |
| **Rules** ([`chain.py`](hashchain/chain.py)) | Contain no networking or file code. Storage and the clock are handed to them. | The rules can be tested without running a node, with any clock. |
| **Balances** ([`state.py`](hashchain/state.py)) | A sparse Merkle tree. Each block header contains its top hash. | A block rehashes only what it changed, and a wallet can check one balance with a short proof. |
| **Block header** | Separate hashes for the payments, the signatures and the balances. | Old signatures can be deleted without breaking the chain. |
| **Mining** ([`effort.py`](hashchain/effort.py)) | Every try runs scrypt with 2 MB of memory. | It takes away most of a graphics card's advantage. |
| **Node** ([`node.py`](hashchain/node.py)) | Every message has a size limit and a time limit, and the cheap checks run before the signature check. | Junk from strangers costs the node little. |
| **Wallet** ([`wallet/`](hashchain/wallet)) | Follows the block headers itself and checks what nodes tell it. | A node cannot just name a balance: it has to prove it against the headers. |

## The hard parts

**Very large signatures.** They are about 98% of a full block.

| Problem | Solution | Result |
| --- | --- | --- |
| **Disk:** full blocks add up to about 3 TB a year. | The block header commits to the signatures separately, so a node can delete old ones and the chain still checks out. | About 63 GB a year |
| **Joining:** a new node fetched and checked one block at a time. | Blocks come in batches, and a signature check takes 0.25 ms instead of 12 ms. | 5 hours instead of 12 days for a year of empty blocks |
| **Network:** five nodes used 799 MB to share 9.4 MB of blocks. | A node asks only for the payments it does not have yet. | Full blocks get through on slow, unreliable connections |

**An exchange where trade order does not matter.** On many exchanges a miner can profit by
placing trades just before and after yours. Here all trades of a token in a block are settled
together at one price, so moving a trade within the block changes nothing:

```
price = (coins in the pool + coins offered) / (tokens in the pool + tokens offered)
```

**Swaps between two networks without trust.** One secret unlocks both payments. A wallet that
shows the secret too close to the deadline can lose both sides, and it has to get this right even
when a node lies, a clock is wrong or the program crashes halfway. One function makes that
decision, and it is tested against 3,648 combinations of conditions.

**A wallet that does not trust a chain just because it is valid.** At the default difficulty one
laptop makes a valid seven-block chain in under a minute. So the wallet sends no money unless the
chain comes from your own node, or two nodes on different computers agree on it.

[How it works](docs/how-it-works.md) explains the signature, a payment step by step, the block
format and how nodes agree, with diagrams. It also lists every feature: shared accounts, vaults
that a stolen key cannot empty at once, notaries who make blocks final, paper backups, encrypted
links between your own machines, and more.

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

## How it is tested

- **1,611 automated tests** cover forged signatures, double spends, lying nodes, crashes and
  damaged files. NIST's official test cases for checking signatures also pass.
- **A weakness counts as fixed only when a test carries out the attack** and the attack fails.
- **The rules are implemented twice.** [`checker/`](checker) was written from the
  [specification](docs/spec.md) alone, and both programs must give the same verdict on random
  blocks.
- **Thousands of simulated networks** combine lying nodes, wrong clocks and lost messages.
- **Real nodes, notaries and wallets** run through power cuts, full disks and frozen programs.
  Afterwards they must all agree, and nobody may have been paid twice.

Run the tests yourself, several at once (15 to 20 minutes on a computer with 8 cores):

```bash
python3 -m tests.run
```

## Main limits

- **A small network is easy to attack.** Whoever has most of the mining power can undo recent
  payments. If you know a few people you trust, name them as
  [notaries](docs/guide.md#a-network-with-other-people): once enough of them have signed a block,
  your node and wallet never go back behind it.
- **Nothing is private.** Every balance and payment is public.
- **Some nodes must keep every signature**, about 3 TB a year if all blocks were full, or new
  nodes cannot check the whole chain.
- **Encrypted links use more than hash functions:** TLS 1.3 with ML-KEM and an elliptic curve
  together. No coins depend on them.
- **The data format may change.** A newer version may not be able to load your chain.

## Find your way around

- [`hashchain/`](hashchain): the program. Good places to start: [`chain.py`](hashchain/chain.py)
  (the rules), [`exchange.py`](hashchain/exchange.py) (one price for a block of trades) and
  [`light.py`](hashchain/light.py) (checking a chain from its headers alone)
- [`checker/`](checker): the second program, which checks a whole chain by the same rules
- [`tests/`](tests) and [`bench/`](bench): tests and measurements
- [`docs/`](docs): [how it works](docs/how-it-works.md), the [full guide](docs/guide.md), the
  [rules to the byte](docs/spec.md) and the [gaps log](docs/gaps.md)
- [`vendor/`](vendor): NIST's test cases

## License

Copyright © 2026 Grace Lee. Licensed under
[PolyForm Noncommercial 1.0.0](LICENSE.md).

- **Noncommercial use is free.** You may run, study, change and share it.
- **Commercial use needs permission** from Grace Lee. To ask, open an
  [issue](https://github.com/fengxiao101/hashchain/issues).

This is not an open source license, because it limits commercial use. The test
data in [`vendor/`](vendor) was made by NIST and keeps its own terms.
