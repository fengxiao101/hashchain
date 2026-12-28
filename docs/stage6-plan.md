# Stage 6 plan: a node that survives growth, crashes and strangers

Written 2026-12-26. Stage 5 added features. This stage adds none that a
user sees first; it removes the ways the chain stops working once it is
large, attacked, or interrupted. Security decides the order.

## Why this before anything else

Reading the code again as the attacker, the worst problems share one cause:
several costs grow with the size of the whole chain, and an outsider can
make the chain large.

| What costs too much | Where | How an attacker uses it |
| --- | --- | --- |
| Every submitted payment copies every balance. | `Node._pool_add` | Make many accounts once, then each junk request costs the node a full copy. |
| Every block copies every balance and re-hashes all of them for the state root. | `Chain.add_block`, `state_root` | Same: a large state makes every node slow for ever. |
| Tokens, token balances and escrows cost only a fee. | `apply_tx` | The cheap way to make the state large. |
| All blocks live in memory. | `Chain.blocks` | Time alone exhausts memory. |
| A write cut short by a crash is followed by new blocks, which the next start cannot read. | `Node._load`, `_store` | No attacker needed: one crash at the wrong moment loses later blocks. |
| Anyone may send any number of requests. | `Handler` | Each costs a thread and sometimes a signature check. |
| Key files are readable by anyone who can read the disk. | `sig.generate_key` | Copy the file, take the coins. |

## What gets built, in order

1. **Fresh attacker review** by three independent reviewers (rules, node,
   wallet), each told to prove what they claim with a script. Their
   confirmed findings are fixed first, each with a test that plays the
   attack and loses.
2. **A state tree that does not grow in cost.** One sparse Merkle tree over
   all entries (accounts, tokens, token balances, escrows):
   - changing one entry re-hashes about log2(n) nodes, not everything;
   - a snapshot is a pointer, not a copy, because unchanged parts are shared;
   - proofs of presence and of absence have one simple shape;
   - leaves and inner nodes are hashed under different labels, so one can
     never be passed off as the other.
   This changes the state root, so the block version goes to 2.
3. **A price on storage.** Each new token, token balance or escrow burns a
   fixed amount of coin (it goes to nobody, so a miner cannot bloat for
   free either).
4. **Blocks on disk, not in memory.** Headers stay in memory; bodies are
   read from the file when needed. A cut-short write is truncated away
   before anything is appended; a damaged file is rewritten clean.
5. **Request limits per sender address**, and a pause for peers that serve
   invalid data.
6. **Passphrase-protected key files**, encrypted by OpenSSL itself (no
   cipher code of mine), with the passphrase passed on a private channel,
   never on the command line.
7. **Small open gaps:** the pending pool re-checks itself after each block
   (O18); a test where a lying node answers the wallet (C18); token supply
   in the four-node simulation; addresses with a checksum so that a typing
   mistake cannot burn money.

## Done when

- Every confirmed reviewer finding has an attack test that fails to work.
- Random tests show the new tree gives the same answers as a plain
  dictionary, the same root regardless of insertion order, and that forged
  proofs of presence and absence are refused.
- A measurement shows block validation time does not grow with the number
  of accounts (10 thousand against 200 thousand).
- A node killed mid-write restarts with every earlier block and keeps
  working across a second restart.
- All earlier tests still pass on both networks; a live multi-node run
  works end to end.

## Not in this stage

- Encrypted links between nodes: needs key agreement, which hashes alone
  cannot give. Blocks and payments authenticate themselves already.
- Finding peers automatically, accounts needing several signatures, and a
  swap tool that sets both deadlines: stage 7.
- NIST's test vector files (O11): needs a download the owner has not
  approved.

## Status 2026-12-26: built

Every item under "Done when" is met.

**The review.** Three reviewers, working separately and told to prove each
claim with a script, confirmed 17 flaws. None let anyone create coin, forge
a signature or spend another's money. The worst were ways to stop a node
for free (C24 to C26), a way to lose a swap through the wallet (C34), and
one in code written that same day: the first version of the new block
store erased a good chain if the machine started with its clock behind
(C33). All 17 are fixed, each with tests that replay the attack.

**Built.** The sparse Merkle state tree (`hashchain/state.py`), the storage
cost, the disk block store with crash and damage recovery
(`hashchain/store.py`), per-sender refusal and bounded signature checking,
passphrase-protected key files, checksummed addresses, and the wallet's
pre-checks.

**Measured.** A block costs 2.6 ms of state work at 10 thousand accounts
and 3.8 ms at 200 thousand; the old design took 19 ms and 435 ms.

**Run live.** Two nodes; a payment; a mistyped address refused; a balance
checked by proof; the mining node killed with `kill -9`, a torn record
added to its file, restarted with a warning and carried on from the same
height while the other node followed; a token issued and paid.

**Found on the way, beyond the review.**
- OpenSSL 3.6.3 cannot read a passphrase-protected SLH-DSA key through
  `pkeyutl -passin`. The key is decrypted by `openssl pkcs8` and handed
  over on a pipe instead; it never touches the disk.
- A damaged length field hid every later block (C41).
- My first live crash test killed the wrong process and proved nothing; it
  was rerun correctly.

**Changed on purpose, with a cost.**
- Difficulty has a floor at 1/256 of its start (O24). A tighter floor
  failed the simulation in which 95% of miners leave.
- Block version is 2. Chains made before today cannot be loaded.
- Addresses are 72 hex characters, not 64.
