# Stage 4 plan: getting signatures off the chain

Written 2026-12-26. Facts that will go stale carry the date they were checked.
Nothing in this plan is built. It needs three decisions from the owner,
listed at the end.

## The problem

Every transaction carries a 7,856-byte SLH-DSA signature. A block is capped
at 64 transactions and 1 MB, so it holds 64 single payments. Batch payments (built) help
when one sender pays many people: 32 payments share one signature, about
290 bytes each. They do not help when many senders each pay once.

The chain is already shaped for the fix. A block header commits to
transaction bodies and to signatures under two separate roots, and a
transaction id covers the body only. So signatures can be replaced by
something smaller without changing any transaction id.

## Options

| | What it is | Size effect | New trust | Needs |
| --- | --- | --- | --- | --- |
| A | One proof per block that every signature in it is valid | 500 signatures become one proof of about 360 kB, about 720 bytes each, and falling as blocks fill | A new proof system that is not production ready | Installing Rust and leanVM; a second signature scheme |
| B | Smaller standard signatures for keys that sign rarely | Roughly half the size (one unverified report says 3,856 bytes) | None beyond NIST's review | The standard to be final and in OpenSSL |
| C | Nodes drop signatures of old, buried blocks | Disk and memory only; blocks on the wire stay the same | New nodes trust proof-of-work for old history instead of checking it | Nothing new |
| D | Batch payments | Built | None | Done |

### A. Proof aggregation (the real stage 4)

The only maintained open-source system that does this for stateless
hash-based signatures is Ethereum's leanVM (checked 2026-12-26,
https://github.com/leanEthereum/leanVM):

- It aggregates two schemes, leanXMSS and leanSPHINCS. leanSPHINCS is
  stateless, like our SLH-DSA.
- Its published numbers on a laptop: 500 leanSPHINCS signatures aggregate at
  about 410 per second into a 362 KiB proof that verifies in 8 ms. Merging
  two proofs into one gives a 305 KiB proof.
- It uses Keccak-256, a standard hash, not the newer Poseidon hash that
  Ethereum dropped.
- It is written in Rust, licensed MIT or Apache-2.0, and has Python
  bindings.
- Its own README says it "is not (yet) production ready", is "not yet
  stable", and that its formal statements "are still under review".

What adopting it would mean here:

1. A new signature suite (number 4) for leanSPHINCS beside SLH-DSA. Our
   SLH-DSA signatures cannot be aggregated by leanVM as they are, because
   its circuits are built for its own scheme and hash.
2. A second assumption. The chain would rest on Keccak-256 as well as
   SHA-256, and on leanVM's soundness, which nobody has finished proving.
3. A block format where the signature root is replaced by a proof root.
   Blocks would be accepted with either full signatures or one proof.
4. A fallback. If the proof system is broken, nodes that kept the full
   signatures can still validate. Nodes that kept only proofs cannot. So
   signatures must stay available for some period after a block is mined.

I would run this as an experiment on a separate network name, never as the
default, until leanVM declares itself stable.

Why not write our own proof system: that is new cryptography, the kind
that gets broken. The one formally checked alternative I found, CompStark
(https://github.com/zksecurity/CompStark, checked 2026-12-26), verifies
Plonky3's proof system in Lean but has no recursion or signature circuits
ready to use, and three stars.

### B. Limited-use SLH-DSA

NIST published draft SP 800-230 on 2026-04-13 with six extra SLH-DSA
parameter sets for keys that sign at most 2^24 times. The comment period
closed 2026-06-12 and I found no final version (checked 2026-12-26,
https://csrc.nist.gov/pubs/sp/800/230/ipd). The exact sizes are in the
draft PDF, which I have not read; one third-party note gives 3,856 bytes.

A wallet key rarely signs sixteen million times, so the limit fits. But a
key that exceeds it loses security, so the chain would have to refuse the
(2^24 + 1)th transaction from one key. The nonce already counts
transactions per key, so this is one comparison.

This is the cheapest real gain: no new assumption, and the code change is
one row in the suite table. It is blocked only on the standard being
finished and reaching OpenSSL.

### C. Dropping old signatures

A node could delete the signatures of blocks buried under, say, 1,000
later blocks. Headers still commit to them, so nothing can be altered.
The cost is that a new node joining later cannot check those old
signatures itself, and must rely on the work piled on top. Bitcoin makes
the same trade by default ("assume valid").

This saves disk, not block space, so it does not raise throughput. It is
only worth doing once the chain is large.

## Recommendation

1. Do B when the standard is final. It halves the problem for free.
2. Try A as an experiment, on its own network name, if you approve
   installing Rust and leanVM. Expect it to be the hardest part of the
   project and to depend on someone else's unfinished software.
3. Leave C until size on disk is a real problem.

## Decisions for the owner

1. May I install the Rust toolchain and leanVM to try option A?
2. Is a second hash assumption (Keccak-256 beside SHA-256) acceptable for
   an experimental network?
3. Is it acceptable for new nodes to skip checking very old signatures
   (option C)?

## What would change this plan

- leanVM declaring a stable, audited release: A moves from experiment to
  the main path.
- A break in Keccak-256, or in leanVM's proof system: A is dropped.
- A proof system that aggregates standard SLH-DSA-SHA2 signatures
  directly: no second signature scheme would be needed.

## Update 2026-12-26: option A built as an experiment

The owner approved installing Rust and leanVM. What happened:

- **Rust was not needed and was not installed.** leanVM publishes an
  official prebuilt Python package (`py-lean-pq` 0.26.0) for Apple-silicon
  Macs. It is installed in `.venv` inside this folder and pinned by hash in
  `requirements-experimental.txt`. The source was cloned to `vendor/leanVM`
  (commit `581da90`, 2026-12-25) to read, and is not built or run.
- **The experiment is built**, behind `--aggregate`, as its own network.
  See the README for how to run it and what it adds to the trust list.

Measured on this Apple M1 (16 GB), not taken from leanVM's README:

| Signatures merged | Proof size | Bytes per signature | Time to prove | Time to verify |
| --- | --- | --- | --- | --- |
| 8 | 190 kB | 24,261 | 0.3 s | 17 ms |
| 32 | 218 kB | 6,986 | 0.7 s | 12 ms |
| 64 | 234 kB | 3,746 | 1.8 s | 15 ms |
| 128 | 243 kB | 1,940 | 26 s | 32 ms |
| 256 | 251 kB | 1,003 | 11 to 42 s | 20 ms |

A raw leanSPHINCS signature is 6,772 bytes, so a proof pays from about 34
signatures. Proving time varied a lot between runs at the same size; the
cause was not investigated. Peak memory at 256 was 2.75 GB.

What attacking the proof checker directly showed (before any chain code
relied on it):

- Rejected: a missing claim, an extra claim, a swapped message, a swapped
  key, messages exchanged between signers, a proof for other messages, 400
  single-bit flips, and truncated, extended, zeroed and random proofs. No
  input crashed the process.
- **Accepted: the same claim listed twice.** leanVM treats claims as a set.
  The chain therefore refuses repeated claims itself before asking leanVM.
- Proving is deterministic: the same signatures give the same proof bytes.

Design choices made:

- A block header commits to the proof, so a block is one exact set of bytes.
- A proof must cover exactly the transactions that arrive without
  signatures, and a proof with nothing to cover is refused.
- Every signature is verified individually before it is merged, and the
  pending pool never accepts a transaction without its signature.
- SLH-DSA signatures are never replaced. An attack on leanVM cannot reach
  SLH-DSA accounts, even on the experimental network.

What the fallback in point 4 above became: there is none. Replaced
signatures are discarded. Keeping them for a window is still open.

Decisions 2 and 3 for the owner are still open. Decision 2 (Keccak-256 as
a second assumption) is in effect only on the experimental network.

Next steps, in order of value:

1. Recursive merging: leanVM can merge up to 24 proofs into one, so
   several miners or wallets could prove in parallel. Not built.
2. Keep replaced signatures for a window, so a broken proof system can be
   survived.
3. Move to NIST's limited-use SLH-DSA sets (option B) when final.

## Update 2026-12-26, later: retention, auditing and chunked proving built

The owner said to stop asking and decide. Decisions taken, with reasons:

- **Built signature retention with auditing first**, because the
  experiment's largest risk was that a forged proof could empty accounts
  with nothing to fall back on. A block now commits to the signatures its
  proof replaced; nodes keep and serve them; `--audit strict` refuses any
  merged block whose signatures it cannot check one by one. A test that
  assumes every proof verifies shows the theft refused by a strict node.
- **Retention is a node policy, not a chain rule.** Making the chain
  require the signatures would put them back in every block and undo the
  saving. The cost of this choice is listed in the README: availability
  depends on some node keeping them.
- **Built chunked proving with merging**, because proving 256 signatures at
  once needed 2.75 GB and limited a block to 256. Chunks of 64 merged into
  one proof handle 512 signatures in about 2 GB. Measured: 512 payments in
  a 307 kB block, 600 bytes each, against 144 payments with signatures.
- **Left the block limit at 512 payments.** leanVM could merge up to 1,536
  signatures, but proving already takes longer than the ten-second block
  spacing, so more would only delay blocks.
- **A proved block is no longer abandoned when new payments arrive.**
  Otherwise a steady stream of payments would stop a miner ever finishing.
- **Payments from blocks that lose a fork go back to the pending pool**,
  with their signatures restored from the kept copies.
- **Wallets count signatures per experimental key** and stop at 120,000.

Still open, and not decided for the owner:

- Decision 3 (new nodes skipping very old signatures on the default
  network) is unchanged.
- The default network still uses SHA-256 only. Nothing experimental has
  been moved into it.

What I would do next, in order:

1. Prove while waiting. Today the miner proves, then mines. Proving the
   pending pool in the background would remove most of the delay.
2. Property-test the difficulty rule against a simulated attacker with a
   share of the computing power and free choice of timestamps.
3. Option B (NIST's limited-use SLH-DSA) when the standard is final.

## Update 2026-12-26, later still

- **Found and fixed a weakness in the default network**, not in the
  experiment. A block could be dated two hours ahead, copied from Bitcoin,
  where two hours is twelve block intervals. Here it was 720. A simulation
  showed a miner with 1% of the power cutting the block rate to 27-45% of
  intended by dating blocks far ahead. The limit is now twelve intervals
  (two minutes by default), and the same simulated attacker, at any share
  of the power, leaves the rate within 8%.
- **Mining no longer waits for proofs.** The proof is built on a second
  thread while the miner works on an ordinary block. A race in the first
  version of this (a proof finishing mid-slice was dropped) was caught by
  its test and fixed.

Next, in order: option B when NIST finalises it; a pending-pool prover
that starts before a block is wanted; encrypting key files at rest.
