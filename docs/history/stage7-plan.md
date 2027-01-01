# Stage 7 plan: custody

Written 2026-12-26, after stage 6.

## Why this next

Stage 6 made the node hard to stop. The weakest point left for a person
holding coins is the key: one file, one passphrase, and whoever gets both
has everything. Hash-based signatures give no way to split a key between
people, so the chain has to offer the rule itself.

## Built: accounts that need several signatures

- An account can require m of n keys, n up to 8. The rule (the *policy*) is
  the list of keys in one fixed order plus m.
- The address is the hash of the policy. So the rule is fixed when the
  address is made; the same owners with a looser rule are a different,
  empty account.
- A payment names the policy and carries exactly m signatures, each tagged
  with its owner's position, positions strictly rising. That gives every
  payment one encoding and makes "the same signature twice" unrepresentable.
- Every owner signs the same message, which covers the policy, the network
  and the whole payment. An owner's signature for the shared account is
  therefore useless for their own account, and the reverse.
- Owners are plain SLH-DSA keys. No experimental keys, no policy inside a
  policy: both would widen what must be trusted for no need.
- Tokens and escrow work from a shared account unchanged.

Wallet: `pubkey`, `multisig-new`, `multisig-draft`, `multisig-sign`,
`multisig-send`. Signing shows what the draft does before asking, drops any
signature in the file that does not verify, and refuses a draft for another
network.

Cost: each signature is 7,856 bytes, so a 2-of-3 payment is about 15.9 kB.

## Done when (all met)

- Tests play an attacker holding fewer than m keys, an outsider, and a
  co-signer handed an altered draft: `tests/test_multisig.py`, 17 tests.
- The tests fail when the rule is deliberately broken (checked three ways).
- The full flow runs through the command line against a real node.

## Second independent review (done)

One reviewer went over everything written on 2026-12-26 with the code held
still. It found no way to take money, forge a state proof, or spend from a
shared account with fewer than m owners. It confirmed nine flaws, all of
them ways to stop or slow a node, lose data on the node's own disk, or
overwrite a local file (C43 to C51 in gaps.md).

Two are worth remembering as lessons:

- **Three of the nine were in the first review's fixes.** Checking block
  signatures before the lock let one mined header buy unlimited checks
  (C44). Banning an address that sent junk let any local program lock the
  owner out, because everything on one machine is 127.0.0.1 (C45). The
  total time limit covered bodies but not headers (C43, C50). A fix is new
  code and needs its own review.
- **A fixed marker in a file that holds strangers' bytes is forgeable**
  (C47). The block file's marker is now random per file.

All nine are fixed, each with a test that replays it.

## Built after the review

- **Finding peers** (`--discover`, off by default): `hashchain/peers.py`
  holds the rules, `tests/test_peers.py` and `tests/test_discovery.py`
  attack them. Two nodes that know only a third find each other and keep
  exchanging blocks after the third is gone.
- **`swap-respond`**: the second half of a cross-network swap, with the
  deadline computed from the other escrow instead of chosen by hand.

## Third independent review (done)

Of the second review's fixes, peer discovery and the swap tool. Four
confirmed flaws (C55 to C58), all fixed with tests, and one real limit of
the swap tool that cannot be fixed from inside a wallet (O29).

The pattern held for a third time: the worst finding (a restart with a
mistyped flag erased the chain) was in a fix for the previous round's
worst finding. Reviews found 17, then 9, then 4. The number is falling,
but it has not reached zero, so the next change gets a review too.

## Next, in order

1. **Headers on disk and a record of checked blocks** (O20), so restart
   time stops growing with the chain.
2. ~~NIST's test vectors~~ Done 2026-12-26: all 84 applicable cases pass
   (C59).
3. **A fourth review** after item 1, and of the third review's fixes.
4. The on-chain exchange pool, last: it is the feature with the most ways
   to lose money, and it should sit on a base whose reviews come back
   empty.
