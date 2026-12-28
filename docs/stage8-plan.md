# Stage 8: restart that does not slow down, and a fourth review

Written 2026-12-26.

## Built: fast restart

**The problem.** On every start a node re-verified every signature it had
ever stored. That is the right instinct (the disk is not trusted) and the
wrong cost: start-up time grew with the chain for ever.

**The design.** When a block passes full validation and is written to
disk, the node adds a seal: a keyed hash of the block's bytes under a key
that only this node holds, in its own file. On the next start:

- a sealed block has every rule applied again (proof-of-work, timestamps,
  every balance change, the state root, and the roots that tie its stored
  signatures to its header) but its signatures are not verified again;
- a block without a valid seal gets the full check, and is then sealed;
- `--full-check` verifies everything regardless.

**What it trusts.** Someone who can read the key file and write the block
file can make this one node follow a block with false signatures (O30).
Anyone with that access can already replace the node's programs.

**Measured.** 0.34 s instead of 3.3 s for 38 blocks carrying 240
signatures, and no longer growing with the number of signatures.

## Fourth independent review

Of fast restart and the third round's fixes. No way found to take money,
create coin, or make honest nodes disagree for good. Five confirmed flaws
(C61 to C65), all fixed with replay tests.

- The first version of the seal kept its key inside the block file, so a
  block file from someone else arrived pre-sealed (C64). Caught the same
  day it was written.
- The third round's peer fix let an attacker take every learned-peer place
  (C61). Fourth time running that a fix needed fixing.
- One flipped bit in a file header erased the chain (C62): the third
  member of the same family (C33, C55). The rule now is structural: at
  most one record is ever trimmed.

A mistake of my own on the way: to stop repeated proof checks I first
cached every refused block, including "could not audit yet". That made
strict nodes refuse blocks they could audit a moment later. Two existing
tests failed and the change was replaced before it was kept.

## Fifth independent review

Of the fourth round's fixes only. Seven confirmed flaws (C66 to C72), none
that takes money, creates coin or splits nodes. All fixed with replay
tests; one test was checked to fail on the old code.

- **Peer discovery is the weak area.** Three of the seven were in it, and
  it has now had flaws found in three reviews running. The table's rules
  were reworked rather than patched: one place per machine, one learned
  peer per network range at a time, hearsay limited to half a range, and
  the three kinds of peer taking turns when places are short. It stays off
  by default, and O27 and O28 say plainly what it does not yet earn.
- **Two fixes had made ordinary situations worse.** A node on a long fork
  could not rejoin (C69); a crash during the first block stopped start-up
  (C70). Both came from rules added to stop an attack.
- **A strict-audit node did not apply its rule to its own disk** (C71).

Review findings by round: 17, 9, 4, 5, 7. Outside peer discovery the count
is falling (the last round found four, all low or in the experimental
network). Inside it, it is not.

## Soak test (`bench/soak.py`)

Real node processes with discovery on, two of them mining, payments sent
through random nodes, and nodes killed (`kill -9` or interrupt) and
restarted at random. At the end every node's stored chain is read back
with every signature verified again.

| Run | Kills | Agreement | Supply | Accepted payments not mined by the end |
| --- | --- | --- | --- | --- |
| 3 minutes, 4 nodes | 14 | all agree | exact | 1 of 30 * |
| 8 minutes, 5 nodes | 32 | all agree | exact | 12 of 72 * |
| 6 minutes, 5 nodes, after C73 | 25 | all agree | exact | 4 of 53 * |
| 5 minutes, 5 nodes, after the sixth review's fixes | 21 | all agree | exact | 7 of 51 * |
| 5 minutes, 5 nodes, after C90 | 21 | all agree | exact | 6 of 50 * |
| 5 minutes, 5 nodes, after C90, pools drained first | 22 | all agree | exact | 1 of 50 |
| 5 minutes, 5 nodes, after the eighth review's fixes | 22 | all agree | exact | 2 of 50 |
| 5 minutes, 5 nodes, after the ninth review's fixes | 22 | all agree | exact | 1 of 50 |

**\* These figures overstate the loss, and the fault was in my script.**
It stopped the miners at the end of the run while payments were still
pending, and counted those as never mined. I read the first figures as
payments being lost, built two fixes on that reading (C73, C90), and only
checked the script when the figure did not move. With the script changed
to let every pool empty before mining stops, 49 of 50 accepted payments
were mined and no node had anything pending.

The two fixes are still right in themselves: a killed node did forget its
pool, and two payments through two nodes could get one number (each has a
test that shows it). But the size of the problem was never one in ten.
The one payment that was truly lost in the last run is the case that
remains: a node is killed in the moment between accepting a payment and
passing it on. The wallet's record gives it to a node again at the next
payment from that key, and `--wait` reports it.

**Design for the two-nodes case (built as C90).** The wallet keeps, beside the key file,
the signed payments it has sent that are not yet mined. Before each new
payment it gives those to the node it is now using (which fills any gap
and brings that node's pool up to date) and numbers the new payment after
the last of them. Entries are dropped once a proof shows their number has
been used. The file holds only what was already sent to the network; it
needs no secrecy, only that nobody else can rewrite it.

## Peer discovery, measured (`bench/peers_attack.py`)

The table's rules alone, no operator peers (the worst case). Honest peers
each sit in their own network range and fail 2% of visits. The attacker
has one machine in each of R ranges that always answers, announces 16
ports from each, and lists 80 made-up addresses per machine, half of them
inside honest peers' ranges. 8 places a round, 3,000 rounds.

| Attacker ranges | Honest places per round, 20 honest peers | Rounds with no honest peer | Before the rework (fifth review's figures) |
| --- | --- | --- | --- |
| 1 | 7.60 | 0% | 6.00, 0% |
| 4 | 6.62 | 0% | 1.73, 6.3% |
| 8 | 5.61 | 0% | 0.84, 40.5% |
| 16 | 4.35 | 0.1% | 0.41, 66.2% |
| 31 | 3.04 | 1.6% | 0.26, 78.6% |
| 60 | 1.82 | 11.7% | not measured |

What this says: an attacker's share now follows the number of network
ranges they have a machine in, set against the number of honest peers. It
no longer follows the number of addresses they can announce. With 8 honest
peers and 60 attacker ranges, 37% of rounds still have no honest peer, so
a small network remains exposed, and one honest operator peer remains the
real protection. The comparison is not exact: my attacker and the
reviewer's are built a little differently.

## Also built: the wallet waits

`--wait SECONDS` on every sending command watches the chain (headers and a
proof) until the sender's count has passed the payment, and fails loudly
if it has not. Without it the wallet now says "accepted by the node, NOT
yet mined". `test_wallet`: a node that drops the payment and claims
otherwise in words gets "NOT MINED".

## Sixth independent review

Of the fifth round's fixes, the pending-pool file and the wallet's wait.
Eight findings (C74 to C81); none takes money, creates coin or splits
nodes. The sync counters and the storage repairs from the fifth round
held: the first fixes in three rounds to come through a review unbroken.

- **Peer discovery again:** two of the fifth round's three peer fixes were
  bypassed (C74, C75).
- **The two features added that round both had flaws:** re-sending the
  pool was a burst that crowded out honest requests (C79), and `--wait`
  could report success for the wrong payment (C77).

Review findings by round: 17, 9, 4, 5, 7, 8. The later rounds are finding
flaws mostly in what was written the round before, not in the older core:
the transaction and block rules have had no confirmed finding since the
first round, the state tree none at all, and the storage repairs none in
this one.

## Seventh independent review

Of the sixth round's fixes. Eight findings (C82 to C89). Peer discovery
came back with nothing for the first time; the transaction rules, the
state tree and the block file's repairs again had nothing.

The serious one was in the wallet: after a reorganisation, `--wait` told
the user a mined payment would never be mined and to send it again (C82).
A message that confident has to be earned, and it now is: the wallet says
it only after examining every block since the fork.

Two of my fixes from the previous round were simply wrong and are gone:
dropping pending payments after an hour neither stopped the abuse nor was
safe for honest payments (C85); and the kept-signatures file was repaired
before it was checked (C83).

Review findings by round: 17, 9, 4, 5, 7, 8, 8. Each of the last three
rounds found its flaws in what the round before had added (re-sending,
waiting, the witness file) and in the experimental network, not in the
parts that have stopped changing.

## Built with this round: the wallet's own record (C90)

The design above is built. The wallet keeps the signed payments it has
sent that are not yet mined, gives them to whichever node it is using,
and numbers each new payment after them.

## Eighth independent review

Of the seventh round's fixes and the wallet's record. Seven findings
(C91 to C97). Again nothing in the rules, the state tree, block storage or
peer discovery. Five of the seven were in the wallet's record, which was
new that round, and two in the pending pool's new no-gap rule.

The worst: a recorded payment that could no longer be mined locked the key
out of sending at all (C91). I had listed four of these seven myself while
the reviewer was working, which says the review was right and that I
should have attacked the feature before sending it out, not after.

Review findings by round: 17, 9, 4, 5, 7, 8, 8, 7.

**What eight rounds show.** The count has not fallen since round three,
but where the flaws are has moved. Rounds one to three were about the
chain. Rounds four to eight were each about whatever I had added in the
round before: seals, peer rules, re-sending, waiting, the wallet's record.
Old code that stopped changing stopped producing findings. New code
produced about seven a round, every round.

So the count will not reach zero by fixing faster. It reaches zero when
nothing new goes in.

## Ninth independent review

Of the eighth round's fixes only, with the code otherwise frozen. Five
findings (C98 to C102), four in the wallet's record and one in the pool.
None in the rules, state tree, storage, light client or peer discovery.

The four wallet findings were one mistake seen four ways: the wallet was
deciding things for the user on evidence it could not trust. It decided a
payment was dead because a node refused it; that a number was free; that
a retry was a new payment. Each guess had a way to pay someone twice.

The rule now, written into the code where it applies: **the wallet never
guesses.** It does not reuse a number, drop a recorded payment, or send
the same payment twice on its own judgement or a node's word. When
something is uncertain it stops, sends nothing, says what it knows, and
names the flag that lets the user decide (`--forget-unmined`, `--again`).

The pool finding had the same shape on the node's side: payments were
judged one at a time when what matters is the whole queue (C100). Fixing
that also removed the cause of the eighth round's worst finding.

Review findings by round: 17, 9, 4, 5, 7, 8, 8, 7, 5.

## Next, in order

1. **A tenth review**, of the ninth round's fixes only. The freeze holds:
   nothing new goes in until a round comes back empty.
2. **Then one review of the whole base at rest**, by reviewers who have
   not seen it, as the first round was.
3. Only after that: the header index on disk (O20), and the on-chain
   exchange pool.
