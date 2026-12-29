# hashchain: the full guide

For a short introduction, start with the [README](../README.md). Run every
command here from the top folder of the project.

A small working blockchain whose only cryptographic assumption is that
SHA-256 is hard to invert and hard to find collisions in. It uses no
elliptic curves and no lattices.

**This is for learning and testing. Do not put anything of value on it.**
It has not been reviewed by anyone else.

## What it is made of

| Part | Choice | Why |
| --- | --- | --- |
| Signatures | SLH-DSA-SHA2-128s (FIPS 205), by OpenSSL 3.5+ (its program signs; its library, if there is one, checks) | Standardized, stateless, rests only on SHA-256. No cryptography is implemented in the chain's code. |
| Addresses | Hash of the public key | The key stays hidden until its first spend. |
| Blocks | Proof of work: one scrypt with 2 MB for each try (`--memory`); the chain with the most total work wins | Keeps the single assumption: names and links of blocks are SHA-256 either way. |
| Difficulty | Adjusts every block from the last 17, damped and clamped (the shape of Zcash's rule) | Blocks settle near the chosen spacing whatever the computing power. |
| Supply | Reward halves every four years | Total coins are capped. |
| Payments that end | Every payment names the last block it may be in (120 blocks ahead by default) | After that it is dead, and the wallet knows it is, so an unclear answer from a node can never turn into paying twice. |
| Fees | At least 100 units per 1,000 bytes; miners fill blocks by what whole queues pay | The wallet asks nodes what the next block costs and never pays more than 20 times the least on their word. |
| Ledger | Accounts with a balance and a counter (nonce) | The counter stops a payment being replayed. |
| Payments | One signature can pay up to 32 recipients, of whom 4 may be new. Of a token, 4 | A batch costs about 290 bytes per payment instead of 7,900. |
| Signatures in blocks | Committed under a separate root from the transaction bodies | A later upgrade can replace all signatures in a block with one proof without changing transaction ids. See [stage4-plan.md](stage4-plan.md). |
| Balance proofs | Each header commits to every balance, token and escrow in one sparse Merkle tree | A wallet holding only headers can check any of them, present or absent, without trusting a node. Changing one entry re-hashes about 20 nodes instead of the whole state, so a block costs the same at 10 thousand accounts as at 200 thousand (`bench/state_scale.py`). |
| Storage cost | Each new account, token, token balance or escrow burns 10,000 units; a new account must receive at least 1,000 | Filling every node's state costs real coin, and a miner cannot do it for free either. |
| Blocks on disk | An append-only file with a marker before each block; only an index stays in memory | A crash mid-write is trimmed on restart, damage costs one block instead of everything after it, and nothing is ever deleted for failing a check. |
| Restart | Each stored block carries a seal under a key only this node holds; on start every rule is re-applied except signatures already verified. `--full-check` verifies everything, and leaves out what has no signatures left | Start-up no longer slows as the chain grows (0.34 s against 3.3 s in `bench/restart_time.py`), and a block file from elsewhere still gets the full check. |
| Key files | Encrypted by OpenSSL under a passphrase (AES-256, key stretched by a million rounds of PBKDF2-HMAC-SHA512) | A copy of the file alone does not give away the coins. |
| Addresses | Shown with a 4-byte check on the end (72 hex characters) | A mistyped address is refused instead of burning the payment. |
| Shared accounts | An account can require m of up to 8 keys. Its address is the hash of that rule | One stolen key no longer means stolen coins, and nobody can loosen the rule after the address exists. Each extra signature costs 7,856 bytes. |
| Tokens | Anyone can issue one with a fixed supply; the id is the hash of the issuing transaction | No privileged key can mint more, and an id cannot be chosen or reused. |
| Exchange | One pool of coin for each token; one price for all orders in a block (`X·Y` stays what it was, 0.3% fee) | Swapping without a counterparty; whoever orders a block gains nothing by it |
| Escrow | Coin or a token locked behind a SHA-256 hash and a deadline: the recipient claims with the secret up to the deadline, the sender is refunded after it | Lets two people trade without trusting each other, on one network or across two, using nothing but a hash. |

## Requirements

Python 3.10 or later and an OpenSSL that supports SLH-DSA (3.5 or later).
On this Mac it is found at `/opt/homebrew/opt/openssl@3.6/bin/openssl`.
Set `HASHCHAIN_OPENSSL` to use another one. Nothing else is installed.

## Try it

Make two wallets. Each asks for a passphrase, typed at a prompt and never
given on the command line; add `--no-passphrase` for a throwaway key:

```bash
python3 -m hashchain wallet-new alice.pem
```

```bash
python3 -m hashchain wallet-new bob.pem
```

A lost key file is lost coin. Copy the key onto paper now, by hand, and try
once whether what you wrote brings the same address back:

```bash
python3 -m hashchain backup alice.pem
```

```bash
python3 -m hashchain restore alice-again.pem
```

The sheet is eight short lines, each with a check of its own, so a slip is
found in the line it is in. It is the key itself, without the passphrase:
whoever reads it has the coins.

Start a node that mines to Alice's address (paste the address printed above):

```bash
python3 -m hashchain node --port 8001 --data data1 --peer http://127.0.0.1:8002 --mine ALICE_ADDRESS
```

Ctrl-C stops a node. The same command with the same `--data` starts it again
where it was. Even a power cut costs at most the last blocks, which it
fetches again.

In a second terminal, start a second node:

```bash
python3 -m hashchain node --port 8002 --data data2 --peer http://127.0.0.1:8001
```

In a third terminal, pay Bob through the second node. `--trust-node` tells
the wallet which node is yours; say it once and it is remembered. Without
it the wallet signs nothing, because anybody can make up a chain and show
it (see below). Add more `ADDRESS AMOUNT` pairs to pay several people with
one signature:

```bash
python3 -m hashchain send alice.pem BOB_ADDRESS 1234 --trust-node http://127.0.0.1:8002
```

See what is still waiting to be mined; pay more for it (`bump`) or try to
take it back (`cancel`):

```bash
python3 -m hashchain pending alice.pem
```

Ask the first node for Bob's balance:

```bash
python3 -m hashchain balance BOB_ADDRESS --node http://127.0.0.1:8001
```

Or check it without trusting the node, from block headers and a proof:

```bash
python3 -m hashchain verify-balance BOB_ADDRESS --node http://127.0.0.1:8001
```

This answers for 6 blocks ago, because the newest blocks can still be
undone. If the newest block says something else, that is shown under it. So
right after a payment look there, or at `history`, before you think it lost.

See who paid Bob, and what he paid, in the newest 360 blocks (`--since
HEIGHT` goes further back):

```bash
python3 -m hashchain history BOB_ADDRESS --node http://127.0.0.1:8001
```

It reads whole blocks and checks each against its header, so no node can
leave a payment out or make one up. It says so when a block was not to be
had, and marks what is less than 6 blocks deep. Hand over goods only for what
is deep enough for its worth.

### Look at the chain in a browser

```text
python3 -m hashchain explore --node http://127.0.0.1:8001
```

Then open http://127.0.0.1:8600/ on the same machine: the latest blocks, and
a field to look up a block, address, token, escrow or payment. What it shows is
checked like everything else here, and each page says at the top whose word it
rests on. It can only look: it holds no keys and sends nothing. Other machines
and other web sites get no answer from it.

### Tokens and escrow

Issue a token (the whole supply goes to you), then pay with it:

```bash
python3 -m hashchain issue alice.pem GOLD 10000000 --wait 60
```

Amounts are whole numbers of the smallest unit; there are no decimals. A
mined block brings 50,000,000 units of coin. Whatever takes a new place in
every node's records (a token, somebody's first balance of a token, an
escrow, a pool) burns 10,000 units of coin, once, on top of the fee.

```bash
python3 -m hashchain send alice.pem BOB_ADDRESS 5000 --token TOKEN_ID --wait 60
```

Make a secret, lock funds for someone behind its hash, and let them claim:

```bash
python3 -m hashchain new-secret
```

```bash
python3 -m hashchain lock alice.pem BOB_ADDRESS 100 --hash HASH --blocks 60 --token TOKEN_ID --wait 60
```

```bash
python3 -m hashchain claim bob.pem ESCROW_ID SECRET
```

`escrow ESCROW_ID` shows an escrow, and `verify-balance ADDRESS --token
TOKEN_ID` a token balance, both checked by proof. `refund KEY ESCROW_ID`
returns an expired escrow. The deadline is at least 12 blocks away. A payment that opens a new coin account must be
at least 1,000 units, and to open it burns 10,000 of yours, once. One payment can
open four. What is locked for somebody who has no account yet must be at least
31,000: their claim opens the account, and its fee, which may have to be raised, comes
out of the escrow too.

What the wallet refuses to do, because each has lost people money on other
chains:

- **Pay a mistyped address.** Every address carries a check.
- **Believe a chain because it adds up.** Seven blocks at the default
  difficulty take a laptop less than a minute, so "the proof matches the chain"
  says little. The wallet signs, locks and reveals only on a chain that
  your own node shows (`--trust-node URL`, remembered), or that two nodes
  on different hosts agree on (`--node` twice). Otherwise it can look, and
  says NOT VOUCHED FOR beside what it saw.
- **Reveal a secret for nothing.** `claim` first reads the escrow by proof
  and sends only if the secret opens it, the claim can be paid for, and at
  least 8 blocks remain before the deadline (`--margin`, `--force`). It
  counts blocks a node may be holding back. It pays a fee large enough that
  keeping the claim out costs more than it wins, and stays, giving the
  claim to the nodes again, until it is mined (`--wait 0` to leave). If it
  ends early, **run the same claim again at once**: once the secret is out
  the only danger is a claim that is not mined, and it can settle only once.
- **Pay twice.** Every payment is written down beside the key before it is
  sent. One whose fate is unclear is never called dead or done until a
  block shows it. Repeating one still possible needs `--again`.
- **Go on with a damaged record.** If the file beside the key cannot be read
  whole, the wallet stops: what is missing from it could be paid again. (The
  record is beside the real file, even if you name the key by a link.)
- **Trust an old chain.** If the newest block is more than 30 block
  intervals old the wallet stops; `--allow-stale` overrides for a network
  known to be idle.
- **Pay an absurd fee.** More than 100 times the usual minimum needs
  `--allow-high-fee`.
- **Read odd numbers.** Amounts are plain digits only.

### The exchange

Each token can have one pool, with coin on the other side. Whoever opens it
sets the first price. Below Alice puts in 5,000,000 coin and 1,000,000 of the
token she issued, and Bob needs some coin to trade with:

```bash
python3 -m hashchain send alice.pem BOB_ADDRESS 1000000 --wait 60
python3 -m hashchain pool-deposit alice.pem TOKEN_ID 5000000 1000000 --open --wait 60
python3 -m hashchain pool TOKEN_ID
python3 -m hashchain trade bob.pem TOKEN_ID --sell-coin 200000 --wait 60
python3 -m hashchain trade bob.pem TOKEN_ID --sell-token 3000 --slip 0.5
python3 -m hashchain pool-withdraw alice.pem TOKEN_ID --shares 50000
```

**Everybody in a block trades at one price,** so nobody gains by standing
before or after you in it. An order names the least it takes for the whole
(`--least`, or 0.5% less than now; `--slip` changes that). If there is room
for a part at that price, a part is traded. What is not comes back, and the
order's fee is paid all the same. 0.3% of each trade stays in the pool for
those who deposited. With `--wait`, the wallet works out from proofs what a
trade came to, and takes no node's word.

**What it does not prevent.** Orders are public before they are mined.
Somebody can trade in the block before yours, or in the same one, and back in
the next. Once you have sent it, that can cost you what `--slip` allows, no
more. A miner can leave an order out. If the price has moved more than 3% in
the last 60 blocks, the wallet stops and says so, for somebody may have
pushed it; below that it only says so. Buying a token you never held
costs 10,000 coin more, once, for its new place in the records. A deposit gains the fees, and
loses against holding both when the price moves away and stays there.

A shared account does the same with `multisig-trade`, `multisig-pool-deposit`
and `multisig-pool-withdraw`: each writes a draft, which its owners sign and
send like any other. Signing takes time, so a draft allows 2% by default.

### Vaults: coin that a stolen key cannot take

Whoever gets your key can send all you have, at once. A vault gives you time. It has two
keys: your everyday key can only **ask** for coin and must then wait, and a **rescue key**
can take everything back at any moment.

Make the rescue key first. Put it on paper with `backup`, and keep it away from this
computer, best on one that is never online:

```bash
python3 -m hashchain wallet-new rescue.pem
```

Then fill the vault. `--delay` is in blocks. This example waits half a minute so that you can
try it; leave it out and it is a day:

```bash
python3 -m hashchain vault-new alice.pem 5000000 --rescue RESCUE_ADDRESS --delay 3 --wait 60
```

It prints the vault's id. Write it down with the rescue key. Now let somebody stand guard:

```bash
python3 -m hashchain vault-watch VAULT_ID --time 20
```

Without `--time` it goes on for ever. It says ALARM and ends as soon as somebody asks (exit
code 3), and also when it cannot see the chain any more (exit code 4), so that a script can
wake you either way. **A vault that nobody watches only makes a thief wait.**

To take something out yourself, ask, wait, and have it paid:

```bash
python3 -m hashchain vault-ask alice.pem VAULT_ID 1000000 BOB_ADDRESS --wait 60
```

```bash
python3 -m hashchain vault VAULT_ID
```

```bash
python3 -m hashchain vault-pay alice.pem VAULT_ID --wait 60
```

And if it was not you who asked:

```bash
python3 -m hashchain vault-rescue rescue.pem VAULT_ID
```

It stays until the rescue is in a block. If it says that nothing is rescued yet, run it again:
that never does harm, and it offers miners more as the thief's time comes near. In the last
three blocks it is an auction between you and the thief, and it offers an eighth of the vault,
then a quarter, then half. **So be early.**

- The rescue key needs no coin of its own: the fee comes out of what it rescues. For a vault
  of tokens it does need some, and `vault-new` says how much.
- Whoever has the rescue key has everything in the vault. Guard it better than the other. It
  can be a shared account (`multisig-vault-rescue`), so that no one person can use it.
- For a rescue key that never goes online, make a shared account that needs one signature of one
  key (`multisig-new 1 PUBKEY`) and give its address to `--rescue`. `multisig-vault-rescue` then
  writes a draft on any computer, and the key signs it on its own.
- `--expect ADDRESS` keeps the guard quiet about requests of yours. Use an address with another key
  than the one that asks: whoever stole that one can have the coin sent to it too.
- A vault keeps one request. A new one takes its place, and the wait begins again.
- After a theft, what the everyday key's own address holds is not protected. Only what is in
  the vault is.

### Shared accounts

An account that needs, say, two of three people to agree. Each owner prints
their public key:

```bash
python3 -m hashchain pubkey alice.pem
```

Anyone combines them (the 2 is how many must sign):

```bash
python3 -m hashchain multisig-new 2 PUBKEY_A PUBKEY_B PUBKEY_C
```

It prints the account's address and its POLICY. Keep a copy of the policy:
without it the keys cannot open the account. Then pay coin to the address,
as to any other, for the account pays its own fees:

```bash
python3 -m hashchain send alice.pem SHARED_ADDRESS 1000000 --wait 60
```

To spend, one owner writes a draft, at least two sign it, and anyone sends
it. `multisig-sign` shows exactly what the draft pays and to whom before it
asks; read it, because the draft may have come from someone else. If the
draft is altered after a signature, that signature stops counting. Each owner's
wallet remembers what it drafted, signed or sent (`multisig-pending POLICY`
shows it) and stops before the same payment is made twice.

```bash
python3 -m hashchain multisig-draft POLICY payment.json BOB_ADDRESS 5000
```

```bash
python3 -m hashchain multisig-sign alice.pem payment.json
```

```bash
python3 -m hashchain multisig-sign bob.pem payment.json
```

```bash
python3 -m hashchain multisig-send payment.json
```

### A key on a machine that never goes online

Whoever controls the computer a key is on has the coins. So keep the key on
one that is never connected, and let the everyday one draft and send. On the
offline machine make the key and print its public key; then, on the other:

```bash
python3 -m hashchain multisig-new 1 PUBKEY
```

That is a shared account with one owner. Draft on the online machine, carry
the file across, run `multisig-sign` there, carry it back and send it. The
signing machine needs no node and contacts nobody. **Read what it shows
before agreeing**: the online machine may have changed the payment, and that
screen is the only place you would see it. With `multisig-new 2` and a
second key on a phone or another computer, one stolen machine is not enough
either.

An escrow is drafted the same way, with `multisig-lock`, then signed and
sent like a payment:

```bash
python3 -m hashchain multisig-lock POLICY payment.json BOB_ADDRESS 5000 --hash HASH --blocks 200
```

`claim` and `refund` need no offline signature. Whoever sends one, the coin
goes where the escrow says, so any everyday key with a little coin for the
fee can send them for the offline account. In a swap, compare the hash on
the signing screen with the one in the other party's escrow. To take up
somebody's swap from such an account, use `multisig-swap`: it makes the
checks that `swap-respond` makes (below), names the everyday key that will
claim theirs, and writes the draft. Signing takes time, so `multisig-send`
reads their escrow again, and does not send if it is gone or too little of
its time is left. Send it from the machine that drafted it, which remembers
what it checked. From another one, name the claim key again with
`--claim-key bob.pem` and say what they are to pay with
`--their-amount 500000`: what the draft file says of their escrow could have
been changed on the way. **Then watch:** run the `find-secret` command it
prints, and leave it running. When they claim yours, claim theirs at once.

```bash
python3 -m hashchain --network mine multisig-swap POLICY swap.json 70000 --claim-key bob.pem --their-escrow ESCROW_ID --trust-their-node http://127.0.0.1:8001 --their-network theirs
```

That machine cannot know that time has passed. When its record of signed
payments is full, or it stops at a payment you know is long over, add
`--chain-height N` with the height read on the other screen. A draft with no
last block is signed only with `--never-expires`.

### Swapping across two networks with the tool

The party who does not know the secret runs `swap-respond` on their own
network. It reads the other party's escrow by proof from the other
network, refuses if it is less than 6 blocks deep, pays someone else, could
not be claimed, or has fewer than 68 blocks to go, and sets this side's
deadline to under half the other's remaining time. The node you name for
the other network must be your own, or be two run by different people
(`--their-node` twice): one named by the other party can make up the escrow.

```bash
python3 -m hashchain --network mine swap-respond bob.pem 70000 --their-escrow ESCROW_ID --trust-their-node http://127.0.0.1:8001 --their-network theirs
```

When they claim yours, `find-secret` reads the secret from the block, and
`claim` takes theirs:

```bash
python3 -m hashchain --network mine find-secret YOUR_ESCROW_ID --wait 600
```

### Finding peers

By default a node talks only to the peers named with `--peer`. With
`--discover` it also learns peers from them. `--advertise http://IP:PORT`
tells others where to reach it; `--allow-private-peers` is needed for a
test network on one machine.

### A network with other people

Make a name for it first, and give that name to every node and wallet:

```bash
python3 -m hashchain network-new shop
```

It prints something like `shop-5f0c1d9a77e2b346`. The random end matters. A chain
begins at its name, so for a name that can be guessed anybody can mine a chain **in
advance**, for days, and show it when yours is an hour old. It has more work, so every
node goes over to it, and the payments made until then are undone. Five minutes of one
computer were enough against a chain of nine blocks. A node that others can reach says
so if its name has no such end.

A young chain is still a weak one: whoever has more computers than all of you can
undo it from the start. In the first days wait for more blocks than 6.

Two groups that use the same name and settings are on the same chain, and a payment
signed on one is valid on the other.

**Swapping across two networks.** Each party locks for the other behind the
same hash. The one who knows the secret claims first, which reveals it on
that chain; the other reads it there and claims too. The party who does
**not** know the secret must set the **earlier** deadline, with a wide
margin, or the other can take both sides. `tests/test_swap.py` runs a full
swap, the ways it can fail safely, and that one way it fails unsafely.

Blocks aim for ten seconds apart. `--bits` (starting difficulty) and
`--spacing` (seconds between blocks) go before the command name and must be
the same on every node and wallet; different values make a different
network.

### Your node on another machine

The wallet believes your own node. If that is on another machine, whoever is on the
line between can speak in its place: show another chain, or hide what was undone. So
let the node prove itself. Make a file that it shares with your wallet, one for each node:

```
python3 -m hashchain node-secret line.secret
python3 -m hashchain node --data data1 --host 0.0.0.0 --answer-secret line.secret
```

Bring a copy to the wallet's machine by a safe way (a USB stick, `scp`), and say once:

```
python3 -m hashchain status --trust-node http://192.168.1.20:8001 --node-secret line.secret
```

From then on every answer of that node, errors too, must carry an HMAC-SHA256 over the
question, a number drawn for it, and the answer. One without it counts as no answer.
`--forget-node` ends that. For a swap, do the same once with `--network` and the other
settings of theirs. What this does not do: hide which addresses you ask about, or keep
the line from being cut.

### What the work of a block is

Plain SHA-256 is what graphics cards do best: one of them makes as many tries
as ten thousand of these nodes, and who has most of the tries decides what the
chain is. So each try here is one scrypt (RFC 7914) that needs 2 MB, some 250
a second on each processor core. `--memory MB` sets another size, and `--memory 0`
is plain SHA-256: for tests on one machine, not for a network that others can
reach. It is part of what a network is: everybody gives the same, before the
command, and it cannot be changed later. (`--mining-threads` says on how many
cores a node mines; half of them if it does not.)

What it costs everybody: 4 ms for each header, once, so 50 minutes on eight
cores for a year of them when a node starts from nothing. A wallet that has your own node
(`--trust-node`) checks that work for its newest 2,000 blocks and for 500 others drawn by lot if more than
10,000 are new to it, for it goes by that node's chain in any case. (If that node is away
later, the wallet checks all of it before it goes by what others show.) One without does all of it, says how far it is,
and can be stopped and started again. In a swap, name another size of theirs with
`--their-memory`. Apple's own Python has no scrypt; use another one.

### Let another program judge the chain

`checker/` shares no line with the node. It fetches every block, has OpenSSL
check every signature, and applies the rules as [spec.md](spec.md) puts them:

```
python3 -m checker.from_node http://127.0.0.1:8001 --network mine
```

It keeps every balance after every block, so it is for chains of some thousands
of blocks, and the node must have kept all signatures.

### When the disk fills up

Nearly all of a block is signatures. Full blocks, one each ten seconds, come
to 3 TB a year (measured with `bench/forget.py`). A node checks each
signature once, when the block comes, and does not need it afterwards:

```bash
python3 -m hashchain --network mine node --data ./n1 --keep-signatures 60000
```

This one lets go of the signatures of blocks more than 60,000 deep (about a
week; 1,000 is the least) and keeps the hash of each, to which the block's
header commits. Full blocks then come to 63 GB a year. Balances, history and
proofs are as before, and nothing about the rules changes. What to know:

- **Somebody has to keep them.** A node that starts from nothing checks every
  signature there ever was, and only a node without this setting can give it
  those. If all let go, nobody new can check the chain. Leave it out if you
  have the room.
- It takes effect a file of 512 MB at a time, once all blocks in that file
  lie deep enough. A single large `blocks.dat` from before is written again
  as a whole, that much later.
- To have them all again, start once with `--full-check` and without this
  setting: old blocks are then fetched again, whole.
- Such old blocks are vouched for by `blocks.dat.sealkey` alone. If that file
  is lost, or the folder is copied without it, they are not believed, and the
  chain is fetched again. Do not copy it from somebody else's machine.
- Stop the node before you copy its folder: files come and go in it.

### If you ran an earlier version

**From stage 27** (published December 28, 2026): everything goes on as it was if you say `--rules 3`,
before the name of the command, on every node and wallet. New networks have vaults, and are others.

**From before stage 21:**

The rules for blocks changed with stages 21 to 25 (December 28, 2026): mining needs
memory, and one payment can open at most four accounts. Software with other rules
makes another network, so:

- **Coins do not carry over.** Those of the old network exist only there, for the
  version that made them.
- A folder of the old version is refused and left as it was. Give `--data` another.
- **Every node of a network must be upgraded.** An old one and a new one that name each
  other exchange nothing, and each goes on alone. The new one says so within seconds;
  the old one never does.
- Keys and addresses stay the same. Nothing signed for one network counts on another.

A node that names neighbours with `--peer` and follows none of them prints a WARNING
and shows `"alone": true` in `/status`. Commands that speak of payments or balances then
say it too: what such a node shows as mined can be undone when it finds the others.

### When the rules have to change

The first byte of every block header says which edition of the rules the
block follows. A release that brings a new one names, in `chain.py`, the
height from which it counts (`CHANGES`) and what is different (`EDITIONS`);
an edition can give up a kind of key, should one of them ever be broken. The
network keeps its id, and everybody keeps their coins.

- Choose a height months away. Whoever has not updated by then is left on a
  branch of their own.
- An old node sees that others go by later rules, because their blocks carry
  more work. It says so on its console and in `status` (`outdated`), and
  wallets that see it sign nothing new. It stops mining once the others are
  100 blocks ahead, not sooner, or a few lucky blocks could stop everybody. A claim whose secret is
  already out goes on.
- Wallets warn whoever holds a key of a kind that is to be given up. **What
  such a key still holds on that day can never be moved again.**
- A node that was updated too late leaves out the blocks that broke the new
  rules and fetches the right ones.

The rules with vaults are edition 4, and networks begin with it since stage 28. One that began
before goes on with edition 3 if you say `--rules 3` with every command, before its name. It then has no
vaults. No change on the way is scheduled for any network. That mechanism is tested with an
edition made up for the purpose (`tests/test_editions.py`).

## Experimental: one proof per block

**Off by default, and not to be trusted.** With `--aggregate` the chain
becomes a different network that also accepts leanSPHINCS keys, a second
stateless hash-based signature from Ethereum's leanVM project. A miner can
then replace all the leanSPHINCS signatures in a block with one proof.

Measured here (Apple M1, 2026-12-27, `bench/full_block.py`):

| Block of single payments | Payments that fit | Bytes per payment | Checked in |
| --- | --- | --- | --- |
| With signatures | 144 (1 MB limit) | 6,906 | 57 ms |
| With one proof | 512 | 608 | 43 ms |

(These are leanSPHINCS signatures. A block of 64 SLH-DSA payments, 511 KB, is
checked in 16 ms, and in 592 ms without OpenSSL's library.)

The proof is about 240 kB whatever the count, so it only pays from about
34 signatures up. It is built in chunks of 64 signatures whose proofs are
then merged, which keeps memory near 2 GB; the 512-payment proof took 13
seconds in the benchmark and up to 105 seconds in other runs. Chunks proved
for one attempt at a block are reused in the next.

It needs leanVM's Python package, installed into a private environment in
this folder (nothing is added to the system Python):

```bash
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements-experimental.txt
```

Then use `.venv/bin/python` in place of `python3`, put `--aggregate` before
the command name everywhere, and make keys with `wallet-new KEY --suite lean`.
A mining node takes `--aggregate-min N` to set how many signatures trigger
a proof. While a proof is being built the miner keeps mining an ordinary
block with the signatures left in, and switches to the smaller block when
the proof is ready; `--prove-first` makes it wait for the proof instead.

**Surviving a broken proof system.** A block commits to the signatures its
proof replaced, and nodes keep them (the last 2,000 merged blocks in
memory, all of them in `witness.dat`) and serve them to peers. A node's
`--audit` setting decides how far it relies on the proof:

| `--audit` | What the node does with a merged block |
| --- | --- |
| `off` | Trusts the proof alone. |
| `report` (default) | Also fetches the replaced signatures when it can, checks each one directly, and counts audited blocks in `status`. Accepts the block either way. |
| `strict` | Refuses the block unless it can fetch and check every replaced signature. A forged proof cannot move this node. |

A test assumes every proof verifies (a total break) and shows a theft
accepted by `off` and `report` nodes and refused by a `strict` one. The
price of `strict` is that the node needs a peer that still has the
signatures, so the saving is on the chain's long-term size, not on what a
strict node downloads.

What this network adds to the trust list, beyond SHA-256:

- **Keccak-256**, which leanSPHINCS and the proofs are built on.
- **leanVM's proof system.** Its own README says it "is not (yet)
  production ready" and that its formal statements "are still under
  review". If a false proof can be made, any leanSPHINCS account on this
  network can be emptied. SLH-DSA accounts are not affected: their
  signatures are never replaced.
- **A prebuilt binary** from the Python package index, pinned by hash to
  the file tested here. It was not built from source.

Other limits of the experiment:

- Keeping the replaced signatures is each node's choice, not a rule of the
  chain. If every node that held a block's signatures is gone, that block
  can no longer be audited, and a strict node joining later will stop there.
- A strict node and a trusting node can end up on different chains if a
  proof is ever forged. That is the point of strict mode, but it means the
  operators have to notice and agree what to do.
- A leanSPHINCS key is good for 130,687 signatures. The chain refuses a
  key's 100,000th transaction, and the wallet counts every signature in a
  `.uses` file beside the key and stops at 120,000. Deleting that file
  resets the count; keep it with the key.
- All nodes must run the same leanVM protocol version (13). The code
  refuses any other.

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

1065 tests, about twenty minutes; 35 of them cover the experimental network and
are skipped unless run with `.venv/bin/python`. They play the attacker:

- **Signatures:** forged, truncated and swapped signatures; and OpenSSL is
  cross-checked against a second verifier written separately from FIPS 205
  (`tests/slhdsa_reference.py`), on honest signatures and seeded forgeries,
  for all three parameter sets.
- **Ledger:** spending another person's coins, replays on this chain and
  another, double spends, overflow, tampered batches.
- **Miners:** printing money, claiming an easier difficulty, too little
  work, lying timestamps, oversized blocks, history rewrites.
- **Difficulty over time:** a model of mining (no hashing) with computing
  power twenty times too high or low, sudden tenfold changes, and miners
  with 1% to 100% of the power dating blocks as far ahead as allowed. The
  block rate must stay within 8% of intended.
- **Bytes:** seeded fuzzing of every decoder; each object has exactly one
  encoding.
- **Network:** four simulated nodes under dropped, delayed and partitioned
  messages must converge with no coins created or lost; hostile HTTP
  requests; a lying peer.
- **Light client:** a node cannot inflate a balance, hide an account, or
  pass off headers that break the rules.
- **Tokens and escrow:** overspending, reissuing, wrong and late secrets,
  early and repeated refunds, actions altered after signing; supply is
  checked after each of 400 seeded random actions; claim and refund are
  shown never to be possible at the same height.
- **Node availability:** a peer that claims work it has not done, cheap old
  blocks, a flooded pending pool, free spam, idle connections taking every
  slot.
- **Independent review (`test_review.py`, `test_wallet.py`):** every attack
  three separate reviewers confirmed with a working script, replayed:
  flooding the node with junk signatures, peers that answer with non-HTTP,
  deeply nested JSON, one byte at a time, or a redirect; side chains of
  easy blocks; old-proof requests; dust through escrow; a false commitment
  beside a valid proof; and the wallet facing typos, a stale node, a node
  that forges a proof or prints terminal control codes, and a claim that
  can no longer succeed. A second review of that day's code confirmed nine
  more, replayed in the same files: dripped request headers, one mined
  header reused with fresh bodies, a local lock-out, a planted record
  marker in the block file, a failed disk write, a planted link beside a
  draft.
- **What must always hold (`test_always.py`):** random histories instead of
  known attacks. The user's nodes lie, go silent, forget, and make up
  blocks; strangers settle the user's escrows; the last blocks are undone.
  Nothing is ever paid twice, the wallet never says "mined" or "never" and
  is wrong, and it always works again once its nodes behave. In the pending
  pool, mining one sender's payment never kills another's. The block file
  is cut at every byte and damaged in 400 places. Whole nodes are killed in
  the middle of a write, split from each other, sent false blocks and left
  unable to check signatures: they end on one chain and have lost nothing.
  One claim is started and left alone while all this goes on: if its secret
  got out the coin is won, and it never first gets out too near the deadline.
  Its node is too busy, blocks are slow, and somebody presses Ctrl-C.
  Three owners of a shared account who send late, twice and unawares: nothing
  is paid twice and no answer is false.
  Broken on purpose, these tests fail.
- **A machine that cannot check (`test_cannot_check.py`):** a full temp
  folder or an OpenSSL that stops is never taken for a bad signature.
- **A node over time (`test_twelfth_review.py`):** a split longer than one
  round of sync, full blocks meant to fill the memory, every touch of the
  disk failing in turn, each of the first bytes of the block file damaged,
  and questions that cost the asker nothing.
- **What the thirteenth review found in the node
  (`test_thirteenth_review.py`):** one mined block sent for ever, an honest
  peer crowded out of the slow lane, a flipped bit in an old payment (the
  node mends it from a peer's copy), a line that loses every third answer.
- **What the fourteenth review found (`test_fourteenth_review.py`):** a rival
  block that stopped every miner, a secret taken for public when nobody had
  it, a full disk in the middle of a claim, damage across several blocks.
- **Whole nodes at real speed (`test_live.py`):** two miners started together
  end on one chain; a swap over two networks, from the first block to the last
  claim.
- **Wrong clocks (`test_clocks.py`):** random worlds in which the user's
  clock, or that of the user's node, is slow or fast.
- **What is known of a secret (`test_secrets.py`):** every sequence of what two
  nodes can do to a claim, with the file on disk read after each message.
- **Whether a secret may go out (`test_objection.py`):** every combination of
  what that depends on.
- **What a live run and the fifteenth review found
  (`test_fifteenth_review.py`, `test_shared_swap.py`):** two fast miners who
  never joined, a swap draft altered on its way, a claim taken slowly, a fork
  with a full pool.
- **What the sixteenth review found (`test_sixteenth_review.py`):** a secret
  called public that nobody had seen, a slow clock that hides blocks, a slip
  in a fee, a peer that does not know us.
- **What stays for ever (`test_room.py`):** a block full of payments to nobody,
  as it was and as it is; nobody but the sender can end what may be paid.
- **Two judges (`test_two_judges.py`):** the rules are written down in
  [spec.md](spec.md), and `checker/` was made from that text by somebody (an AI
  model, as was the program) who had not seen the program. Both are asked
  about the same thousands of random blocks, most of them at the very edge of a
  rule, and must agree. `bench/two_judges.py` goes on for as long as you like.
- **Payments that were undone (`test_undone.py`):** the same coin paid twice by
  a longer chain, at once or later, coin taken away from under a customer, a
  payment out of time; and an ordinary race, which says nothing.
- **Work that needs memory (`test_effort.py`):** each header costs once, junk
  costs no more than its first header and never holds the lock, a restart does
  none of it again, and a machine without the memory blames nobody.
- **Old signatures let go (`test_forget.py`):** the same chain after it, after a
  crash at each step, with files cut short, changed or put back, while others
  read, and after a deep fork; and nobody else believes such a block.
- **What nodes send each other (`test_relay.py`):** marks and parts that lie,
  an honest header with junk behind it, neighbours that ask for everything or
  stay silent, one payment signed twice, older releases, and a full block over
  a line too narrow for it. `bench/lines.py` runs five nodes on bad lines.
- **Whatever strangers say (`test_liars.py`, `test_liars_wallet.py`,
  `test_pushers.py`, `test_liars_draft.py`, `test_liars_peers.py`):** peers that
  bend every answer or list made-up neighbours, nodes that lie to the wallet
  about everything, streams of bent payments and blocks, altered drafts. What
  is shown and sent must be the same as without them, and what is signed is
  what was shown.
- **What a first reader ran into (`test_first_time.py`):** and
  `bench/readme.py` follows this guide, running its own commands.
- **When the rules change (`test_editions.py`, `test_nineteenth_review.py`):**
  releases that know of it and ones that do not, on one network.
- **Money (`test_pool.py`, `test_wallet.py`, `test_stage9_rules.py`):**
  starving a swap claim, crowds of payments that can never all be mined,
  shutting others out, free replacements.
- **State tree (`test_state.py`):** same answers as a dictionary over 3,000
  random writes and deletes; one root whatever the order; forged proofs of
  presence and of absence; random damage to honest proofs.
- **Storage (`test_store.py`):** a write cut short, a damaged length, junk
  in the middle, a flipped bit in a stored signature, a restart with the
  clock behind or OpenSSL missing: nothing valid is lost or deleted.
- **Shared accounts (`test_multisig.py`):** one owner alone, the same
  signature twice or under another owner's position, outsiders, signatures
  moved to another payment or network or between an owner's own account
  and the shared one, a loosened rule, reordered and damaged bytes, and a
  draft altered between two signers. Breaking the rule on purpose in three
  different ways makes these tests fail each time.
- **Peers (`test_peers.py`, `test_discovery.py`):** one informant or one
  network range trying to fill the table, thousands of false informants
  trying to push out real peers, addresses that are not bare `IP:port`, a
  node announcing someone else's address, a peer listing 20,000 addresses.
- **Key files (`test_keyfile.py`):** wrong and missing passphrases; the
  passphrase and the key never appear on a command line, in the
  environment or on disk.
- **Proofs (experimental):** unsigned transactions with no proof, a theft
  hidden beside honestly proved payments, a real proof replayed over
  redirected payments, proofs covering too many or too few, corrupted and
  swapped proofs, and a crash inside the proof library. With the proof
  system assumed broken: a forged proof, false or reordered replaced
  signatures, and a peer that serves the wrong ones.

## Known limits

The full list, with what has been fixed and how each fix is tested, is in
[gaps.md](gaps.md). The main ones:

- **Signatures are large.** A single payment carries 7,856 bytes, and a
  block is limited to 64 transactions (about half a megabyte), so it holds
  64 single payments or up to 2,048 batched ones. The plan for this is in
  [stage4-plan.md](stage4-plan.md); one option is built as an
  experiment (above).
- **Whoever has most of the computing power controls history.** True of
  every proof-of-work chain; this one has almost none behind it. Without
  that memory (`--memory 0`) one graphics card is enough for that.
- **A wallet does not check the signatures inside blocks,** and a chain to
  show it is cheap to make. It relies on your own node, or on two nodes
  that do not work together. If you name two run by the same person, you
  are trusting that person.
- **Recent blocks can be undone** by a miner with a large share of the
  power: at 30%, two confirmations fail in about one try in three, six in
  one in eight. Prices are in [gaps.md](gaps.md) (O1).
  A node names payments that were undone and replaced (`history_error` and
  `undone` in `/status`, and in its terminal), after the fact. Whether a
  certain one is among them, it says at `/undone/ID`.
- **The wallet cannot know what a token is worth,** so it cannot tell how
  much a token claim should pay. It names the price of keeping one out.
- **A block may be dated at most twelve block intervals ahead** (two
  minutes at the default spacing). It was two hours until a simulation
  showed that a miner with 1% of the power could then cut the block rate
  to about a third. The cost of the tighter limit: a node whose clock is
  more than two minutes slow rejects new blocks until its clock is fixed.
- **If blocks start much faster than the spacing,** chain time runs ahead
  of the clock for a while and difficulty overshoots before settling.
- **Payments in a block that loses a fork go back to the pending pool** of
  nodes that saw the fork. A node that never held the losing block gets them
  when those nodes next offer their pools again.
- **A flood of connections is not stopped here.** Up to some 3,000 new ones a second a node on
  this laptop still answers everybody. From about 4,500 on it does not. If strangers can reach
  yours, let the firewall in front of it limit new connections for each address.
- **A vault helps only whoever looks.** If nobody notices the request within the waiting time, the
  thief is paid.
- **Links between nodes are plain HTTP**, bound to this machine by
  default, with no encryption. Peer discovery is optional and off: it
  failed four reviews before passing one.
- **The wallet keeps a record beside each key file** (`KEY.sent`), and what
  it knows of each chain and which nodes are yours in `~/.hashchain` (set
  `HASHCHAIN_HOME` for another place). A copy of the key on another machine
  does not have the record; use one at a time.
- **"Sent" is not "mined".** A node accepting a payment does not guarantee
  a block takes it. Add `--wait 60` to any sending command: the wallet then
  looks for that exact payment in blocks it has checked against their
  headers, two deep by default, and fails loudly otherwise.
- **An index of every block is kept in memory**, about 0.1 KB each: 0.3 GB
  for a year of ten-second blocks. Headers and bodies stay on disk.
- **Disk space.** Whoever pays the least fee for full blocks, 0.2% of what a
  block earns its miner, makes every node store 8.6 GB a day. See "When the
  disk fills up".
- **A restart relies on this node's own seals** for signatures it verified
  before. Someone who can read the seal key and write the block file could
  mislead this one node; `--full-check` removes that reliance (given without
  `--keep-signatures`: old blocks without signatures are then fetched again).
- **Experimental leanSPHINCS key files are not encrypted.** SLH-DSA key
  files are, unless made with `--no-passphrase`. A forgotten passphrase
  cannot be recovered; the sheet from `backup` does without it.
- **Difficulty never falls below 1/256 of its starting level.** This stops
  a private chain walking difficulty down to nothing; the cost is slow
  blocks if mining power ever fell further than that.
- **NIST's verification vectors pass; its key-generation and signing
  vectors are not run.** OpenSSL and a second verifier both give NIST's
  verdict on all 84 cases for the parameter sets used here
  (`tests/test_nist_vectors.py`, files in `vendor/nist-acvp`, 31 MB).
- **A quantum computer halves the proof-of-work exponent** (Grover's
  algorithm) but does not forge signatures.
- **Formats may still change.** They did on 2026-12-26: chains made before
  cannot be loaded. The network's id covers the version of the rules, so
  old and new software do not meet by accident.

## Layout

```
checker/                a second judge of blocks, written from docs/spec.md alone
hashchain/encoding.py   byte encodings, labelled hashing, Merkle trees and proofs
hashchain/sig.py        SLH-DSA through OpenSSL
hashchain/effort.py     the work behind a block, with memory or without
hashchain/library.py    OpenSSL called as a library, to check signatures faster
hashchain/exchange.py   what a block of trades with one pool comes to: the arithmetic alone
hashchain/paper.py      a key as lines to write down, and back
hashchain/history.py    who paid an address, out of checked blocks
hashchain/vaults.py     vaults as their owner deals with them, and the guard
hashchain/explore.py    pages about the chain, for a browser on this machine
hashchain/index.py      what is kept in memory for every block, in little room
hashchain/state.py      the state tree: entries, root, proofs of presence and absence
hashchain/store.py      blocks on disk, crash and damage recovery
hashchain/chain.py      transactions, blocks, rules, difficulty, fork choice
hashchain/light.py      headers-only client that checks balances by proof
hashchain/wallet.py     whom the wallet believes, what it has sent, fees, waiting
hashchain/pool.py       rules for payments waiting to be mined
hashchain/net.py        HTTP client and server with limits, one ordered queue per peer
hashchain/relay.py      what nodes send each other: only what the other lacks
hashchain/files.py      the only place files are written: to the disk itself, never through links
hashchain/witness.py    replaced signatures kept on disk (experimental network)
hashchain/peers.py      which peers a node knows and talks to, and the limits on strangers' claims
hashchain/node.py       brings these together: sync, mining, relay
bench/forget.py         measures the room saved by --keep-signatures
bench/two_judges.py     asks the program and checker/ about the same random blocks
bench/join.py           measures how long a new node takes to catch up
bench/full_block.py     measures a full block with signatures and with one proof
bench/state_scale.py    measures block cost against the number of accounts
bench/restart_time.py   measures start-up time with and without --full-check
bench/readme.py         follows this guide: runs its commands against real nodes
bench/lines.py          five nodes on slow, narrow and broken lines, and cut in two
bench/soak.py           real nodes killed and restarted at random; checks agreement and supply
requirements-experimental.txt   the pinned leanVM package
vendor/nist-acvp/       NIST's SLH-DSA verification test vectors (data only)
hashchain/__main__.py   command line
tests/                  attacker tests for each layer
docs/stage4-plan.md     how to get signatures off the chain
docs/stage5-plan.md     tokens, escrow and swaps: design and reasons
docs/stage6-plan.md     surviving growth, crashes and strangers; the independent review
docs/stage7-plan.md     shared accounts, peer discovery, the swap tool, two more reviews
docs/stage12-plan.md    the thirteenth review, and what most people run
docs/stage13-plan.md    the fourteenth review
docs/stage14-plan.md    live swaps, the fifteenth and sixteenth reviews, what comes next
docs/stage15-plan.md    one place that decides about secrets, and what comes next
docs/stage16-plan.md    the exchange: attacks on others like it, and the rules here
docs/stage17-plan.md    rules that can change without a new chain, and what comes next
docs/spec.md            the rules, down to the byte
docs/stage26-plan.md    your own node proves that it is the one
docs/stage25-plan.md    the safe setting is the one you get
docs/stage24-plan.md    the state in a third of the memory; the chain in a browser
docs/stage23-plan.md    what a block may leave behind in every node for ever
docs/stage22-plan.md    a node that says when history changes; rules on paper, and a second judge
docs/stage21-plan.md    work that a graphics card does not do ten thousand times faster
docs/stage20-plan.md    joining in hours, not weeks
docs/stage19-plan.md    room for years: letting go of old signatures
docs/stage18-plan.md    bad lines: send peers only what they lack; and liars with a limit
docs/stage8-plan.md     fast restart, the fourth review, and what comes next
docs/stage10-plan.md    what lasts: long absences, long chains, undone blocks
docs/stage9-plan.md     what attacks cost, the causes behind earlier rounds, and what changed
docs/gaps.md            every known weakness, open and closed
```
