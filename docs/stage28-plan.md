# Stage 28: a stolen key should not mean lost coin

Asked for: the next stage, with gaps still to fix and new safeguards.

## Where it stands

**Strong.** Everything a stranger can do from outside has been attacked for 27 stages.

**Weak.** The commonest way that people lose coin has nothing to do with any of that:
somebody gets their key. Here, whoever has the key has everything, at once and for good.
A passphrase, a paper copy, a key that is never online and shared accounts all make the
theft harder. Nothing helps once it has happened. It was not in the gaps log either.

## 1. Vaults

Coin or a token is put in a vault with two keys and a waiting time.

| Who | May |
|---|---|
| The everyday key | **ask** for an amount to go to an address; after the waiting time, have it **paid** |
| The rescue key, kept on paper or offline | take everything out, to its own address, **at any moment** |

A thief with the everyday key can only ask. That is there for all to see, and the owner has
the whole waiting time to use the rescue key.

Decided, and why:

- **A vault is an entry that others act on, like an escrow, and not a kind of account.** Had it paid
  its own fees, a thief could have burned all of it as a fee, or paid it to a miner.
- **The rescue key may be new and hold nothing.** Its fee comes out of what it rescues.
- **One request at a time; a new one replaces it and starts the clock again.** Asking for 0 takes
  it back.
- **The rescue key has no waiting time.** With one, a thief and an owner could each undo what the
  other does for ever. So it must be kept better than the other, and the wallet says so.
- **Among the payments that wait, nothing but a claim or refund may stand behind an act on a vault**:
  the rescue makes the other one impossible, and whatever stood behind it would have held its place
  for nothing (C137 and the rule of `pool.py` against crowds).
- `vault-watch` stands guard and says so when somebody asks. If it cannot see the chain it says that
  as well: a guard that has fallen asleep must not look like one with nothing to report.

## 2. New rules without leaving anybody behind

Vaults are new rules, so they are **edition 4**. A network that began with edition 3 goes on
with `--rules 3`, its folder is recognised, and the message says that. New networks begin
with 4. (`--rules` is a setting like `--bits`: part of the network's id.)

The second program, `checker/`, learns the same rules from `docs/spec.md`.

## 3. Floods of connections (O61)

Measure first, with the attacker and the honest visitor in programs of their own, and then decide.

## Not in this stage

State on disk (O59, O20): it is a stage of its own, and touches what must survive a power cut.

## How it went

- **Vaults are built**, in both programs, in the wallet, for shared accounts, in `history` and in
  the browser pages. The two programs were given the same random chains with vaults in them, some
  1,280 worlds with 39,000 valid and 17,000 refused blocks, and never disagreed.
- **A theft was played with real programs, keys and mining.** The guard gave the alarm when the thief
  asked, the rescue was mined two blocks later, and the thief got nothing.
- **Two reviewers then attacked it**, one as the thief and one as the owner on the worst day. The
  rules held. The wallet did not: the guard could be told to overlook the thief (C421), a rescue
  sent again kept its old low fee (C422), only one vault could be saved in each block (C423), and a
  blind guard could end as if all were well (C424). All of it is fixed, and their own scripts now fail.
- **I had asked "is the rule safe?" and too little "what does a frightened owner do next?"** That
  is where nearly all the findings were.
- **Networks of stage 27 go on** with `--rules 3`. Tried with the published version: both follow the
  same chain, and whoever forgets the setting is told what to say.
- **Floods (O61)** are less of a danger than the log said: up to some 3,000 new connections a second
  nobody else notices. Beyond about 4,500 a node needs a firewall.
