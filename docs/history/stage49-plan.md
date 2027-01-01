# Stage 49: a wallet that can be read, and one short path through it

## What was measured

- `wallet.py` had 3,206 lines and `__main__.py` 3,488: a third of the program in two files. Nobody can hold that in their head, and a
  reviewer has to before they can say that a payment is safe.
- 68 commands. Before a newcomer's first payment they meet 6 of them, name a key file in each, and copy an address of 60 letters
  twice. The backup is a command of its own, that nothing asks for: whoever leaves it out loses nothing until the day they lose everything.

## A. The split

Nothing that the program does may change, so nothing is rewritten: a script moves each function whole, and a second one compares.

- `hashchain/wallet/`: words, told, nodes, view, record, fees, account, waiting. Each needs only those before it.
- `hashchain/commands/`: common, drafts, keys, settings, look, trades, swaps, safes, payments, shared, signing, running. The same.
- `__main__.py` keeps the words that each command takes, and `main`.

What can go wrong without a word, and what is done about each:

1. **A test that puts another value in the place of a name** (`mock.patch.object(wallet, "steady", …)`) changes a name that nobody reads any
   more, and passes without testing. So tests use `patched`, which changes it in every part that has it and fails if none has; and a test
   forbids the old way.
2. **A value that changes while the program runs** (`wallet.found_open`) is copied once if it is handed on by `from … import`. Such names are
   not handed on; who needs them asks the part itself. A test looks for others.
3. **A test that goes through the folder** (`test_steady`) would go through a smaller one. It goes through all folders, and says how many files
   it saw.
4. **Circles.** Checked by a test: no part may need a later one.
5. The number of tests may not fall. Every command and option is compared with before, word for word. Mistakes are planted to see that
   tests still catch them.

## B. The short path

Four words, for one key that the wallet keeps in its own folder:

| | |
|---|---|
| `start` | makes the key, shows its paper, and has it typed back before anything can be paid to it |
| `receive` | shows the address to give to others |
| `pay WHOM AMOUNT` | says who, how much, what it costs and what is left; asks; sends |
| `money` | what there is, what is on its way, what came and went, and what is not in order |

Rules for it:

1. **No protection is left out and none is written twice.** `pay` is `send` with the key filled in: the same checks of look-alike addresses,
   of the node's word, of the fee. What the short path adds may only ask more, never less.
2. **The backup is no longer something to remember.** `start` does not end before the paper was typed back. Whoever cannot now may put it
   off, by a word they have to type; `money` and `pay` then say so each time.
3. The address that `receive` shows without a passphrase comes from a file. If that is changed, coin goes to a thief. So it is held against
   the key each time the key is opened, and a difference stops everything.
4. The long commands stay as they are, for whoever has several keys.
5. A script gets no questions it cannot answer, and no yes that nobody gave.

## C. Then

A reviewer that did not write it attacks it; what is found is fixed, with a test that plays the attack and loses. Full tests, the friends, the
soak. Merged into the folder without a commit.

## D. What came of it

- The split: 324 of 334 pieces of the two files are word for word what they were. The other ten differ in how they name each other. The 68 commands and their
  options are unchanged, and four are new.
- Three looks by the same reviewer (an AI, not a human expert) found 11, 7 and 3 things. The worst of the first round: `pay` could show one
  person and pay another, and a payment could go twice. **The worst of the second and third were in the mending of the round before:** advice
  that sent the user away from a key with coin on it. So advice that the program gives is now followed by a test, word for word.
- 1,712 tests under both Pythons, the soak, the friends, an upgrade from the published version, a storm: no problems. The guide's commands failed
  once: a block took 68 seconds on a busy computer, and the test waits 60. Alone, all of them work.

Still open: O86 (the address that is shown without a passphrase rests on a file) and O87 (terminals that keep what was on them).
