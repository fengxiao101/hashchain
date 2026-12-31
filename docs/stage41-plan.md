# Stage 41: is everything in place?

There are many protections by now, and each has to be asked for: a passphrase, a paper sheet, an own node, a closed line to it, an anchor, notaries, a kept
network. The guide explains each in its own chapter. Nothing told a user which of them they have. `check` does.

## What it promises

- It sends no payment, changes nothing of the user's and asks for no passphrase, so there is no reason not to run it.
- "good" says no more than was looked at. A comforting word that is wrong is worse than none.
- What it cannot know, it says at the end: whether the paper is readable, whether somebody has a copy of a key, whether the machine is clean.
- One part that breaks does not hide the others.

## What it looks at

| What | Bad, or worth a look |
|---|---|
| signatures | a key is made, something signed, and two false signatures shown to OpenSSL. If those pass, or the true one fails: bad |
| key files | others can read them; no passphrase; in a folder that is copied to a cloud, or under git; the record of payments is damaged |
| the network | not kept; a name that could be guessed; work without memory; neither notaries nor an anchor |
| the own node | none named; on another machine without proof; no answer; another network; alone or without neighbours; old blocks; what it says itself is wrong; other notaries than this wallet's |

It is not a scan of the machine, and does not say that anything is safe. It says which of this project's own locks are shut.

What a reviewer found is told in [stage 40's plan](stage40-plan.md).
