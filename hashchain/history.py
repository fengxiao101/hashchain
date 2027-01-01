"""What blocks say of one address: who paid it, and what it paid.

A node is not asked "who paid me?", for it could leave something out or make
something up. Whole blocks are read, each checked against a header that the
wallet has checked: a block with one payment more or fewer would not fit it.
A block that nobody shows is named, because what is in it is not known.

What a block does not say is said to be missing too: a trade brings what the
price of its block gave, and a claim pays what was locked, maybe long ago.
"""

from dataclasses import dataclass

from .chain import ASK, CLAIM, LOCK, PAY, REFUND, RESCUE, TRADES, TRANSFER, VAULT, ZERO_HASH, Tx
from .encoding import H


@dataclass(frozen=True)
class Event:
    height: int
    # "mined", "in", "out", "locked"; "claimed" (by this address), "given" (claimed from it),
    # "refunded" (to it), "lost" (refunded to another); "claim?", "trade", "other"; "vaulted" (by or
    # for this address), "asked" (of its vault, or for it), "vault-in" and "vault-out" (paid from a
    # vault), "rescued" (by it), "unpaid" (rescued from its vault), "vault?"
    what: str
    amount: int = None  # None: the block does not say
    asset: bytes = ZERO_HASH  # ZERO_HASH: coin
    other: bytes = None  # who paid, or was paid, or locked it
    tx: Tx = None
    escrow: bytes = None  # or the vault's


def in_block(block, address: bytes, params, escrows: dict) -> list:
    """The events of one block for `address`, in order. `escrows` holds those
    seen being locked in blocks before it: id -> (asset, amount, by, for); and
    vaults: id -> [asset, amount, owner, rescuer, asked, for whom]"""
    found, height = [], block.header.height
    for tx in block.txs:
        sender = tx.sender
        if tx.kind in (None, TRANSFER):
            asset = tx.action[1] if tx.kind else ZERO_HASH
            for to, amount in tx.outputs:
                if to == address:
                    found.append(Event(height, "in", amount, asset, sender, tx))
                if sender == address:
                    found.append(Event(height, "out", amount, asset, to, tx))
        elif tx.kind == LOCK:
            _, asset, amount, recipient = tx.action[:4]
            made = H(b"escrow", tx.txid)
            escrows[made] = asset, amount, sender, recipient
            if address in (sender, recipient):
                found.append(Event(height, "locked", amount, asset, sender, tx, made))
        elif tx.kind in (CLAIM, REFUND):
            known = escrows.pop(tx.action[1], None)
            if known is None:
                # Whoever sends a claim, it pays the one it was locked for.
                found.append(Event(height, "claim?", None, None, sender, tx, tx.action[1]))
                continue
            asset, amount, by, payee = known
            gets, others = ("claimed", "given") if tx.kind == CLAIM else ("refunded", "lost")
            if tx.kind == REFUND:
                by, payee = payee, by  # now `payee` is who gets it, `by` the other one
            if address == payee:
                found.append(Event(height, gets, amount, asset, by, tx, tx.action[1]))
            if address == by:
                found.append(Event(height, others, amount, asset, payee, tx, tx.action[1]))
        elif tx.kind == VAULT:
            _, asset, amount, rescuer, _ = tx.action
            made = H(b"vault", tx.txid)
            escrows[made] = [asset, amount, sender, rescuer, 0, ZERO_HASH]
            if address in (sender, rescuer):
                found.append(
                    Event(
                        height,
                        "vaulted",
                        amount,
                        asset,
                        rescuer if address == sender else sender,
                        tx,
                        made,
                    )
                )
        elif tx.kind in (ASK, PAY, RESCUE):
            name = tx.action[1]
            known = escrows.get(name)
            if tx.kind == ASK:
                if known:
                    known[4:] = tx.action[2:]
                if address in (sender, tx.action[3], known and known[3]):
                    found.append(
                        Event(
                            height,
                            "asked",
                            tx.action[2],
                            known and known[0],
                            tx.action[3],
                            tx,
                            name,
                        )
                    )
                elif known is None:  # (whose rescue key could it be? It does not say)
                    found.append(Event(height, "vault?", None, None, sender, tx, name))
            elif known is None:  # (it says neither how much nor, for a payment, to whom)
                found.append(Event(height, "vault?", None, None, sender, tx, name))
            else:
                asset, amount, owner, rescuer, asked, to = known
                gone, payee = (asked, to) if tx.kind == PAY else (amount, rescuer)
                known[1:] = amount - gone, owner, rescuer, 0, ZERO_HASH
                if address == payee:
                    found.append(
                        Event(
                            height,
                            "vault-in" if tx.kind == PAY else "rescued",
                            gone,
                            asset,
                            owner,
                            tx,
                            name,
                        )
                    )
                if address == owner:
                    found.append(
                        Event(
                            height,
                            "vault-out" if tx.kind == PAY else "unpaid",
                            gone,
                            asset,
                            payee,
                            tx,
                            name,
                        )
                    )
        elif sender == address:
            found.append(Event(height, "trade" if tx.kind in TRADES else "other", tx=tx))
    if block.header.miner == address:
        found.append(
            Event(height, "mined", params.reward_at(height) + sum(tx.fee for tx in block.txs))
        )
    return found


def read(header_at, block_of, params, address: bytes, low: int, high: int) -> tuple:
    """(events from block `low` to `high`, heights of blocks nobody showed).

    `header_at(height)` gives a checked header, `block_of(header)` the block
    that fits it, or None if no node shows one."""
    events, missing, escrows = [], [], {}
    for height in range(low, high + 1):
        block = block_of(header_at(height))
        if block is None:
            missing.append(height)
            # What was asked of a vault in there, or left it, is not known. So nothing is, from here
            # on.
            for name in [name for name, what in escrows.items() if isinstance(what, list)]:
                del escrows[name]
        else:
            events += in_block(block, address, params, escrows)
    return events, missing


def ranges(heights: list) -> str:
    """5, 6, 7, 9 as "5 to 7, 9"."""
    runs = []
    for h in sorted(heights):
        if runs and runs[-1][1] == h - 1:
            runs[-1][1] = h
        else:
            runs.append([h, h])
    return ", ".join(f"{a} to {b}" if a < b else str(a) for a, b in runs)
