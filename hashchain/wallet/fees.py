"""What a payment costs, and whether nodes would take it."""

import contextlib

from .. import pool
from ..chain import (
    CLAIM,
    DEPOSIT,
    ISSUE,
    LOCK,
    ORDER,
    REFUND,
    RESCUE,
    TRADES,
    TRANSFER,
    VAULT,
    WITHDRAW,
    ZERO_HASH,
    Invalid,
    Params,
    Tx,
    escrow_key,
    pool_key,
    vault_key,
)
from ..encoding import HASH_LEN
from ..state import share_key, token_balance_key
from .words import SMALLEST_PAYMENT, Stop

HIGH_FEE_FACTOR = 100  # a fee above this many times the least needs saying so
CONGESTED_FACTOR = 20  # the most nodes' advice can raise the default fee above our own least


def tx_size(tx: Tx, sig_len: int) -> int:
    return len(tx.body()) + sig_len + 1


def choose_fee(size: int, given: int, rates: tuple, floor_rate: int, allow_high: bool, say) -> int:
    """The fee to pay. Unless given one: what nodes say it takes to be mined
    next, but never more than a set multiple of the least on their word."""
    own_least = -(-size * floor_rate // 1000)
    most = own_least * CONGESTED_FACTOR  # nodes' words alone never take us past this
    least = min(max(own_least, -(-size * rates[0] // 1000)), max(most, own_least))
    if given is None:
        going = -(-size * rates[1] // 1000)
        if going > most:
            say(
                f"the network is busy: a node says {going} would be needed to be mined next. "
                f"Paying {most}; use --fee to offer more."
            )
        return max(least, min(going, most))
    if given > HIGH_FEE_FACTOR * max(own_least, 1) and not allow_high:
        raise Stop(
            f"error: a fee of {given} is more than {HIGH_FEE_FACTOR} times the usual minimum "
            f"({own_least}). Pass --allow-high-fee if you mean it. Nothing was sent."
        )
    return given


def coin_needed(tx: Tx, params: Params) -> int:
    """Coin a payment takes from its sender. (What it burns for storage
    depends on the state, where it does: see `opening_cost`.)"""
    need = tx.fee + (sum(a for _, a in tx.outputs) if tx.kind is None else 0)
    if tx.kind in (LOCK, VAULT):
        need += params.entry_cost + (tx.action[2] if tx.action[1] == ZERO_HASH else 0)
    if tx.kind == ISSUE:
        need += 2 * params.entry_cost
    if tx.kind == DEPOSIT or tx.kind == ORDER and tx.action[2]:
        need += tx.action[2 if tx.kind == DEPOSIT else 3]
    return need


def leaving(sender: bytes, outputs: tuple, action: tuple) -> dict:
    """{key of an entry of the sender: how much} that a payment takes out of
    it. (Coin is not in here: see `coin_needed`.)"""
    kind = action[0] if action else None
    if kind == TRANSFER:
        return {token_balance_key(action[1], sender): sum(a for to, a in outputs if to != sender)}
    if kind in (LOCK, VAULT) and action[1] != ZERO_HASH:
        return {token_balance_key(action[1], sender): action[2]}
    if kind == ORDER and not action[2]:
        return {token_balance_key(action[1], sender): action[3]}
    if kind == DEPOSIT:
        return {token_balance_key(action[1], sender): action[3]}
    return {share_key(action[1], sender): action[2]} if kind == WITHDRAW else {}


def opened(nodes, client, params: Params, sender: bytes, payments) -> list:
    """For each of these (outputs, action), mined in this order: the entries
    that are not stored yet, so that it burns the price of each. Accounts;
    for a gift of tokens entries of that token; for a trade those that it may
    need of the sender's own. (What `coin_needed` counts is not in here.)"""
    held, found = {}, []  # key -> how much is in it by then

    def there(key, account=False):
        if key not in held:
            held[key] = (
                nodes.account(client, key) != (0, 0) if account else nodes.entry(client, key) or 0
            )
        return held[key]

    for outputs, action in payments if params.entry_cost else [((), ())] * len(payments):
        kind, new = action[0] if action else None, []
        if kind in (None, TRANSFER):
            for to in dict.fromkeys(addr for addr, _ in outputs if addr != sender):
                key = token_balance_key(action[1], to) if kind else to
                if not there(key, not kind):
                    new.append(key)
                    held[key] = 1
        elif kind in TRADES:
            tokens, shares, pool = (
                at(action[1])
                for at in (
                    lambda t: token_balance_key(t, sender),
                    lambda t: share_key(t, sender),
                    pool_key,
                )
            )
            if kind == DEPOSIT and not there(pool):
                new += [key for key in (pool, shares) if not there(key)]
                held[pool] = held[shares] = 1
            else:  # (set aside, and given back if it comes to nothing: so not there for sure)
                new += [
                    key
                    for key in ([tokens] if kind == ORDER else [tokens, shares])
                    if not there(key)
                ]
        for key, amount in leaving(sender, outputs, action).items():
            if there(key):
                held[key] = max(0, held[key] - amount)
        found.append(new)
    return found


class Proven:
    """The balances as this wallet can prove them, for the rules to be tried
    on (chain.apply_tx, pool.Walk): each is looked up when they ask for it."""

    def __init__(self, look, changed=()):
        self._look, self._changed = look, dict(changed)

    @staticmethod
    def of(nodes, client) -> "Proven":
        found = {}

        def look(key):
            if key not in found:
                found[key] = (
                    nodes.entry(client, key) if len(key) != HASH_LEN else nodes.account(client, key)
                )
                if found[key] == (0, 0):
                    found[key] = None  # (an account that is there has paid or been paid)
            return found[key]

        return Proven(look)

    def copy(self) -> "Proven":
        return Proven(self._look, self._changed)

    def get(self, key, default=None):
        value = self._changed[key] if key in self._changed else self._look(key)
        return default if value is None else value

    def __contains__(self, key) -> bool:
        return self.get(key) is not None

    def __getitem__(self, key):
        value = self.get(key)
        if value is None:
            raise KeyError(key)
        return value

    def __setitem__(self, key, value) -> None:
        self._changed[key] = value

    def pop(self, key, default=None):
        value = self.get(key, default)
        self._changed[key] = None
        return value


def not_taken(nodes, client, params: Params, waiting: list, tx: Tx, behind: list = ()):
    """Why a node that has those `waiting` would not take this payment after
    them, by the very check that nodes use; None if it would. Then the same
    for those `behind` it: (reason, number) of the first that fails. Raises
    Stop if it cannot be told from here.

    (The wallet used to have sums of its own for this. Four reviews found
    four cases in which they were not the node's.)"""
    if tx.kind not in pool.AFTER and any(e.tx.kind in pool.HINDERS for e in waiting):
        return (
            "a claim or refund from this account, or what it does with a vault, is waiting, and "
            "must be mined first",
            tx.nonce,
        )
    walk = pool.Walk(params, Proven.of(nodes, client), client.height + 1)
    try:
        for entry in waiting:
            walk.step(entry.tx)
    except Invalid as error:
        raise Stop(
            f"error: number {entry.tx.nonce}, still waiting, may never be mined: {error}"
        ) from None
    for each in (tx, *(e.tx for e in behind)):
        try:
            walk.step(each)
        except Invalid as error:
            return str(error), each.nonce
    return None


def held_back(nodes, client, params: Params, sender: bytes, waiting: list, spare: int) -> int:
    """Coin that payments still waiting take, less what they bring. What they burn is looked up
    only if it could matter: if `spare` would not bear the most it can be."""
    held = sum(
        coin_needed(e.tx, params)
        - (0 if e.tx.action else sum(a for to, a in e.tx.outputs if to == sender))
        for e in waiting
    )
    for e in waiting:
        if e.tx.kind in (CLAIM, REFUND):
            with contextlib.suppress(Stop):
                found = nodes.entry(client, escrow_key(e.tx.action[1]))
                held -= refund_or_claim_income(found, sender, e.tx.kind) if found else 0
        if e.tx.kind == RESCUE:
            with contextlib.suppress(Stop):
                found = nodes.entry(client, vault_key(e.tx.action[1]))
                held -= found[1] if found and found[0] == ZERO_HASH else 0
    worst = params.entry_cost * sum(len(e.tx.outputs) + 2 * (e.tx.kind in TRADES) for e in waiting)
    if worst and held + worst > spare:
        held += params.entry_cost * sum(
            map(
                len,
                opened(
                    nodes, client, params, sender, [(e.tx.outputs, e.tx.action) for e in waiting]
                ),
            )
        )
    return held


def opening_cost(
    nodes,
    client,
    params: Params,
    sender: bytes,
    outputs: tuple,
    action: tuple,
    say=None,
    waiting=(),
) -> int:
    """What a payment, a gift of tokens or a trade burns for what is not
    stored yet, once those `waiting` have been mined."""
    kind = action[0] if action else None
    if not params.entry_cost or kind not in (None, TRANSFER, *TRADES):
        return 0
    to, name = {addr for addr, _ in outputs} - {sender}, action[1] if action else None
    # (Of those waiting only what has to do with the same people, or the same token, is looked at.)
    before = (
        [(e.tx.outputs, e.tx.action) for e in waiting if action and e.tx.action[1:2] == (name,)]
        if action
        else [([o for o in e.tx.outputs if o[0] in to], ()) for e in waiting if not e.tx.action]
    )
    new = opened(nodes, client, params, sender, [*before, (outputs, action)])[-1]
    if kind in TRADES:
        return params.entry_cost * len(new)  # (the commands say it in their own words)
    if params.max_new and len(new if not action else to) > params.max_new:
        raise Stop(
            f"error: one payment can go to at most {params.max_new} "
            + (
                "others if it is of a token"
                if action
                else f"who hold nothing yet, and {len(new)} of these do"
            )
            + ". Pay the others with another. Nothing was sent."
        )
    if new and say:
        what = "hold none of that token yet" if action else "hold nothing yet"
        say(
            f"NOTE: {len(new)} of those you pay {what}. To open an entry for each costs "
            f"{params.entry_cost} coin more, once: {params.entry_cost * len(new)} in all"
        )
    return params.entry_cost * len(new)


def claim_fee(amount: int, asset: bytes, usual: int, size: int, least: int) -> int:
    """What a claim should pay. Once sent, its secret is public, and whoever
    locked the coin gains by keeping the claim out until the deadline: they
    need only outbid it for every place in every block. Miners compare fees
    BY SIZE, and the places can be filled with the smallest payments there
    are, so what the claim offers must grow with its size: 1/256 of the
    amount for each smallest payment's worth of bytes. Filling a 64-payment
    block then costs a quarter of what it would win, whatever the key type,
    so four blocks cost it all.

    `least` is by this wallet's own reckoning and `usual` goes by what nodes
    say, already capped. Only `least` is multiplied, or their word would
    count for more than the cap allows.

    A token's worth in coin is not known here: see `starving_cost`."""
    if asset != ZERO_HASH:
        return max(usual, 25 * least)
    return max(
        usual, 4 * least, -(-amount * max(size, SMALLEST_PAYMENT) // (256 * SMALLEST_PAYMENT))
    )


NEAR = 3  # a rescue with no more blocks than this before somebody else can be paid


def rescue_fee(
    amount: int, asset: bytes, usual: int, size: int, least: int, left: int, before: int, most: int
) -> int:
    """What a rescue should pay. While there is time, as a claim: to be kept
    out it must be outbid in every block. With `left` blocks or fewer before
    the thief can be paid it is one auction, and what is at stake is all of
    it. So it offers an eighth then, and each time it is sent again (`before`:
    what it offers now) twice as much, up to half."""
    fee = claim_fee(amount, asset, usual, size, least)
    if asset == ZERO_HASH:
        fee = max(usual, min(fee, amount // 20))
    if left <= NEAR:
        half = amount // 2 if asset == ZERO_HASH else most
        fee = max(fee, min(half, max(2 * before, amount // 8 if asset == ZERO_HASH else 0)))
    # On a busy network an ordinary fee can be more than a small vault holds. Then it is not worth
    # that.
    return max(least, min(fee, most, amount // 2 if asset == ZERO_HASH else most))


def starving_cost(fee: int, size: int, blocks: int, params: Params) -> int:
    """What it costs to keep a claim paying `fee` out of `blocks` blocks."""
    return fee * SMALLEST_PAYMENT * params.max_txs * blocks // size


def refund_or_claim_income(found: tuple, payer: bytes, kind: str) -> int:
    """Coin an escrow pays to the one who settles it, which covers their fee."""
    asset, amount, locker, recipient, _, _ = found
    payee = recipient if kind == CLAIM else locker
    return amount if asset == ZERO_HASH and payee == payer else 0
