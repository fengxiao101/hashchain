"""Everything a block can change, held in one sparse Merkle tree.

Accounts, tokens, token balances and escrows are entries in a single tree
whose root goes in every block header. The tree is built so that:

- changing one entry re-hashes only the nodes above it (about log2 of the
  number of entries), never the whole state;
- a snapshot costs nothing: trees share every part that did not change, and
  no node is ever modified after it is made;
- the same set of entries always gives the same root, whatever order they
  were written in, so all nodes agree;
- presence and absence of a key are both provable against the root.

Each entry sits where the hash of its key leads, one bit per level, and a
part of the tree holding a single entry is collapsed into that entry. Leaves
and inner nodes are hashed under different labels, so neither can be passed
off as the other.
"""

from .encoding import H, HASH_LEN, U64_MAX, DecodeError, Reader, u8, u64


class Invalid(Exception):
    """A block, transaction or proof breaks a rule."""


class Newer(Invalid):
    """A block made by later rules than this software knows. It keeps all
    that can be judged from here; whether it is valid cannot be."""


class TooEarly(Invalid):
    """A block dated further ahead than the rules allow *now*. It is refused,
    but in a while it may not be: nothing before it is any worse for it."""


class StateDamaged(OSError):
    """What is on the disk about balances is not what was put there. The
    blocks still say what the balances are: see `chain.Chain.state`."""


class Gone(StateDamaged):
    """That part was let go: only a snapshot that nobody keeps still names it."""


class CannotCheck(Invalid):
    """Refused because this machine cannot check signatures just now. (An
    Invalid, so that whatever does not know the difference refuses it.)"""


# Each key starts with a tag so that kinds cannot be confused. Callers may
# name an account by its bare 32-byte address; the other kinds carry their tag.
TAG_ACCOUNT, TAG_TOKEN, TAG_TOKEN_BALANCE, TAG_ESCROW, TAG_POOL, TAG_SHARE, TAG_VAULT = (
    0,
    1,
    2,
    3,
    4,
    5,
    6,
)
_KEY_LEN = {
    TAG_ACCOUNT: 33,
    TAG_TOKEN: 33,
    TAG_TOKEN_BALANCE: 65,
    TAG_ESCROW: 33,
    TAG_POOL: 33,
    TAG_SHARE: 65,
    TAG_VAULT: 33,
}
MAX_NAME = 16  # longest token name
EMPTY = bytes(HASH_LEN)  # the hash of a part of the tree with nothing in it
DEPTH = 256


def account_key(addr: bytes) -> bytes:
    return bytes([TAG_ACCOUNT]) + addr


def token_key(token: bytes) -> bytes:
    return bytes([TAG_TOKEN]) + token


def token_balance_key(token: bytes, holder: bytes) -> bytes:
    return bytes([TAG_TOKEN_BALANCE]) + token + holder


def escrow_key(escrow: bytes) -> bytes:
    return bytes([TAG_ESCROW]) + escrow


def pool_key(token: bytes) -> bytes:
    return bytes([TAG_POOL]) + token


def share_key(token: bytes, holder: bytes) -> bytes:
    return bytes([TAG_SHARE]) + token + holder


def vault_key(vault: bytes) -> bytes:
    return bytes([TAG_VAULT]) + vault


def _full(key: bytes) -> bytes:
    return account_key(key) if len(key) == HASH_LEN else key


def _short(key: bytes) -> bytes:
    return key[1:] if key[0] == TAG_ACCOUNT else key


def valid_key(key: bytes) -> bool:
    return bool(key) and _KEY_LEN.get(key[0]) == len(key)


def encode_value(key: bytes, value) -> bytes:
    tag = key[0]
    if tag == TAG_ACCOUNT:
        return u64(value[0]) + u64(value[1])
    if tag == TAG_TOKEN:
        issuer, supply, name = value
        return issuer + u64(supply) + u8(len(name)) + name
    if tag in (TAG_TOKEN_BALANCE, TAG_SHARE):
        return u64(value)
    if tag == TAG_POOL:
        return u64(value[0]) + u64(value[1]) + u64(value[2])
    if tag == TAG_VAULT:
        asset, amount, owner, rescuer, delay, asked, to, ready = value
        return asset + u64(amount) + owner + rescuer + u64(delay) + u64(asked) + to + u64(ready)
    asset, amount, sender, recipient, hashlock, deadline = value
    return asset + u64(amount) + sender + recipient + hashlock + u64(deadline)


def decode_value(key: bytes, raw: bytes):
    """The value of an entry, from the bytes a proof delivers. Hostile input."""
    r = Reader(raw)
    tag = key[0] if key else -1
    if tag == TAG_ACCOUNT:
        value = (r.u64(), r.u64())
    elif tag == TAG_TOKEN:
        issuer, supply, length = r.take(HASH_LEN), r.u64(), r.u8()
        if length > MAX_NAME:
            raise DecodeError("token name too long")
        value = (issuer, supply, r.take(length))
    elif tag in (TAG_TOKEN_BALANCE, TAG_SHARE):
        value = r.u64()
    elif tag == TAG_POOL:
        value = (r.u64(), r.u64(), r.u64())
    elif tag == TAG_ESCROW:
        value = (
            r.take(HASH_LEN),
            r.u64(),
            r.take(HASH_LEN),
            r.take(HASH_LEN),
            r.take(HASH_LEN),
            r.u64(),
        )
    elif tag == TAG_VAULT:
        value = (
            r.take(HASH_LEN),
            r.u64(),
            r.take(HASH_LEN),
            r.take(HASH_LEN),
            r.u64(),
            r.u64(),
            r.take(HASH_LEN),
            r.u64(),
        )
    else:
        raise DecodeError("unknown entry kind")
    r.done()
    return value


def _path(key: bytes) -> int:
    """Where a key sits: 256 bits, read from the top. Hashing the key spreads
    entries evenly, so nobody can cheaply build a deep, lopsided tree."""
    return int.from_bytes(H(b"state-path", key), "big")


def _bit(path: int, depth: int) -> int:
    return (path >> (DEPTH - 1 - depth)) & 1


# Every node holds every entry for ever, so it matters how. An entry is its
# bytes, key and then value. Up to PACK that lie side by side in the tree are
# held as one string of bytes, each behind its length: as objects of their own,
# with a branch above every two, they took four times the room. This is how they
# are kept, not what they are: hashes and proofs are those of the tree in which
# each has its own place.
PACK = 12


def _pack(entries: list) -> bytes:
    return b"".join(bytes([len(entry)]) + entry for entry in entries) or None


def _unpack(pack: bytes) -> list:
    entries, at = [], 0
    while at < len(pack):
        end = at + 1 + pack[at]
        entries.append(pack[at + 1 : end])
        at = end
    return entries


def _key(entry: bytes) -> bytes:
    return entry[: _KEY_LEN[entry[0]]]


def _value(entry: bytes):
    key = _key(entry)
    return decode_value(key, entry[len(key) :])


def _by_path(entries: list) -> list:
    return [(_path(_key(entry)), entry) for entry in entries]


def _halves(placed: list, depth: int) -> tuple:
    return [e for e in placed if not _bit(e[0], depth)], [e for e in placed if _bit(e[0], depth)]


def _tree_hash(placed: list, depth: int) -> bytes:
    """The hash of the part of the tree at `depth` that holds these [(path, entry)]."""
    if not placed:
        return EMPTY
    if len(placed) == 1:
        return H(b"state-leaf", placed[0][1])
    left, right = _halves(placed, depth)
    return H(b"state-node", _tree_hash(left, depth + 1) + _tree_hash(right, depth + 1))


class _Branch:
    """A part of the tree with too many entries for one pack. `hashes`: of its
    left and right side, None until somebody asks."""

    __slots__ = ("left", "right", "hashes")

    def __init__(self, left, right, hashes=(None, None)):
        self.left, self.right, self.hashes = left, right, hashes


class Far:
    """A part of the tree that is on the disk (see shelf.py): where, and the
    hash that it must have. An empty part is never far."""

    __slots__ = ("file", "place", "hash")

    def __init__(self, file, place: int, node_hash: bytes):
        self.file, self.place, self.hash = file, place, node_hash


def _near(node, depth: int):
    """That part itself, from the disk if need be. It is left out of the tree
    it was asked for in: else reading would fill the memory again."""
    return node.file.shelf.fetch(node, depth) if isinstance(node, Far) else node


def _hash(node, depth: int) -> bytes:
    if isinstance(node, Far):
        return node.hash
    if not isinstance(node, _Branch):
        return EMPTY if node is None else _tree_hash(_by_path(_unpack(node)), depth)
    left, right = node.hashes
    if left is None or right is None:
        left, right = node.hashes = left or _hash(node.left, depth + 1), right or _hash(
            node.right, depth + 1
        )
    return H(b"state-node", left + right)


def _split(placed: list, depth: int):
    """The least tree for these [(path, entry)], packed."""
    if len(placed) <= PACK:
        return _pack([entry for _, entry in placed])
    left, right = _halves(placed, depth)
    return _Branch(_split(left, depth + 1), _split(right, depth + 1))


def _insert(node, entry: bytes, key: bytes, path: int, depth: int):
    """The tree with `entry` added or replaced at `path`. Returns (tree, added)."""
    node = _near(node, depth)
    if isinstance(node, _Branch):
        if _bit(path, depth):
            right, added = _insert(node.right, entry, key, path, depth + 1)
            return _Branch(node.left, right, (node.hashes[0], None)), added
        left, added = _insert(node.left, entry, key, path, depth + 1)
        return _Branch(left, node.right, (None, node.hashes[1])), added
    held = [] if node is None else _unpack(node)
    # (no key begins another: its tag gives its length)
    rest = [e for e in held if not e.startswith(key)]
    added = len(rest) == len(held)
    rest.append(entry)
    return (_pack(rest) if len(rest) <= PACK else _split(_by_path(rest), depth)), added


def _delete(node, key: bytes, path: int, depth: int):
    """The tree without the entry `key`, which is in it."""
    node = _near(node, depth)
    if not isinstance(node, _Branch):
        return _pack([e for e in _unpack(node) if not e.startswith(key)])
    left, right, (left_hash, right_hash) = node.left, node.right, node.hashes
    if _bit(path, depth):
        right, right_hash = _delete(right, key, path, depth + 1), None
        changed, other = right, left
    else:
        left, left_hash = _delete(left, key, path, depth + 1), None
        changed, other = left, right
    if not isinstance(changed, _Branch) and not isinstance(
        other := _near(other, depth + 1), _Branch
    ):
        few = _unpack(changed or b"") + _unpack(other or b"")
        # (half, so that one that comes and goes does not split it each time)
        if len(few) <= PACK // 2:
            return _pack(few)
    return _Branch(left, right, (left_hash, right_hash))


class State:
    """A mapping from keys to values with a Merkle root.

    Behaves like the dictionary it replaced (`get`, `in`, `[]`, `pop`,
    `items`, `len`), but `copy()` is free and `root()` costs only what
    changed since the last call.
    """

    __slots__ = ("_tree", "_count", "writes")

    def __init__(self, entries=None):
        self._tree, self._count = None, 0
        self.writes = 0  # entries written since it was made or copied
        for key, value in entries.items() if entries else ():
            self[key] = value

    def copy(self) -> "State":
        other = State()
        other._tree, other._count = self._tree, self._count
        return other

    def _find(self, key: bytes):
        key = _full(key)
        path, node, depth = _path(key), _near(self._tree, 0), 0
        while isinstance(node, _Branch):
            node = node.right if _bit(path, depth) else node.left
            depth += 1
            node = _near(node, depth)
        return next((e for e in _unpack(node or b"") if e.startswith(key)), None)

    def get(self, key: bytes, default=None):
        leaf = self._find(key)
        return default if leaf is None else _value(leaf)

    def __contains__(self, key: bytes) -> bool:
        return self._find(key) is not None

    def __getitem__(self, key: bytes):
        leaf = self._find(key)
        if leaf is None:
            raise KeyError(key)
        return _value(leaf)

    def __setitem__(self, key: bytes, value) -> None:
        key = _full(key)
        if not valid_key(key):
            raise ValueError("malformed state key")
        self._tree, added = _insert(self._tree, key + encode_value(key, value), key, _path(key), 0)
        self._count += added
        self.writes += 1

    def pop(self, key: bytes, default=None):
        leaf = self._find(key)
        if leaf is None:
            return default
        key = _key(leaf)
        self._tree = _delete(self._tree, key, _path(key), 0)
        self._count -= 1
        self.writes += 1
        return _value(leaf)

    def __len__(self) -> int:
        return self._count

    def items(self):
        """Every (key, value), accounts under their bare address. Order is by path."""
        stack = [(self._tree, 0)]
        while stack:
            node, depth = stack.pop()
            node = _near(node, depth)
            if isinstance(node, _Branch):
                stack.append((node.right, depth + 1))
                stack.append((node.left, depth + 1))
            elif node is not None:
                for _, entry in sorted(_by_path(_unpack(node))):
                    yield _short(_key(entry)), _value(entry)

    def keys(self):
        return [key for key, _ in self.items()]

    def values(self):
        return [value for _, value in self.items()]

    def __iter__(self):
        return iter(self.keys())

    __hash__ = None

    def __eq__(self, other) -> bool:
        if isinstance(other, dict):
            other = State(other)
        return isinstance(other, State) and self.root() == other.root()

    def root(self) -> bytes:
        """Commits to every entry and to how many there are."""
        return _wrap(self._count, _hash(self._tree, 0))

    def prove(self, key: bytes) -> dict:
        """Evidence, checkable against root() alone, of one entry's value or
        of its absence. `key` is a full tagged key."""
        path, siblings, depth = _path(key), [], 0
        tree_root = _hash(self._tree, 0)  # (after this every branch knows its hashes)
        node = _near(self._tree, 0)
        while isinstance(node, _Branch):
            side = _bit(path, depth)
            siblings.append(node.hashes[1 - side])
            node = node.right if side else node.left
            depth += 1
            node = _near(node, depth)
        placed = _by_path(_unpack(node or b""))
        while len(placed) > 1:
            sides, side = _halves(placed, depth), _bit(path, depth)
            depth += 1
            siblings.append(_tree_hash(sides[1 - side], depth))
            placed = sides[side]
        return {
            "count": self._count,
            "tree_root": tree_root.hex(),
            "siblings": [s.hex() for s in siblings],
            "leaf": placed[0][1].hex() if placed else None,
        }


def _wrap(count: int, tree_root: bytes) -> bytes:
    return H(b"state", u64(count) + tree_root)


def state_root(state) -> bytes:
    return (state if isinstance(state, State) else State(state)).root()


def entry_proof(state, key: bytes) -> dict:
    return (state if isinstance(state, State) else State(state)).prove(key)


def verify_entry_proof(root: bytes, key: bytes, proof: dict):
    """The value bytes stored under `key` in the state with root `root`, or
    None if the proof shows the key is absent. Raises Invalid otherwise.

    The proof is a walk from the root towards where the key must sit. It
    ends at the key's own entry (present), at nothing, or at a different
    entry that occupies the place alone (both absent). `proof` is hostile.
    """
    try:
        count, tree_root = proof["count"], bytes.fromhex(proof["tree_root"])
        siblings = [bytes.fromhex(s) for s in proof["siblings"]]
        leaf = None if proof["leaf"] is None else bytes.fromhex(proof["leaf"])
    except (KeyError, TypeError, ValueError):
        raise Invalid("malformed proof") from None
    if (
        type(count) is not int
        or not 0 <= count <= U64_MAX
        or len(siblings) > DEPTH
        or len(tree_root) != HASH_LEN
        or any(len(s) != HASH_LEN for s in siblings)
        or not valid_key(key)
    ):
        raise Invalid("malformed proof")
    if _wrap(count, tree_root) != root:
        raise Invalid("proof does not match the state root")
    path, found = _path(key), None
    if leaf is None:
        node = EMPTY
    else:
        length = _KEY_LEN.get(leaf[0]) if leaf else None
        if length is None or len(leaf) <= length:
            raise Invalid("malformed proof")
        leaf_key = leaf[:length]
        if leaf_key == key:
            found = leaf[length:]
        elif _path(leaf_key) >> (DEPTH - len(siblings)) != path >> (DEPTH - len(siblings)):
            raise Invalid("proof does not show the entry is absent")  # that entry lives elsewhere
        node = H(b"state-leaf", leaf)
    for depth in range(len(siblings) - 1, -1, -1):
        sibling = siblings[depth]
        node = H(b"state-node", sibling + node if _bit(path, depth) else node + sibling)
    if node != tree_root:
        raise Invalid("proof does not match the state root")
    return found


def account_proof(state, addr: bytes) -> dict:
    return entry_proof(state, account_key(addr))


def verify_account_proof(root: bytes, addr: bytes, proof: dict) -> tuple:
    """(balance, nonce) of `addr` under state root `root`; (0, 0) if proven absent."""
    if len(addr) != HASH_LEN:
        raise Invalid("malformed proof")
    raw = verify_entry_proof(root, account_key(addr), proof)
    if raw is None:
        return (0, 0)
    try:
        return decode_value(account_key(addr), raw)
    except DecodeError:
        raise Invalid("malformed proof") from None
