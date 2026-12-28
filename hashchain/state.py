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


class CannotCheck(Invalid):
    """Refused because this machine cannot check signatures just now. (An
    Invalid, so that whatever does not know the difference refuses it.)"""


# Each key starts with a tag so that kinds cannot be confused. Callers may
# name an account by its bare 32-byte address; the other kinds carry their tag.
TAG_ACCOUNT, TAG_TOKEN, TAG_TOKEN_BALANCE, TAG_ESCROW, TAG_POOL, TAG_SHARE = 0, 1, 2, 3, 4, 5
_KEY_LEN = {TAG_ACCOUNT: 33, TAG_TOKEN: 33, TAG_TOKEN_BALANCE: 65, TAG_ESCROW: 33,
            TAG_POOL: 33, TAG_SHARE: 65}
MAX_NAME = 16                   # longest token name
EMPTY = bytes(HASH_LEN)         # the hash of a part of the tree with nothing in it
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
        value = (r.take(HASH_LEN), r.u64(), r.take(HASH_LEN), r.take(HASH_LEN),
                 r.take(HASH_LEN), r.u64())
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


class _Leaf:
    __slots__ = ("path", "key", "raw", "value", "_hash")

    def __init__(self, key: bytes, raw: bytes, value):
        self.path, self.key, self.raw, self.value, self._hash = _path(key), key, raw, value, None

    @property
    def hash(self) -> bytes:
        if self._hash is None:
            self._hash = H(b"state-leaf", self.key + self.raw)
        return self._hash


class _Branch:
    __slots__ = ("left", "right", "_hash")

    def __init__(self, left, right):
        self.left, self.right, self._hash = left, right, None

    @property
    def hash(self) -> bytes:
        if self._hash is None:
            self._hash = H(b"state-node", _hash(self.left) + _hash(self.right))
        return self._hash


def _hash(node) -> bytes:
    return EMPTY if node is None else node.hash


def _insert(node, leaf: _Leaf, depth: int):
    """The tree with `leaf` added or replaced. Returns (tree, added)."""
    if node is None:
        return leaf, True
    if isinstance(node, _Leaf):
        if node.path == leaf.path:
            if node.key != leaf.key:        # two keys with one SHA-256 hash: cannot happen
                raise Invalid("state path collision")
            return leaf, False
        # Push both down to the first level where their paths part.
        split = depth
        while _bit(node.path, split) == _bit(leaf.path, split):
            split += 1
        out = _Branch(node, leaf) if _bit(leaf.path, split) else _Branch(leaf, node)
        for level in range(split - 1, depth - 1, -1):
            out = _Branch(None, out) if _bit(leaf.path, level) else _Branch(out, None)
        return out, True
    if _bit(leaf.path, depth):
        right, added = _insert(node.right, leaf, depth + 1)
        return _Branch(node.left, right), added
    left, added = _insert(node.left, leaf, depth + 1)
    return _Branch(left, node.right), added


def _delete(node, path: int, depth: int):
    """The tree without the entry at `path`. Returns (tree, removed)."""
    if node is None:
        return None, False
    if isinstance(node, _Leaf):
        return (None, True) if node.path == path else (node, False)
    left, right = node.left, node.right
    if _bit(path, depth):
        right, removed = _delete(right, path, depth + 1)
    else:
        left, removed = _delete(left, path, depth + 1)
    if not removed:
        return node, False
    # Keep the one canonical shape: a part holding a single entry is that entry.
    if left is None and (right is None or isinstance(right, _Leaf)):
        return right, True
    if right is None and isinstance(left, _Leaf):
        return left, True
    return _Branch(left, right), True


class State:
    """A mapping from keys to values with a Merkle root.

    Behaves like the dictionary it replaced (`get`, `in`, `[]`, `pop`,
    `items`, `len`), but `copy()` is free and `root()` costs only what
    changed since the last call.
    """
    __slots__ = ("_tree", "_count", "writes")

    def __init__(self, entries=None):
        self._tree, self._count = None, 0
        self.writes = 0             # entries written since it was made or copied
        for key, value in (entries.items() if entries else ()):
            self[key] = value

    def copy(self) -> "State":
        other = State()
        other._tree, other._count = self._tree, self._count
        return other

    def _find(self, key: bytes):
        key = _full(key)
        path, node, depth = _path(key), self._tree, 0
        while isinstance(node, _Branch):
            node = node.right if _bit(path, depth) else node.left
            depth += 1
        return node if node is not None and node.key == key else None

    def get(self, key: bytes, default=None):
        leaf = self._find(key)
        return default if leaf is None else leaf.value

    def __contains__(self, key: bytes) -> bool:
        return self._find(key) is not None

    def __getitem__(self, key: bytes):
        leaf = self._find(key)
        if leaf is None:
            raise KeyError(key)
        return leaf.value

    def __setitem__(self, key: bytes, value) -> None:
        key = _full(key)
        if not valid_key(key):
            raise ValueError("malformed state key")
        self._tree, added = _insert(self._tree, _Leaf(key, encode_value(key, value), value), 0)
        self._count += added
        self.writes += 1

    def pop(self, key: bytes, default=None):
        leaf = self._find(key)
        if leaf is None:
            return default
        self._tree, _ = _delete(self._tree, leaf.path, 0)
        self._count -= 1
        self.writes += 1
        return leaf.value

    def __len__(self) -> int:
        return self._count

    def items(self):
        """Every (key, value), accounts under their bare address. Order is by path."""
        stack = [self._tree]
        while stack:
            node = stack.pop()
            if isinstance(node, _Leaf):
                yield _short(node.key), node.value
            elif node is not None:
                stack.append(node.right)
                stack.append(node.left)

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
        return _wrap(self._count, _hash(self._tree))

    def prove(self, key: bytes) -> dict:
        """Evidence, checkable against root() alone, of one entry's value or
        of its absence. `key` is a full tagged key."""
        path, node, siblings, depth = _path(key), self._tree, [], 0
        while isinstance(node, _Branch):
            if _bit(path, depth):
                siblings.append(_hash(node.left))
                node = node.right
            else:
                siblings.append(_hash(node.right))
                node = node.left
            depth += 1
        return {"count": self._count, "tree_root": _hash(self._tree).hex(),
                "siblings": [s.hex() for s in siblings],
                "leaf": None if node is None else (node.key + node.raw).hex()}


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
    if (type(count) is not int or not 0 <= count <= U64_MAX or len(siblings) > DEPTH
            or len(tree_root) != HASH_LEN or any(len(s) != HASH_LEN for s in siblings)
            or not valid_key(key)):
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
            raise Invalid("proof does not show the entry is absent")   # that entry lives elsewhere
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
