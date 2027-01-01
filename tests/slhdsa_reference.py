"""A second, independent SLH-DSA verifier, written from FIPS 205 for tests only.

The chain never uses this. It exists so that OpenSSL's verifier is not the
only judge: two implementations written separately must agree on every
signature, valid or forged. It only verifies; it holds no secrets.
"""

import hashlib

# name: (n, h, d, h', a, k, m)
PARAMS = {
    1: (16, 63, 7, 9, 12, 14, 30),  # SLH-DSA-SHA2-128s
    2: (24, 63, 7, 9, 14, 17, 39),  # SLH-DSA-SHA2-192s
    3: (32, 64, 8, 8, 14, 22, 47),  # SLH-DSA-SHA2-256s
}
LG_W, W, LEN2 = 4, 16, 3
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS = 0, 1, 2, 3, 4


class Address:
    """The compressed 22-byte address used by the SHA-2 parameter sets."""

    def __init__(self, layer=0, tree=0, kind=0, words=(0, 0, 0)):
        self.layer, self.tree, self.kind, self.words = layer, tree, kind, list(words)

    def copy(self):
        return Address(self.layer, self.tree, self.kind, self.words)

    def set_type(self, kind):
        self.kind, self.words = kind, [0, 0, 0]

    def encode(self) -> bytes:
        return (
            self.layer.to_bytes(1, "big")
            + self.tree.to_bytes(8, "big")
            + self.kind.to_bytes(1, "big")
            + b"".join(w.to_bytes(4, "big") for w in self.words)
        )


def base_2b(data: bytes, b: int, out_len: int) -> list:
    out, position, bits, total = [], 0, 0, 0
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + data[position]
            position += 1
            bits += 8
        bits -= b
        out.append((total >> bits) % (1 << b))
    return out


def mgf1(hash_fn, seed: bytes, length: int) -> bytes:
    out, counter = b"", 0
    while len(out) < length:
        out += hash_fn(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


class Verifier:
    def __init__(self, suite_id: int):
        self.n, self.h, self.d, self.hp, self.a, self.k, self.m = PARAMS[suite_id]
        self.len1 = 2 * self.n
        self.len = self.len1 + LEN2
        self.big = hashlib.sha256 if self.n == 16 else hashlib.sha512
        self.big_block = 64 if self.n == 16 else 128

    def F(self, seed, adrs, message):
        return hashlib.sha256(seed + bytes(64 - self.n) + adrs.encode() + message).digest()[
            : self.n
        ]

    def Hash(self, seed, adrs, message):  # FIPS 205's H and T_l
        return self.big(seed + bytes(self.big_block - self.n) + adrs.encode() + message).digest()[
            : self.n
        ]

    def h_msg(self, r, seed, root, message):
        inner = self.big(r + seed + root + message).digest()
        return mgf1(self.big, r + seed + inner, self.m)

    def chain(self, x, start, steps, seed, adrs):
        for j in range(start, start + steps):
            adrs.words[2] = j
            x = self.F(seed, adrs, x)
        return x

    def wots_pk_from_sig(self, sig, message, seed, adrs):
        n = self.n
        digits = base_2b(message, LG_W, self.len1)
        checksum = sum(W - 1 - digit for digit in digits) << 4
        digits += base_2b(checksum.to_bytes(2, "big"), LG_W, LEN2)
        parts = []
        for i, digit in enumerate(digits):
            adrs.words[1] = i
            parts.append(self.chain(sig[i * n : (i + 1) * n], digit, W - 1 - digit, seed, adrs))
        pk_adrs = adrs.copy()
        pk_adrs.set_type(WOTS_PK)
        pk_adrs.words[0] = adrs.words[0]
        return self.Hash(seed, pk_adrs, b"".join(parts))

    def climb(self, node, index, auth, height, seed, adrs):
        """Walk an authentication path up a Merkle tree."""
        n = self.n
        for level in range(height):
            adrs.words[1] = level + 1
            sibling = auth[level * n : (level + 1) * n]
            if (index >> level) % 2 == 0:
                adrs.words[2] //= 2
                node = self.Hash(seed, adrs, node + sibling)
            else:
                adrs.words[2] = (adrs.words[2] - 1) // 2
                node = self.Hash(seed, adrs, sibling + node)
        return node

    def xmss_pk_from_sig(self, index, sig, message, seed, adrs):
        n = self.n
        adrs.set_type(WOTS_HASH)
        adrs.words[0] = index
        node = self.wots_pk_from_sig(sig[: self.len * n], message, seed, adrs)
        adrs.set_type(TREE)
        adrs.words[2] = index
        return self.climb(node, index, sig[self.len * n :], self.hp, seed, adrs)

    def fors_pk_from_sig(self, sig, digest, seed, adrs):
        n, a = self.n, self.a
        indices = base_2b(digest, a, self.k)
        roots = []
        for i, index in enumerate(indices):
            chunk = sig[i * (a + 1) * n : (i + 1) * (a + 1) * n]
            adrs.words[1] = 0
            adrs.words[2] = (i << a) + index
            node = self.F(seed, adrs, chunk[:n])
            roots.append(self.climb(node, index, chunk[n:], a, seed, adrs))
        pk_adrs = adrs.copy()
        pk_adrs.set_type(FORS_ROOTS)
        pk_adrs.words[0] = adrs.words[0]
        return self.Hash(seed, pk_adrs, b"".join(roots))

    def verify(self, pubkey: bytes, message: bytes, signature: bytes, context: bytes = b"") -> bool:
        """FIPS 205 algorithm 24 (pure mode): the message is framed with the context."""
        if len(context) > 255:
            return False
        return self.verify_internal(
            pubkey, b"\x00" + bytes([len(context)]) + context + message, signature
        )

    def verify_internal(self, pubkey: bytes, message: bytes, signature: bytes) -> bool:
        """FIPS 205 algorithm 20: verifies the framed message as given."""
        n, h, d, hp, a, k = self.n, self.h, self.d, self.hp, self.a, self.k
        fors_len = k * (a + 1) * n
        if len(pubkey) != 2 * n or len(signature) != n + fors_len + (h + d * self.len) * n:
            return False
        seed, root = pubkey[:n], pubkey[n:]
        r, sig_fors, sig_ht = signature[:n], signature[n : n + fors_len], signature[n + fors_len :]
        digest = self.h_msg(r, seed, root, message)
        md_len, tree_len, leaf_len = (k * a + 7) // 8, (h - hp + 7) // 8, (hp + 7) // 8
        tree = int.from_bytes(digest[md_len : md_len + tree_len], "big") % (1 << (h - hp))
        leaf = int.from_bytes(digest[md_len + tree_len : md_len + tree_len + leaf_len], "big") % (
            1 << hp
        )
        adrs = Address(tree=tree, kind=FORS_TREE, words=(leaf, 0, 0))
        node = self.fors_pk_from_sig(sig_fors, digest[:md_len], seed, adrs)
        xmss_len = (hp + self.len) * n
        for layer in range(d):
            if layer > 0:
                leaf = tree % (1 << hp)
                tree >>= hp
            adrs = Address(layer=layer, tree=tree)
            node = self.xmss_pk_from_sig(
                leaf, sig_ht[layer * xmss_len : (layer + 1) * xmss_len], node, seed, adrs
            )
        return node == root


def verify(
    suite_id: int, pubkey: bytes, message: bytes, signature: bytes, context: bytes = b""
) -> bool:
    return Verifier(suite_id).verify(pubkey, message, signature, context)


def verify_internal(suite_id: int, pubkey: bytes, message: bytes, signature: bytes) -> bool:
    return Verifier(suite_id).verify_internal(pubkey, message, signature)
