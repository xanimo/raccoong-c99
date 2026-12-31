"""Raccoon-G key derivation: seed nodes, hardened and non-hardened children and
the extended public key.

Written from the text of the DIP "Raccoon-G keys with public child derivation
for OP_CHECKSIGPQVERIFY". The sampler is the one in gauss.py. Nothing here is
constant-time: this is for checking another implementation, not for holding keys.
"""

import gauss
import raccoong as rg
from raccoong import K, L, N, Q, shake256

LG_SIGMA2_T = 12      # sigma_t = 2^6
B_S = 7553500         # bound on the squared norm of a tweak's s'
B_E = 8934139         # bound on the squared norm of a tweak's e'
D_MAX = 31            # most non-hardened steps from a seed node
HARDENED = 1 << 31
XPUB_LEN = 4705

assert XPUB_LEN == rg.SEEDA_LEN + 32 + 1 + K * N * 29 // 8


def le32(i):
    return i.to_bytes(4, "little")


def gaussians(stream_input):
    """l then k polynomials of rounded gaussians of width sigma_t from
    SHAKE256(stream_input)."""
    s = rg.Stream(stream_input)
    g = gauss.from_stream(s.read, LG_SIGMA2_T, (L + K) * N)
    return g[:L * N], g[L * N:]


def a_times(a_values, s):
    """A.s for s of l polynomials with small signed coefficients: k polynomials mod q."""
    sv = [rg.to_values([v % Q for v in s[j * N:(j + 1) * N]]) for j in range(L)]
    out = []
    for i in range(K):
        out += rg.from_values([sum(a_values[i][j][m] * sv[j][m] for j in range(L)) % Q for m in range(N)])
    return out


def identifier(seed_a, t):
    """tr is SHAKE256(seedA || t)[0:32], each coefficient of the full t four bytes."""
    return shake256(seed_a + b"".join(v.to_bytes(4, "little") for v in t), 32)


def pack(values, width):
    acc = 0
    for n, v in enumerate(values):
        acc |= v << (width * n)
    return acc.to_bytes((width * len(values) + 7) // 8, "little")


def unpack(data, width, count):
    acc = int.from_bytes(data, "little")
    return [(acc >> (width * n)) & ((1 << width) - 1) for n in range(count)]


class Node:
    """A node of the tree. kseed is set for a seed node, s for a node whose secret
    is held, and neither for a node known by its extended public key."""

    def __init__(self, seed_a, cc, depth, t, s=None, kseed=None):
        self.seed_a, self.cc, self.depth, self.t, self.s, self.kseed = seed_a, cc, depth, t, s, kseed

    @property
    def tr(self):
        return identifier(self.seed_a, self.t)

    def key(self):
        """The key that goes on chain: seedA, tr and the rounded t at 13 bits."""
        rounded = [((v + (1 << 15)) >> 16) % rg.Q_T for v in self.t]
        return self.seed_a + self.tr + pack(rounded, 13)

    def xpub(self):
        """seedA, cc, the depth as one byte and the full t at 29 bits a coefficient."""
        return self.seed_a + self.cc + bytes([self.depth]) + pack(self.t, 29)

    def public(self):
        return Node(self.seed_a, self.cc, self.depth, list(self.t))


def decode_xpub(data):
    """None if the length is wrong, the depth above 31 or a coefficient q or above."""
    if len(data) != XPUB_LEN:
        return None
    depth = data[64]
    t = unpack(data[65:], 29, K * N)
    if depth > D_MAX or any(v >= Q for v in t):
        return None
    return Node(data[:32], data[32:64], depth, t)


def seed_node(seed_a, kseed, cc):
    """The secret is (s, e) from SHAKE256(kseed || 0x00) and the key is t = A.s + e."""
    s, e = gaussians(kseed + b"\x00")
    a = rg.expand_a(seed_a)
    t = [(u + v) % Q for u, v in zip(a_times(a, s), e)]
    return Node(seed_a, cc, 0, t, s=s, kseed=kseed)


def master(seed):
    """seedA || kseed || cc = SHAKE256(seed || 0x10)[0:96]"""
    b = shake256(seed + b"\x10", 96)
    return seed_node(b[:32], b[32:64], b[64:96])


def tweak(node, index):
    """rho || cc' = SHAKE256(cc || tr || le32(i) || le32(counter) || 0x12)[0:64] and
    (s', e') from SHAKE256(rho || 0x01), for counter 0, 1 and on until both are
    within their bounds."""
    counter = 0
    while True:
        b = shake256(node.cc + node.tr + le32(index) + le32(counter) + b"\x12", 64)
        s1, e1 = gaussians(b[:32] + b"\x01")
        if sum(v * v for v in s1) <= B_S and sum(v * v for v in e1) <= B_E:
            return s1, e1, b[32:], counter
        counter += 1


def child(node, index):
    """Child i of a node. Hardened if bit 31 of i is set."""
    if not 0 <= index < 1 << 32:
        raise ValueError("an index is 32 bits")
    if index & HARDENED:
        if node.kseed is not None:
            b = shake256(node.kseed + node.cc + le32(index) + b"\x11", 64)
        elif node.s is not None:
            s_bytes = b"".join(v.to_bytes(8, "little", signed=True) for v in node.s)
            b = shake256(s_bytes + node.cc + le32(index) + b"\x13", 64)
        else:
            raise ValueError("a hardened child needs the secret")
        return seed_node(node.seed_a, b[:32], b[32:])
    if node.depth >= D_MAX:
        raise ValueError("a node at depth 31 has no non-hardened child")
    s1, e1, cc1, _ = tweak(node, index)
    a = rg.expand_a(node.seed_a)
    t = [(u + v + w) % Q for u, v, w in zip(node.t, a_times(a, s1), e1)]
    s = None if node.s is None else [u + v for u, v in zip(node.s, s1)]
    return Node(node.seed_a, cc1, node.depth + 1, t, s=s)


def derive(node, path):
    for index in path:
        node = child(node, index)
    return node
