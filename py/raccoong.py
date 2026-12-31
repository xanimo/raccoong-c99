"""Raccoon-G verification for OP_CHECKSIGPQVERIFY algorithm byte 0x06.

Written from the text of the DIP "Raccoon-G keys with public child derivation
for OP_CHECKSIGPQVERIFY" and nothing else. Each function names the paragraph
of the specification it implements. Standard library only.
"""

import hashlib

# Parameters
N = 256            # degree
K = 5              # rows of A
L = 4              # columns of A
Q = 531628033      # 1014 * 2^19 + 1
NU_T = 16          # bits dropped from the key
NU_W = 19          # bits dropped from the commitment
Q_T = Q >> NU_T    # 8112
Q_W = Q >> NU_W    # 1014
TAU = 39           # weight of the challenge
B = 8165702557732729   # bound on the squared norm of (z, 2^nu_w h)

SEEDA_LEN = 32
TR_LEN = 32
HASH_LEN = 32
MU_LEN = 32
PK_LEN = 2144
SIG_LEN = 3656

Z_LOW, Z_UNARY_MAX = 20, 15
H_LOW, H_UNARY_MAX = 1, 31

CONTEXT = b"dogecoin-checksigpq-v1"

assert Q == 1014 * 2 ** 19 + 1 and Q_T == 8112 and Q_W == 1014
assert PK_LEN == SEEDA_LEN + TR_LEN + K * N * 13 // 8


def shake256(data, outlen):
    return hashlib.shake_256(data).digest(outlen)


class Stream:
    """The output of SHAKE256 on one input, read from the start."""

    def __init__(self, data):
        self._data = data
        self._buf = b""
        self._pos = 0

    def read(self, n):
        if self._pos + n > len(self._buf):
            self._buf = shake256(self._data, max(2 * len(self._buf), self._pos + n, 1024))
        out = self._buf[self._pos:self._pos + n]
        self._pos += n
        return out


# Parameters: the matrix A

def expand_a(seed_a):
    """Entry (i, j) is 256 values from SHAKE256(seedA || byte(i) || byte(j)), four
    bytes at a time, little-endian, top three bits cleared, values below q.

    The m-th value is the value of the entry at PSI^(2m+1) and not its coefficient
    of degree m: see to_values()."""
    a = []
    for i in range(K):
        row = []
        for j in range(L):
            s = Stream(seed_a + bytes([i, j]))
            poly = []
            while len(poly) < N:
                v = int.from_bytes(s.read(4), "little") & 0x1FFFFFFF
                if v < Q:
                    poly.append(v)
            row.append(poly)
        a.append(row)
    return a


# The ring Z_q[X]/(X^256 + 1)

# 5 generates the multiplicative group of Z_q, so PSI is a primitive 512th root of
# unity and the PSI^(2m+1), m = 0..255, are the roots of X^256 + 1.
PSI = pow(5, (Q - 1) // 512, Q)
assert PSI == 518790652 and pow(PSI, 256, Q) == Q - 1
_PSI_POW = [pow(PSI, e, Q) for e in range(512)]
_N_INV = pow(N, Q - 2, Q)


def to_values(a):
    """The values a(PSI^(2m+1)) for m = 0..255, by the definition."""
    return [sum(a[n] * _PSI_POW[(2 * m + 1) * n % 512] for n in range(N)) % Q for m in range(N)]


def from_values(v):
    """The polynomial of degree below 256 with the given values at PSI^(2m+1)."""
    return [_N_INV * sum(v[m] * _PSI_POW[-(2 * m + 1) * n % 512] for m in range(N)) % Q for n in range(N)]


def ring_mul(a, b):
    """Product of two polynomials with coefficients in [0, q), by the definition."""
    r = [0] * N
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            if i + j < N:
                r[i + j] += ai * bj
            else:
                r[i + j - N] -= ai * bj
    return [v % Q for v in r]


def ring_mul_fast(a, b):
    """The same product through one multiplication of two large integers."""
    slot = 10  # bytes a coefficient: products sum below 256 * q^2 < 2^67
    x = int.from_bytes(b"".join(v.to_bytes(slot, "little") for v in a), "little")
    y = int.from_bytes(b"".join(v.to_bytes(slot, "little") for v in b), "little")
    p = (x * y).to_bytes(2 * N * slot, "little")
    r = [0] * N
    for i in range(2 * N - 1):
        v = int.from_bytes(p[i * slot:(i + 1) * slot], "little")
        if i < N:
            r[i] += v
        else:
            r[i - N] -= v
    return [v % Q for v in r]


# The key

def decode_key(key):
    """seedA, tr and the k*N rounded coefficients at 13 bits each, from the low bit
    of each byte. None if the length is wrong or a coefficient is 8112 or above."""
    if len(key) != PK_LEN:
        return None
    seed_a = key[:SEEDA_LEN]
    tr = key[SEEDA_LEN:SEEDA_LEN + TR_LEN]
    bits = int.from_bytes(key[SEEDA_LEN + TR_LEN:], "little")
    t = []
    for n in range(K * N):
        v = (bits >> (13 * n)) & 0x1FFF
        if v >= Q_T:
            return None
        t.append(v)
    return seed_a, tr, t


# The signature

class _Bits:
    def __init__(self, data):
        self.v = int.from_bytes(data, "little")
        self.n = 8 * len(data)
        self.pos = 0

    def bit(self):
        if self.pos >= self.n:
            raise ValueError("signature ends inside a coefficient")
        b = (self.v >> self.pos) & 1
        self.pos += 1
        return b

    def rest_is_zero(self):
        return (self.v >> self.pos) == 0


def _coefficient(bits, low_bits, unary_max):
    """A sign bit, the low bits from the lowest, the rest in unary: that many one
    bits and a zero bit."""
    sign = bits.bit()
    low = 0
    for i in range(low_bits):
        low |= bits.bit() << i
    unary = 0
    while bits.bit():
        unary += 1
        if unary > unary_max:
            raise ValueError("coefficient past its limit")
    mag = (unary << low_bits) | low
    if mag == 0 and sign:
        raise ValueError("negative zero")
    return -mag if sign else mag


def decode_signature(sig):
    """The challenge hash, z (l*N coefficients) and h (k*N), or None."""
    if len(sig) != SIG_LEN:
        return None
    bits = _Bits(sig[HASH_LEN:])
    try:
        z = [_coefficient(bits, Z_LOW, Z_UNARY_MAX) for _ in range(L * N)]
        h = [_coefficient(bits, H_LOW, H_UNARY_MAX) for _ in range(K * N)]
    except ValueError:
        return None
    if not bits.rest_is_zero():
        return None
    return sig[:HASH_LEN], z, h


def challenge(chash):
    """tau coefficients of +-1 from SHAKE256(hash): eight bytes of signs, then for
    i from 217 to 255 the next byte j that is at most i."""
    s = Stream(chash)
    signs = int.from_bytes(s.read(8), "little")
    c = [0] * N
    for i in range(N - TAU, N):
        while True:
            j = s.read(1)[0]
            if j <= i:
                break
        c[i] = c[j]
        c[j] = -1 if signs & 1 else 1
        signs >>= 1
    return c


# Verification

def verify(key, mu, sig):
    """Steps 1 to 8 of the specification. True if the signature is valid."""
    if len(key) != PK_LEN or len(sig) != SIG_LEN or len(mu) != MU_LEN:   # 1
        return False
    dk = decode_key(key)                                                 # 2
    if dk is None:
        return False
    seed_a, tr, t_rounded = dk
    big_t = [(v << NU_T) % Q for v in t_rounded]
    ds = decode_signature(sig)                                           # 3
    if ds is None:
        return False
    chash, z, h = ds
    if sum(v * v for v in z) + (1 << (2 * NU_W)) * sum(v * v for v in h) > B:   # 4
        return False
    c = [v % Q for v in challenge(chash)]                                # 5
    a = expand_a(seed_a)
    zv = [to_values([v % Q for v in z[j * N:(j + 1) * N]]) for j in range(L)]
    w = []
    for i in range(K):                                                   # 6
        az = from_values([sum(a[i][j][m] * zv[j][m] for j in range(L)) % Q for m in range(N)])
        ct = ring_mul(c, big_t[i * N:(i + 1) * N])
        x = [(u - v) % Q for u, v in zip(az, ct)]
        for n in range(N):                                               # 7
            w.append((((x[n] + (1 << (NU_W - 1))) >> NU_W) % Q_W + h[i * N + n]) % Q_W)
    wb = b"".join(v.to_bytes(2, "little") for v in w)
    return shake256(tr + mu + wb, HASH_LEN) == chash                      # 8


# The opcode

def mu_from_digest(digest):
    """mu is SHAKE256 of 0x00, 0x16, the context string and the 32-byte digest."""
    if len(digest) != 32:
        raise ValueError("digest must be 32 bytes")
    return shake256(b"\x00" + bytes([len(CONTEXT)]) + CONTEXT + digest, MU_LEN)


assert len(CONTEXT) == 0x16
