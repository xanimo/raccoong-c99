"""The rounded gaussian sampler the derivation draws from, by its definition.

One attempt is 32 bytes of a stream: two signed 128-bit integers a0 and a1,
little-endian. With x = a * 2^-127 and s = x0^2 + x1^2 the attempt is accepted if
0 < s < 1, and gives the pair

    round(x_i * sqrt((2 * sigma^2 - 1/6) * -ln(s) / s))        i = 0, 1

This file computes that value in exact integer arithmetic with an error bound,
and refuses to answer if the bound does not decide the rounding. It is not
constant-time and is for checking, not for signing.
"""

from math import isqrt

_P = 420                     # fractional bits of the fixed-point logarithms
_ERR = 1 << 24               # bound on the error of _neg_ln, in units of 2^-_P


def _atanh(num, den):
    """atanh(num/den) * 2^_P for 0 <= num/den <= 1/3, truncated term by term."""
    y = (num << _P) // den
    y2 = (y * y) >> _P
    total, term, k = 0, y, 0
    while term:
        total += term // (2 * k + 1)
        term = (term * y2) >> _P
        k += 1
    return total


_LN2 = 2 * _atanh(1, 3)


def _neg_ln(s_int):
    """-ln(s_int / 2^254) * 2^_P for 0 < s_int < 2^254."""
    b = s_int.bit_length() - 1
    ln_m = 2 * _atanh(s_int - (1 << b), s_int + (1 << b))      # s_int / 2^b is in [1, 2)
    return (254 - b) * _LN2 - ln_m


def pair(a0, a1, lg_sigma2):
    """The pair of one attempt, or None if it is rejected."""
    s_int = a0 * a0 + a1 * a1
    if not 0 < s_int < (1 << 254):
        return None
    ln = _neg_ln(s_int)
    out = []
    for a in (a0, a1):
        # 4 v = 4 (2 sigma^2 - 1/6) (-ln s) a^2 / s_int, as num / den
        scale = 4 * (6 * (1 << (lg_sigma2 + 1)) - 1) * a * a
        den = 6 * s_int << _P
        lo, hi = scale * max(ln - _ERR, 0), scale * (ln + _ERR)
        m = (isqrt(scale * ln // den) + 1) // 2                 # round(sqrt(v))
        # (2m - 1)^2 <= 4v < (2m + 1)^2 must hold for every value within the bound
        if not ((2 * m - 1) ** 2 * den <= lo or m == 0) or not hi < (2 * m + 1) ** 2 * den:
            raise ArithmeticError("within the error bound of a half-integer")
        out.append(-m if a < 0 else m)
    return out


def from_stream(read, lg_sigma2, n):
    """n samples (n even) from 32-byte attempts; read(k) returns the next k bytes."""
    assert n % 2 == 0
    out = []
    while len(out) < n:
        b = read(32)
        a0 = int.from_bytes(b[:16], "little", signed=True)
        a1 = int.from_bytes(b[16:], "little", signed=True)
        p = pair(a0, a1, lg_sigma2)
        if p is not None:
            out.extend(p)
    return out
