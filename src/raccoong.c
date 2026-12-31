/* Raccoon-G verification for OP_CHECKSIGPQVERIFY algorithm byte 0x06.
 *
 * Written from the text of the DIP "Raccoon-G keys with public child derivation
 * for OP_CHECKSIGPQVERIFY". The comments name the paragraph each part implements.
 * Nothing here is secret, so nothing here is constant-time. */
#include "raccoong.h"
#include "raccoong_ring.h"
#include "shake256.h"

/* Parameters */
#define NU_W 19         /* bits dropped from the commitment */
#define Q_W 1014u       /* q >> nu_w */
#define TAU 39          /* weight of the challenge */
#define NORM_BOUND 8165702557732729ULL  /* B */

#define HASH_BYTES 32

#define Z_LOW_BITS 20
#define Z_UNARY_MAX 15
#define H_LOW_BITS 1
#define H_UNARY_MAX 31

/* 5 generates the multiplicative group of Z_q, so PSI = 5^((q-1)/512) is a
 * primitive 512th root of unity and PSI^(2m+1), m = 0..255, are the roots of
 * X^256 + 1. */
#define PSI 518790652u
#define N_INV 529551361u  /* 256^-1 mod q */

#define to_values rg_to_values
#define from_values rg_from_values
#define psi_powers rg_psi_powers
#define expand_entry rg_expand_entry

typedef char check_key_size[RACCOONG_KEY_BYTES == SEEDA_BYTES + TR_BYTES + K * N * 13 / 8 ? 1 : -1];

static uint32_t mulq(uint32_t a, uint32_t b) { return (uint32_t)((uint64_t)a * b % Q); }

void rg_psi_powers(uint32_t pw[512])
{
    unsigned e;
    pw[0] = 1;
    for (e = 1; e < 512; e++) pw[e] = mulq(pw[e - 1], PSI);
}

/* out[m] = a(PSI^(2m+1)), by the definition */
void rg_to_values(uint32_t out[N], const uint32_t a[N], const uint32_t pw[512])
{
    unsigned m, n, e;
    for (m = 0; m < N; m++) {
        uint64_t acc = 0;
        for (n = 0, e = 0; n < N; n++, e = (e + 2 * m + 1) & 511) acc += mulq(a[n], pw[e]);
        out[m] = (uint32_t)(acc % Q);
    }
}

/* out = the polynomial of degree below 256 with values v[m] at PSI^(2m+1) */
void rg_from_values(uint32_t out[N], const uint32_t v[N], const uint32_t pw[512])
{
    unsigned m, n, e;
    for (n = 0; n < N; n++) {
        uint64_t acc = 0;
        /* PSI^(-(2m+1)n) */
        for (m = 0, e = (512 - n) & 511; m < N; m++, e = (e + 512 - ((2 * n) & 511)) & 511) acc += mulq(v[m], pw[e]);
        out[n] = mulq((uint32_t)(acc % Q), N_INV);
    }
}

/* Parameters: entry (i, j) of A is 256 values from SHAKE256(seedA || byte(i) || byte(j)),
 * four bytes at a time, little-endian, top three bits cleared, taking each value
 * below q. The m-th value is the value of the entry at PSI^(2m+1). */
void rg_expand_entry(uint32_t out[N], const uint8_t seed_a[SEEDA_BYTES], unsigned i, unsigned j)
{
    shake256_ctx s;
    uint8_t ij[2], b[4];
    unsigned n = 0;
    ij[0] = (uint8_t)i;
    ij[1] = (uint8_t)j;
    shake256_init(&s);
    shake256_absorb(&s, seed_a, SEEDA_BYTES);
    shake256_absorb(&s, ij, 2);
    while (n < N) {
        uint32_t v;
        shake256_squeeze(&s, b, 4);
        v = ((uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24) & 0x1fffffffu;
        if (v < Q) out[n++] = v;
    }
}

/* A string of bits packed from the low bit of each byte. */
typedef struct {
    const uint8_t *p;
    size_t nbits, pos;
} bits_t;

static int get_bit(bits_t *b, unsigned *bit)
{
    if (b->pos >= b->nbits) return 0;
    *bit = (b->p[b->pos >> 3] >> (b->pos & 7)) & 1;
    b->pos++;
    return 1;
}

/* The key: the k*N rounded coefficients at 13 bits each, from the low bit of
 * each byte. A coefficient of 8112 or above fails. */
static int decode_rounded_key(uint32_t t[K * N], const uint8_t *packed)
{
    unsigned n;
    for (n = 0; n < K * N; n++) {
        unsigned bit = 13 * n, byte = bit >> 3;
        uint32_t v = (uint32_t)packed[byte] | (uint32_t)packed[byte + 1] << 8;
        if (byte + 2 < K * N * 13 / 8) v |= (uint32_t)packed[byte + 2] << 16;
        v = (v >> (bit & 7)) & 0x1fffu;
        if (v >= Q_T) return 0;
        t[n] = v;
    }
    return 1;
}

/* The signature: a coefficient is a sign bit, then its low bits from the lowest,
 * then the rest in unary as that many one bits and a zero bit. A coefficient past
 * its limit, a negative zero and a string that ends inside a coefficient fail. */
static int decode_coefficient(bits_t *b, int32_t *out, unsigned low_bits, unsigned unary_max)
{
    unsigned sign, bit, i, unary = 0;
    uint32_t low = 0, mag;
    if (!get_bit(b, &sign)) return 0;
    for (i = 0; i < low_bits; i++) {
        if (!get_bit(b, &bit)) return 0;
        low |= (uint32_t)bit << i;
    }
    for (;;) {
        if (!get_bit(b, &bit)) return 0;
        if (!bit) break;
        if (++unary > unary_max) return 0;
    }
    mag = (uint32_t)unary << low_bits | low;
    if (mag == 0 && sign) return 0;
    *out = sign ? -(int32_t)mag : (int32_t)mag;
    return 1;
}

static int decode_signature(int32_t z[L * N], int32_t h[K * N], const uint8_t *sig)
{
    bits_t b;
    unsigned n, bit;
    b.p = sig + HASH_BYTES;
    b.nbits = 8 * (size_t)(RACCOONG_SIGNATURE_BYTES - HASH_BYTES);
    b.pos = 0;
    for (n = 0; n < L * N; n++)
        if (!decode_coefficient(&b, &z[n], Z_LOW_BITS, Z_UNARY_MAX)) return 0;
    for (n = 0; n < K * N; n++)
        if (!decode_coefficient(&b, &h[n], H_LOW_BITS, H_UNARY_MAX)) return 0;
    while (get_bit(&b, &bit))   /* zero bits to the end */
        if (bit) return 0;
    return 1;
}

/* The signature: the challenge of a 32-byte hash is read from SHAKE256(hash). The
 * first eight bytes, little-endian, give the signs from the low bit. For i from 217
 * to 255 the next byte j that is at most i is taken, c[i] is set to c[j] and c[j]
 * to -1 if the next sign bit is one and to 1 if not. */
static void challenge(int8_t c[N], const uint8_t hash[HASH_BYTES])
{
    shake256_ctx s;
    uint8_t b[8];
    uint64_t signs = 0;
    unsigned i;
    shake256_init(&s);
    shake256_absorb(&s, hash, HASH_BYTES);
    shake256_squeeze(&s, b, 8);
    for (i = 0; i < 8; i++) signs |= (uint64_t)b[i] << (8 * i);
    for (i = 0; i < N; i++) c[i] = 0;
    for (i = N - TAU; i < N; i++) {
        uint8_t j;
        do shake256_squeeze(&s, &j, 1);
        while (j > i);
        c[i] = c[j];
        c[j] = (signs & 1) ? -1 : 1;
        signs >>= 1;
    }
}

int raccoong_verify(const uint8_t *key, size_t key_len, const uint8_t mu[RACCOONG_MU_BYTES],
                    const uint8_t *sig, size_t sig_len)
{
    uint32_t pw[512], t[K * N], a[N], zv[L][N], xv[N], x[N], tmp[N];
    int32_t z[L * N], h[K * N];
    int8_t c[N];
    uint8_t out[HASH_BYTES], wb[2];
    const uint8_t *seed_a, *tr;
    shake256_ctx hs;
    uint64_t norm_z = 0, norm_h = 0;
    unsigned i, j, m, n, diff = 0;

    /* 1. sizes */
    if (key_len != RACCOONG_KEY_BYTES || sig_len != RACCOONG_SIGNATURE_BYTES) return 0;
    seed_a = key;
    tr = key + SEEDA_BYTES;

    /* 2. the rounded key; T is its coefficients times 2^16 mod q */
    if (!decode_rounded_key(t, key + SEEDA_BYTES + TR_BYTES)) return 0;
    for (n = 0; n < K * N; n++) t[n] = (uint32_t)(((uint64_t)t[n] << NU_T) % Q);

    /* 3. z and h */
    if (!decode_signature(z, h, sig)) return 0;

    /* 4. the squares of z plus 2^38 times the squares of h, against B.
     * |z| < 2^24 and |h| < 2^6, so neither sum can wrap. */
    for (n = 0; n < L * N; n++) norm_z += (uint64_t)((int64_t)z[n] * z[n]);
    for (n = 0; n < K * N; n++) norm_h += (uint64_t)((int64_t)h[n] * h[n]);
    if (norm_z + (norm_h << (2 * NU_W)) > NORM_BOUND) return 0;

    /* 5. the challenge */
    challenge(c, sig);

    /* 6 to 8. X = A z - c T row by row, w from X and h, and the hash over tr, mu, w */
    psi_powers(pw);
    for (j = 0; j < L; j++) {
        for (n = 0; n < N; n++) tmp[n] = z[j * N + n] < 0 ? (uint32_t)(z[j * N + n] + (int32_t)Q) : (uint32_t)z[j * N + n];
        to_values(zv[j], tmp, pw);
    }
    shake256_init(&hs);
    shake256_absorb(&hs, tr, TR_BYTES);
    shake256_absorb(&hs, mu, RACCOONG_MU_BYTES);
    for (i = 0; i < K; i++) {
        for (m = 0; m < N; m++) xv[m] = 0;
        for (j = 0; j < L; j++) {
            expand_entry(a, seed_a, i, j);
            for (m = 0; m < N; m++) xv[m] = (uint32_t)(((uint64_t)a[m] * zv[j][m] + xv[m]) % Q);
        }
        from_values(x, xv, pw);
        /* subtract c T, which has tau terms a coefficient: X^(a+b) is -X^(a+b-256) past 255 */
        for (m = 0; m < N; m++) {
            if (c[m] == 0) continue;
            for (n = 0; n < N; n++) {
                uint32_t v = t[i * N + n];
                unsigned d = m + n;
                int minus = (c[m] > 0);       /* subtracting c T */
                if (d >= N) {
                    d -= N;
                    minus = !minus;
                }
                x[d] = minus ? (x[d] + Q - v) % Q : (x[d] + v) % Q;
            }
        }
        for (n = 0; n < N; n++) {
            /* 7. w = (((X + 2^18) >> 19) mod 1014 + h) mod 1014, in 0 to 1013 */
            int32_t w = (int32_t)(((x[n] + (1u << (NU_W - 1))) >> NU_W) % Q_W) + h[i * N + n];
            w %= (int32_t)Q_W;
            if (w < 0) w += (int32_t)Q_W;
            wb[0] = (uint8_t)w;
            wb[1] = (uint8_t)(w >> 8);
            shake256_absorb(&hs, wb, 2);
        }
    }
    shake256_squeeze(&hs, out, HASH_BYTES);
    for (n = 0; n < HASH_BYTES; n++) diff |= (unsigned)(out[n] ^ sig[n]);
    return diff == 0;
}

void raccoong_mu_from_digest(uint8_t mu[RACCOONG_MU_BYTES], const uint8_t digest[RACCOONG_DIGEST_BYTES])
{
    static const uint8_t frame[24] = {0x00, 0x16, 'd', 'o', 'g', 'e', 'c', 'o', 'i', 'n', '-', 'c', 'h', 'e',
                                      'c', 'k', 's', 'i', 'g', 'p', 'q', '-', 'v', '1'};
    shake256_ctx s;
    shake256_init(&s);
    shake256_absorb(&s, frame, sizeof frame);
    shake256_absorb(&s, digest, RACCOONG_DIGEST_BYTES);
    shake256_squeeze(&s, mu, RACCOONG_MU_BYTES);
}
