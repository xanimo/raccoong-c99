/* Raccoon-G public child derivation, written from the text of the DIP
 * "Raccoon-G keys with public child derivation for OP_CHECKSIGPQVERIFY".
 * Every value here is public, so nothing here is constant-time. */
#include "raccoong_hd.h"

#include <string.h>

#include "ctgauss.h"
#include "raccoong_ring.h"
#include "shake256.h"

#define LG_SIGMA2_T 12            /* sigma_t = 2^6 */
#define B_S 7553500ULL            /* bound on the squared norm of a tweak's s' */
#define B_E 8934139ULL            /* bound on the squared norm of a tweak's e' */

typedef char check_xpub_size[RACCOONG_XPUB_BYTES == SEEDA_BYTES + 32 + 1 + K * N * 29 / 8 ? 1 : -1];

static void le32(uint8_t out[4], uint32_t v)
{
    out[0] = (uint8_t)v;
    out[1] = (uint8_t)(v >> 8);
    out[2] = (uint8_t)(v >> 16);
    out[3] = (uint8_t)(v >> 24);
}

static uint64_t load64(const uint8_t *p)
{
    uint64_t v = 0;
    int i;
    for (i = 7; i >= 0; i--) v = v << 8 | p[i];
    return v;
}

/* Non-hardened children: the extended public key is seedA, cc, the depth as one
 * byte and the full t at 29 bits a coefficient, packed from the low bit of each
 * byte. A depth above 31 and a coefficient of q or above fail to decode. */
int raccoong_xpub_decode(raccoong_xpub *x, const uint8_t *in, size_t len)
{
    const uint8_t *p;
    unsigned n;
    if (len != RACCOONG_XPUB_BYTES) return 0;
    if (in[SEEDA_BYTES + 32] > RACCOONG_MAX_DEPTH) return 0;
    p = in + SEEDA_BYTES + 33;
    for (n = 0; n < K * N; n++) {
        size_t bit = (size_t)29 * n, byte = bit >> 3;
        unsigned shift = (unsigned)(bit & 7), k;
        uint64_t v = 0;
        for (k = 0; k < 5 && byte + k < (size_t)K * N * 29 / 8; k++) v |= (uint64_t)p[byte + k] << (8 * k);
        v = (v >> shift) & 0x1fffffffu;
        if (v >= Q) return 0;
        x->t[n] = (uint32_t)v;
    }
    memcpy(x->seed_a, in, SEEDA_BYTES);
    memcpy(x->cc, in + SEEDA_BYTES, 32);
    x->depth = in[SEEDA_BYTES + 32];
    return 1;
}

void raccoong_xpub_encode(uint8_t out[RACCOONG_XPUB_BYTES], const raccoong_xpub *x)
{
    uint8_t *p = out + SEEDA_BYTES + 33;
    unsigned n, k;
    memcpy(out, x->seed_a, SEEDA_BYTES);
    memcpy(out + SEEDA_BYTES, x->cc, 32);
    out[SEEDA_BYTES + 32] = x->depth;
    memset(p, 0, K * N * 29 / 8);
    for (n = 0; n < K * N; n++) {
        size_t bit = (size_t)29 * n, byte = bit >> 3;
        uint64_t v = (uint64_t)x->t[n] << (bit & 7);
        for (k = 0; k < 5 && byte + k < (size_t)K * N * 29 / 8; k++) p[byte + k] |= (uint8_t)(v >> (8 * k));
    }
}

/* The key: tr is SHAKE256(seedA || t)[0:32] with each coefficient of the full t
 * as four bytes, little-endian. */
static void identifier(uint8_t tr[TR_BYTES], const raccoong_xpub *x)
{
    shake256_ctx s;
    uint8_t b[4];
    unsigned n;
    shake256_init(&s);
    shake256_absorb(&s, x->seed_a, SEEDA_BYTES);
    for (n = 0; n < K * N; n++) {
        le32(b, x->t[n]);
        shake256_absorb(&s, b, 4);
    }
    shake256_squeeze(&s, tr, TR_BYTES);
}

/* The key: seedA, tr and the k*N coefficients of the rounded key,
 * ((t + 2^15) >> 16) mod 8112, at 13 bits each from the low bit of each byte. */
void raccoong_xpub_key(uint8_t key[RACCOONG_KEY_BYTES], const raccoong_xpub *x)
{
    uint8_t *p = key + SEEDA_BYTES + TR_BYTES;
    unsigned n, k;
    memcpy(key, x->seed_a, SEEDA_BYTES);
    identifier(key + SEEDA_BYTES, x);
    memset(p, 0, K * N * 13 / 8);
    for (n = 0; n < K * N; n++) {
        unsigned bit = 13 * n, byte = bit >> 3;
        uint32_t v = (((x->t[n] + (1u << (NU_T - 1))) >> NU_T) % Q_T) << (bit & 7);
        for (k = 0; k < 3 && byte + k < K * N * 13 / 8; k++) p[byte + k] |= (uint8_t)(v >> (8 * k));
    }
}

/* l then k polynomials of rounded gaussians of width sigma_t from the stream
 * SHAKE256(rho || 0x01), read as ctgauss reads it: 32-byte attempts, each two
 * little-endian signed 128-bit integers, until every sample is drawn. */
static void tweak_from_rho(int64_t g[(L + K) * N], const uint8_t rho[32])
{
    static const uint8_t one = 0x01;
    shake256_ctx s;
    unsigned n = 0;
    shake256_init(&s);
    shake256_absorb(&s, rho, 32);
    shake256_absorb(&s, &one, 1);
    while (n < (L + K) * N) {
        uint8_t b[32];
        uint64_t a0[2], a1[2];
        int64_t out[2];
        shake256_squeeze(&s, b, 32);
        a0[0] = load64(b);
        a0[1] = load64(b + 8);
        a1[0] = load64(b + 16);
        a1[1] = load64(b + 24);
        if (ctgauss_pair(a0, a1, LG_SIGMA2_T, out)) {
            g[n++] = out[0];
            g[n++] = out[1];
        }
    }
}

/* The squared norm, or UINT64_MAX for a value too large to square. A sample of
 * width 2^6 is some thousands at most, so the second case is never taken. */
static uint64_t norm2(const int64_t *v, unsigned n)
{
    uint64_t acc = 0;
    unsigned i;
    for (i = 0; i < n; i++) {
        uint64_t a = v[i] < 0 ? 0 - (uint64_t)v[i] : (uint64_t)v[i];
        if (a >> 24) return UINT64_MAX;
        acc += a * a;
    }
    return acc;
}

/* Non-hardened children:
 *   rho || cc' = SHAKE256(cc || tr || le32(i) || le32(counter) || 0x12)[0:64]
 *   (s', e')   = l then k polynomials from SHAKE256(rho || 0x01)
 * for counter 0, 1 and on until the squared norm of s' is at most B_s and that
 * of e' at most B_e. Then t' = t + A s' + e', chain code cc', depth d + 1. */
int raccoong_xpub_child(raccoong_xpub *child, const raccoong_xpub *parent, uint32_t index)
{
    static const uint8_t tag = 0x12;
    int64_t g[(L + K) * N];
    uint32_t pw[512], sv[L][N], a[N], xv[N], x[N], tmp[N];
    uint8_t tr[TR_BYTES], h[64], b[4];
    uint32_t counter = 0;
    unsigned i, j, m, n;

    if (index & RACCOONG_HARDENED) return 0;
    if (parent->depth >= RACCOONG_MAX_DEPTH) return 0;
    identifier(tr, parent);
    for (;; counter++) {
        shake256_ctx s;
        shake256_init(&s);
        shake256_absorb(&s, parent->cc, 32);
        shake256_absorb(&s, tr, TR_BYTES);
        le32(b, index);
        shake256_absorb(&s, b, 4);
        le32(b, counter);
        shake256_absorb(&s, b, 4);
        shake256_absorb(&s, &tag, 1);
        shake256_squeeze(&s, h, 64);
        tweak_from_rho(g, h);
        if (norm2(g, L * N) <= B_S && norm2(g + L * N, K * N) <= B_E) break;
    }
    rg_psi_powers(pw);
    for (j = 0; j < L; j++) {
        for (n = 0; n < N; n++) {
            int64_t v = g[j * N + n] % (int64_t)Q;
            tmp[n] = (uint32_t)(v < 0 ? v + (int64_t)Q : v);
        }
        rg_to_values(sv[j], tmp, pw);
    }
    for (i = 0; i < K; i++) {
        for (m = 0; m < N; m++) xv[m] = 0;
        for (j = 0; j < L; j++) {
            rg_expand_entry(a, parent->seed_a, i, j);
            for (m = 0; m < N; m++) xv[m] = (uint32_t)(((uint64_t)a[m] * sv[j][m] + xv[m]) % Q);
        }
        rg_from_values(x, xv, pw);
        for (n = 0; n < N; n++) {
            int64_t e = g[(L + i) * N + n] % (int64_t)Q;
            uint64_t sum = (uint64_t)parent->t[i * N + n] + x[n] + (uint64_t)(e < 0 ? e + (int64_t)Q : e);
            child->t[i * N + n] = (uint32_t)(sum % Q);
        }
    }
    memmove(child->seed_a, parent->seed_a, SEEDA_BYTES);
    child->depth = (uint8_t)(parent->depth + 1);
    memcpy(child->cc, h + 32, 32);
    return 1;
}
