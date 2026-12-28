/* SHAKE256 (FIPS 202): Keccak-f[1600], rate 136 bytes, suffix 1111. */
#include "shake256.h"

#define RATE 136

static const uint64_t RC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL,
    0x000000000000808bULL, 0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL,
    0x000000000000008aULL, 0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL, 0x8000000000008003ULL,
    0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

/* rotation of each lane and where it moves, in the order rho and pi visit them */
static const unsigned ROT[24] = {1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};
static const unsigned LANE[24] = {10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

static uint64_t rotl(uint64_t x, unsigned n) { return (x << n) | (x >> (64 - n)); }

static void keccak_f(uint64_t s[25])
{
    uint64_t c[5], t, u;
    unsigned r, i, j;
    for (r = 0; r < 24; r++) {
        for (i = 0; i < 5; i++) c[i] = s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20];
        for (i = 0; i < 5; i++) {
            t = c[(i + 4) % 5] ^ rotl(c[(i + 1) % 5], 1);
            for (j = 0; j < 25; j += 5) s[j + i] ^= t;
        }
        t = s[1];
        for (i = 0; i < 24; i++) {
            u = s[LANE[i]];
            s[LANE[i]] = rotl(t, ROT[i]);
            t = u;
        }
        for (j = 0; j < 25; j += 5) {
            for (i = 0; i < 5; i++) c[i] = s[j + i];
            for (i = 0; i < 5; i++) s[j + i] ^= ~c[(i + 1) % 5] & c[(i + 2) % 5];
        }
        s[0] ^= RC[r];
    }
}

static void xor_byte(shake256_ctx *c, unsigned at, uint8_t b) { c->s[at / 8] ^= (uint64_t)b << (8 * (at % 8)); }

void shake256_init(shake256_ctx *c)
{
    unsigned i;
    for (i = 0; i < 25; i++) c->s[i] = 0;
    c->pos = 0;
    c->squeezing = 0;
}

void shake256_absorb(shake256_ctx *c, const uint8_t *in, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        xor_byte(c, c->pos++, in[i]);
        if (c->pos == RATE) {
            keccak_f(c->s);
            c->pos = 0;
        }
    }
}

void shake256_squeeze(shake256_ctx *c, uint8_t *out, size_t len)
{
    size_t i;
    if (!c->squeezing) {
        xor_byte(c, c->pos, 0x1f);
        xor_byte(c, RATE - 1, 0x80);
        keccak_f(c->s);
        c->pos = 0;
        c->squeezing = 1;
    }
    for (i = 0; i < len; i++) {
        if (c->pos == RATE) {
            keccak_f(c->s);
            c->pos = 0;
        }
        out[i] = (uint8_t)(c->s[c->pos / 8] >> (8 * (c->pos % 8)));
        c->pos++;
    }
}
