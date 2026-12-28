/* SHAKE256 (FIPS 202), absorbed and squeezed a piece at a time. */
#ifndef RG_SHAKE256_H
#define RG_SHAKE256_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t s[25];
    unsigned pos;      /* next byte of the rate */
    int squeezing;
} shake256_ctx;

void shake256_init(shake256_ctx *c);
void shake256_absorb(shake256_ctx *c, const uint8_t *in, size_t len);
/* The first call ends the input. Later calls continue the output. */
void shake256_squeeze(shake256_ctx *c, uint8_t *out, size_t len);

#ifdef __cplusplus
}
#endif

#endif
