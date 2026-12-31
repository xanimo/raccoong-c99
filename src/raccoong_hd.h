/* Raccoon-G public child derivation: what a holder of an extended public key
 * can compute. C99. Needs ctgauss for the rounded gaussians of a tweak.
 *
 * Everything here is public data. Seed nodes, hardened children and signing
 * hold a secret and are not in this library. */
#ifndef RACCOONG_HD_H
#define RACCOONG_HD_H

#include <stddef.h>
#include <stdint.h>

#include "raccoong.h"

#ifdef __cplusplus
extern "C" {
#endif

#define RACCOONG_XPUB_BYTES 4705
#define RACCOONG_MAX_DEPTH 31
#define RACCOONG_HARDENED 0x80000000u

typedef struct {
    uint8_t seed_a[32];
    uint8_t cc[32];
    uint8_t depth;
    uint32_t t[5 * 256];   /* the full key, each coefficient below q */
} raccoong_xpub;

/* 1 on success. 0 if the length is not 4705, the depth is above 31 or a
 * coefficient is q or above. */
int raccoong_xpub_decode(raccoong_xpub *x, const uint8_t *in, size_t len);
void raccoong_xpub_encode(uint8_t out[RACCOONG_XPUB_BYTES], const raccoong_xpub *x);

/* The non-hardened child of the given index. 0 if the index has bit 31 set or
 * the parent is at depth 31. child may be the same object as parent. */
int raccoong_xpub_child(raccoong_xpub *child, const raccoong_xpub *parent, uint32_t index);

/* The key that goes on chain: seedA, tr and the rounded t. */
void raccoong_xpub_key(uint8_t key[RACCOONG_KEY_BYTES], const raccoong_xpub *x);

#ifdef __cplusplus
}
#endif

#endif
