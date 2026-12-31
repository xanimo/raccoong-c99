/* Shared between raccoong.c and raccoong_hd.c. Not part of the interface. */
#ifndef RACCOONG_RING_H
#define RACCOONG_RING_H

#include <stdint.h>

#define N 256           /* degree */
#define K 5             /* rows of A */
#define L 4             /* columns of A */
#define Q 531628033u    /* 1014 * 2^19 + 1 */
#define NU_T 16         /* bits dropped from the key */
#define Q_T 8112u       /* q >> nu_t */
#define SEEDA_BYTES 32
#define TR_BYTES 32

/* pw[e] = PSI^e for e below 512 */
void rg_psi_powers(uint32_t pw[512]);
/* out[m] = a(PSI^(2m+1)) */
void rg_to_values(uint32_t out[N], const uint32_t a[N], const uint32_t pw[512]);
/* the polynomial of degree below 256 with values v[m] at PSI^(2m+1) */
void rg_from_values(uint32_t out[N], const uint32_t v[N], const uint32_t pw[512]);
/* the values of entry (i, j) of A */
void rg_expand_entry(uint32_t out[N], const uint8_t seed_a[SEEDA_BYTES], unsigned i, unsigned j);

#endif
