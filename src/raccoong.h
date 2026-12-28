/* Raccoon-G verification for OP_CHECKSIGPQVERIFY algorithm byte 0x06.
 * C99, no dependencies. */
#ifndef RACCOONG_H
#define RACCOONG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RACCOONG_KEY_BYTES 1968
#define RACCOONG_SIGNATURE_BYTES 3656
#define RACCOONG_MU_BYTES 32
#define RACCOONG_DIGEST_BYTES 32

/* 1 if sig is a valid signature of the 32-byte mu under key, 0 if not. */
int raccoong_verify(const uint8_t *key, size_t key_len, const uint8_t mu[RACCOONG_MU_BYTES],
                    const uint8_t *sig, size_t sig_len);

/* mu as the opcode forms it from the 32-byte digest of a spend:
 * SHAKE256(0x00 || 0x16 || "dogecoin-checksigpq-v1" || digest), 32 bytes. */
void raccoong_mu_from_digest(uint8_t mu[RACCOONG_MU_BYTES], const uint8_t digest[RACCOONG_DIGEST_BYTES]);

#ifdef __cplusplus
}
#endif

#endif
