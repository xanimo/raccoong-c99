/* SHAKE256 against answers from another implementation, with the output taken
 * whole and in pieces of every size from 1 to 7 bytes. */
#include <stdio.h>
#include <string.h>

#include "../src/shake256.h"
#include "shake_kat.h"

static int hexval(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }

int main(void)
{
    unsigned n, i, piece, bad = 0;
    static uint8_t in[1000], want[300], got[300];
    for (n = 0; n < sizeof SHAKE_KAT / sizeof SHAKE_KAT[0]; n++) {
        unsigned inlen = SHAKE_KAT[n].inlen, outlen = SHAKE_KAT[n].outlen;
        for (i = 0; i < inlen; i++) in[i] = (uint8_t)(7 * i + inlen);
        for (i = 0; i < outlen; i++) want[i] = (uint8_t)(hexval(SHAKE_KAT[n].hex[2 * i]) << 4 | hexval(SHAKE_KAT[n].hex[2 * i + 1]));
        for (piece = 0; piece <= 7; piece++) {
            shake256_ctx c;
            unsigned done = 0;
            shake256_init(&c);
            if (piece == 0) {
                shake256_absorb(&c, in, inlen);
                shake256_squeeze(&c, got, outlen);
            } else {
                for (i = 0; i < inlen; i += piece) shake256_absorb(&c, in + i, inlen - i < piece ? inlen - i : piece);
                while (done < outlen) {
                    unsigned k = outlen - done < piece ? outlen - done : piece;
                    shake256_squeeze(&c, got + done, k);
                    done += k;
                }
            }
            if (memcmp(got, want, outlen)) {
                printf("shake256: in %u out %u piece %u differs\n", inlen, outlen, piece);
                bad++;
            }
        }
    }
    printf("shake256: %u cases, each whole and in pieces of 1 to 7 bytes, %u differ\n",
           (unsigned)(sizeof SHAKE_KAT / sizeof SHAKE_KAT[0]), bad);
    return bad != 0;
}
