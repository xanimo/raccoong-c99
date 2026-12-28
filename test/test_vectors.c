/* test_vectors <file>: lines of key, mu and signature in hex, then 1 if the
 * signature is valid and 0 if it must be refused. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/raccoong.h"

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* decodes one field of hex; returns its length in bytes or -1 */
static long unhex(uint8_t *out, size_t max, const char *s, size_t len)
{
    size_t i;
    if (len % 2 || len / 2 > max) return -1;
    for (i = 0; i < len / 2; i++) {
        int a = hexval(s[2 * i]), b = hexval(s[2 * i + 1]);
        if (a < 0 || b < 0) return -1;
        out[i] = (uint8_t)(a << 4 | b);
    }
    return (long)(len / 2);
}

int main(int argc, char **argv)
{
    static char line[32768];
    static uint8_t key[8192], mu[64], sig[8192];
    unsigned agree = 0, differ = 0, lineno = 0, valid = 0;
    FILE *f;
    if (argc != 2 || !(f = fopen(argv[1], "r"))) {
        fprintf(stderr, "usage: test_vectors <file>\n");
        return 2;
    }
    while (fgets(line, sizeof line, f)) {
        char *fld[4];
        size_t len[4];
        long kl, ml, sl;
        int n = 0, want, got;
        char *p = line;
        lineno++;
        while (n < 4) {
            while (*p == ' ') p++;
            if (!*p || *p == '\n') break;
            fld[n] = p;
            while (*p && *p != ' ' && *p != '\n') p++;
            len[n] = (size_t)(p - fld[n]);
            n++;
        }
        if (n == 0) continue;
        if (n != 4) {
            printf("line %u: %d fields\n", lineno, n);
            differ++;
            continue;
        }
        kl = unhex(key, sizeof key, fld[0], len[0]);
        ml = unhex(mu, sizeof mu, fld[1], len[1]);
        sl = unhex(sig, sizeof sig, fld[2], len[2]);
        want = fld[3][0] == '1';
        got = kl >= 0 && ml == RACCOONG_MU_BYTES && sl >= 0 && raccoong_verify(key, (size_t)kl, mu, sig, (size_t)sl);
        if (got == want) {
            agree++;
            valid += (unsigned)got;
        } else {
            differ++;
            printf("line %u: expected %d, got %d\n", lineno, want, got);
        }
    }
    fclose(f);
    printf("%u vectors agree (%u valid), %u differ\n", agree, valid, differ);
    return differ != 0;
}
