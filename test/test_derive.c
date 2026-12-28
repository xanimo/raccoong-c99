/* test_derive <file>: lines of an extended public key in hex, a path of
 * non-hardened indices separated by '/', and what is expected: the on-chain key
 * of the node at the end of the path in hex, or the word "fail" if the key must
 * not decode or the path must be refused. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/raccoong_hd.h"

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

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
    static uint8_t in[8192], want[RACCOONG_KEY_BYTES], got[RACCOONG_KEY_BYTES], again[RACCOONG_XPUB_BYTES];
    static raccoong_xpub x;
    unsigned agree = 0, differ = 0, lineno = 0;
    FILE *f;
    if (argc != 2 || !(f = fopen(argv[1], "r"))) {
        fprintf(stderr, "usage: test_derive <file>\n");
        return 2;
    }
    while (fgets(line, sizeof line, f)) {
        char *xs, *path, *exp, *p;
        long xl;
        int ok, expect_fail;
        lineno++;
        xs = strtok(line, " \n");
        path = strtok(NULL, " \n");
        exp = strtok(NULL, " \n");
        if (!xs) continue;
        if (!path || !exp) {
            printf("line %u: malformed\n", lineno);
            differ++;
            continue;
        }
        expect_fail = strcmp(exp, "fail") == 0;
        xl = unhex(in, sizeof in, xs, strlen(xs));
        ok = xl >= 0 && raccoong_xpub_decode(&x, in, (size_t)xl);
        if (ok && !expect_fail) {
            /* what decodes encodes back to the same bytes */
            raccoong_xpub_encode(again, &x);
            if (memcmp(again, in, RACCOONG_XPUB_BYTES)) ok = 0;
        }
        for (p = path; ok && *p && strcmp(path, "-") != 0;) {
            char *end;
            unsigned long idx = strtoul(p, &end, 10);
            if (end == p || idx > 0xfffffffful) {
                ok = 0;
                break;
            }
            ok = raccoong_xpub_child(&x, &x, (uint32_t)idx);
            p = *end == '/' ? end + 1 : end;
        }
        if (expect_fail) {
            if (ok) {
                printf("line %u: accepted, must fail\n", lineno);
                differ++;
            } else {
                agree++;
            }
            continue;
        }
        if (ok) raccoong_xpub_key(got, &x);
        if (ok && unhex(want, sizeof want, exp, strlen(exp)) == RACCOONG_KEY_BYTES && !memcmp(want, got, RACCOONG_KEY_BYTES)) {
            agree++;
        } else {
            printf("line %u: %s\n", lineno, ok ? "wrong key" : "refused");
            differ++;
        }
    }
    fclose(f);
    printf("%u derivations agree, %u differ\n", agree, differ);
    return differ != 0;
}
