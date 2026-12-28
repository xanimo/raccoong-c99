/* rgderive: reads lines of an extended public key in hex and a path of
 * non-hardened indices separated by '/' ("-" for none) from standard input and
 * prints the on-chain key and the extended public key of the node at the end
 * of the path, or "fail". For comparing implementations. */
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

static void puthex(const uint8_t *p, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) printf("%02x", p[i]);
}

int main(void)
{
    static char line[32768];
    static uint8_t in[8192], key[RACCOONG_KEY_BYTES], out[RACCOONG_XPUB_BYTES];
    static raccoong_xpub x;
    while (fgets(line, sizeof line, stdin)) {
        char *xs = strtok(line, " \n"), *path = strtok(NULL, " \n"), *p;
        size_t len, i;
        int ok = xs && path;
        len = ok ? strlen(xs) : 0;
        if (len % 2 || len / 2 > sizeof in) ok = 0;
        for (i = 0; ok && i < len / 2; i++) {
            int a = hexval(xs[2 * i]), b = hexval(xs[2 * i + 1]);
            if (a < 0 || b < 0) ok = 0;
            else in[i] = (uint8_t)(a << 4 | b);
        }
        ok = ok && raccoong_xpub_decode(&x, in, len / 2);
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
        if (!ok) {
            puts("fail");
        } else {
            raccoong_xpub_key(key, &x);
            raccoong_xpub_encode(out, &x);
            puthex(key, sizeof key);
            putchar(' ');
            puthex(out, sizeof out);
            putchar('\n');
        }
        fflush(stdout);
    }
    return 0;
}
