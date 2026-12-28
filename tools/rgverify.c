/* rgverify: reads lines of key, mu and signature in hex from standard input and
 * prints 1 or 0 for each. For comparing implementations. */
#include <stdio.h>
#include <string.h>

#include "../src/raccoong.h"

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int main(void)
{
    static char line[65536];
    static uint8_t buf[3][16384];
    while (fgets(line, sizeof line, stdin)) {
        size_t blen[3] = {0, 0, 0};
        char *p = line;
        int n, ok = 1;
        for (n = 0; n < 3 && ok; n++) {
            while (*p == ' ') p++;
            while (hexval(p[0]) >= 0 && hexval(p[1]) >= 0) {
                if (blen[n] == sizeof buf[n]) {
                    ok = 0;
                    break;
                }
                buf[n][blen[n]++] = (uint8_t)(hexval(p[0]) << 4 | hexval(p[1]));
                p += 2;
            }
            if (*p != ' ' && *p != '\n' && *p != 0) ok = 0;   /* odd digit or junk */
        }
        puts(ok && blen[1] == RACCOONG_MU_BYTES && raccoong_verify(buf[0], blen[0], buf[1], buf[2], blen[2]) ? "1" : "0");
        fflush(stdout);
    }
    return 0;
}
