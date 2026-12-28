#!/usr/bin/env python3
"""run_vectors.py <vectors.txt>: lines of key, mu, signature in hex and 1 (valid) or 0."""
import sys, time
import raccoong

def main():
    ok = bad = 0
    t0 = time.time()
    for n, line in enumerate(open(sys.argv[1])):
        f = line.split()
        if not f:
            continue
        key, mu, sig = (bytes.fromhex(x) for x in f[:3])
        want = f[3] == "1"
        got = raccoong.verify(key, mu, sig)
        if got == want:
            ok += 1
        else:
            bad += 1
            print("line %d: expected %s, got %s" % (n + 1, want, got))
    print("%d vectors agree, %d disagree (%.1f s)" % (ok, bad, time.time() - t0))
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
