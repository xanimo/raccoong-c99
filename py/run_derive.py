"""Runs the derivation vectors.

  run_derive.py derive vectors/derive.txt    extended public key, path, key or "fail"
  run_derive.py seed vectors/seed.txt        seed, path from the master, key

A path is indices separated by '/', a hardened one with a trailing apostrophe, and
'-' for the empty path."""
import sys

import raccoong_hd as hd


def path_of(text):
    if text == "-":
        return []
    return [(int(x[:-1]) | hd.HARDENED) if x.endswith("'") else int(x) for x in text.split("/")]


def main():
    mode, name = sys.argv[1], sys.argv[2]
    agree = differ = 0
    for line in open(name):
        f = line.split()
        if not f:
            continue
        try:
            if mode == "derive":
                node = hd.decode_xpub(bytes.fromhex(f[0]))
                if node is None:
                    raise ValueError("extended public key does not decode")
                got = hd.derive(node, path_of(f[1])).key().hex()
            else:
                got = hd.derive(hd.master(bytes.fromhex(f[0])), path_of(f[1])).key().hex()
        except ValueError:
            got = "fail"
        if got == f[2]:
            agree += 1
        else:
            differ += 1
            print("path %s: differs" % f[1])
    print("%d agree, %d differ" % (agree, differ))
    return differ != 0


if __name__ == "__main__":
    sys.exit(main())
