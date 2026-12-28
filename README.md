# raccoong-c99

a second implementation of raccoon-g verification and public child derivation for `OP_CHECKSIGPQVERIFY` algorithm byte 0x06, written from the text of the dip (`dip-xanimo-raccoon-hd`) and not from the reference code. c99 with its own shake256. verification has no dependency and derivation calls [ctgauss](https://github.com/xanimo/ctgauss) for the rounded gaussians of a tweak. `py/` is the same in python with its own sampler in exact integer arithmetic, and it also derives from a seed.

```c
int raccoong_verify(const uint8_t *key, size_t key_len, const uint8_t mu[32], const uint8_t *sig, size_t sig_len);
void raccoong_mu_from_digest(uint8_t mu[32], const uint8_t digest[32]);

int raccoong_xpub_decode(raccoong_xpub *x, const uint8_t *in, size_t len);
void raccoong_xpub_encode(uint8_t out[4689], const raccoong_xpub *x);
int raccoong_xpub_child(raccoong_xpub *child, const raccoong_xpub *parent, uint32_t index);
void raccoong_xpub_key(uint8_t key[1968], const raccoong_xpub *x);
```

`raccoong_verify` takes a 1968-byte key, the 32-byte mu and a 3656-byte signature and returns 1 or 0. `raccoong_xpub_child` gives the non-hardened child of an extended public key and `raccoong_xpub_key` the key that goes on chain. the comments in `src/` name the paragraph of the dip each part implements.

it is written to be read against the text. the change between a polynomial and its values at the roots of x^256 + 1 is the sum from the definition, 65536 multiplications each way, so a verification takes 0.9 ms on a machine where the reference takes 0.2. nothing in the c library holds a secret, so nothing in it is constant-time, and it has no signer. seed nodes and hardened children are in the python model alone, which is for checking and is not constant-time either. `raccoong_verify` uses 25 kB of stack and `raccoong_xpub_child` 29 kB besides what ctgauss uses.

how it was made. the verifier and the derivation were written from the dip and frozen before the source of the reference was opened: `verify.cpp`, `sign.cpp`, `toy.py` and `ckd.py` of raccoon-hd-thm3 and `raccoong.cpp` of the node. the reference's vectors were used as data. one reading came from the vectors and not from the text as it stood then: the 256 numbers read for an entry of A are its values at psi^(2m + 1) and not its coefficients, found by trying every primitive 512th root and index order against one valid vector, with one hit. the text now says so. of ctgauss it uses the header and the readme. since the freeze `raccoong.c`, `raccoong_hd.c`, `shake256.c`, `raccoong_ring.h`, `raccoong_hd.py` and `gauss.py` have not changed, the three public headers gained c++ guards and one docstring in `raccoong.py` lost a sentence about the old wording.

```
$ make check CTGAUSS=/path/to/ctgauss
shake256: 72 cases, each whole and in pieces of 1 to 7 bytes, 0 differ
54 vectors agree (6 valid), 0 differ
62 vectors agree (30 valid), 0 differ
35 derivations agree, 0 differ
$ python3 py/run_vectors.py vectors/verify.txt
54 vectors agree, 0 disagree (2.5 s)
$ python3 py/run_vectors.py vectors/limits.txt
62 vectors agree, 0 disagree (2.4 s)
$ python3 py/run_derive.py derive vectors/derive.txt
35 agree, 0 differ
$ python3 py/run_derive.py seed vectors/seed.txt
15 agree, 0 differ
```

`make check-verify` needs no ctgauss. `vectors/verify.txt` is `tpow2/vectors.txt` of raccoon-hd-thm3. `vectors/derive.txt` is an extended public key, a path and the key or `fail`: the 11 paths without a hardened step of `tpow2/hd-vectors.txt`, 8 from a second run of the reference signer, and 16 at the cap on depth, with a coefficient at q and over it, with a hardened index and at a wrong length. 3 of the paths are 31 steps deep and 11 lines must fail. `vectors/seed.txt` is a seed, a path from the master and the key: 15 paths, 4 of them with a hardened step out of a node that is not a seed node.

`vectors/limits.txt` is 62 signatures on the edges of the format, each with its name at the end of its line, 30 of them valid. 48 are under a key whose rounded t is zero. the secret of such a key is zero, so any z and h within the limits are a valid signature of any mu once the hash is computed from them. that gives a norm of exactly B and of B + 1, a coefficient at its limit and one past it, a negative zero, a signature that uses every bit and one that needs one more, and padding with one bit set, each with a hash that is right, so that a verifier which misses a rule accepts what the others refuse. 4 have a rounded key coefficient of 4056 or 4095, the first two with the hash a verifier would want that took 4056 as 2^17 * 4056 mod q. the last 10 are under a key derived from a seed, with masks chosen to put z and h near their limits.

against the reference, built from raccoon-hd-thm3 at 4202d58 and the node branch at 227b75c345. verification: 460 signatures from a fresh run of `sign vec` and `sign hd` verify, 1500000 cases made from them in 34 classes get the same verdict from this code, `verify.cpp` and the node's `raccoong.cpp` in one process with 53607 accepted by all three, 150000 more do under the address and undefined behaviour sanitizers with no report, and 18400 cases from the reference's `fuzz.py` get the verdict its python verifier gave. derivation: the keys of 60 fresh paths from the seed, 6 of them with a hardened step out of a node that is not a seed node, the keys and child extended public keys of the 54 others from the extended public key alone, and 30 more with the bounds on a tweak lowered to their means in both so that the counter runs. the sampler in `gauss.py` agrees with ctgauss on 80484 attempts at four widths. a regtest node of the branch took into its mempool and mined a spend whose key came from `raccoong_hd.py` and whose mu came from `mu_from_digest` in `raccoong.py` over the digest of the checksigpq document's `spendcheck.py`. its signature was made by a test signer that is not in this tree.

not done: nobody else has read it. no fuzzing other than the differential runs above. built with gcc 13 and clang 18 on x86_64 linux and nowhere else. the code reads and writes bytes one at a time and should not depend on byte order, which was not tested on a big-endian machine. `gauss.py` stops on an attempt within its error bound of a half-integer, where ctgauss's value is the one that counts, and never met one.

mit licensed.
