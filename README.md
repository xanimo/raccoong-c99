# raccoong-c99

a second implementation of raccoon-g verification and public child derivation for `OP_CHECKSIGPQVERIFY` algorithm byte 0x06, written from the text of the dip (`dip-xanimo-raccoon-hd`) and not from the reference code. c99 with its own shake256. verification has no dependency and derivation calls [ctgauss](https://github.com/xanimo/ctgauss) for the rounded gaussians of a tweak. `py/` is the same in python with its own sampler in exact integer arithmetic, and it also derives from a seed.

```c
int raccoong_verify(const uint8_t *key, size_t key_len, const uint8_t mu[32], const uint8_t *sig, size_t sig_len);
void raccoong_mu_from_digest(uint8_t mu[32], const uint8_t digest[32]);

int raccoong_xpub_decode(raccoong_xpub *x, const uint8_t *in, size_t len);
void raccoong_xpub_encode(uint8_t out[4705], const raccoong_xpub *x);
int raccoong_xpub_child(raccoong_xpub *child, const raccoong_xpub *parent, uint32_t index);
void raccoong_xpub_key(uint8_t key[2144], const raccoong_xpub *x);
```

`raccoong_verify` takes a 2144-byte key, the 32-byte mu and a 3656-byte signature and returns 1 or 0. `raccoong_xpub_child` gives the non-hardened child of an extended public key and `raccoong_xpub_key` the key that goes on chain. the comments in `src/` name the paragraph of the dip each part implements.

it is written to be read against the text. the change between a polynomial and its values at the roots of x^256 + 1 is the sum from the definition, 65536 multiplications each way, so a verification takes 0.9 ms on a machine where the reference takes 0.2. nothing in the c library holds a secret, so nothing in it is constant-time, and it has no signer. seed nodes and hardened children are in the python model alone, which is for checking and is not constant-time either. `raccoong_verify` uses 25 kB of stack and `raccoong_xpub_child` 29 kB besides what ctgauss uses.

how it was made. the verifier and the derivation were written from the dip and frozen before the source of the reference was opened: `verify.cpp`, `sign.cpp`, `toy.py` and `ckd.py` of raccoon-hd-thm3 and `raccoong.cpp` of the node. the reference's vectors were used as data. one reading came from the vectors and not from the text as it stood then: the 256 numbers read for an entry of A are its values at psi^(2m + 1) and not its coefficients, found by trying every primitive 512th root and index order against one valid vector, with one hit. the text now says so. of ctgauss it uses the header and the readme. since the freeze `raccoong.c`, `raccoong_hd.c`, `shake256.c`, `raccoong_ring.h`, `raccoong_hd.py` and `gauss.py` did not change, the three public headers gained c++ guards and one docstring in `raccoong.py` lost a sentence about the old wording.

the set then moved to a challenge of weight 39 with eight bytes of signs, 16 bits dropped from the key and a 32 byte seedA. that change was made here with the reference open and by the hand that changed the reference, so it is not a second reading of the text: it is the constants, the rounded key at 13 bits a coefficient, the sign field and the offsets after seedA in `raccoong.c`, `raccoong_hd.c`, `raccoong_ring.h`, the two headers, `raccoong.py` and `raccoong_hd.py`.

```
$ make check CTGAUSS=/path/to/ctgauss
shake256: 72 cases, each whole and in pieces of 1 to 7 bytes, 0 differ
54 vectors agree (6 valid), 0 differ
62 vectors agree (30 valid), 0 differ
35 derivations agree, 0 differ
$ python3 py/run_vectors.py vectors/verify.txt
54 vectors agree, 0 disagree
$ python3 py/run_vectors.py vectors/limits.txt
62 vectors agree, 0 disagree
$ python3 py/run_derive.py derive vectors/derive.txt
35 agree, 0 differ
$ python3 py/run_derive.py seed vectors/seed.txt
15 agree, 0 differ
```

`make check-verify` needs no ctgauss. `vectors/verify.txt` is `tpow2/vectors.txt` of raccoon-hd-thm3. `vectors/derive.txt` is an extended public key, a path and the key or `fail`: the 11 paths without a hardened step of `tpow2/hd-vectors.txt`, 8 from a second run of the reference signer, and 16 at the cap on depth, with a coefficient at q and over it, with a hardened index and at a wrong length. 3 of the paths are 31 steps deep and 11 lines must fail. the keys of the 19 are the reference's, and the 5 of the 16 that do not fail are from `raccoong_hd.py`. `vectors/seed.txt` is a seed, a path from the master and the key: 15 paths, 4 of them with a hardened step out of a node that is not a seed node.

`vectors/limits.txt` is 62 signatures on the edges of the format, each with its name at the end of its line, 30 of them valid. 48 are under a key whose rounded t is zero. the secret of such a key is zero, so any z and h within the limits are a valid signature of any mu once the hash is computed from them. that gives a norm of exactly B and of B + 1, a coefficient at its limit and one past it, a negative zero, a signature that uses every bit and one that needs one more, and padding with one bit set, each with a hash that is right, so that a verifier which misses a rule accepts what the others refuse. 4 have a rounded key coefficient of 8112 or 8191, the first two with the hash a verifier would want that took 8112 as 2^16 * 8112 mod q. the last 10 are under a key derived from a seed, with masks chosen to put z and h near their limits.

against the reference at this set, built from raccoon-hd-thm3 at 1dbe741 and the node branch at 95e16ff785. verification: 600000 cases made in 34 classes from 540 fresh signatures of `sign vec` and `sign hd` get the same verdict from this code, `verify.cpp` and the node's `raccoong.cpp` in one process, with 20923 accepted by all three, and `verify.cpp` gives the 62 of `vectors/limits.txt` the verdicts written there. derivation: the vectors above, whose keys are the reference's for 23 fresh paths from two seeds. 150000 more cases get the same verdict from the three built with the address and undefined behaviour sanitizers, which report nothing. 30 more paths give the same keys with the bounds on a tweak lowered to their means in the reference, the c and the python so that the counter runs, up to 13 at the first 40 children of the account. a regtest node of the branch took into its mempool and mined a spend whose key came from `raccoong_hd.py` and whose mu came from `mu_from_digest` in `raccoong.py` over the digest of the checksigpq document's `spendcheck.py`, after it refused that spend with a signature bit flipped, another hash type, a neighbouring key, a changed key byte and a short signature. its signature was made by a test signer that is not in this tree. 1500000 more cases from three other seeds get the same verdict from the three, with 52363 accepted, and this code and `verify.cpp` give 18400 cases from the reference's `fuzz.py` the verdicts it writes, with 1470 accepted. the sampler in `gauss.py`, which the change does not touch, agrees with ctgauss on 80484 attempts at four widths.

not done: nobody else has read it. no fuzzing other than the differential runs above. built with gcc 13 and clang 18 on x86_64 linux and nowhere else. the code reads and writes bytes one at a time and should not depend on byte order, which was not tested on a big-endian machine. `gauss.py` stops on an attempt within its error bound of a half-integer, where ctgauss's value is the one that counts, and never met one.

mit licensed.
