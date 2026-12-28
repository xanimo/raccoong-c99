CC ?= cc
CFLAGS ?= -O2
CFLAGS += -std=c99 -Wall -Wextra -Wpedantic -Wconversion -Wshadow
# where https://github.com/xanimo/ctgauss is checked out; only the derivation needs it
CTGAUSS ?= ../ctgauss

VERIFY_OBJ = src/raccoong.o src/shake256.o
HD_OBJ = src/raccoong_hd.o
CTGAUSS_SRC = $(CTGAUSS)/src/ctgauss.c

all: verify derive
verify: test_shake256 test_vectors rgverify
derive: test_derive rgderive

src/raccoong.o src/shake256.o: src/raccoong.h src/raccoong_ring.h src/shake256.h
src/%.o: src/%.c
	$(CC) $(CFLAGS) -c -o $@ $<

src/raccoong_hd.o: src/raccoong_hd.c src/raccoong_hd.h src/raccoong.h src/raccoong_ring.h src/shake256.h
	$(CC) $(CFLAGS) -I$(CTGAUSS)/include -c -o $@ src/raccoong_hd.c

# ctgauss is built with its own flags
ctgauss.o: $(CTGAUSS_SRC)
	$(CC) -O2 -std=c99 -I$(CTGAUSS)/include -c -o $@ $(CTGAUSS_SRC)

test_shake256: test/test_shake256.c test/shake_kat.h src/shake256.o
	$(CC) $(CFLAGS) -o $@ test/test_shake256.c src/shake256.o

test_vectors: test/test_vectors.c $(VERIFY_OBJ)
	$(CC) $(CFLAGS) -o $@ test/test_vectors.c $(VERIFY_OBJ)

rgverify: tools/rgverify.c $(VERIFY_OBJ)
	$(CC) $(CFLAGS) -o $@ tools/rgverify.c $(VERIFY_OBJ)

test_derive: test/test_derive.c $(VERIFY_OBJ) $(HD_OBJ) ctgauss.o
	$(CC) $(CFLAGS) -o $@ test/test_derive.c $(VERIFY_OBJ) $(HD_OBJ) ctgauss.o

rgderive: tools/rgderive.c $(VERIFY_OBJ) $(HD_OBJ) ctgauss.o
	$(CC) $(CFLAGS) -o $@ tools/rgderive.c $(VERIFY_OBJ) $(HD_OBJ) ctgauss.o

check: check-verify check-derive
check-verify: test_shake256 test_vectors
	./test_shake256
	./test_vectors vectors/verify.txt
	./test_vectors vectors/limits.txt
check-derive: test_derive
	./test_derive vectors/derive.txt

clean:
	rm -f src/*.o ctgauss.o test_shake256 test_vectors rgverify test_derive rgderive

.PHONY: all verify derive check check-verify check-derive clean
