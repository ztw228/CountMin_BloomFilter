# Minimal module: eNetSTL hash_simd_comp kfunc (d-ary cuckoo probe).
#
#   make            build enetstl_hash_simd_comp.ko against the running kernel
#   make test       build + run the user-space unit test (scalar vs AVX2 vs ref)
#   make load       sudo insmod (expose_bench=$(BENCH))
#   make unload     sudo rmmod
#
# Only hsc_avx2.o is compiled with -mavx2. The vector XXH32 is shared with
# hash_simd_bit (../enetstl_hash_simd_bit/hsb_xxh32_avx2.h).

obj-m := enetstl_hash_simd_comp.o
enetstl_hash_simd_comp-objs := module.o hsc_avx2.o

CFLAGS_hsc_avx2.o := -mavx2 -isystem $(shell $(CC) -print-file-name=include)

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD := $(shell pwd)
BENCH ?= 0
HSB := ../enetstl_hash_simd_bit
DEPS := hsc_avx2.c hash_simd_comp_core.h hash_simd_comp_defs.h \
	$(HSB)/hsb_xxh32_avx2.h $(HSB)/bloom_hash_scalar.h

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
	rm -f test/test_hash_simd_comp

test: test/test_hash_simd_comp
	./test/test_hash_simd_comp

test/test_hash_simd_comp: test/test_hash_simd_comp.c $(DEPS)
	gcc -O2 -Wall -Wextra -mavx2 -I. -o $@ test/test_hash_simd_comp.c hsc_avx2.c -lm

load:
	sudo insmod enetstl_hash_simd_comp.ko expose_bench=$(BENCH)

unload:
	-sudo rmmod enetstl_hash_simd_comp

.PHONY: all clean test load unload
