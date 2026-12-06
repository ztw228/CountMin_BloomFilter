# Bloom Filter LKMs (Kernel mode), one module per k.
# Built by bench_suite/build_bench.sh inside enetstl-dev:v1 (LLVM=1, clang 14).
CLANG_VERSION ?= 14.0.0
GCC_VERSION ?= 11
CC_SIMD_OPTS ?= -mavx2 -mbmi

obj-m += bf_2.o
obj-m += bf_4.o
obj-m += bf_6.o
obj-m += bf_8.o

ifeq ($(LLVM),1)
ccflags-y += -I/usr/lib/llvm-$(shell echo $(CLANG_VERSION) | cut -d. -f1)/lib/clang/$(CLANG_VERSION)/include $(CC_SIMD_OPTS)
else
ccflags-y += -I/usr/lib/gcc/x86_64-linux-gnu/$(GCC_VERSION)/include $(CC_SIMD_OPTS)
endif

KDIR ?= /lib/modules/$(shell uname -r)/build

default:
	make -C $(KDIR) M=$(PWD) modules
clean:
	make -C $(KDIR) M=$(PWD) clean