# bloom_bench/cuckoo - d-ary cuckoo hash NF on top of hash_simd_comp.
#
#   make            module + BPF objects + runner + unit test
#   make load       insmod enetstl_hash_simd_comp (expose_bench=1, sudo)
#   make unload
#   make clean

ROOT     := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
HSB_DIR  := $(abspath $(ROOT)/../api/enetstl_hash_simd_bit)
HSC_DIR  := $(abspath $(ROOT)/../api/enetstl_hash_simd_comp)
BUILD    := $(ROOT)/build
CLANG    ?= clang
BPFTOOL  ?= bpftool

VARIANTS := ebpf kern enetstl noguard noop
DS       ?= 2 3 4 7
LGS      ?= 12 16 20

variant_id = $(if $(filter ebpf,$1),0,$(if $(filter kern,$1),1,$(if $(filter enetstl,$1),2,$(if $(filter noguard,$1),3,4))))

BPF_OBJS := $(foreach v,$(VARIANTS),$(foreach d,$(DS),$(foreach l,$(LGS),$(BUILD)/bpf/cuckoo_$(v)_d$(d)_l$(l).bpf.o)))
HDRS := cuckoo_nf_shared.h ../nf/bloom_nf_shared.h $(HSB_DIR)/bloom_hash_scalar.h \
	$(HSC_DIR)/hash_simd_comp_defs.h $(HSC_DIR)/enetstl_hash_simd_comp.h

all: module bpf runner unittest cand

$(BUILD)/vmlinux.h:
	mkdir -p $(BUILD)
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@

bpf: $(BPF_OBJS)

# cuckoo_<variant>_d<D>_l<LG>.bpf.o
$(BUILD)/bpf/cuckoo_%.bpf.o: bpf/cuckoo_nf.bpf.c $(HDRS) $(BUILD)/vmlinux.h
	@mkdir -p $(BUILD)/bpf
	$(eval parts := $(subst _, ,$*))
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_x86 \
		-DVARIANT=$(call variant_id,$(word 1,$(parts))) \
		-DD=$(patsubst d%,%,$(word 2,$(parts))) \
		-DLG=$(patsubst l%,%,$(word 3,$(parts))) \
		-I$(BUILD) -I$(HSB_DIR) -I$(HSC_DIR) -c $< -o $@

runner: $(BUILD)/cuckoo_testrun

$(BUILD)/hsc_avx2.o: $(HSC_DIR)/hsc_avx2.c $(HSC_DIR)/hash_simd_comp_core.h $(HSB_DIR)/hsb_xxh32_avx2.h
	@mkdir -p $(BUILD)
	gcc -O2 -Wall -mavx2 -I$(HSC_DIR) -c $< -o $@

$(BUILD)/cuckoo_testrun: runner/cuckoo_testrun.c $(HDRS) $(HSC_DIR)/hash_simd_comp_core.h $(BUILD)/hsc_avx2.o
	gcc -O2 -Wall -I$(HSC_DIR) -I$(HSB_DIR) -o $@ $< $(BUILD)/hsc_avx2.o -lbpf -lm

cand: $(BUILD)/cand_position

$(BUILD)/cand_position: tools/cand_position.c $(HDRS) $(HSC_DIR)/hash_simd_comp_core.h $(BUILD)/hsc_avx2.o
	gcc -O2 -Wall -mavx2 -I$(HSC_DIR) -o $@ $< $(BUILD)/hsc_avx2.o -lm

module:
	$(MAKE) -C $(HSC_DIR)

unittest:
	$(MAKE) -C $(HSC_DIR) test/test_hash_simd_comp

load:
	-sudo rmmod enetstl_hash_simd_comp 2>/dev/null
	sudo insmod $(HSC_DIR)/enetstl_hash_simd_comp.ko expose_bench=1

unload:
	-sudo rmmod enetstl_hash_simd_comp

clean:
	rm -rf $(BUILD)

.PHONY: all bpf runner cand module unittest load unload clean
