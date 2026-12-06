#!/usr/bin/env bash
# Print everything about the machine that affects the measurements.
echo "date: $(date -Iseconds)"
echo "uname: $(uname -a)"
echo "kernel_compiler: $(cat /proc/version)"
echo "cmdline: $(cat /proc/cmdline)"
echo "virtualization: $(systemd-detect-virt 2>/dev/null || echo unknown)"
echo "--- lscpu"; lscpu
echo "--- cpu flags (subset)"; grep -o -w -E 'avx2|avx512f|bmi2|sse4_2' /proc/cpuinfo | sort | uniq -c
echo "--- mitigations"; grep -r . /sys/devices/system/cpu/vulnerabilities/ | sed 's#.*/##'
echo "--- memory"; free -m
echo "--- bpf"; echo "bpf_jit_enable=$(cat /proc/sys/net/core/bpf_jit_enable)"
echo "bpf_jit_harden=$(sudo cat /proc/sys/net/core/bpf_jit_harden 2>/dev/null)"
echo "unprivileged_bpf_disabled=$(cat /proc/sys/kernel/unprivileged_bpf_disabled)"
echo "clocksource=$(cat /sys/devices/system/clocksource/clocksource0/current_clocksource)"
echo "tainted=$(cat /proc/sys/kernel/tainted)"
echo "--- toolchain"
clang --version | head -1; gcc --version | head -1
echo "libbpf: $(dpkg -l libbpf-dev | awk '/^ii/{print $3}')"
bpftool version | head -2; pahole --version
echo "python: $(python3 -c 'import sys,numpy,scipy,matplotlib;print(sys.version.split()[0],"numpy",numpy.__version__,"scipy",scipy.__version__,"matplotlib",matplotlib.__version__)')"
echo "--- repo"; git -C "$(dirname "$0")/../.." log -1 --format='%H %s'
echo "--- modules"; lsmod | grep -E 'enetstl_hash_simd_comp|enetstl_hash_simd_bit|bloom_kern'
for p in /sys/module/enetstl_hash_simd_comp/parameters/*; do echo "$p=$(cat $p)"; done
