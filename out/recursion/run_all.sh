#!/bin/bash
set -e
BENCH_FIBO=/sp1/examples/target/release/bench_modes
BENCH_KECCAK=/sp1/examples/target/release/bench_keccak
OUT=/sp1/out/recursion

run() {
    local bin=$1 n=$2 label=$3
    local out="$OUT/${label}_compressed.out"
    if [ -f "$out" ]; then
        echo "SKIP $label (already exists)"
        return
    fi
    echo "START $label at $(date -u +%T)"
    RUST_LOG=info $bin $n compressed > "$out" 2>&1
    echo "DONE  $label at $(date -u +%T)"
}

run $BENCH_FIBO  100000  fibo_100k
run $BENCH_FIBO  200000  fibo_200k
run $BENCH_FIBO  500000  fibo_500k
run $BENCH_FIBO  700000  fibo_700k
run $BENCH_KECCAK  25   keccak_25
run $BENCH_KECCAK  100  keccak_100
run $BENCH_KECCAK  400  keccak_400
run $BENCH_KECCAK  700  keccak_700
echo "ALL DONE at $(date -u +%T)"
