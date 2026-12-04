#!/usr/bin/env bash
# HQC and Classic McEliece, reference against AVX2: runs the KATs, the gdb check and the differential, cross and
# modified-input tests. Needs build.sh first. Writes $W/logs/hqc.log and $W/logs/classic_mceliece.log.
#   ITER_HQC (default 1000) and ITER_MCE (default 40): iterations per parameter set.
#   SEED (default 20261125). P: processes in parallel (default 1).
# Our test machine had 1 physical core with 2 threads: two processes at once ran slower than a single one
# (measured: each at ~0.43 of the speed), and with 100 McEliece iterations the run took more than an hour and a
# half. That is why McEliece was set to 40 iterations per parameter set and origin.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
W=${W:-/tmp/hqc_mceliece}
ITER_HQC=${ITER_HQC:-1000}
ITER_MCE=${ITER_MCE:-40}
SEED=${SEED:-20261125}
P=${P:-1}
cd "$W"
R=$W/logs
S=$W/out
mkdir -p "$R" "$S"
H=$R/hqc.log
M=$R/classic_mceliece.log
KATS=liboqs-main/tests/KATs/kem/kats.json
MCE="348864 348864f 460896 460896f 6688128 6688128f 6960119 6960119f 8192128 8192128f"

header() {
  echo "# HQC and Classic McEliece · $1 · reference variant against AVX2"
  echo "date: $(date -u '+%d-%m-%Y %H:%M') UTC"
  echo "machine: $(uname -srm) · $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //') · $(nproc) cores · $(free -g | awk '/Mem:/{print $2}') GB"
  echo "CPU extensions present: $(for f in avx avx2 bmi1 pclmulqdq popcnt avx512f; do grep -qw $f /proc/cpuinfo && printf '%s ' $f; done)"
  echo "compiler: $(gcc --version | head -1) · $(cmake --version | head -1) · $(gdb --version | head -1)"
  echo "liboqs: main branch $(git -C liboqs-main rev-parse HEAD) ($(git -C liboqs-main log -1 --format=%cd --date=format:%d-%m-%Y))"
  echo "PQClean: main branch $(git -C pqclean rev-parse HEAD) ($(git -C pqclean log -1 --format=%cd --date=format:%d-%m-%Y))"
  echo "liboqs ref:  cmake -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic -DOQS_USE_OPENSSL=OFF -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON (HQC and McEliece only)"
  echo "liboqs avx2: cmake -DOQS_DIST_BUILD=ON -DOQS_USE_OPENSSL=OFF -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON (chooses AVX2 at run time)"
  echo "differential seed: $SEED · HQC iterations: $ITER_HQC · McEliece iterations: $ITER_MCE"
  echo
}

kat_json() { python3 -c "import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]][sys.argv[3]])" "$KATS" "$1" "$2"; }
verdict() { [ "$1" = "$2" ] && echo "MATCHES" || echo "DOES NOT MATCH (got $1, published $2)"; }

# ---------------------------------------------------------------- liboqs KAT
kat_liboqs() { # $1 = liboqs name, output to stdout
  local alg=$1 b mode h exp
  for b in ref avx2; do
    for mode in single all; do
      if [ $mode = all ]; then h=$(build-$b/tests/kat_kem "$alg" --all | sha256sum | cut -d' ' -f1)
      else h=$(build-$b/tests/kat_kem "$alg" | sha256sum | cut -d' ' -f1); fi
      exp=$(kat_json "$alg" $mode)
      local n=1; [ $mode = all ] && { case $alg in Classic*) n=10;; *) n=100;; esac; }
      printf 'KAT liboqs %-26s build=%-4s vectors=%-3s %s\n' "$alg" "$b" "$n" "$(verdict "$h" "$exp")"
    done
  done
}

# ---------------------------------------------------------------- gdb
gdb_summary() { # reads 'info breakpoints' and writes function -> number of calls
  awk '
    function out() { if (f != "") printf "   %-58s %s\n", f, (pend ? "NOT IN THE BINARY" : "calls=" h) }
    /^[0-9]+ +breakpoint/ { out(); f = ""; h = 0; pend = 0;
        if ($0 ~ /<PENDING>/) { pend = 1; f = $NF }
        else if (match($0, / in [A-Za-z0-9_]+/)) f = substr($0, RSTART + 4, RLENGTH - 4)
        else if (match($0, /<[A-Za-z0-9_]+/)) f = substr($0, RSTART + 1, RLENGTH - 1)
        next }
    /already hit/ { h = $4 }
    END { out() }'
}

gdb_count() { # $1 = file with function names; $2 = program; rest = arguments
  local list=$1 prog=$2; shift 2
  local g=$S/gdb_$$.cmd
  # Note: the arguments go in the "run" command (a "run" with a redirection and no arguments would drop those of --args).
  { echo "set pagination off"; echo "set breakpoint pending on"; echo "set confirm off"
    while read -r fn; do echo "break $fn"; echo "commands"; echo "silent"; echo "continue"; echo "end"; done < "$list"
    echo "run $* > /dev/null"; echo "info breakpoints"; } > "$g"
  gdb -q -batch -x "$g" "$prog" 2>/dev/null | gdb_summary
  rm -f "$g"
}

# ---------------------------------------------------------------- differential
job() { # $1 = origin, $2 = scheme
  local o=$1 e=$2 f
  f=$S/${o}_${e}.out
  if [ "$o" = liboqs ]; then
    ./hqcmce_liboqs --seed "$SEED" --iter-hqc "$ITER_HQC" --iter-mce "$ITER_MCE" --only "$e" > "$f" 2> "$f.progress"
  else
    ./hqcmce_pqclean --seed "$SEED" --iter-mce "$ITER_MCE" --only "$e" > "$f" 2> "$f.progress"
  fi
  echo "done $o $e $(date +%T)" >> "$S/finished.txt"
}
export -f job
export W S SEED ITER_HQC ITER_MCE

# ================================================================ HQC
{
  header "HQC"
  echo "## Parameter sets"
  echo "liboqs (main branch): HQC-1, HQC-3, HQC-5 (version $(grep -m1 'kem->alg_version' liboqs-main/src/kem/hqc/kem_hqc_1.c | cut -d'"' -f2)); variants ref and x86_64 (AVX, AVX2, BMI1, PCLMULQDQ)."
  echo "PQClean: hqc-128, hqc-192, hqc-256, clean variant only ($(grep -m1 'version:' pqclean/crypto_kem/hqc-128/META.yml | sed 's/^ *//')): no AVX2 to compare."
  echo
  echo "## (a) KAT"
  for a in HQC-1 HQC-3 HQC-5; do kat_liboqs "$a"; done
  for s in hqc-128 hqc-192 hqc-256; do
    h=$(pqbin/nistkat_${s}_clean | sha256sum | cut -d' ' -f1)
    exp=$(grep nistkat-sha256 pqclean/crypto_kem/$s/META.yml | awk '{print $2}')
    printf 'KAT PQClean %-10s impl=clean vectors=1   %s\n' "$s" "$(verdict "$h" "$exp")"
  done
  echo
} > "$H"

# ================================================================ McEliece
{
  header "Classic McEliece"
  echo "## Parameter sets"
  echo "liboqs (main branch, $(grep -m1 'kem->alg_version' liboqs-main/src/kem/classic_mceliece/kem_classic_mceliece_348864.c | cut -d'"' -f2)): Classic-McEliece-{$(echo $MCE | tr ' ' ',')}; variants clean and avx2."
  echo "PQClean: mceliece{$(echo $MCE | tr ' ' ',')}; variants clean and avx2 ($(grep -m1 'version:' pqclean/crypto_kem/mceliece348864/META.yml | sed 's/^ *//'))."
  echo "liboqs code against PQClean (diff -r of each variant): $(for p in $MCE; do for i in clean avx2; do diff -r pqclean/crypto_kem/mceliece$p/$i liboqs-main/src/kem/classic_mceliece/pqclean_mceliece${p}_$i 2>/dev/null | grep -c '^[<>]'; done; done | sort -u | tr '\n' ' ')differing lines per variant (memset -> OQS_MEM_cleanse in controlbits.c and one include)"
  echo
  echo "## (a) KAT"
  for p in $MCE; do kat_liboqs "Classic-McEliece-$p"; done
  for p in $MCE; do
    for i in clean avx2; do
      h=$(pqbin/nistkat_mceliece${p}_$i | sha256sum | cut -d' ' -f1)
      exp=$(grep nistkat-sha256 pqclean/crypto_kem/mceliece$p/META.yml | awk '{print $2}')
      printf 'KAT PQClean %-17s impl=%-5s vectors=1   (META.yml)              %s\n' "mceliece$p" "$i" "$(verdict "$h" "$exp")"
      h=$(pqbin/kat_all_mceliece${p}_$i 10 | sha256sum | cut -d' ' -f1)
      exp=$(kat_json "Classic-McEliece-$p" all)
      printf 'KAT PQClean %-17s impl=%-5s vectors=10  (liboqs kats.json)     %s\n' "mceliece$p" "$i" "$(verdict "$h" "$exp")"
    done
  done
  echo
} > "$M"

# ================================================================ gdb and symbols
L1=$S/fn_liboqs_hqc.txt; L2=$S/fn_liboqs_mce.txt; L3=$S/fn_pqclean.txt
: > "$L1"; : > "$L2"; : > "$L3"
for k in 1 3 5; do for op in keygen encaps decaps; do
  echo "PQCHQC_HQC${k}_AVX256_hqc_kem_${op}_oqs"; echo "PQCHQC_HQC${k}_C_hqc_kem_${op}_oqs"; echo "REF_PQCHQC_HQC${k}_C_hqc_kem_${op}_oqs"; echo "REF_PQCHQC_HQC${k}_AVX256_hqc_kem_${op}_oqs"
done; done >> "$L1"
for p in $MCE; do NS=MCELIECE$(echo $p | tr a-z A-Z); for op in keypair enc dec; do
  echo "PQCLEAN_${NS}_AVX2_crypto_kem_$op"; echo "PQCLEAN_${NS}_CLEAN_crypto_kem_$op"; echo "REF_PQCLEAN_${NS}_CLEAN_crypto_kem_$op"; echo "REF_PQCLEAN_${NS}_AVX2_crypto_kem_$op"
done; done >> "$L2"
for p in $MCE; do NS=MCELIECE$(echo $p | tr a-z A-Z); for op in keypair enc dec; do
  echo "PQCLEAN_${NS}_AVX2_crypto_kem_$op"; echo "PQCLEAN_${NS}_CLEAN_crypto_kem_$op"
done; done >> "$L3"

ymm() { objdump -d "$1" 2>/dev/null | grep -c '%ymm'; }
{
  echo "## Check that the AVX2 variant is the one that runs"
  echo "Instructions with %ymm registers: liboqs ref (REF_ prefixed) = $(ymm liboqs_ref_prefixed.a); liboqs avx2 (dist) = $(ymm build-avx2/lib/liboqs.a)"
  echo "gdb on hqcmce_liboqs --iter-hqc 1 (breakpoints that count calls; REF_ = ref build, no prefix = avx2 build):"
  for k in 1 3 5; do
    gdb_count "$L1" ./hqcmce_liboqs --iter-hqc 1 --iter-mce 0 --only HQC-$k | grep "HQC${k}_"
  done
  echo "gdb on the official KAT of the avx2 build (build-avx2/tests/kat_kem HQC-1 / HQC-5):"
  gdb_count "$L1" ./build-avx2/tests/kat_kem HQC-1 | grep -v "REF_\|HQC[35]"
  gdb_count "$L1" ./build-avx2/tests/kat_kem HQC-5 | grep -v "REF_\|HQC[13]"
  echo
} >> "$H"
{
  echo "## Check that the AVX2 variant is the one that runs"
  echo "Instructions with %ymm registers: liboqs ref (REF_ prefixed) = $(ymm liboqs_ref_prefixed.a); liboqs avx2 (dist) = $(ymm build-avx2/lib/liboqs.a)"
  for p in $MCE; do
    echo "PQClean mceliece$p: %ymm in libclean = $(ymm pqclean/crypto_kem/mceliece$p/clean/libmceliece${p}_clean.a), in libavx2 = $(ymm pqclean/crypto_kem/mceliece$p/avx2/libmceliece${p}_avx2.a)"
  done
  echo "gdb on hqcmce_liboqs --iter-mce 1 (REF_ = ref build, no prefix = avx2 build):"
  gdb_count "$L2" ./hqcmce_liboqs --iter-hqc 0 --iter-mce 1
  echo "gdb on the official KAT of the avx2 build (build-avx2/tests/kat_kem Classic-McEliece-6960119):"
  gdb_count "$L2" ./build-avx2/tests/kat_kem Classic-McEliece-6960119 | grep "MCELIECE6960119_" | grep -v "REF_"
  echo "gdb on hqcmce_pqclean --iter-mce 1:"
  gdb_count "$L3" ./hqcmce_pqclean --iter-mce 1
  echo "Symbols of the PQClean KAT binaries (nm): nistkat_*_avx2 link only _AVX2_ and nistkat_*_clean only _CLEAN_:"
  for p in $MCE; do
    NS=MCELIECE$(echo $p | tr a-z A-Z)
    echo "   mceliece$p avx2: _AVX2_=$(nm pqbin/nistkat_mceliece${p}_avx2 | grep -c "${NS}_AVX2_crypto_kem") _CLEAN_=$(nm pqbin/nistkat_mceliece${p}_avx2 | grep -c "${NS}_CLEAN_crypto_kem") · clean: _AVX2_=$(nm pqbin/nistkat_mceliece${p}_clean | grep -c "${NS}_AVX2_crypto_kem") _CLEAN_=$(nm pqbin/nistkat_mceliece${p}_clean | grep -c "${NS}_CLEAN_crypto_kem")"
  done
  echo
} >> "$M"

# ================================================================ differential, in parallel
: > "$S/finished.txt"
T0=$(date +%s)
{
  echo "liboqs HQC-5"; echo "liboqs HQC-3"
  for p in 8192128 6960119 6688128 460896 8192128f 6960119f 6688128f 460896f 348864 348864f; do
    echo "liboqs Classic-McEliece-$p"; echo "PQClean mceliece$p"
  done
  echo "liboqs HQC-1"
} | xargs -P "$P" -L 1 bash -c 'job "$0" "$1"'
T1=$(date +%s)

for f in "$H" "$M"; do
  {
    echo "## (b) differential, (c) cross, (d) modified ciphertext and extra test with a modified public key"
    echo "A = reference/clean, B = AVX2. Generator: ChaCha20 keyed with seed||iteration||phase||\"veta5-hqcmce\" (harness.c)."
    echo "To reproduce one iteration: hqcmce_liboqs|hqcmce_pqclean --seed S --from ITERATION --iter-hqc 1 --iter-mce 1 --only SCHEME"
  } >> "$f"
done
for e in HQC-1 HQC-3 HQC-5; do cat "$S/liboqs_$e.out" >> "$H"; done
for p in $MCE; do cat "$S/liboqs_Classic-McEliece-$p.out" >> "$M"; done
for p in $MCE; do cat "$S/PQClean_mceliece$p.out" >> "$M"; done
for f in "$H" "$M"; do
  {
    echo
    echo "Time of the differential phase (both families at once, $P processes): $((T1 - T0)) s"
    echo "DISCREPANCY lines: $(grep -c '^DISCREPANCY' "$f") · FAILURE: $(grep -c '^FAILURE' "$f") · ACCEPTED: $(grep -c '^ACCEPTED' "$f")"
    echo "end: $(date -u '+%d-%m-%Y %H:%M') UTC"
  } >> "$f"
done
# ================================================================ padding bits (what each variant returns)
./check_padding > "$S/padding.txt"
{ echo; echo "## Spot check of padding bits (check_padding.c; seed $SEED, iteration 0)"; grep '^HQC' "$S/padding.txt"; } >> "$H"
{ echo; echo "## Spot check of padding bits (check_padding.c; seed $SEED, iteration 0)"; grep '^Classic' "$S/padding.txt"; } >> "$M"
echo "run finished"
