# Fuzzing & Triage — Deep Reference (Harnessing · Sanitizers · Corpus · Dedup)

Fuzzing is how you *find* the crash; sanitizers tell you *what* it is; triage turns 10,000 crashes into a few
root bugs with named offending functions. Spend effort here proportional to the parser's complexity.

## 1. HARNESS WRITING (reach the sink with the least friction)

**libFuzzer (in-process — fastest, best for a library parser you can call directly):**
```c
// fuzz_parser.c
#include <stdint.h>
#include <stddef.h>
extern int target_parse(const uint8_t *data, size_t len);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;            // skip trivially-rejected inputs to keep coverage useful
    target_parse(data, size);
    return 0;                          // libFuzzer + ASan report the corruption at the faulting access
}
// build: clang -g -O1 -fsanitize=fuzzer,address,undefined fuzz_parser.c target.c -o fuzz
// run:   ./fuzz -max_len=4096 -jobs=$(nproc) corpus/
```

**Structure-aware (FuzzedDataProvider — carve a typed input from raw bytes):**
```cpp
#include <fuzzer/FuzzedDataProvider.h>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzedDataProvider fdp(data, size);
    uint16_t opcode = fdp.ConsumeIntegral<uint16_t>();     // valid-looking opcode
    uint32_t len    = fdp.ConsumeIntegral<uint32_t>();     // length field (lets fuzzer hit len bugs)
    auto body       = fdp.ConsumeRemainingBytes<uint8_t>();
    handle_message(opcode, len, body.data(), body.size());
    return 0;
}
```

**AFL++ (file-driven / whole-binary; QEMU/Frida for no-source binaries):**
```bash
# Source build (instrumented):
CC=afl-clang-fast CXX=afl-clang-fast++ AFL_USE_ASAN=1 ./configure && make
afl-fuzz -i corpus/ -o out/ -x format.dict -- ./target @@        # @@ = the input file

# No source — QEMU mode:
afl-fuzz -Q -i corpus/ -o out/ -- ./target @@
# No source — Frida mode (better on stripped/PIE, dynamic libs):
afl-fuzz -O -i corpus/ -o out/ -- ./target @@
# Persistent mode (10–100x): wrap the parse loop with __AFL_LOOP(10000) to avoid fork() per case.
```

**honggfuzz (good ASan integration, hardware-feedback):**
```bash
honggfuzz --sanitizers -i corpus/ -W out/ -- ./target ___FILE___
```

**Network daemons (three options, cheapest first):**
```
1. Harness the parse function directly (libFuzzer) — strip the socket layer. BEST.
2. desock/preeny (LD_PRELOAD) to turn the socket into stdin, then AFL feeds packets.
3. Record real packets → replay corpus → mutate. Slowest, but works on opaque binaries.
```

## 2. SANITIZER BUILDS & RUNTIME FLAGS

```bash
# Primary: ASan + UBSan (catches UAF, OOB R/W, double-free, overflow, int-overflow, type confusion vptr)
clang -g -O1 -fno-omit-frame-pointer \
  -fsanitize=address,undefined \
  -fsanitize-address-use-after-scope \
  -fno-sanitize-recover=all \                # make UBSan abort (so the fuzzer records it as a crash)
  src.c -o target_asan

# Runtime tuning (more UAF/overflow catches, deterministic crashes):
export ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:detect_stack_use_after_return=1:\
strict_string_checks=1:check_initialization_order=1:detect_invalid_pointer_pairs=2:\
quarantine_size_mb=512:max_redzone=2048:halt_on_error=1"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1:abort_on_error=1"

# MSan — uninitialized reads / info leaks (SEPARATE build; all deps must also be MSan-built):
clang -g -O1 -fsanitize=memory -fsanitize-memory-track-origins=2 src.c -o target_msan

# Hardening for triage clarity:
#   bump quarantine_size_mb so freed chunks aren't recycled → UAF fires reliably, not silently reused.
#   max_redzone enlarges guard zones → catches farther-reaching OOB.
```

**Which sanitizer for which bug:**
```
ASan   → heap/stack/global OOB, UAF, double-free, use-after-scope/return
UBSan  → signed/unsigned int overflow, OOB index, misaligned, invalid cast (type confusion), shift
MSan   → use of uninitialized memory (the source of many info leaks)
LSan   → leaks (low bounty alone, but a leak can signal a missed free → lifetime bug nearby)
TSan   → data races (root cause of race-condition UAF; pair with ASan logic)
Valgrind/memcheck, Dr.Memory → no-rebuild alternative; slower, fewer false-neg on some OOB reads
```

## 3. CORPUS & DICTIONARIES (coverage is everything)

```bash
# Seed corpus: gather many REAL valid inputs of the format (sample files, captured packets).
# Minimize the corpus to the smallest set giving the same coverage:
afl-cmin -i raw_corpus/ -o corpus/ -- ./target @@
# Minimize EACH seed (smaller seeds mutate into deeper states faster):
for f in corpus/*; do afl-tmin -i "$f" -o "$f.min" -- ./target @@; done
```

**Dictionary** = the magic bytes, opcode constants, keywords the parser checks. Without it the fuzzer wastes
billions of execs failing the header check. Build it from the spec/headers:
```
# format.dict  (AFL++ / libFuzzer -dict= )
magic_bmp="BM"
magic_nav="\x06\x00\x00\x00"
opcode_entitymsg="\x1f"
kw_version="version"
len_zero="\x00\x00\x00\x00"
len_big="\xff\xff\xff\xff"          # seed the length-field bugs directly
```
```bash
afl-fuzz -i corpus/ -o out/ -x format.dict -- ./target @@
./fuzz -dict=format.dict corpus/
```

**Grammar / structure-aware for deep formats** (TLS, HTTP/2, scripting langs, container formats):
```
- libprotobuf-mutator: define the message as a protobuf, mutate at the structure level.
- AFL++ custom mutators / grammar-mutator: feed a grammar so every input is syntactically valid past the
  header → the fuzzer spends its budget on the interesting state machine, not the magic check.
```

## 4. CRASH TRIAGE & DEDUP (10,000 crashes → ~5 root bugs)

```bash
# AFL++ dumps unique-ish crashes in out/default/crashes/. Triage each under ASan:
for c in out/default/crashes/id*; do
  ASAN_OPTIONS=abort_on_error=1 ./target_asan "$c" 2>&1 | grep -E 'ERROR: AddressSanitizer|#0|#1|#2' \
    | head -4 >> triage.txt; echo "=== $c" >> triage.txt
done
# Dedup by (bug-class + top-3 frame symbols). casr / afl-collect / exploitable do this automatically:
casr-afl -i out/ -o casr_reports/       # CASR: clusters + severity estimate
```

**Manual dedup key** = `ASan bug class` + top 2–3 *non-sanitizer* frame symbols. Two crashes with the same
class and same top frames are the same bug. Different input, same root cause → one report.

**Per-crash triage routine:**
```
1. Reproduce 3× with the file → stable signature? (flaky → threading/env, set aside or use TSan)
2. afl-tmin → minimal trigger.
3. Read ASan header: bug class + READ/WRITE + access size + region.
4. Top frame = faulting access; walk down to the function that trusted attacker bytes = OFFENDING FUNCTION.
5. Marker test: put 0x41414141 in the bytes you suspect control the fault → re-run → does it appear at the
   fault address / overwrite / freed-slot field? Yes → you have control. No → keep mapping.
6. Classify exploitability (see §5) and record offending function file:line.
```

## 5. EXPLOITABILITY RATING (gate before reporting)

```
EXPLOITABLE (report, high severity):
  - WRITE primitive: heap/stack-buffer-overflow WRITE, heap-use-after-free WRITE, double-free,
    SEGV writing a CONTROLLED address, type confusion writing through a faked pointer.
PROBABLY-EXPLOITABLE (report; argue the path):
  - OOB READ that leaks attacker-observable bytes (→ ASLR/canary defeat), stack-use-after-return.
NOT (usually drop — impact-first doctrine):
  - SEGV READ at 0x0 or tiny offset (NULL deref) with no control → benign DoS.
  - reads of uninitialized memory never returned to the attacker.
Tools that auto-rate: gdb `exploitable` plugin, CASR severity, rr for reverse-debugging the root cause.
```

**The #1 false positive to kill:** an ASan crash that only exists because of the sanitizer's redzones/quarantine.
Re-confirm the access actually crosses a real allocation boundary (offset ≥ the object's real size) and that
the same defect is present in the non-instrumented release build. NULL derefs: confirm controllability before
spending a report on them.

## 6. WORKFLOW SUMMARY

```
map sinks → write harness on the parser → build with ASan+UBSan → seed corpus + dictionary →
afl-fuzz / libFuzzer → collect crashes → tmin + dedup (CASR) → per-crash marker test →
classify class + exploitability → name offending function → hand off to exploit-primitives.md
```
