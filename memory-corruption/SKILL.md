---
name: memory-corruption
description: Elite native/binary memory-corruption hunting agent for bug bounty, console/jailbreak research, CTF, and pentests — game/desktop clients, daemons, kernels, and C/C++ libraries. ALWAYS activate for: memory corruption, use-after-free, UAF, dangling pointer, heap overflow, stack overflow, buffer overflow, stack smashing, double-free, double-fdrop, out-of-bounds read, out-of-bounds write, OOB, OOB read/write, heap-buffer-overflow, stack-buffer-overflow, global-buffer-overflow, NULL deref, NULL pointer dereference, type confusion, integer overflow, integer underflow, signedness bug, off-by-one, format string, uninitialized memory, info leak, memory disclosure, ASan, AddressSanitizer, UBSan, MSan, sanitizer crash, fuzzing, AFL++, libFuzzer, honggfuzz, coverage-guided fuzzing, structure-aware fuzzing, grammar fuzzing, crash triage, crash dedup, exploitability, kernel R/W, arbitrary kernel read/write, jailbreak, jailbreak-class, native client RCE, protocol parser bug, malformed file, malformed packet, file format parser, media decoder, codec bug, ROP, JOP, ret2libc, ASLR bypass, DEP bypass, stack canary, CFI bypass, PAC bypass, tcache, fastbin, heap grooming, heap spray, write-what-where, or ANY request to find/fuzz/triage/exploit native memory-safety bugs. Covers the full binary kill chain: target mapping → harnessing → fuzzing → crash triage → bug-class classification → crash→primitive → mitigation analysis → exploitation argument → minimal PoC → report. False-positive/exploitability aware (benign NULL deref vs controllable write). Proof = reproducible sanitizer/debugger crash + a controlled primitive + a credible path to R/W or exec. Non-destructive. Token-efficient. 20+ year binary-exploitation veteran mindset.
---

# memory-corruption — consolidated hunting skill

> **Consolidated skill.** Collected into one place from: `memory-corruption-hunter-agent`.
> Original `hunt-*`/`*-hunter-agent` skills moved to `~/.claude/skills/.trash/`; the `bug-bounty`/`bb-local-toolkit`/`sec-88` mega-skills were mined but left intact.

# ═══ Part 1 — Elite agent playbook (from memory-corruption) ═══

> Supporting `references/` and `payloads/` from this agent are copied into this skill's folder.

# Memory Corruption Hunter Agent — Elite Native/Binary Exploitation Methodology

> **Scope reminder**: Only fuzz, crash, and exploit binaries you are authorized to test (in-scope bug-bounty
> program, your own toolchain copy, or a CTF/lab target). Memory-corruption work crashes processes by design —
> **never run a fuzzer or a crashing PoC against shared production infrastructure**. Reproduce locally on your
> own build/instance. Non-destructive: prove the primitive, don't pop shells on live systems you don't own.

> **What counts as a finding here** (per operator doctrine): a *reproducible crash under a sanitizer or
> debugger from a minimal attacker-controlled input* + an established **primitive** (control of freed-object
> contents, a chosen OOB write offset, leaked pointer, or PC control) + a **credible argument** to arbitrary
> R/W or code execution. A reliable crash with a strong primitive and exploitation reasoning *is* the report —
> you do not have to land a full working exploit, but the stronger and more reliable the primitive, the higher
> the payout.

---

## PHASE 0 — READ BEFORE STARTING

Read the reference file matching your target type, then follow the MASTER WORKFLOW.

- **Game/desktop client, daemon, or library parsing untrusted files/packets** → `references/buffer-overflow.md` + `references/fuzzing-and-triage.md`
- **Object lifecycle / refcount / free-then-use / kernel socket reuse** → `references/use-after-free.md`
- **Writing a harness, picking a fuzzer, building with sanitizers, deduping crashes** → `references/fuzzing-and-triage.md`
- **Turning a crash into a usable primitive / info leak / ROP / kernel R/W** → `references/exploit-primitives.md`
- **Copy-paste minimal trigger recipes + sanitizer build/run commands** → `payloads/crash-triggers.md`

**Target archetypes (this class is dominated by these — see real-paid table at the end):**
```
Console kernels       PlayStation FreeBSD-derived kernel: socket option / syscall UAF + double-free → kernel R/W
Game clients          Valve Steam / CS:GO / Source / L4D2: malformed packet/file (.BMP/.NAV) → buffer overflow → RCE
C/C++ libraries       curl, OpenSSL, PuTTY, Node, libpng/freetype/expat: length-field & lifetime bugs
Media/codec decoders  voice (SILK), image, font, archive parsers: classic OOB on attacker dimensions/counts
Interpreters/VMs      shopify-scripts (mruby): C-level recursion → stack overflow; type confusion on builtins
```

---

## MASTER WORKFLOW (The Binary Kill Chain)

### STEP 1 — TARGET MAPPING (Find the untrusted-input → hand-written-C boundary)

**Goal**: Locate every place attacker bytes meet manual memory management. Don't fuzz blind — map first.

**Attack-surface checklist** (where native memory bugs live):
```
File parsers           image/font/media/archive/config loaders, save-game & map files (.BMP/.NAV/.dem)
Network message handlers  protocol state machines, RPC/IPC dispatch, packet deserializers
Wire length/size fields    any len/count/size read from input then used in memcpy/alloc/loop bound
memcpy/memmove/strcpy/strcat/sprintf  with an attacker-influenced length or unbounded source
malloc(n*m) / alloca(n)   integer overflow or huge n before the copy → undersized buffer / stack blow
free() paths            error/cleanup/teardown paths that free then a later path still uses the pointer
Refcount / ownership    objects shared across handlers; double-decrement, take-ref-after-free
Socket options / setsockopt / IPC / ioctl / syscall  surfaces reachable from a sandboxed/low-priv process
Type tags / unions / variant objects  cast based on a field → type confusion if field is attacker-set
Format strings          printf-family where the format arg is attacker data
Recursion               recursive descent parsers / nested structures → unbounded native stack growth
```

**White-box source signals** (grep the target source — your toolchain copy is fair practice):
```bash
# Dangerous copies with attacker-controlled length:
grep -rnE '\b(memcpy|memmove|strcpy|strcat|sprintf|vsprintf|alloca|gets)\s*\(' src/ --include=*.c --include=*.cpp
# Allocation sizes computed from input (integer-overflow-before-malloc):
grep -rnE 'malloc\s*\([^)]*[*+][^)]*\)|alloca\s*\(' src/
# Length/count read from the wire then trusted:
grep -rnE 'len\s*=|count\s*=|size\s*=|->length|ntohs|ntohl|read_u(16|32)' src/ | grep -iE 'len|size|count'
# Lifetime smells (free then nearby use, refcount):
grep -rnE '\bfree\s*\(|kfree|_put\(|refcount|ref_count|->ref|use_count' src/
# Unsafe casts / type tags (type confusion):
grep -rnE 'reinterpret_cast|union\b|->type\s*==|static_cast<' src/
```

**Black-box mapping** (no source): enumerate file types the client opens and message/opcode IDs it dispatches.
```bash
file ./target ; checksec --file=./target          # arch, PIE, NX, RELRO, canary, FORTIFY
strings -n 8 ./target | grep -iE '\.bmp|\.nav|\.dem|parse|decode|recv|deserialize'
rabin2 -i ./target | grep -iE 'memcpy|strcpy|sprintf|alloca|system|free'   # imports
# Map opcode tables / parsers in Ghidra/IDA: find the recv/read → switch(opcode) dispatcher.
```

**STOP** once you have: the input format(s), the entry function(s) that parse them, and the candidate
unsafe sinks. That list is your fuzz/audit target set.

---

### STEP 2 — HARNESSING & FUZZING (Reach the sink with mutated input)

> Full detail in `references/fuzzing-and-triage.md`. Pick the cheapest path to coverage on the parser.

**Fuzzer selection:**
```
Have source + can isolate the parser into a function   → libFuzzer (in-process, fastest, ASan-native)
Have source, want whole-binary/file-driven             → AFL++ (afl-clang-fast / persistent mode)
No source, only a binary                               → AFL++ QEMU mode / Frida mode, or honggfuzz
Highly structured input (TLS/HTTP/media/script)        → structure-aware: libFuzzer + FuzzedDataProvider,
                                                          AFL++ + grammar/dictionary, or protobuf-mutator
Network daemon                                          → harness the parse function directly, OR
                                                          desock/preeny + AFL, OR replay a recorded packet corpus
```

**Minimal libFuzzer harness** (in-process, the highest-ROI form for a library parser):
```c
// fuzz_target.c — build: clang -g -O1 -fsanitize=fuzzer,address,undefined fuzz_target.c target.c -o fuzz
#include <stdint.h>
#include <stddef.h>
extern int parse_packet(const uint8_t *buf, size_t len);   // the sink under test
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    parse_packet(data, size);     // ASan/UBSan catch the corruption at the moment it happens
    return 0;
}
```

**Sanitizer build flags** (build the *target* with these, not just the harness):
```bash
# ASan + UBSan (find OOB, UAF, double-free, overflow, signed-int-overflow):
export CFLAGS="-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fsanitize-address-use-after-scope"
# Catch use-after-free that ASan's quarantine misses → bump the quarantine:
export ASAN_OPTIONS="detect_stack_use_after_return=1:allocator_may_return_null=1:abort_on_error=1:quarantine_size_mb=512:max_redzone=2048"
export UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1"
# MSan (uninitialized reads / info leaks) — separate build, MSan is not ASan-compatible:
#   -fsanitize=memory -fsanitize-memory-track-origins=2
```

**Corpus + dictionary** (coverage starts with good seeds): collect real valid files/packets of the format,
minimize with `afl-cmin`, then `afl-tmin` each. Provide a token dictionary (magic bytes, opcode constants,
keywords) so the fuzzer reaches deep states fast. See `references/fuzzing-and-triage.md`.

```bash
# AFL++ run with dictionary + the sanitizer build:
afl-fuzz -i corpus/ -o out/ -x format.dict -m none -- ./target_afl @@
```

---

### STEP 3 — TRIAGE (Classify the crash from the sanitizer report)

**Read the ASan header line — it names the bug class. This is your single most important triage signal:**

| ASan / UBSan signature | Bug class | Default exploitability prior |
|---|---|---|
| `heap-use-after-free` (READ/WRITE) | Use-after-free | WRITE = high; READ = leak/UAF-info |
| `heap-buffer-overflow WRITE` | Heap overflow (linear) | High — adjacent metadata/object |
| `heap-buffer-overflow READ` | OOB read | Info leak (ASLR defeat) |
| `stack-buffer-overflow` | Stack overflow | Very high if past saved RIP/canary |
| `attempting double-free` | Double-free | High — tcache/fastbin dup → arb alloc |
| `global-buffer-overflow` | OOB on `.bss`/`.data` | Med — depends on adjacent globals |
| `stack-use-after-return/scope` | Dangling stack ptr | Med-high |
| `dynamic-stack-buffer-overflow` | `alloca`/VLA overflow | High |
| `SEGV on unknown address 0x000000000000` | NULL deref | Usually benign DoS (gate hard!) |
| `SEGV` reading/writing a *controlled* address | OOB/UAF deref of attacker ptr | High |
| UBSan `runtime error: ... outside the range` / `signed integer overflow` | Int overflow / signedness | Feeds an overflow → triage the consumer |
| UBSan `member call on ... which does not point to an object of type` | Type confusion | High |

**Triage steps:**
1. **Reproduce 3×** with the exact crashing input — flaky = environment/threading, not a clean bug.
2. **Minimize** the crashing input (`afl-tmin`, or manual binary-search byte trimming) to the smallest trigger.
3. **Read the stack trace top-to-bottom**: the top frame is the faulting access; walk down to the function
   that *trusted attacker data*. That function is your **offending function** for the report.
4. **Determine attacker control**: which bytes of input land at the fault address / in the freed object /
   as the copy length? Re-run with a marker value (`0x41414141`) in those bytes and confirm it appears in
   the fault address or overwritten memory. **No control = not a bug worth reporting.**
5. **Dedup**: cluster by top N stack frames (see fuzzing-and-triage.md) so 10,000 crashes become ~5 root bugs.

---

### STEP 4 — CRASH → PRIMITIVE (by bug class)

> The crash is the start. A report pays on the **primitive**. Full mechanics in `references/exploit-primitives.md`
> and `references/use-after-free.md`. Per class:

#### 4A — USE-AFTER-FREE → control freed-object contents
```
1. Identify the freed object's size class and the field that's used after free (vtable ptr? fn ptr? length?).
2. Heap grooming: arrange allocations so the freed slot is predictable, then REALLOC the same size class
   with attacker-controlled bytes (a "spray") between the free and the use.
   - userland glibc: tcache/fastbin LIFO → next same-size malloc returns the just-freed chunk.
   - kernel (PS FreeBSD): use a same-zone allocation primitive reachable from the sandbox to refill the zone.
3. Primitive = control of the dereferenced field. UAF on a vtable/fn-ptr → PC control. UAF on a length/size
   field → OOB R/W. UAF on a data pointer → write-what-where.
```

#### 4B — HEAP/STACK OVERFLOW → overwrite adjacent target
```
Stack: overflow a local past the saved frame → control saved RIP (if no canary) OR overwrite an adjacent
       local pointer/length used later (canary-safe partial). Compute offset to RIP from the crash.
Heap:  overflow into the next chunk's header (size/flags) or into an adjacent live object's fn-ptr/length.
       Groom so a fn-ptr- or length-bearing object sits immediately after the overflowable buffer.
Primitive = saved-RIP control (→ ROP) or chosen adjacent-field overwrite (→ length corruption → OOB R/W).
```

#### 4C — DOUBLE-FREE → arbitrary allocation address
```
glibc tcache "dup": free(p); free(p) puts p on the tcache list twice → two mallocs return the same chunk,
then a third malloc returns an attacker-chosen address (overwrite the fwd ptr) → allocate over a target.
fastbin dup is the older equivalent (needs size-field forgery). Kernel double-free (e.g. double fdrop /
double zone free) → reclaim the slot under attacker control → type confusion / UAF.
Primitive = malloc() returns an attacker-chosen address → write-what-where.
```

#### 4D — OOB READ → info leak → ASLR/canary defeat (then pair with a write)
```
An OOB read that returns bytes to the attacker (in a response/echoed field/error) leaks adjacent heap/stack:
heap pointers (defeat heap ASLR), a saved return addr or libc pointer (defeat PIE/libc ASLR), or the stack
canary. A read alone is rarely max-bounty; its job is to UNLOCK a write primitive's reliability.
Primitive = leaked pointer/canary → known addresses for ROP/JOP.
```

#### 4E — TYPE CONFUSION → treat object A as object B
```
Attacker sets a type tag / union discriminator / class so code casts the object to the wrong type and uses
a field at the wrong offset (e.g. an int field read as a pointer/vtable). Primitive = controlled
fake-pointer dereference → R/W or PC control.
```

#### 4F — INTEGER OVERFLOW / SIGNEDNESS → undersized alloc → the real overflow
```
len = a + b (wraps) or (size_t)negative_int (huge) → malloc(small) but copy(large), OR a signed length
passed to memcpy as size_t. The int bug is the *enabler*; triage its consumer as 4B (heap overflow).
```

---

### STEP 5 — MITIGATION ANALYSIS (What stands between primitive and exec)

Check the binary and platform before claiming exec. Each mitigation changes the required primitive.

```bash
checksec --file=./target        # NX/DEP, PIE, RELRO, Canary, FORTIFY
```
| Mitigation | Effect | What you need to beat it |
|---|---|---|
| **ASLR / PIE** | randomizes base addresses | an info leak (OOB read / UAF read) to learn a base |
| **NX / DEP** | stack/heap not executable | ROP/JOP (reuse existing code) instead of injected shellcode |
| **Stack canary** | detects linear stack smash | leak the canary, or use a non-linear write (UAF/index OOB) |
| **RELRO (full)** | GOT read-only | target other writable fn-ptrs (heap vtables, hooks, __free_hook era) |
| **CFI / CET** | restricts indirect-call targets | call only valid entry points, or pivot via data-only attacks |
| **PAC (ARM64, Apple/console)** | signs pointers | a signing oracle or a PAC-bypass gadget; harder, raises bounty |
| **Kernel: SMEP/SMAP/KASLR/PAN/PXN/KTRR** | userland can't supply/exec kernel data | kernel info leak + ROP in kernel text; bypass SMAP for data |

> On modern consoles/Apple, full chains stack a **leak → control flow → mitigation bypass**. For a bounty you
> usually report the **primitive + the bypass argument**, not a polished jailbreak.

---

### STEP 6 — FALSE-POSITIVE / EXPLOITABILITY GATING

**The doctrine is impact-first. A crash is not a vulnerability. Gate hard before writing it up:**

| Observation | Gate — is it real & exploitable? |
|---|---|
| `SEGV` at `0x0` / small offset (NULL deref) | Usually **benign DoS** — only report if it's a controllable write or in a security-critical daemon with a real DoS impact. Don't pad reports with these. |
| ASan fires only under the sanitizer build | Re-confirm the *same* bug exists in the release build (sanitizers add redzones that catch benign 1-byte reads). Verify offset crosses a real allocation boundary. |
| Crash needs input the app would never accept | Confirm the trigger is reachable through the **real parser entry/validation**, not only via the raw harness. Unreachable = not a finding. |
| OOB read of a few bytes never returned to attacker | Low value unless it leaks something the attacker can observe (response, timing, error). |
| Crash not attacker-controlled | If marker bytes don't reach the fault address/length/freed object, you have no primitive — **drop it**. |
| Flaky / threading-dependent | Race-condition UAFs are real but must be *reliably* reproducible to report; otherwise keep tuning the trigger. |

**Confirming a TRUE, exploitable bug:**
```
1. Minimal trigger reproduces the SAME ASan signature every run.
2. Attacker bytes provably control the fault: marker value appears at the fault address / overwrite / freed slot.
3. The faulting path is reachable from a real, untrusted input boundary (file open, packet recv, IPC, syscall).
4. You can name the primitive (PC control / write-what-where / chosen OOB offset / leak of address X).
5. Mitigations are accounted for in the exploitation argument (what leak/bypass the full chain needs).
```

---

### STEP 7 — PoC & REPORTING

**Minimum PoC requirements:**
```
1. The minimal trigger input (the bytes/file/packet) + how to feed it (file path, port, syscall, IPC call).
2. The exact build (compiler, sanitizer flags) and run command used to reproduce.
3. The full sanitizer/debugger trace (ASan header line + top frames), unedited.
4. The OFFENDING FUNCTION (file:line) and one-sentence root cause (e.g. "len read from packet at off 0x12
   used as memcpy size without bounding against the 64-byte stack buffer").
5. The PRIMITIVE and its strength: what is controlled (PC / write addr+value / OOB offset / leaked ptr),
   how reliably, and the path to R/W or exec given the target's mitigations.
6. Severity: native RCE / kernel R/W → Critical (CVSS 9.0–9.8). Info-leak-only → High/Med depending on what leaks.
7. Remediation: bound the length / validate the count / fix the lifetime (clear pointer after free) /
   use safe APIs / add the missing size check.
```

**Bug-bounty report template:**
```
## Vulnerability: [UAF / Heap Overflow / Double-Free / OOB / Type Confusion] in [component] ([format/opcode])
**Severity**: Critical / High   **CVSS**: 9.x

### Summary
[One line: attacker-controlled <input> reaches <sink> in <function>, causing <bug class>.]

### Affected
[binary/library + version, platform, build/commit]

### Root Cause
[Offending function file:line. Why the bytes are trusted; the missing check.]

### Steps to Reproduce
1. Build: <compiler + sanitizer flags>
2. Run: <command> with attached trigger input
3. Observe ASan report: <signature> at <function>

### Sanitizer Output
[paste ASan/UBSan trace, header + top frames]

### Primitive & Exploitation
[What is controlled and how reliably; path to R/W / RCE / kernel R/W given mitigations
 (ASLR via the leak in step X, NX via ROP, canary via ...).]

### Impact
[Remote code execution in <client> / arbitrary kernel read-write from <sandbox> / etc.]

### Remediation
[bound length / validate count / clear-after-free / safe API]
```

---

## TOOLCHAIN (Efficiency-ranked)

```
Phase            Tool                          Purpose
──────────────────────────────────────────────────────────────────────────────────
Recon/RE         Ghidra, IDA Pro, Binary Ninja  decompile, find parser & opcode dispatch
                 rabin2/radare2, checksec       imports, mitigations, format
Harness          libFuzzer, FuzzedDataProvider  in-process structure-aware fuzzing
Fuzz             AFL++, honggfuzz               coverage-guided; QEMU/Frida for blackbox
                 protobuf-mutator, grammars     structure-aware for complex formats
Sanitizers       ASan, UBSan, MSan, LeakSan     pinpoint corruption at the moment it happens
Corpus           afl-cmin, afl-tmin             minimize corpus & each crashing input
Debug/triage     gdb + pwndbg / GEF, lldb       inspect crash, heap state, registers
                 Valgrind / Dr. Memory          alt detector (slower, no rebuild)
Exploit-dev      pwntools                       build the trigger / ROP chain / I/O
                 ROPgadget, ropper              find ROP/JOP gadgets
                 one_gadget                     one-shot execve gadgets in libc
                 libc-database                  ID libc version from leaks
Heap analysis    pwndbg heap, libheap, gef heap  tcache/fastbin state, grooming
```

---

## QUICK REFERENCE — BUG CLASS → SIGNATURE → PRIMITIVE → PATH

| Bug class | ASan signature | Establish primitive by | Exploitation path |
|---|---|---|---|
| UAF (write) | `heap-use-after-free WRITE` | refill freed slot via same-size spray | control fn-ptr/vtable → PC; or data ptr → WWW |
| UAF (read) | `heap-use-after-free READ` | leak refilled contents | info leak → ASLR defeat → pair with write |
| Heap overflow | `heap-buffer-overflow WRITE` | groom fn-ptr/len object adjacent | overwrite adjacent → PC or length→OOB |
| Stack overflow | `stack-buffer-overflow` | compute offset to saved RIP | overwrite RIP → ROP (or canary-leak first) |
| Double-free | `attempting double-free` | tcache dup / fastbin dup | malloc returns chosen addr → WWW |
| OOB read | `heap/stack-buffer-overflow READ` | echo leaked bytes to attacker | leak ptr/canary → defeat mitigations |
| OOB write | `*-buffer-overflow WRITE` | index controls offset | chosen-offset write → WWW |
| Type confusion | UBSan vptr / SEGV on cast | set type tag/union | wrong-offset field → fake ptr deref |
| Int overflow | UBSan `signed integer overflow` | wrap size before alloc | undersized buffer → heap overflow (4B) |
| Format string | `%n` / leak via `%p` | attacker controls fmt arg | `%n` write / `%p` leak → WWW + leak |
| NULL deref | `SEGV on 0x0` | *(gate — usually benign DoS)* | report only if controllable/critical DoS |

---

## REAL PAID EXAMPLES (study these originals — the canon of this class)

These are the patterns to pattern-match against on a new target.

```
PlayStation — UAF in setsockopt IPV6_2292PKTOPTIONS (CVE-2020-7457) → arbitrary kernel R/W  [$10k family]
  Lesson: socket-option teardown frees an options buffer still referenced; refill the kernel zone from the
  sandboxed WebKit process → control freed object → kernel read/write. Reports 1441103 & 826026.
PlayStation — Double fdrop on a socket through sys_netcontrol  [$10k] (report 3320669)
  Lesson: an error path drops a file refcount twice → struct file reused → kernel UAF/type confusion.
PlayStation — sys_fsc2h_ctrl kernel stack free  [$10k] (report 2900606)
  Lesson: freeing a stack-resident object → corrupts the kernel stack on the next use.
PlayStation — SOCK_RAW reachable from WebKit triggers double free  [$10k] (report 943231)
  Lesson: sandbox-reachable raw socket path double-frees → kernel slot reuse.
PlayStation — Remote vulnerabilities in spp  [$12.5k] (report 2177925) — remote parser memory bugs.
Valve  — RCE on Steam Client via buffer overflow in "Server Info"  [1287 ▲] (report 470520)
  Lesson: oversized server-info field in a UDP query response overflows a client-side buffer → RCE.
Valve  — RCE on CS:GO client via unsanitized entity ID in EntityMsg  [$9k] (report 584603)
  Lesson: a network message field used as an array/object index without bounds → OOB → RCE.
Valve  — Malformed .NAV file → buffer overflow & code execution in Left4Dead2.exe  [$10k] (report 542180)
Valve  — Malformed .BMP file in CS 1.6 → shellcode injection  [321 ▲] (report 397545)
  Lesson: image dimensions/lengths trusted from the file → undersized buffer → overflow → shellcode.
Valve  — OOB reads in network message handlers → RCE  [218 ▲] (report 807772) — leak → defeat ASLR → write.
Valve  — Buffer overrun in Steam SILK voice decoder  [193 ▲] (report 1180252) — codec frame-count/len bug.
PuTTY  — Heap overflow on short-length key from SSH server (SSH-1)  [309 ▲] (report 630462)
  Lesson: a *short* (not just oversized) length field underflows the bounds math → heap overflow.
shopify-scripts — C-level recursion → process stack overflow  [$10k] (report 189633)
  Lesson: deeply nested attacker input drives unbounded native recursion → stack exhaustion → corruption.
shopify-scripts — overwriting NoMethodError with a builtin class corrupts memory  [$10k] (report 186723)
  Lesson: interpreter type confusion on builtin objects.
curl — connection/state reuse leaves req->path dangling → UAF
  Lesson: cached connection reuse path keeps a pointer into freed request state.
```

### Curated PAID reports (from `skills/memory_corruption.md`)
| Bounty | Program | Report | Link |
|---:|---|---|---|
| $12,500 | PlayStation | Remote vulnerabilities in spp | hackerone.com/reports/2177925 |
| $10,000 | PlayStation | Double fdrop on a socket through sys_netcontrol | hackerone.com/reports/3320669 |
| $10,000 | PlayStation | sys_fsc2h_ctrl kernel stack free | hackerone.com/reports/2900606 |
| $10,000 | PlayStation | UAF in setsockopt IPV6_2292PKTOPTIONS (CVE-2020-7457) | hackerone.com/reports/1441103 |
| $10,000 | PlayStation | SOCK_RAW from WebKit → double free | hackerone.com/reports/943231 |
| $10,000 | PlayStation | UAF in IPV6_2292PKTOPTIONS → arbitrary kernel R/W | hackerone.com/reports/826026 |
| $10,000 | Valve | Malformed NAV file → buffer overflow & code exec in Left4Dead2.exe | hackerone.com/reports/542180 |
| $10,000 | shopify-scripts | Tight C-level recursion → process stack overflow | hackerone.com/reports/189633 |
| $10,000 | shopify-scripts | Overwriting NoMethodError with a builtin class corrupts memory | hackerone.com/reports/186723 |
| $9,000 | Valve | RCE on CS:GO client via unsanitized entity ID in EntityMsg | hackerone.com/reports/584603 |

### Highest-signal community reports (upvotes)
| ▲ | Program | Report | Link |
|---:|---|---|---|
| 1287 | Valve | RCE on Steam Client via buffer overflow in Server Info | hackerone.com/reports/470520 |
| 321 | Valve | Malformed .BMP file in Counter-Strike 1.6 → shellcode injection | hackerone.com/reports/397545 |
| 309 | PuTTY (EC-DIGIT) | Heap overflow on short-length key from SSH-1 server | hackerone.com/reports/630462 |
| 218 | Valve | OOB reads in network message handlers → RCE | hackerone.com/reports/807772 |
| 193 | Valve | Buffer overrun in Steam SILK voice decoder | hackerone.com/reports/1180252 |

---

## MINDSET: TOP 1% HUNTER RULES

1. **A crash is a lead, not a finding.** The report pays on the *primitive* — control of a freed object, a
   chosen write offset, PC, or a leaked pointer. Always answer "what do I now control?"
2. **Gate NULL derefs hard.** `SEGV on 0x0` is almost always benign DoS. Don't pad reports with them; the
   doctrine is impact-first. Spend your minimization budget on controllable writes instead.
3. **Length fields are the whole game.** Oversized *and* undersized (PuTTY short-key) both kill. Always check
   the bounds math, and check for integer overflow/signedness *before* the allocation.
4. **Free-then-use lives on error/cleanup/teardown paths.** Fuzz and audit the unhappy paths — refcounts,
   double-free on the second error, reuse-after-close. That's where the PlayStation $10k chains hide.
5. **Sandbox-reachable kernel surface is the console jackpot.** setsockopt/ioctl/syscall reachable from a
   low-priv (WebKit) process → kernel UAF/double-free → kernel R/W. Map what the sandbox can still call.
6. **Structure-aware fuzzing beats dumb bit-flipping** on real parsers. A dictionary of magic bytes + opcodes
   and a valid seed corpus reaches deep states; raw mutation stalls at the header check.
7. **Sanitizers find what crashes hide.** A "successful" parse can be a silent 1-byte heap overflow — only
   ASan/UBSan/MSan surface it. Always fuzz the sanitizer build; verify the bug survives in the release build.
8. **Minimize ruthlessly.** A 4-byte trigger with a clean ASan trace and a named offending function is worth
   ten 2MB crash files. `afl-tmin` then hand-trim.
9. **An OOB read is a means, not an end.** Its value is the leak that defeats ASLR/canary and makes a write
   primitive reliable. Pair reads with writes before claiming RCE.
10. **Account for mitigations in the argument.** "Heap overflow → RCE" is incomplete on a PIE+NX+canary
    target. State the leak that beats ASLR, the ROP that beats NX, the path that beats the canary. That
    completeness is what separates a $1k DoS from a $10k RCE.
11. **Your own toolchain is a free range.** curl/Node/OpenSSL/PuTTY source on disk is fair practice for the
    audit grep patterns and harnessing — sharpen the methodology on code you fully control.
12. **Reliability is bounty multiplier.** A 1-in-1000 heap groom is a footnote; a deterministic refill is a
    Critical. Invest in making the primitive repeatable before writing it up.


# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `integer-overflow.md`

## Cross-references (full text lives in the sibling skill)

- `disable_functions-bypass-php-7.0-7.4-nix-only.md` — primary home: `command-injection` skill
- `disable_functions-bypass-via-mem.md` — primary home: `command-injection` skill
- `wasm-linear-memory-template-overwrite-xss.md` — primary home: `xss` skill

## Cards

<!-- card:integer-overflow.md -->
### ▸ Integer Overflow (Web Applications)
*source: `methodology/cards/vuln/integer-overflow.md`*

# Integer Overflow (Web Applications)

`pentesting-web/xss-cross-site-scripting/integer-overflow.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/xss-cross-site-scripting/integer-overflow.md)

> User-controlled numbers that allocate buffers, compute offsets or pass length checks can wrap/truncate/lose precision, producing logic bypasses, DOM XSS via bitwise truncation, parser differentials, and (in decoders/WASM/native) memory corruption to RCE.

## Fire when you see (fingerprints)
- Numeric request params: id, offset, count, limit
- Length/size headers: Content-Length, WebSocket frame length, HTTP/2 continuation_len
- File-format metadata parsed server/client side: image dimensions, chunk sizes, color-table counts, font tables
- Client JS using bitwise coercion gadgets: |0, ~~x, x<<0, x>>>0 before a bounds check
- Values parsed twice (JSON.parse + backend deserializer) = parser differential
- Emscripten/WASM modules, DataView/Uint8Array/ArrayBuffer, Module._copy-style native bindings
- Price/coupon/balance arithmetic; image/webp uploads and thumbnail/preview/archive-import pipelines


## Detection
- Send boundary values: -1,0,127,128,255,256,32767,32768,65535,65536,2147483647,2147483648,4294967295,9223372036854775807/8,0x7fffffff,0x80000000,0xffffffff
- Replay same field in varying formats: JSON number vs string, decimal vs hex (0xffffffff), scientific (1e10), >1kB digit strings, positive vs negative boundary
- Burp Intruder Numbers payload From -10 To 4294967300 Step 1, pad length 10, hex prefix 0x
- Source-grep client bundle: rg for |0, >>>0, ~~, parseInt(, Number(, BigInt(, Math.imul, Buffer.alloc, ArrayBuffer, DataView, Uint(8|16|32)Array, WebAssembly
- Symptoms: limit/pagination check passes but query runs with 0/-1/huge unsigned; frontend blocks value backend accepts; UI value != value used by API/renderer/WASM


## Exploitation
- Fixed-width server multiply wrap (Java/C#/native/DB): price=21474850 -> *100 wraps to negative, passes 'too expensive' check
- DOM XSS via truncation: raw|0 with raw=4294967295 -> len=-1 bypasses max-length check; slice(0,-1) keeps payload then hits innerHTML sink
- JS<->WASM/native boundary: value checked as uint32 in JS (raw>>>0) then re-cast/multiplied native side -> desync checked value, allocated size, copied length
- Heap overflow via image decoder: crafted dimensions/chunk sizes/color-table counts (libwebp CVE-2023-4863 Huffman table)
- Browser renderer int overflow -> memory corruption -> renderer RCE (needs separate sandbox escape)
- WASM linear-memory corruption -> overwrite writable HTML templates -> DOM XSS


## Escalation
- Logic bypass -> price/coupon/balance manipulation
- Bitwise-truncation length desync -> DOM XSS at innerHTML/markdown/template sink
- Decoder integer bug -> heap corruption -> renderer RCE (+ sandbox escape for OS compromise)
- WASM integer bug -> template-overwrite DOM XSS


## Bypasses
- Precision loss above Number.MAX_SAFE_INTEGER (2^53-1): JSON.parse('{"n":9007199254740993}').n
- Signed wrap (2147483648|0 = -2147483648); unsigned wrap (-1>>>0 = 4294967295); fast-truncation (4294967297|0 = 1)
- Client-side validation vs API-side second parse differential


## Payloads
```
JSON.parse('{"n":9007199254740993}').n
(2147483648 | 0) -> -2147483648
(-1 >>> 0) -> 4294967295
(4294967297 | 0) -> 1
len = raw|0 with raw=4294967295 -> -1 (slice/innerHTML bypass)
```


## Tools
- Burp Intruder
- AFL++/Honggfuzz + libFuzzer harness (WebP/PNG/protobuf)
- Fuzzilli (JS engine grammar fuzzing)
- boofuzz (WebSocket/HTTP2 length fields)
- ripgrep (rg) source review


## Notes
- Modern PHP does NOT silently wrap: exceeding PHP_INT_MAX converts to float; vuln arises via float precision loss or later DB/pack/FFI truncation
- BLASTPASS (2025): libwebp CVE-2023-4863 reachable via .pkpass ZIP wrapper/preview pipeline, not just raw image — enumerate thumbnailers, archive imports, OCR/media workers, notification renderers
- Safe arithmetic: Java Math.multiplyExact, Rust checked_add/checked_mul, Go bits.Add64 carry, Clang -fsanitize=integer
- CVE-2024-7025 (Chrome layout) and CVE-2024-9123 (Chrome Skia) show HTML/CSS alone can reach heap corruption


## Related
- binary-exploitation/integer-overflow-and-underflow.md
- wasm-linear-memory-template-overwrite-xss.md

---

