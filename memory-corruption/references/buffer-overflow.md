# Buffer Overflow — Deep Reference (Stack · Heap · Length-Field · Integer-Overflow-Before-Alloc)

The bread-and-butter native bug: a copy/loop writes past the end of a buffer. The win comes from *what sits
adjacent* (saved RIP, a chunk header, a neighbor object's fn-ptr/length). This class dominates the Valve
game-client paid set (Steam Server Info, CS .BMP/.NAV, SILK decoder, EntityMsg).

## 1. STACK OVERFLOW

```
Frame layout (x86-64, grows down):
  [ local buffers ][ saved RBP ][ saved RIP ][ caller frame ]
  An overflow of a local buffer writes UP toward saved RBP/RIP.
```

**Root-cause patterns:**
```
char buf[64]; strcpy(buf, attacker);             // no bound at all
char buf[64]; memcpy(buf, src, attacker_len);    // length from input, not clamped to 64
sprintf(buf, "%s", attacker);                    // unbounded format expansion
gets(buf);                                        // never safe
alloca(attacker_n) / char vla[attacker_n];       // attacker-sized stack alloc → dynamic stack overflow
recursion(attacker_depth);                        // unbounded native recursion → stack exhaustion (shopify-scripts $10k)
```

**Exploitation:**
```
No canary:  overflow past saved RIP → set RIP → ROP chain (NX) or shellcode (no NX).
            Offset to RIP = distance from buf start to saved RIP; find it with a cyclic pattern
            (pwndbg `cyclic 200` → crash → `cyclic -l $rsp`).
Canary:     a linear smash trips __stack_chk_fail → abort. Bypass by (a) leaking the canary first
            (OOB read / format string), (b) a non-linear write that skips the canary (index OOB), or
            (c) overwriting an adjacent local POINTER/length used before the function returns.
alloca/VLA: ASan reports `dynamic-stack-buffer-overflow`; attacker size = direct stack control.
Recursion:  ASan/crash = stack-overflow / SEGV near the guard page; deeply nested input is the trigger.
```

## 2. HEAP OVERFLOW

```
Heap layout (glibc): [ chunk_A data ][ size|flags of chunk_B ][ chunk_B data ]...
Overflowing chunk_A writes into chunk_B's HEADER (size/prev_size/flags) or, if B is live, its DATA.
```

**Exploitation targets:**
```
Adjacent chunk header:  forge B's size → allocator confusion → overlapping chunks → UAF/WWW.
Adjacent LIVE object:   groom so an object with a fn-ptr (C++ vtable) or a length field sits right after A;
                        overflow overwrites that fn-ptr (→ PC) or length (→ secondary OOB R/W).
top chunk / wilderness:  "house of force"-style size corruption (older glibc) → arbitrary alloc.
```

**Grooming a target adjacent to the overflowable buffer:**
```
1. Determine the overflowable buffer's size class.
2. Allocate/free to defragment, then allocate the target object so it lands immediately after.
3. Overflow → overwrite the chosen field. Verify with a marker (0x4141...) in the overwrite bytes.
```

## 3. LENGTH-FIELD BUGS (the most common real-world overflow)

A length/count/size is read from the input and trusted. **Both directions kill:**

```
OVERSIZED:  len = read_u32(pkt); memcpy(buf /*64*/, pkt+off, len);   // len > 64 → overflow
            (Valve Steam "Server Info": oversized field overflows client buffer → RCE, report 470520)
UNDERSIZED/SHORT: a short length underflows the bounds arithmetic →
            n = total_len - header_len;  memcpy(dst, src, n);        // header_len > total_len → n wraps huge
            (PuTTY SSH-1 short key length → heap overflow, report 630462)
COUNT FIELDS: n_elems from input drives a loop that writes n_elems entries into a fixed array.
            (CS:GO EntityMsg: entity ID/count used as index without bound → OOB, report 584603)
            (SILK voice decoder: frame/subframe count drives writes → buffer overrun, report 1180252)
DIMENSIONS:  image width*height*bpp from a file → buffer sizing; trust them → overflow.
            (CS 1.6 .BMP → shellcode, report 397545; .NAV map file → L4D2 overflow, report 542180)
```

**Audit checklist for a length field:**
```
[ ] Where is it read?  (ntohs/ntohl/read_u16/read_u32, or a struct field over the wire)
[ ] Is it bounded against the destination buffer size BEFORE the copy/loop?
[ ] Is the bound check done in the SAME integer type/signedness as the copy?  (see §4)
[ ] Can it be negative / zero / larger than the remaining input?  test all three.
[ ] Is `remaining = total - consumed` computed and can it underflow?  (PuTTY pattern)
```

## 4. INTEGER OVERFLOW / SIGNEDNESS → THE REAL OVERFLOW

The integer bug is the *enabler*; the overflow happens at the consumer. Always trace the size to its use.

```
ADD/MUL WRAP:  sz = count * elem_size;  buf = malloc(sz);  loop writes count*elem_size bytes
               → if count*elem_size wraps to a small sz, malloc is undersized → heap overflow.
               sz = header + body_len;  → header+body_len wraps small → undersized alloc.
SIGNED→UNSIGNED:  int len = read(...);  if (len > MAX) reject;   memcpy(dst, src, len /* size_t */);
               → negative len passes the signed check, becomes huge as size_t → massive copy.
TRUNCATION:    u32 read into a u16 → high bits dropped → check passes on truncated value, copy uses full.
ALLOCA/VLA:    alloca(n) with wrapped/huge n → stack pointer jumps wildly → controllable.
```

**UBSan surfaces these directly:** `runtime error: signed integer overflow`, `... cannot be represented in
type 'size_t'`, `unsigned integer overflow`. When you see one, go read the consumer of that value — that's
where the memory corruption lands. Build with `-fsanitize=undefined,integer` to catch the unsigned wraps too.

## 5. OFF-BY-ONE

```
for (i = 0; i <= n; i++) buf[i] = ...;        // writes buf[n] — one past
strncpy(buf, src, sizeof(buf)); buf[sizeof(buf)]=0;  // NUL written one past
A single-byte overflow into the next chunk's size LSB ("poison null byte") can still be a full chain
(chunk size corruption → overlap). ASan reports it as a 1-byte heap-buffer-overflow WRITE — don't dismiss it.
```

## 6. TRIAGE (reading an overflow crash)

```
heap-buffer-overflow WRITE of size K at 0xADDR
  → 0xADDR is just past an allocated region; K and the access offset tell you how far you reach.
  "located 0 bytes to the right of N-byte region" = classic linear overflow off a malloc(N).
stack-buffer-overflow
  → check whether the write reaches saved RIP (offset to return address) → canary present?
SEGV (no ASan) at a controlled address
  → likely you already overwrote a pointer/RIP; inspect with the cyclic pattern to get the exact offset.
```

## 7. PRIMITIVE CHECKLIST

```
[ ] Direction: linear (length) vs index (offset attacker-controlled) — index OOB skips canaries.
[ ] What's adjacent: saved RIP / chunk header / live fn-ptr object / length field.
[ ] Offset to the target measured (cyclic pattern for RIP; groom for heap neighbor).
[ ] How many bytes & what content you control past the boundary.
[ ] Resulting primitive: RIP control (→ROP) / chosen-field overwrite (→PC or →OOB R/W).
[ ] Mitigation plan: canary leak, ASLR leak, NX→ROP — stated in the report.
```

## 8. CANONICAL PAID OVERFLOW CHAINS (pattern bank)

```
Valve  Steam "Server Info" oversized field → client buffer overflow → RCE    (470520, 1287▲)
Valve  CS:GO EntityMsg entity-ID/count → OOB → RCE                            (584603, $9k)
Valve  L4D2 malformed .NAV map file → buffer overflow → code execution        (542180, $10k)
Valve  CS 1.6 malformed .BMP dimensions → shellcode injection                 (397545, 321▲)
Valve  Steam SILK voice decoder frame/subframe count → buffer overrun          (1180252, 193▲)
PuTTY  SSH-1 short key length underflow → heap overflow                        (630462, 309▲)
shopify-scripts  deep recursion → native stack overflow                        (189633, $10k)
```
