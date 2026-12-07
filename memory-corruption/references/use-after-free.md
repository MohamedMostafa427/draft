# Use-After-Free — Deep Reference

UAF is the dominant high-paying class on consoles (PlayStation kernel) and game clients. A pointer is used
after the object it points to is freed. Whoever controls what lands in the freed slot controls the
dereference — that is the whole exploitation idea.

## 1. THE LIFECYCLE (where UAF is born)

```
alloc  ──► object O lives at slot S, pointer p = &O
use    ──► code reads/writes through p (fine)
free   ──► S returned to allocator; p is now DANGLING (not nulled)
[gap]  ──► attacker reallocates S with controlled bytes  (the "refill"/"spray")
use    ──► code dereferences p → reads/writes ATTACKER bytes  ← the bug fires here
```

**Root-cause patterns to hunt:**
```
Missing nulling           free(p);  ... ; p->field            // p never set to NULL after free
Refcount imbalance        put(obj); put(obj);                 // double-decrement → premature free (CS:GO/PS)
Take-ref-after-free       free order vs ref order wrong on error path
Reuse after close/teardown obj cached/global still points into freed state (curl req->path dangling)
Callback / async          object freed by one path while another holds the pointer (race UAF)
Iterator invalidation     container resized/freed while a loop still holds an element pointer
Double-free as UAF        free(p); free(p);                   // see double-free section below
```

**Source-grep signals (white-box):**
```bash
grep -rnE '\bfree\s*\(|kfree\(|_put\(|_release\(|dealloc' src/ --include=*.c --include=*.cpp
grep -rnE 'refcount|ref_count|->ref\b|use_count|atomic_dec|kref_put' src/
# error/cleanup paths are the hotspot — look at goto out/err: ladders that free then fall through
grep -rnE 'goto\s+(out|err|fail|cleanup)' src/
```

## 2. HEAP GROOMING & SPRAY (controlling the refill)

Goal: make the freed slot deterministically reused by an object whose bytes you control, *before* the
dangling pointer is dereferenced.

**Userland glibc (tcache/fastbin era):**
```
- Allocator is LIFO per size class. After free(p), the NEXT malloc of the same size returns p's slot.
- So: trigger the free, then immediately cause an allocation of the SAME SIZE filled with your bytes
  (e.g. a string/buffer field you control the length+content of), then trigger the dangling use.
- "Same size" = same tcache bin. Match the freed object's malloc-usable-size, not just sizeof.
- Spray when timing is fuzzy: allocate many controlled objects of the size class to flood the bin so
  one of them lands in the freed slot.
```

**tcache mechanics (glibc ≥ 2.26):**
```
- 7 chunks per size bin cached per-thread, single-linked via the chunk's first 8 bytes (fd).
- free → push onto tcache (LIFO). malloc → pop. No size sanity in older glibc → easy reuse/dup.
- glibc ≥ 2.29 adds a `key` field (double-free detect) and ≥ 2.32 mangles fd (safe-linking):
  stored ptr = (chunk_addr >> 12) XOR real_ptr  → you need a heap leak to forge fd post-2.32.
```

**Kernel (PlayStation FreeBSD-derived, and Linux SLUB/SLAB analogues):**
```
- Objects live in zones/caches by size (FreeBSD UMA zones; Linux kmalloc-N / dedicated caches).
- Refill = invoke a syscall/sockopt that allocates an object in the SAME zone with controlled contents
  (classic: setsockopt option buffers, mbufs, struct file, pipe buffers, msg/sem).
- The PS IPV6_2292PKTOPTIONS chain: socket-option teardown frees the ip6_pktopts buffer while a pointer
  to it remains; refill that zone from the sandboxed process → control the freed struct's fields → the
  later use yields a kernel read/write primitive.
- Heap/zone "feng shui": allocate filler objects to defragment the zone so the target slot is predictable.
```

**Refill-content targets (what field to control in the freed object):**
```
vtable / fn-ptr   → dereferenced call → PC control (best)
data pointer      → read/write through it → write-what-where / arbitrary read
length / size     → subsequent bounded op becomes OOB → R/W
type tag / flags  → downstream type confusion
refcount          → further lifetime corruption
```

## 3. DOUBLE-FREE (a UAF variant — same slot, two owners)

```
glibc tcache "dup":
  a = malloc(sz); free(a); free(a);     // a now appears TWICE on the tcache list
  x = malloc(sz);                       // returns a; write a forged fd into it
  y = malloc(sz);                       // returns a again
  z = malloc(sz);                       // returns the ATTACKER-CHOSEN address (the forged fd)
  → allocate an object over a chosen target (GOT-era, __free_hook-era, or another live struct).
  Post-2.29: the tcache `key` blocks the naive double-free; bypass by cycling the chunk through a
  different bin or corrupting the key.

fastbin dup (older / when tcache full):
  needs the freed chunk's size field intact; insert a fake chunk with a matching size between frees.

kernel double-free:
  PS "double fdrop" (report 3320669): an error path drops struct file's refcount twice → the file is
  freed while still referenced → reuse the freed file object's slot → type confusion / kernel UAF.
  PS double free via SOCK_RAW (report 943231): sandbox-reachable raw-socket path frees a kernel object
  twice → reclaim the zone slot under attacker control.
```

## 4. RACE-CONDITION UAF (TOCTOU on lifetime)

```
Two threads/handlers share an object; one frees while the other dereferences.
- Common in network daemons (connection torn down on one thread, packet handled on another) and kernels
  (one syscall frees, a concurrent syscall uses).
- Reproduce: drive both code paths concurrently; widen the window with scheduling pressure or a slow path.
- Report only when reliably reproducible. A single-packet/single-syscall deterministic trigger is far
  stronger than a flaky race; if you can collapse the race into a deterministic order, do it.
```

## 5. TRIAGE (reading a UAF crash)

```
ASan prints:  ==N==ERROR: AddressSanitizer: heap-use-after-free on address 0xADDR
              READ/WRITE of size K  ... at pc ...
              #0 faulting access (top frame = where the dangling ptr is used)
              ...
              freed by thread T here:   ← the free() call site
              #k free  ...
              previously allocated by thread T here:  ← the original alloc site
```
- **READ vs WRITE** at the top: WRITE-UAF is usually directly exploitable (you overwrite refilled memory or
  a corrupt-but-live neighbor); READ-UAF is a leak / control-flow influence.
- The **"freed by"** and **"allocated by"** stacks name the lifetime bug. The free site on an error/cleanup
  path + a later use is the classic shape.
- Identify the **field offset** used after free (= top-frame access minus object base) → that's the field you
  must control in the refill.

## 6. PRIMITIVE CHECKLIST (what to claim)

```
[ ] Object size class identified (for matching the refill allocation)
[ ] A same-size, content-controlled allocation reachable between free and use
[ ] The used-after-free FIELD identified (fn-ptr? data ptr? length? tag?)
[ ] Refill reliability measured (deterministic vs spray-and-pray)
[ ] Resulting primitive named: PC control / WWW / OOB R/W / info leak
[ ] Path to R/W or exec stated given mitigations (leak for ASLR, ROP for NX)
```

## 7. CANONICAL PAID UAF/DOUBLE-FREE CHAINS (pattern bank)

```
PS  setsockopt IPV6_2292PKTOPTIONS UAF → kernel R/W      (1441103, 826026)  zone refill from WebKit sandbox
PS  double fdrop via sys_netcontrol → struct file reuse  (3320669)          error-path double refcount drop
PS  SOCK_RAW double free                                 (943231)           sandbox-reachable raw socket
PS  sys_fsc2h_ctrl kernel stack free                     (2900606)          freeing a stack object
curl req->path dangling on connection reuse              (UAF)              cached connection holds freed ptr
CS:GO EntityMsg unsanitized entity ID                    (584603)           index/ownership → object misuse
```
