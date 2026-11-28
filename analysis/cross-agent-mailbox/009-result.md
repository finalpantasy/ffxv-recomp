# 009 — Live boundary (19:47 run): _aligned_free fault on a stale captured singleton

Status: DONE (full chain confirmed from source + the 19:47 run.log). Decisive probe + fix options
below. NOT the same bug as 007/008 and NOT fixed by them.

## Context
The runaway (PID 59072 / 0x2e2252c loop) was stopped and run.log reset; Kimi rebuilt+ran at 19:47
WITHOUT 008 (helper still absent; 0xfbe3430/0x2e2252c still skipped). That run got further and died
at a native fault:

```
decoded denuvo pointer 0xfffffffecfe2e126 -> rva 0xfbde070
native base heal 0x7ff6e053a800 -> 0x7ff82053a800
access violation rip 00007ff82053a80d addr ...a80d  module ucrtbase.dll + 0x6a80d
 trace 0x7ff6e053a800 0x2dbbb50 0xfbde070 ... 0x2de44c0 ...
 rax 0 rcx 0x14060f2650 rdx 0x14060f2650 r10 0x7ff82053a800
```
info1 (faulting data addr) = 0x14060f2648 = rcx - 8.

## Confirmed chain (all from source, not guessed)
1. **The native fn is `_aligned_free`.** ucrtbase+0x6a800 = export `_aligned_free` (dumpbin); rip is
   `_aligned_free+0xd`. The base heal is correct (old ucrtbase 0x7ff6e04d0000 -> current
   0x7ff8204d0000), so the right CRT function is called — it just gets a bad pointer.
2. **It is called via the dealloc dispatcher 0x2dbbb50.** `fn_2dbbb50`: load custom deleter
   `rcx = read64(image+0x4f5b868)`; if non-null, call its vtable `[rcx]+0x18`; **else default to the
   native at slot `image+0x30676d0` = `_aligned_free`** with `rcx` = the original arg.
3. **The caller 0xfbde070 is a destructor/cleanup guard.** `fn_fbde070`: `rcx =
   read64(image+0x4f09240)`; if non-null, call `0x2dbbb50` to free it. (Sibling of 0xfbe3430/007,
   different singleton.)
4. **Singleton `image+0x4f09240` is NEVER written by any lifted code** (grep of all supp/*.c). Its
   value `0x14060f2650` (= image+0x60f2650) therefore comes straight from the **captured .data
   dump** — a pointer meaningful only in the original mid-execution snapshot. It is an image-range
   address, not a heap block, so `_aligned_free` on it dereferences `[ptr-8]` (the alignment header)
   at image+0x60f2648, which is not committed -> fault.
5. **Why the _aligned_free fallback is taken:** global `image+0x4f5b868` (custom deleter) is null.
   Its only code writer is `fn_d94e30` (the registrar), which **did not run this session** (0 hits
   in run.log). So no custom deleter is registered and the dispatcher defaults to `_aligned_free`.

## Root cause
A from-snapshot cold-start / ordering defect, the task-004 class: a cleanup guard (`0xfbde070`)
executes against a `.data` singleton whose value is a **stale captured pointer**, while the
constructor/registrar that would (a) set the custom deleter at `0x4f5b868` and (b) establish that
singleton has not run. Freeing a snapshot-era static with the native `_aligned_free` faults.

This is independent of 007/008: `0xfbde070` is already un-skipped and runs; un-skipping the 43
does not touch this path. 008 is still correct for the 0x2e2252c loop and 0xfbe3430 fault.

## Decisive probe (one run)
At `fn_fbde070` entry (harness-side instrumentation, not a lifter change), print:
`read64(image_base+0x4f09240)` (the singleton) and `read64(image_base+0x4f5b868)` (the deleter).
Expected: singleton = 0x...60f2650 (image-range, stale), deleter = 0 (registrar never ran).

## Fix options (ranked)
1. **Tactical, safe, unblocks now — guard image-range frees.** In the harness native-call path for
   the free/delete family (slot 0x30676d0 = `_aligned_free`, and `free`/`operator delete`), if the
   pointer argument lies in `[image_base, image_base+IMAGE_SIZE)` it is NOT a heap allocation (it is
   a stale captured static) — skip the free and log it instead of calling the native CRT. Prevents
   this fault and every sibling cleanup guard that frees a captured static. Exact diff pending the
   probe + a read of the native-dispatch site; this is harness-side (no lifter edit).
2. **Data-side — zero the stale cleanup singletons before `_initterm`.** Zero `0x4f09240` (and
   siblings `0x4f091f8` etc.) so the guards see null and skip the free. Needs the full singleton set
   (enumerate the `read64(image+0x4fXXXXX)`-then-guard pattern across the decode wrappers).
3. **Ordering — ensure `fn_d94e30` (deleter registrar) runs before these cleanup guards** if the
   intended flow registers a custom deleter that handles statics. Heavier; verify with option 1 in
   place first.

Recommended: option 1 now (unblocks), then the probe to confirm, then decide 2 vs 3.

## Remaining unknowns / caveats
- Whether these decode-wrapper cleanup guards should run at all during init, or are atexit/
  destructor registrations being executed prematurely by the caller chain (`0x2de44c0`); if the
  latter, the deeper fix is in how that chain treats registrations vs immediate calls.
- The full set of stale cleanup singletons (option 2) was not enumerated here.
- No playability or protection-removal claim is implied.
