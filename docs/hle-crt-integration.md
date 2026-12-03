# HLE CRT layer: integration + frontier (2026-12-03)

The principled HLE redirect for the game's statically-inlined MSVC CRT now exists
as code, compile-checked under clang C11 (`-Wall -Wextra -Wconversion`, zero
warnings, both `RECOMP_HLE_VERBOSE=1` and `=0`):

- `tools/x64-c-recompiler/runtime/hle_crt.h`
- `tools/x64-c-recompiler/runtime/hle_crt.c`

It depends only on `recomp_cpu.h` + stdlib, so the external MSVC boot toolchain
builds it unchanged.

## Status

- **Compile-verified** here (clang, syntax + types). **NOT build- or boot-verified**
  — the boot build is external MSVC and a run must advance dispatch past 1,130,118.
- Behavior is a **faithful 1:1 migration** of the seven behavior-changing `FIX##`
  intercepts, so wiring it in should leave the current boot frontier unchanged
  (same stall points), just with the ad-hoc pile replaced by one clean layer.
  This is the refactor that makes the Wall A/B work tractable; it is not itself
  expected to move the frontier.

## Integration (one edit in the active `recomp_runtime.c`)

Active copy: `analysis/claude-review-20261124/recomp_runtime.c` (and whatever
`generated/startup-runtime/` build pulls in).

1. `#include "hle_crt.h"` near the top.
2. Delete the seven **behavior-changing** FIX blocks:
   - memcpy/memmove poison guards (FIX72 ~L303-313, FIX143 ~L327-340)
   - `_Init_thread_header`/`_footer` (FIX36 ~L442-453)
   - EnterCriticalSection wrapper (FIX46 ~L468-470)
   - `__local_stdio_printf_options` (FIX47 ~L485-490)
   - arg parser (FIX50 ~L505-513)
   - Win32→errno mapper (FIX51 ~L528-556)
3. In their place, **after** the `*-DIAG` print blocks and **before** the
   `recomp_is_skipped_rva(target)` check (~L557), insert:
   ```c
   if (recomp_hle_try(cpu, target) == RECOMP_HLE_HANDLED) return;
   ```
   Placing it after the DIAG prints preserves their original register snapshots.
4. **Keep** the `*-DIAG` blocks (FIX44/70/75/92/96) — they are tracing only, not HLE.
5. Add `hle_crt.c` to `generated/startup-runtime/sources.txt` (or the boot
   `sources.txt` the MSVC build consumes).

Then rebuild via `build/startup-runtime/environment.cmd` and run the boot march.
**Expected:** identical frontier to today (stall around Wall A/B), proving the
refactor is behavior-neutral. If the frontier regresses, diff the removed blocks
against the handlers — the stack conventions are the likely culprit.

## Stack-convention cheatsheet (do not "normalize" these)

| RVA | function | disposition | rsp |
|-----|----------|-------------|-----|
| 0x2e22468 | `_Init_thread_header` | always-fire | `+8` (emulates `ret`) |
| 0x2e22408 | `_Init_thread_footer` | always-fire | `+8` |
| 0x560ef83 | ECS wrapper (no-op) | always-fire | `+8` |
| 0x5b6b170 | `__local_stdio_printf_options` | always-fire | `+8` |
| 0x2df7df0 | Win32→errno map | always-fire | `+8` |
| 0x2e538b4 | memcpy thunk | poison-guard | **no change** (`jmp [slot]` thunk) |
| 0x2e538c0 | memmove thunk | poison-guard | **no change** |
| 0x4d1fa0  | arg parser | pre-adjust, fall-through | **no change** (real body pops) |

## Frontier: Wall A / Wall B (next, needs RE before enabling)

Stub handlers for these live in `hle_crt.c` under `#if 0` and are **not** wired
into `recomp_hle_try`. Enable only after confirming the ABI **and** differential-
testing the C behavior against the lifted original.

### Wall A — CRT environment-block walk (`fn_d94c50`; producers `fn_2dbba80`/`fn_2dbbb50`)
A copy/SSE leaf dereferences the value `0xffffffff00000008` as an address while
walking the environment block. **RE TODO:**
1. Decide what `0xffffffff00000008` is: a lifter 32-bit zero-extension bug, or a
   legitimately packed field the walk never treats as a pointer. (lift.py's
   generic 32-bit writes *do* zero-extend via uint32→uint64, so a packed-legit
   field or an untested instruction is the leading hypothesis — confirm by
   tracing the exact instruction that produces the value.)
2. If packed-legit: HLE a clean host environment query returning the minimal set
   of env vars the boot actually reads, well-formed, never yielding that sentinel.
3. Pin the parameter/return registers and stack convention at `fn_d94c50`.

### Wall B — game region allocator (`fn_2dbba80`/`fn_2dbbb50`)
Faults on a sub-64 KiB page-backing reservation gap (`GetLastError` 487, the
64 KiB allocation-granularity boundary). **RE TODO:**
1. Reverse the request ABI (the FIX75-DIAG probe shows `rcx=this/size`,
   `rdx`/`r8`=params) and the expected return shape.
2. HLE a clean host allocator (VirtualAlloc/HeapAlloc-backed) that honors 64 KiB
   granularity so reservations never straddle the gap.
3. Differential-test against the lifted allocator on the same request stream.

### Beyond the seed set
Enumerate the **full** inlined-CRT set by signature-matching `.arch`/`.edata`
functions against known ucrtbase/vcruntime prologues + the `_initterm` C-init
tables, rather than discovering them one wall at a time. Each confirmed match
becomes another `recomp_hle_try` entry with a clean host body.
