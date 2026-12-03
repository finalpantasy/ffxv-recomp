# HLE the CRT/allocator startup (owner-chosen direction, 2026-12-03)

Replace the game's statically-inlined MSVC C-runtime with clean host implementations, run only the game's own `.CRT$XC*` constructors, and enter engine `main` after a clean CRT init. This sidesteps **Wall A** (CRT environment-block walk, the `0xffffffff00000008` deref) and **Wall B** (the game allocator's sub-64 KB page-backing reservation gap) — both are startup-CRT code, not engine logic.

## Why this is the right boundary

The boot harness (`analysis/claude-review-20261124/harness.c` + `recomp_runtime.c`) already:
- HLEs the **630 PE imports** by forwarding them to the real host DLLs (`LoadLibraryA`/`GetProcAddress`, harness ~L1812-1830).
- Emulates **`_initterm` / `_initterm_e`** (L1900, L1974).

What it does **not** HLE is the **statically-linked CRT compiled into `.arch`/`.edata`** (ucrtbase/vcruntime bodies), because those are not imports. That inlined CRT is exactly where the boot stalls, and `recomp_cpu_dispatch` already carries ~15 ad-hoc `FIX##` band-aids that each hand-patch one inlined-CRT function. HLE = turn that ad-hoc pile into one principled redirect layer: **inlined static CRT RVA → clean host C implementation**, same pattern as the import forwarding.

Enabling fact (verified 2026-12-03): `.arch` is plaintext native x86 (99.95% runtime==on-disk, unwind-consistent), so the full `.pdata` function table (128,783 funcs) is liftable directly from the exe; the inlined-CRT functions can be identified and redirected statically.

## Inlined-CRT functions to redirect (seed set, from existing FIX## evidence)

Each currently has a `FIX##` hack in `recomp_cpu_dispatch`; replace with a clean host impl in an HLE table keyed by RVA:
- `0x2e22468` `_Init_thread_header`, `0x2e22408` `_Init_thread_footer` (FIX36) → host single-threaded magic-static protocol.
- `0x560ef83` Denuvo-wrapped `EnterCriticalSection` (FIX46) → host `EnterCriticalSection` / no-op on uncontended.
- `0x5b6b170` `__local_stdio_printf_options` (FIX47) → return a stable zero options qword.
- `0x2e538b4` `memcpy` thunk, `0x2e538c0` `memmove` thunk (FIX72/143) → host `memcpy`/`memmove`.
- `0x4d1fa0` CRT argument parser (FIX50) → clean argv/argc (zero args for no-flag boot).
- `0x2df7df0` Win32-error→errno mapper (FIX51) → host mapping (table already decoded).
- Wall A: `fn_d94c50` (environment-block walk) and its producers `fn_2dbba80`/`fn_2dbbb50` (region allocator) → clean host env query + host allocator (VirtualAlloc/HeapAlloc-backed).

Next: enumerate the **full** inlined-CRT set by signature-matching `.arch`/`.edata` functions against known MSVC ucrtbase/vcruntime prologues + the `_initterm` C-initializer tables, rather than discovering them one wall at a time.

## Entry-after-CRT strategy

1. Clean host CRT init: heap/allocator, TLS, environment, `__security_init_cookie`, locale minimal.
2. Run the game's own `.CRT$XC*` constructors via the existing emulated `_initterm` (keep — these are game globals).
3. Jump to engine `main`/`WinMain` (identify the call site from the CRT startup: the `__scrt_common_main_seh` → user-main handoff in the lifted startup).

## Build / verify loop (to reproduce before implementing)

- Boot build is external MSVC (BuildTools 2022 via `build/startup-runtime/environment.cmd`), driven by `generated/startup-runtime/sources.txt` + `shim.c` + `selection.json`; generated function bodies come from the batch dirs.
- Verify: run the boot march; success = max dispatch advances **past 1,130,118** with no Wall A (`0xffffffff00000008` deref) and no Wall B (err 487 reserve) faults, moving toward a rendered frame. Keep differential-test coverage green for any lifted function left in place.

## Guardrails
- Keep every run contained (per Track B rules): `debugger.exe`, parked windows, no direct desktop launch.
- No checkpoint bytes, dumps, generated game code, logs, or personal paths to GitHub.
- HLE replacements are clean-room host code; do not paste decompiled game/CRT source.
