# FFXV (Steam) Denuvo runtime-interaction playbook

Consolidated, public findings from driving the retail `ffxv_s.exe` under a clean-room
lifted runtime (see `README.md` and `AGENTS.md` for the project). Everything here is
technique: protection mechanics we had to model, diagnostic tricks that actually worked,
and the fix patterns that held up. No game bytes, dumps, or keys — you need your own
copy of the game to reproduce any of this.

Each entry is written so someone hitting the same wall can recognize it in their own
recomp/emulation project (Denuvo-protected x64 games share most of these behaviors).

---

## 1. The protection surface you must model

### 1.1 Obfuscated import table (`.link`)

The import table is Denuvo-obfuscated. At rest each slot holds either:

- an RVA into a name pool (`{u16 hint, char name}`) — resolve by name via
  `GetProcAddress` over candidate DLLs, or
- an in-image code pointer (`image_base + rva`) for targets that live in the binary
  itself.

Slots are **live**: Denuvo's runtime re-resolution rewrites them while the game runs,
sometimes with wrong-base rebased pointers (same low 24 bits, wrong high bits). Heal by
low-24-bit match back to your resolved function at call time, and re-assert forced values
periodically.

### 1.2 Import *thunks* that dispatch through slots

Denuvo replaces plain `jmp [IAT]` with thunk functions that load the slot, subtract the
image base, and dispatch the result:

```c
// lifted form of a thunk, seen many times
rcx = image_base + 0x5372070;                         // first arg = context
recomp_cpu_dispatch(read64(image_base + slot) - image_base);
```

For these to work, the slot must hold `image_base + target_rva` **at that point in
startup**. Runtime captures of the licensed process show slots holding *native code
addresses* (`0x7ff...`) instead — a **late-phase** value. Forcing such a slot to a native
pointer makes the thunk dispatch garbage. Fix: force the slot to
`image_base + <the intended guest RVA>` (we forced the allocator-hook slot to the alloc
dispatcher adjacent to the verified dealloc dispatcher). Identify the intended target
from the thunk's context (allocator hook → allocator family; comparator hook → sort).

### 1.3 Encrypted pointer tables

- **Call targets:** table entries are sign-extended 32-bit encrypted values.
  Decode: `plaintext = rol(entry, 4) ^ 0xffffffedb193f21f` (verified against four
  wrapper templates). Handle in the dispatcher: negative target → decode → dispatch.
- **Data:** do NOT assume every odd qword is an encrypted pointer. We spent a long
  chase on "tag-encoded pointers" (`0x0f000000000001c0`, `0x43800000780`) that turned
  out to be **plain config struct fields read across a qword boundary** — the second
  was literally `1920` and `1080` (screen resolution) side by side. Check the in-image
  source record before theorizing (search the file bytes; look at surrounding fields).

### 1.4 Mutation stubs (junk that never lifts)

Whole function families are runtime-patched junk: openers like
`xor al,imm8; push rbx; not [rsp]` or `sub/or/sub/mov/neg` soup, sometimes containing
**bytes no decoder accepts** (partial VEX, truncated opcodes). The lifter halts with
"invalid or truncated instruction". Do NOT weaken the lifter for these. Byte-verify
against the junk template (no real prologue, no clean `call`, junk-density, walks into
undecodable bytes) and add each to an explicit skip list that returns benign (`rax=0`,
pop the emulated return address).

Caveat we hit: some capstone builds have **partial VEX support** (decode `vzeroupper`,
fail `vmovdqa`/`vpmovsxdq`). "Decoder says invalid" is therefore NOT proof of junk —
verify by template, not by decode failure.

### 1.5 The wrong-base composite pointer family (the big one)

Every few rounds a slot/register/argument holds a value of the form

```
host_pointer + image_base          (or: native_ptr with wrong high bits)
```

Producers: Denuvo's re-resolution arithmetic over values that already encode lifted
function host addresses, plus the "lost image base" heal firing on host pointers.
Symptoms: dispatch/native-call targets that point **into your own harness's generated
code** (mid-function!), into your CRT, or into int3 padding.

Fixes that held:

1. **Translate, don't call.** Build a sorted table of `(host_address, guest_rva)` for
   every staged lifted function. If a native dispatch target falls inside a staged
   function, dispatch the lifted function instead of jumping into generated C.
   Bound spans by the next staged function (plus a generous cap) so interleaved CRT
   code is never misattributed — real import slots resolve external DLLs and never
   point into your own image.
2. **Self-module guard.** Any dispatch target inside your own module that is NOT staged
   code is verified-bogus: skip benign with a log. (Jumping into int3 padding dies with
   a silent `STATUS_BREAKPOINT` that a shell may report as a normal exit.)
3. **Never forward a suspicious pointer to a deallocator.** `free(bad_ptr)` in ucrt
   walks the block header, takes the invalid-block report path
   (`_free_base → __stdio_common_vfprintf_s → mbrtowc`), and the report function's
   `/GS` cookie check fires `__fastfail`. Guard: only forward frees when
   `VirtualQuery` shows `MEM_COMMIT|MEM_PRIVATE` **and** `HeapValidate(process_heap, p)`
   passes. Wrong-base composites can satisfy the first check; only the second is
   decisive. Leak instead of crash.

## 2. Threading: one global bit us hard

`current_cpu` was a single global set by the dispatcher and read by the vectored
execute-fault handler to route native→guest callbacks. With worker threads, **any
thread that dispatched last hijacked fault routing**: host→guest callbacks (ucrt
`qsort` comparators via the trampoline) ran on the *wrong thread's* CPU with zeroed
nonvolatiles (`r14=0` → `rcx=0x28` reads → wild derefs). Intermittent, load-dependent,
maddening. Fix: make it `__declspec(thread)`.

Corollary diagnostics that mattered:

- **The crash report's `guestrip` is stale under threading.** It reflects whichever CPU
  the reporter read, not necessarily the faulting frame. Trust the innermost *dispatch
  trace* frame, not the register dump's RIP field.
- **Callbacks enter with the calling thread's register state.** Comparator-style guest
  callbacks legitimately receive small *index* arguments (`rcx=0x28`) alongside heap
  pointers. Do not "guard out" small args as bogus — you will poison the table sort and
  chase the consequences for days.

## 3. Diagnosing deaths that leave no body

The runtime died "cleanly, exit code 0" with no AV, no exception, no atexit, no
terminator match. That was false — every probe below was needed to find the truth.

1. **`__fastfail` (0xC0000409, `int 0x29`) bypasses everything**: VEH, atexit, the
   unhandled-exception filter. Powershell's `$p.ExitCode` even reported `0` in our
   wrapper. If a process vanishes with no diagnostic, suspect fast-fail first.
2. **Mini-debugger** (`tools/mini-debugger/`): 80 lines of `CreateProcess(DEBUG_PROCESS)`
   + `WaitForDebugEvent`. It caught the second-chance `0xC0000409` and gave us a native
   stack: `_free_base → vfprintf-family → mbrtowc → __fastfail`, i.e. §1.5(3). It also
   logs thread create/exit with codes — we watched every game worker exit `0` while one
   thread kept dispatching (orderly-quit boundary, next wall).
3. **Exit-path probes** (all negative here, worth knowing): extend the dispatch-path
   exit list to `TerminateProcess`/`ExitThread`/`RtlExitUserThread`; also probe
   `call_native` with exact **and low-24-bit** matching (heals preserve low bits);
   hot-patch the 5-byte pad before `ntdll!RtlExitUserProcess` and the `NtTerminateProcess`
   syscall stub (per-stub RWX thunk records the re-entry). None fired — the fastfail
   isn't an exit API at all.
4. **WER per-user LocalDumps** (`HKCU:\...\Windows Error Reporting\LocalDumps\<exe>`)
   needs no admin (HKLM does). No dump appeared → consistent with fast-fail-free clean
   termination semantics; a full dump would have appeared for an AV.
5. **Stack-usage probes**: the call trampoline switches the host stack onto the
   *emulated* stack so native callees see guest arguments. Log any native call whose
   emulated RSP nears the stack buffer base. Raise the per-thread emulated stack floor
   (game-requested 64 KB stacks are legal for guest code but too small for native
   reentrancy — 1 MB floor).
6. **Instrumentation hygiene in generated code**: every diagnostic print must be
   **throttled and `fflush`ed** — redirected stderr is block-buffered, and a crash
   loses it entirely. A stale unthrottled print from an earlier session flooded 30k
   lines/s when its function finally ran.

## 4. Toolchain identification tricks

- **ucrtbase offset → export name**: `pefile` over `%SystemRoot%\System32\ucrtbase.dll`,
  nearest export ≤ RVA. Identified `_set_app_type`/`_configure_narrow_argv` heals as
  normal CRT init, and `_aligned_malloc`+`mbrtowc` as the fastfail chain.
- **In-harness crash offsets**: the `.map` has TWO address columns; the `0001:xxxx`
  offset column is stale after incremental links — always use the `0x14…` VA column
  (preferred base + RVA). For current-build symbolication use the PDB (dbghelp
  `SymFromAddr`), not the stale map.
- **Watch for silently parallel work**: long-running sessions share `harness.c`. Before
  editing, re-read the region; FIX 18–22 landed mid-session from another lane.

## 4b. The skip-list veto (staged functions are never stubs)

A closure driver that auto-appends "unstageable" targets to a skip list will, over
hundreds of rounds, accumulate **staged functions** — the staging set grows, a
function that failed to lift on Monday has a body by Wednesday, but the skip entry
remains and no-ops it. Consequences we hit:

- a skipped run-once init guard (`0x2e2252c`) left its caller polling an unset flag
  forever — a 5.5 GB log runaway;
- a skipped singleton initializer (`0xfbe3430`) produced a null vtable → CFG/CRT
  fetch fault.

Rule: the skip predicate must **veto any staged RVA** (check both function tables at
skip time; a staged body always beats a stale skip entry). Genuine mutation stubs are
never staged, so the veto loses nothing. Same veto at every skip site: direct
dispatch, initterm walks, decoded-pointer paths. This single guard replaced a whole
maintenance category. (Cross-agent lane, task 008; raw notes in
`analysis/cross-agent-mailbox/`.)

## 5. Where the march stands

12,497 lifted functions staged into the runtime closure; startup walks the CRT, the
Denuvo link/decode layer, offline Steam scaffolding, the constructor corridor, deep
subsystem init, the allocator, and now runs game worker threads that all exit cleanly
while one thread keeps dispatching. The current wall: the game reaches an orderly quit
right after `fn_ef35080`'s critical-section + allocation sequence — suspected
render-device-init-failure → quit path (D3D11 is the next subsystem to shim). See
`AGENTS.md` for the live state and next probes.
