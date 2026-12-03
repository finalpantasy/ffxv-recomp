# Track B — snapshot boot from the licensed post-Denuvo process

> **Target-identity correction (verified 2026-11-30):** PID 23272 is the official
> **demo**, revision 1142428, a 74,415,608-byte executable with SHA-256
> `989222d7398b7d9ec157c63b0616157faba03558dc16a988c437536eee08dd2f`.
> Consequently `snapshot-late-20261130`, `ckpt-20261130`, and
> `ckpt-20261130-full` are demo captures, not retail captures. The 37-thread restore
> below is a demo-reference tooling milestone only. Earlier interpretations that
> Denuvo rewrote/relocated retail `.text` or reused retail startup pages were based
> on a cross-build retail-file/demo-process comparison and are **not established**.
> The genuine retail target is revision 1287370, 252,818,928 bytes, SHA-256
> `78d29c1cbce8b94bf1e0fa2b67053a24521a8c49b763d487c1da29f63dca0c8c`.
> Retail post-Denuvo state still needs to be captured and restored.

Primary line after Track D closed (demo environmentally broken). Idea: stop fighting
Denuvo at runtime in the recomp. Let the **licensed** game finish Denuvo, then harvest
its decrypted state and boot the recomp from that. Protection never runs in our world.

## Assets in hand

- `analysis/snapshot-late-20261130/image.bin` (88,674,304 bytes) + `map.txt` — a
  late-phase read-only dump of the live retail process (`ffxv_s.exe`, image base
  `0x7ff7e43a0000`, ASLR — NOT the preferred base; `dump_image.py` needed the real base).
  Entropy ≈ 6.4 (ordinary code) vs 7.35 for the early protected `.arch` — the late
  snapshot is substantially decrypted.
- Early-phase section dumps (`analysis/runtime_*.bin`, Nov 19–20) for before/after diffing.
- `tools/dynamic/dump_image.py` — external, read-only, no debugger attach (Denuvo's
  anti-debug is not tripped). Usage note: it hardcodes the preferred base; override
  `IMAGE_BASE` from the process's actual module base (psapi `EnumProcessModules`).
- `tools/dynamic/capture_dll/` — the execute-fault page-capture technique (decrypted
  pages captured exactly when they first run), for extending coverage beyond what the
  game has executed so far.
- `tools/framecap/` + `tools/mini-debugger/` — frame capture, injection, and the
  debugger-free injector (scoped to a specific exe; do not inject into the owner's
  running game).

## Design

1. **Map the snapshot to image sections** (map.txt): which RVAs are committed/decrypted
   and which protected pages are still missing. Denuvo decrypts on demand, so a late
   snapshot covers only executed paths — that is fine: it is exactly the code needed to
   boot and play, and uncovered pages can be harvested incrementally as new areas load.
2. **Snapshot-boot the harness**: map the harvested image instead of the on-disk PE for
   covered regions; apply harvested runtime state (the `licensed_overrides.h` lineage)
   for protection-dependent globals. Denuvo's own code is never dispatched — its slots
   either hold their final decrypted values (already in the snapshot) or are inert.
3. **Coverage on demand**: when the march reaches an unharvested RVA, pull that page
   from the live licensed process (read-only) or from a merged execute-fault capture —
   instead of skipping junk by template.
4. **Validation**: same acceptance as before — the game window, input, and zero Denuvo
   network connections (per-process sample). The snapshot itself and all harvested
   bytes stay local (never published; repo holds docs and original tooling only).

## Discovery: Denuvo decommits `.arch` after init

The late-phase map shows the `.arch` region (rva 0x5491000+, ~176 MB) entirely
NOACCESS in the running game: **the protection frees its own stub/VM region once
startup is done.** Consequences:
- Late snapshots supply the real `.text` fully decrypted (48.8 MB EXECUTE_READ in
  this snapshot) and final runtime tables — but no `.arch` bytes at all.
- `.arch` content must come from EARLY-phase captures (the Nov 19-20 dumps and
  execute-fault harvests), when it is still mapped.
- Snapshot-boot therefore has two natural variants: (a) resume from an
  early-phase snapshot (image+state at init-time T, skipping OEP -> T), or
  (b) boot past Denuvo entirely into a late-phase image — but (b) also needs the
  initialized subsystem state (constructors, singletons, allocator, Steam
  context), which is the genuinely hard part of userspace snapshot restore.
  Variant (a) reuses the existing dumps and the licensed_overrides lineage and
  is the practical next step.

## Late-snapshot `.link` analysis (2026-11-30)

Reconstructed the late `.link` table from the snapshot (65 committed regions,
88,674,304 bytes — map/filter math verified exact):
- **240,176 slots hold final `image_base + rva` values** (the easy, already-
  resolved in-image table entries). These are authoritative and can replace
  name-based resolution for that subset.
- **The hard import-thunk slots stay encoded even late** — e.g. `0x30665a8`
  (`0xbc966e924993da96`), `0x3067370` (`0x5003e6c9d0`), `0x30665d8`
  (`0x25444975835b814a`), `0x3067920` (`0x7803e6d59c`). None match the known
  `rol(E,4)^K` transform. The game decodes these at each use through its Denuvo
  decode wrappers, so a passive dump cannot resolve them.
- Next step for those: **use-time decode harvest** — instrument the licensed
  process at each thunk (Frida, read-only where possible) and record the actual
  dispatch target (`read64(slot) - image_base` at the call) to build an
  authoritative slot->RVA table. This replaces the guesswork that produced the
  wrong-base composite family.

## BREAKTHROUGH: the licensed game runs REWRITTEN code (2026-11-30)

Comparing file bytes vs live process bytes at the thunk sites:
- File `0x2e23028`: `lea rcx,[rip+x]; jmp [slot 0x30665a8]` (the obfuscated
  slot-thunk our lifter has been modeling).
- Live `0x2e23028`: `c4 09 8b fe; mov rcx,[rdx+0x68]; jmp rel32; mov rcx,[rdx+0x68]`
  — entirely different, ordinary code.
- Same story at `0x2e538b4`: file = `jmp [slot]` table; live = `jmp rel32; lea
  rcx,[rdx+0x50]`.

**Denuvo rewrites `.text` at runtime.** Everything our runtime has been fighting
(slot thunks, decode wrappers, mutation-junk skips, wrong-base composite slots)
is an artifact of lifting the ON-DISK obfuscated code. The licensed process
executes patched, ordinary code — and the late snapshot is the only source of it.
The `.link` slots holding non-pointer values (`0x500000000`, `0x5003e6c9d0`) are
likewise inert obfuscation leftovers, not live dispatch state.

Correction (same day, after trying the merge): the runtime also RELOCATES code.
At `0x2e23028` the file holds an obfuscated slot-thunk while the live process
holds a real accessor thunk; at `0x2eda000`/`0x3000000` the file holds real
accessor code while the live process holds zeros/strings. So a file-overlay
merge is a chimera (decoys replaced, but blanked-out file code kept). The lift
must be **live-only**, and the file's `.pdata` no longer describes function
boundaries — function discovery has to be redone on the live image. The on-disk
.text is part decoy, part relocated-original; the live image is the only
authoritative layout.

New plan (supersedes use-time decode harvest):
1. **Lift from the late-phase licensed memory image**, not the on-disk PE.
   Reconstruct a full image: snapshot regions at their RVAs, on-disk bytes only
   for regions the snapshot does not cover, `.arch` from early-phase captures.
2. Rerun the closure against that image. The Denuvo-specific runtime machinery
   (slot decode, junk skips, wrong-base heals) should mostly become unnecessary
   because the lifted code no longer contains those paths.
3. Keep the early-phase snapshot only for `.arch`-dependent startup paths; the
   goal is to eliminate them from the lift wherever the live code replaced them.

## Refined model: startup pages are REUSED after init

- Early-phase dump at the OEP (`0x2e22b58`) is byte-identical to the file:
  the startup code our recomp has been marching through is the REAL startup
  path (Denuvo's import-resolution layer). That work was not on decoys.
- Late-phase, those same pages hold ordinary game code (accessor thunks) —
  Denuvo/loader reuses startup pages once startup completes.
- Therefore: startup lifting stays valid, and **snapshot-boot means skipping
  startup entirely** and restoring the late-phase state. The late image alone
  is not enough — a running game needs its initialized heap/subsystem state.

Next concrete step: a **full process checkpoint** of the licensed game (all
committed regions, not just the image, plus thread contexts), then a restore
prototype that maps the regions and resumes at the captured contexts. This is
the standard userspace-checkpoint approach (sogen lineage) and bypasses every
startup-protection problem instead of solving them one at a time.

## Assets complete: full checkpoint + live entry points (2026-11-30)

- `analysis/ckpt-20261130/` — full checkpoint: **5,229,289,472 bytes in 10,242
  regions + 137 thread CONTEXT records** (`tools/dynamic/checkpoint.py`; the
  thread-open mask needs `0x005A`).
- 14 threads carry live game return addresses on their stacks; one rich chain
  (`0x45eed2 -> 0x49ad23 -> 0x4a09bf -> ...`) gives concrete late-phase entry
  points. Disassembly confirms fully sane ordinary code with real call targets
  (`call 0x23a01e0`, etc.) — the late image is a usable program.
- Live-only lifts validate clean (`mov rcx,[rdx+0x68]; jmp target` accessors,
  no slot/decode machinery).

Restore design: map every checkpoint region at its original base, recreate the
threads with their captured contexts (patch TEB self/PEB pointers), and resume —
the main thread continues in the DLL it was in and returns into the captured
game frames. Open problems (expected): OS handles and D3D/GDI objects are not
transferable (device-lost reinit path will be needed), and thread TEB contents
must be reconciled with new TEB addresses.

## Checkpoint restore prototype (2026-11-30)

The local `generated/runtime-oep/restore.c` prototype now:
- sorts checkpoint regions and reserves each overlapping 64 KB-alignment group once,
  then commits and protects the individual captured regions;
- uses 64-bit `SetFilePointerEx` offsets (the checkpoint is larger than 4 GB);
- restores only whitelisted game-frame threads and refuses threads without a captured
  TEB;
- runs under the mini-debugger with display-mode APIs neutered and every debuggee
  window parked offscreen.

The first corrected contained run mapped **10,215 of 10,242 regions**. The 27 failures
were expected collisions with the restore host's own loaded system images and shared
user-data pages, not game-image failures. Two restored game-frame threads executed;
one with no captured TEB then faulted in a TLS accessor (`gs:[0x58]` at live RVA
`0x2bf3810`, fault `0x2bf3853`). Those incomplete thread records are now skipped.
This is progress in native checkpoint execution, not a playable result.

The earlier prototype's 32-bit file seeks read incorrect bytes for every region above
4 GB, and its per-region reservation loop discarded 1,590 regions. Both defects are
fixed. The next boundary is OS/kernel-object reconciliation (handles, TLS, process
heap, D3D/GDI objects); no claim of successful gameplay or Denuvo-free retail
verification is being made.

### Verified thread execution and current wait boundary

A subsequent contained run resumed **12 threads with complete captured TEBs** and
survived the full 60-second window. The earlier end-of-window access violation was
host CRT cleanup over restored process state; the prototype now terminates its own
host directly after observation instead of running foreign shutdown state.

A five-second live sample found all 12 threads still at their captured system wait
sites: four `NtWaitForSingleObject`, seven `NtWaitForAlertByThreadId`, and one
`NtDelayExecution`. No debuggee window was created. The next work is therefore
kernel-handle/loader-state reconciliation and more complete thread capture, not
repairing another game instruction fault. No gameplay, rendering, or Denuvo-network
verification has been achieved yet.

### Complete capture and host-frame cookie finding

The upgraded capture suspended and recorded all **137 accessible threads**, recovered
**137 TEBs**, and identified **38 game-frame candidates**. `dump_handles.py` also
recovered a validated 1,444-entry handle table. A five-handle wait was traced to a
seven-object owner in game heap memory, and source-assisted duplication succeeded,
but the following fastfail remained.

Fastfail subcode `2` localized the failure to **KernelBase's own GS cookie** in its
`WaitForMultipleObjectsEx` frame. Host DLL cookies are process-specific, so captured
host-DLL frames cannot simply be resumed in a new process even when their handles
are duplicated. The restore prototype can instead emulate the wait epilogue, restore
the saved nonvolatile registers, and continue at the game caller with an explicit
wait result. This cleared the multi-wait GS fault and entered game code. Similar
host-frame transitions are required for other wait classes. These synthesized wait
results are diagnostic approximations, not one-to-one behavior or a final design.

The entry trampoline moved the next boundary from `__chkstk` to the audio-session
worker. Its `0xC0000374` heap failure contains `AudioSes.DLL` return addresses; both
host-PEB and captured-PEB variants fail identically, so this is audio service/heap
state rather than PEB selection. A checkpoint-local `skip_threads.txt` now excludes
that worker for muted restore experiments. This does not establish a final audio
solution; audio objects will need reconstruction or a fresh audio-device path.

### Muted 36-thread restore milestone

With the entry trampoline and the audio/GUI exclusions, the contained restore
resumed **36 threads and completed the full 60-second window with no in-window
exception**. Five-second samples show several threads advanced from their captured
continuations and then entered new waits; the repaired multi-wait thread also
returned to a wait using its duplicated object group. No window was created and no
rendering path started. The GUI thread and audio-service worker remain excluded,
so this is a native checkpoint-execution milestone, not gameplay or a playable
build.

## Genuine retail capture (2026-11-30)

The retail target was independently verified at revision 1287370 with SHA-256
`78d29c1cbce8b94bf1e0fa2b67053a24521a8c49b763d487c1da29f63dca0c8c`.
It launched under the contained debugger, became responsive, and had every window
parked offscreen. Its new checkpoint is `analysis/ckpt-retail-20261130/`:
**6,152,224,768 bytes in 16,564 regions, 157 TEBs, 40 game-frame candidates,
and 1,958 handle records**. The launched retail process was stopped after capture;
the owner's demo process was not touched.

A live-image scan of this genuine checkpoint found:
- `D3D11CreateDevice` at import slot `0x143067d30`, referenced by the import jump at
  retail RVA `0x2e21f0c`;
- `CreateDXGIFactory1` at slot `0x143067d40`, referenced by the jump at
  retail RVA `0x2e21f12`.

These are genuine retail-renderer facts. The first source-independent retail restore
is a separate baseline and must not be confused with the demo's 37-thread result.

### Retail restore baseline findings

The first genuine retail runs exposed a portable mapping bug: Windows rejects
`PAGE_WRITECOPY`/`PAGE_EXECUTE_WRITECOPY` through `VirtualProtect` on the restored
private allocations, leaving pages at their allocation protection. A standalone
allocation test reproduced this. The restore now translates write-copy pages to
`PAGE_READWRITE` and `PAGE_EXECUTE_READWRITE`; the retail execute faults are cleared.
Threads are also all prepared suspended before any resume, with image protections
reapplied before the resume pass.

Two `NtAlertThreadByThreadIdEx` paths remain checkpoint-skipped. Captured
`NtWaitForAlertByThreadId` threadpool workers subsequently hit process-specific
host GS cookies and are excluded from the current baseline. Reconstructing work
items rather than replaying `ntdll` worker frames remains necessary; this is not
a final threading design.

### Stable retail baseline

After translating write-copy protections and excluding captured threadpool alert
waits, the genuine retail restore resumed **19 threads for the full 60-second
window with no in-window exception**. No window was created. Several threads
advanced and re-entered waits. The next experiment allows the captured Steam
overlay continuation associated with retail TID `100484`; raw `win32u` waits remain
excluded. This is genuine retail code execution, but still not rendering,
gameplay, or a Denuvo-off playability demonstration.

### Fresh retail D3D11 device

Genuine retail code at RVAs `0x2d60613`/`0x2d60663` calls `D3D11CreateDevice`.
Its successful outputs are stored through a singleton pointer at image RVA
`0x4f3c318`: device at `+0x1b8`, immediate context at `+0x1c8`. The restore can
now create a fresh hardware D3D11 device/context and replace those captured fields.
A contained 19-thread baseline survived 60 seconds with feature level `0xb000`;
the old device/context were `0xfafbba0`/`0xfa54138`. This validates object creation
and replacement only—no swapchain, frame, or gameplay has been produced yet.

The former "overlay" delay-load fault is actually in `physx3_x64.dll` attempting to
load `PhysX3Common_x64.dll`. Checkpoint-configured DLL preloading is implemented;
preloading Common alone did not resolve it, so the full PhysX family is the next
experiment.

### Captured PhysX exports and stable 20-thread run

Resolving PhysX3 delay imports to a freshly loaded Common DLL mixed incompatible
middleware states and caused a null dereference. Resolving all **213** slots to the
captured Common image instead preserved one coherent PhysX state. The resulting
configuration—20 retail threads, captured PhysX exports, and a fresh D3D11
device/context—completed the full 60-second window with no in-window exception.
Original TID `100484` advanced to a wait. No window was created.

Retail TID `26140` is a direct `NtUserReleaseCapture` return in a COM-cleanup path.
A successful continuation was tested, but releasing the captured objects caused heap
corruption, so that experiment was removed and the thread remains excluded. Retail TID `52192` is captured in
`NtGdiDdDDISetVidPnSourceOwner`; it remains excluded because display-mode changes
must not be replayed on the owner's desktop.

### Late retail checkpoint and renderer replacement

`analysis/ckpt-retail-late-20261203/` was captured with the new native C driver:
6,043,295,744 bytes in 16,527 regions, 153 contexts/TEBs, 39 game-frame candidates,
and 1,709 handles. A no-file-trace restore validated the fresh D3D11 device/context,
fresh windowed swapchain, renderer HWND replacement, and the explicit Steam overlay
swapchain replacement. Fourteen retail threads completed the 60-second window with
no in-window exception. No game frame was produced; this is still not playability.

Renderer analysis also identified the genuine Present path at retail RVA
`0x2d83900`, loading its swapchain from renderer object `+0x138` and calling
`vtable+0x40`. The captured swapchain vtable is unique in each checkpoint, but its
references are predominantly DXGI/driver state; the custom game wrapper is not yet
established. No broad replacement of driver-internal pointers is being made.
