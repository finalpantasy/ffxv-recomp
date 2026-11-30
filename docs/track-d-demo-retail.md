# Track D — unprotected demo exe against retail data (2026-11-30)

Fastest path to "retail content, Denuvo fully off": run the official **Denuvo-free
playable demo executable** from the retail install directory. This file records the
verified state, the exact patches, and what's left. See also
`docs/denuvo-runtime-interaction-playbook.md` and `tools/mini-debugger/`.

## Verified

- The demo exe (`ffxv_s_denuvo_free.exe`, 74,415,608 bytes, demo revision 1142428)
  **runs from the retail directory** (`E:\SteamLibrary\steamapps\common\FINAL FANTASY XV`)
  and stays alive: 91→138 threads, active CPU, a real game window
  (`FINAL FANTASY XV WINDOWS EDITION -PLAYABLE DEMO-`, 2560x1440) and a D3D proxy
  window. Same behavior as in its own install dir (control run) — retail data dir does
  not change the boot path at this stage.
- Three startup gates now pass (captured live with gate watch breakpoints):
  - `SteamAPI_RestartAppIfNecessary` → **0** (no restart requested) once
    `steam_appid.txt` = `637650` (owned retail AppID) is present. With the demo's own
    AppID (`671210`) or no file, the check returns TRUE and the game quits —
    this was the "demo exits 0 in seconds" mystery, **not** a data/revision problem.
  - `SteamAPI_Init` → **1**.
  - The `SteamInternal_ContextInit` vtable check → **1**.
- All DLLs in the two directories are size-identical; `BuildInfo.txt` revision and
  data contents are not consulted before the early quit (no game-data file reads
  happen before it), so those theories are ruled out.

## The patches (on the copy only; the pristine demo is untouched)

Backup first: `ffxv_s_denuvo_free.exe.presteamgate`.

In the Steam init wrapper (RVAs are for the demo build):

| RVA | bytes | original | patched |
| --- | ----- | -------- | ------- |
| `0x2c7f14f` | `74 0c` | `je +0x0c` (quit if restart requested) | `EB 0C` (`jmp`) |
| `0x2c7f165` | `75 0c` | `jne +0x0c` (continue if Init succeeded) | `EB 0C` (`jmp`) |

Both become unconditional continues. With `steam_appid.txt=637650` the first gate is
moot (the check already passes); they keep the exe usable without any Steam launch
context.

## Containment (never grabs the owner's display)

`tools/mini-debugger/debugger.exe` launches the game with `CREATE_NO_WINDOW`,
BelowNormal, and on `user32.dll` load patches in the debuggee:

- `SetDisplayConfig`, `ChangeDisplaySettingsW`, `ChangeDisplaySettingsExW` →
  `xor eax,eax; ret` (the fullscreen mode change is a no-op the game believes
  succeeded). This alone stops the monitor resize/blackout.
- `ShowWindow` is optionally neutered too (fully hidden window); for capture work we
  leave it enabled and move the window **offscreen** (`SetWindowPos(-3000,-3000)`)
  instead — visible to capture APIs, invisible to the user.

The debugger also: clears PEB anti-debug flags (the demo imports
`IsDebuggerPresent`), detaches per-process on exit instead of returning (a returning
debugger would kill a Steam-relaunched child instance), traces `CreateFileW` paths,
and plants watch breakpoints at arbitrary RVAs to capture return values.

## Not yet proven

- **Pixels.** `PrintWindow` returns black/dark-gray for the D3D swapchain (expected:
  it only captures GDI). Real frame proof needs Windows.Graphics.Capture or a DXGI
  readback; that's the next tool.
- **Gameplay/input** and per-process network silence (the original goal's Denuvo-off
  acceptance test).
- **Retail-data reach.** The game opens data via an API other than `CreateFileW`
  (no `datas/*.ebex` reads in the trace in either directory) — add `CreateFile2` /
  mapping-level tracing to confirm retail packs are actually read.

## Update (later same day): frame capture built; new boundary

`tools/framecap/` (injected DLL, IAT hooks + Present vtable hook) captures REAL
backbuffers to BMP. Two non-obvious lessons baked in:

- COM vtables are **shared across instances** — re-hooking a factory/swapchain
  captured our own hook as the original and recursed to a stack overflow.
  Both hook installers now no-op if the slot already holds our hook.
- Prologue patching adjacent DLL exports is fragile; patching only the game's
  own IAT slots is clean and leaves DLL code untouched.

With capture working, the game (both directories, both neuter states, forced
windowed or not) presents **~427 black frames over ~15 s, then dies with
0xC00000FD (stack overflow) at a fixed ntdll site**. No game-data file is ever
opened (no BuildInfo/datas/movie reads), and NVIDIA profile probes are the last
meaningful file activity. Ruled out: Steam gates (all pass), display neutering
(identical with it off), retail data (identical in own dir). Working hypothesis:
the game never reaches content init in the direct-launch environment and a
loading-path recursion eventually overflows — next test is launching THROUGH
Steam (`steam.exe -applaunch 671210`, the known-good environment from earlier
sessions) with containment applied only to the game process (neutering Steam
itself crashes it, fixed by scoping to the game PID).

## Update: the demo itself is broken on this system now (environmental)

Decisive controls all agree: **exactly 427 black frames then death**, in every
environment — debugger / plain launch, neutered / real display APIs, own dir /
retail dir, patched exe / pristine exe. The pristine demo also quit instantly
without any of my tooling. So this is NOT the patches, NOT the debugger, NOT
neutering, NOT retail data: the demo stopped working on this machine between
the earlier sessions (verified playable Nov 19-21) and now. The leading
explanation is a Steam availability/entitlement change for the demo AppID
(delisting or a Steam client behavior change): SteamAPI_Init succeeds, but no
content is ever loaded (no data reads at all) before the fixed ~15 s death.

The injection toolchain is now debugger-free: `tools/framecap/injector.c` polls
for the game process and injects framecap.dll (which self-neuters display APIs
and forces windowed swapchains), so Steam's anti-debug is never tripped.
Scoped to the demo copy only — an early version injected into the owner's
running retail game; that is fixed and documented here to avoid repeats.

Next probes: (1) demo log files under the save dir for an availability message;
(2) watch ISteamUser::BIsSubscribedApp / ISteamApps availability vtable calls
and patch the failing entitlement check; (3) if the demo is simply dead, Track B
(snapshot boot from the licensed retail process) becomes the primary line.

## Final status: Track D closed, Track B primary

The hardcoded-AppID patch (671210 -> 637650 in the init immediate) also changed
nothing. Track D is closed: the demo is environmentally broken (delisting or a
driver/runtime change on this machine), not patchable with the information we
have. Everything learned is in this document and `tools/framecap/`,
`tools/mini-debugger/` — all reusable for Track B and for the eventual mod loader.

Track B (snapshot boot from the licensed retail process) is now the primary
line. The licensed retail process is available as a harvest source.

## Next steps

1. Windows.Graphics.Capture capture of the offscreen window (title screen frame).
2. Input injection to the offscreen window (menu navigation → New Game).
3. Per-process network sample (Denuvo-off = zero Denuvo connections; Steam overlay
   traffic is expected and separable).
4. Then Track B (snapshot boot) for the full recomp line.
