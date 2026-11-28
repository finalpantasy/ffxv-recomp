# mini-debugger

An 80-line `CreateProcess(DEBUG_PROCESS)` loop that exists to attribute deaths a
recomp/emulation harness cannot explain from the inside: processes that vanish with
no AV, no atexit, no unhandled-exception callback. Those are usually `__fastfail`
(`int 0x29`, `0xC0000409`), which bypasses VEH, atexit, and the UEF — shells may even
report exit code 0.

## What it logs

- every first/second-chance exception (code + address + chance)
- on a second-chance `0xC0000409` (or any configured code): the faulting thread's
  context, a raw stack-memory dump, and a `StackWalk64` backtrace — the stack names
  the real killer (ours was `_free_base -> vfprintf -> mbrtowc __fastfail`)
- thread create/exit with codes (watch orderly shutdown vs. cascading terminations)
- `EXIT_PROCESS` with the real exit code and the last thread's context + backtrace

## Build

```
build-debugger.bat        (MSVC; edit the vcvars path inside for your layout)
```

## Run

```
debugger.exe path\to\harness.exe
```

Keep the target's stderr redirect outside the debugger; this tool only needs its own
stderr for the event log. Give the debuggee a bounded wall-clock cap elsewhere —
`WaitForDebugEvent` here is infinite so a wedged target will wedge the debugger too.

## Adapting

- Change the hardcoded `0xc0000409` in the `EXCEPTION_DEBUG_EVENT` branch to catch
  other silent-kill codes (`0x80000003` breakpoint storms, `0xc000001d` illegal
  instruction).
- Add `SetHardwareBreakpoint`-style watchpoints here (debug registers via
  `SetThreadContext` on all threads) to catch a specific memory write — the right tool
  for "who corrupted this global" when the corruption kills fast.
