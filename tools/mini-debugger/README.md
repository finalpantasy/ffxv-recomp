# Contained mini-debugger

A small `CreateProcess(DEBUG_PROCESS)` debugger for attributing native harness and
checkpoint-restore failures. It catches deaths that bypass in-process VEH, atexit,
and unhandled-exception reporting, including `__fastfail` (`0xC0000409`).

## What it logs

- first- and second-chance exceptions, module identity, fault/access address;
- registers and `StackWalk64` frames for second-chance access violations,
  fastfail, and stack overflow;
- selected breakpoints, process exit codes, and raw stack words;
- debuggee windows as they are parked offscreen.

## Display containment

For every debuggee process, `SetDisplayConfig` and
`ChangeDisplaySettingsW/ExW` are replaced with a successful no-op. A 50 ms
containment pass parks every debuggee window at `(-3000,-3000)` without activating
it. `CREATE_NO_WINDOW` and BelowNormal priority are used at launch. Do not set
`DBG_NO_NEUTER` when working on a graphical target.

## Build

```
build-debugger.bat
```

The batch file uses the Visual Studio 2022 BuildTools `vcvars64.bat`; adjust that
path for your installation. Required libraries are `dbghelp`, `psapi`, and `user32`.

## Run

Pass the complete target command line as one debugger argument:

```
debugger.exe "path\to\harness.exe <arguments>"
```

Give the target a bounded wall-clock cap. The debugger polls for display
containment but does not itself impose a run limit. Set `DBG_NO_CREATEFILE=1` for
restore runs where file tracing would otherwise dominate driver initialization.
