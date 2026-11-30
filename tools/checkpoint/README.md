# Process checkpoint / restore prototype

Original tooling for investigating a userspace checkpoint of a process you are
authorized to inspect. No captured bytes, game code, keys, or checkpoint data are
included.

## Capture

`checkpoint.py` captures committed readable process regions, thread contexts, and
TEB locations. It suspends every accessible thread for capture consistency and
resumes them afterward, so expect the target to pause during the dump. The capture
process sets itself to BelowNormal priority and refuses to reuse an output
directory. Run it only against your own authorized process:

```
python -I checkpoint.py --pid <pid> --out <new-checkpoint-directory> --image-base <hex-base> --image-size <hex-code-span>
```

The checkpoint directory contains `manifest.bin`, `memory.bin`, per-thread `.ctx`
records, `tebs.bin`, and `restore_threads.txt` when game-frame threads have been
identified. A `-1` TEB offset means that thread's TEB was not captured and the
restore must skip it.

## Restore

Build with MSVC using `build-restore.bat`, then invoke through the contained
mini-debugger:

```
debugger.exe "restore.exe <checkpoint-directory> [authorized-source-pid]"
```

The optional source PID enables experimental duplication of one recognized wait
group; omit it when no live source is available. The restore groups overlapping
64 KB-aligned reservations, reads all checkpoint offsets as 64-bit values, and
resumes only explicitly whitelisted threads with complete TEB records. A thread
entry trampoline installs captured TEB/TLS state after Windows finishes thread
initialization, then uses `RtlRestoreContext`. Recognized pending host waits can be
converted into explicit game continuations; their synthetic return values are
research approximations, not faithful behavior.

`skip_threads.txt` in the checkpoint directory lists original thread IDs to exclude
(for example, an audio-service worker for a muted experiment). The tool samples
restored thread instruction pointers after five seconds and terminates its own host
after one minute.

## Limits

This is research tooling, not a general checkpoint solution. OS handles, process
heaps, loader state, GDI/D3D objects, devices, services, and other kernel-owned
state are not serialized. A restored thread surviving does not prove correct
program behavior. Captures and restored code must remain local unless you have
separate distribution rights.

Never run a graphical restored target uncontained. The companion debugger neuters
display-mode changes and parks debuggee windows offscreen; do not bypass those
controls.

## Handle metadata

`dump_handles.py` uses the per-process `ProcessHandleInformation` native query:

```
python -I dump_handles.py --pid <pid> --out <new-handles.json>
```

The decoder follows System Informer's public
[`phnt` definitions](https://github.com/winsiderss/systeminformer/blob/master/phnt/include/ntpsapi.h):
a 16-byte snapshot header followed by 40-byte `PROCESS_HANDLE_TABLE_ENTRY_INFO`
records on x64. Output includes handle values, access masks, type indices, and
reference counts; no kernel object pointers or game bytes are included.

Handle metadata alone does not make handles portable. A source-assisted experiment
may duplicate handles while the authorized source process exists, but the final
restore must reconstruct required objects or provide translating API wrappers.

## Live rendering import scan

`scan_render_imports.py` reads a checkpoint without executing it, identifies the
captured D3D11/DXGI modules, finds selected export pointers in a chosen PE image,
and resolves direct RIP-relative call/jump references to those slots:

```
python -I scan_render_imports.py --checkpoint <checkpoint-directory> --image-base <hex-base> --out <new-report.json>
```

The report contains addresses and metadata only, not game bytes. Direct references
are not proof that a creation routine was reached or that every indirect renderer
path has been discovered.

## Checkpoint-local restore configuration

Optional text files keep experiment-specific addresses and dependencies out of the
published source:
- `preload_dlls.txt`: DLL names passed to the host loader before resume;
- `delay_import_bases.txt`: captured image bases whose delay imports should be
  resolved, optionally with `Dependent.dll=0x<captured-dependent-base>` to use a
  captured dependency's exports instead of a fresh host module;
- `render_state.txt`: singleton RVA, device offset, and context offset for the
  experimental fresh D3D11 device replacement;
- `skip_threads.txt`: original thread IDs excluded from resume.

These mechanisms are diagnostic. Resolving middleware imports and replacing a D3D
device does not serialize middleware state or prove correct gameplay.
