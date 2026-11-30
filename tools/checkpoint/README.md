# Process checkpoint / restore prototype

Original tooling for investigating a userspace checkpoint of a process you are
authorized to inspect. No captured bytes, game code, keys, or checkpoint data are
included.

## Capture

`checkpoint.py` captures committed readable process regions and thread contexts. It
briefly suspends threads for a more consistent snapshot, then resumes them. Run it
only against your own authorized process:

```
python -I checkpoint.py --pid <pid> --out <new-checkpoint-directory>
```

The checkpoint directory contains `manifest.bin`, `memory.bin`, per-thread `.ctx`
records, `tebs.bin`, and `restore_threads.txt` when game-frame threads have been
identified. A `-1` TEB offset means that thread's TEB was not captured and the
restore must skip it.

## Restore

Build with MSVC using `build-restore.bat`, then invoke through the contained
mini-debugger:

```
debugger.exe "restore.exe <checkpoint-directory>"
```

The restore prototype groups overlapping 64 KB-aligned reservations, reads all
checkpoint offsets as 64-bit values, restores captured TEB/TLS state, and resumes
only explicitly whitelisted threads with complete TEB records. It samples restored
thread instruction pointers after five seconds and terminates its own host after
one minute.

## Limits

This is research tooling, not a general checkpoint solution. OS handles, process
heaps, loader state, GDI/D3D objects, devices, services, and other kernel-owned
state are not serialized. A restored thread surviving does not prove correct
program behavior. Captures and restored code must remain local unless you have
separate distribution rights.

Never run a graphical restored target uncontained. The companion debugger neuters
display-mode changes and parks debuggee windows offscreen; do not bypass those
controls.
