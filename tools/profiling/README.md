# Dispatcher profiling

Native C, opt-in per-RVA instrumentation for the recomp dispatcher. It records
thread-safe hit counts plus inclusive and exclusive thread CPU cycles without changing
generated function bodies. `QueryThreadCycleTime` excludes scheduler/descheduling
time; nested dispatch intentionally accumulates inclusive time
in callers and callees; exclusive time subtracts child dispatch time through a
per-thread frame stack and is the primary CSV sort key.

Build the harness with:

```
set RECOMP_PROFILE=1
build-harness.bat
```

At normal process exit, `recomp-profile.csv` is written beside the executable with
`rva,hits,inclusive_cycles,exclusive_cycles,cycles_per_hit,exclusive_per_hit`. A snapshot is also written every
1,048,576 dispatches so bounded runs retain data. Set `RECOMP_PROFILE_INTERVAL` to
a smaller power of two (for example `1024`) for short startup scenarios. Use
automated, repeatable input
scenarios and compare the same scenario before/after every routine override. A C
override is accepted only after native/C behavioral checks and crash-free scenario
verification.

The harness uses `/O2 /arch:AVX2` by default on the current host. Set
`RECOMP_DEBUG=1` for `/Od`; changing the optimization/profile signature triggers a
clean object rebuild so stale flags cannot be mixed accidentally.

Run `build-selftest.bat`, then `profile_selftest.exe` to verify exact hit counts,
cycle accounting, nested-child subtraction, and CSV generation.

`resolve_address.exe <hex-address>` names a module/offset only for an address mapped
in its own current process. It cannot resolve historical addresses from another
process with a different ASLR layout.
