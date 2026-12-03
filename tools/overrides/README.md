# Profiled C routine overrides

Overrides are opt-in and must be justified by a repeatable dispatcher profile.

Build the harness with:

```
set RECOMP_PROFILE=1
set RECOMP_OVERRIDES=1
build-harness.bat
```

Changing the override state rebuilds only the dispatcher/override objects; changing
optimization or profiling flags triggers the appropriate object rebuild. Preserve a
baseline CSV and run the same scripted-input scenario before comparing results.

## `0x890f0e0`

Advances a linked object's current node, increments its 32-bit counter, preserves the
original stack return contract, and dispatches `0x890f7d0` when initialization is
required. Architectural outputs include the current node in `RAX`, next node in
`RDX`, restored `RBX`, final `ZF`, and updated stack/object memory.

Before integration, the C override passed 10,000 `/O2 /arch:AVX2` differential cases
against the lifted reference, including 5,000 null-initialization cases. The test
compared the full CPU state, flags, stack bytes, object bytes, helper-call path, and
return stack pointer. Runtime acceptance additionally requires the same early-game
scenario to advance without a new crash; differential tests alone are not a runtime
correctness claim.
