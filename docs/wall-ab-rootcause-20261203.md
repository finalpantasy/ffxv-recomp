# Walls A & B — reverse-engineered root cause (2026-12-03)

**Verdict: Walls A and B are one bug** — a mis-lifted 64-bit base/pointer value
whose **high dword is corrupted to `0xffffffff`** (the `-1`/`-2` sentinel family).
It surfaces in the CRT environment / registration-string setup at dispatch
~1,035,368 and persists as the err-487/87 heal-FAILED storm through ~1.11–1.13M.
Fixing the one computation should drop both walls; no further reactive runtime
band-aid can cure Wall B (proven below).

Evidence base: live runtime `generated/runtime-oep/harness.c` + newest lifted
runs `run.envtrace.err.txt` / `run.c224.err.txt` / `run.c218.3.err.txt` (today).

---

## Important correction to prior notes

- The `analysis/claude-review-20261124/` runtime (and the HLE layer I drafted
  from it in `tools/x64-c-recompiler/runtime/hle_crt.*`) is a **stale snapshot**.
  The live boot runtime is `generated/runtime-oep/` and already carries FIX48,
  FIX78, FIX87/88, FIX96, FIX109, FIX114, FIX118, **FIX120–129**. Do **not** wire
  the drafted `hle_crt.c` into the live runtime as-is — it predates these. Treat
  it as the *pattern* for a principled layer; re-derive the table against the live
  dispatcher before use.
- Earlier this session I briefly read the renderer progress ("TurfEffects …
  format not supported") as the lifted frontier. It is **not** — that line is the
  **debugger/retail track** (`retail-contained-late-*.log`). The **lifted (Track A)
  recomp** still dies at the Wall A/B region.

---

## Wall A — the `0xffffffff00000008` deref (env/registration walk)

**Where.** Dispatch chain at the poison (newest first):
`fn_d94c50 → fn_8867fa0 → fn_2dbbb50 → … → fn_d951a0 → fn_8868a60 → fn_2dbba80`.
`fn_d94c50` is innermost. The data being processed is the environment/registration
block — `FIX126` dumped the table and it decodes to ASCII env/API names
(`table[14..15]` → `USERDOMAIN_ROAMI…`, `table[6..]` →
`GetNumberOfHighlightsInGroupRequest`).

**What.** `FIX126` extent over 128 entries: `valid=117 poison=0 zero=11
firstSentinelIdx=-1` → the sentinel is **computed, not read from a table
terminator**. The producer trace (`FIX121`) caught it stored in a struct:

```
[struct+0x18]=0x7ff6fde9c95f -> real 0x7ff83de9c95f   (CONFUSED-PTR: high dword off by 0x2_00000000)
[struct+0x20]=0xffffffff00000008   <-- the sentinel
[struct+0x24]=0xffffffff            (adjacent -1 field)
[struct+0x28]=0x641a80              (guest code RVA)
[struct+0x30]=0x8235b32             (guest code RVA)
```

`struct+0x28/0x30` are **guest function pointers** → this struct is a
vtable/functor table, and one slot (`+0x20`) is corrupted.

**Low dword is legitimate.** `0x8` equals the `rdx=0x8` count passed to the
allocator `fn_2dbba80` at the same dispatch (`FIX75-DIAG target=0x2dbba80
disp=1035358 rcx=0x20 rdx=0x8`). So the value "8" is a real count/index; only the
**high dword `0xffffffff` is spurious**.

**Fault + symptom.** The corrupted value is used as a code/data pointer. The
faulting rip resolves (via `harness.map`, base `0x140000000`) to RVA `0x36359da`
— **past all mapped lifted-function symbols**, i.e. execution ran off into
BSS/arena memory (`FIX78` "native spin"). So the corruption reaches a **call
target / return address**, not just a data load — consistent with the corrupted
vtable slot above. `FIX122` masks the high dword (`0xffffffff00000008 → 0x8`) and
retries; that advances dispatch but is a symptom mask, not a cure (0x8 is still
not the intended pointer).

---

## Wall B — the err-487 heal-FAILED storm (arena allocator)

**Same corruption, allocator side.** The project's own `FIX123` analysis
(`harness.c:926-938`) already concluded it: the failing pages are
`State=MEM_FREE`, `RegionSize 0x1000–0x9000` — **sub-64 KiB free gaps wedged
between committed pages**. `MEM_RESERVE` is 64 KiB-granular, so reserving such a
gap straddles committed neighbors → **err 487**. Therefore **no reactive runtime
reserve can back them** (FIX114b and FIX123 both tested → reverted). The arena
must be reserved *whole, before* the allocator scatters its commits.

**The guest's own 512 MiB reserve runs but lands wrong.** `fn_d082500` *is*
reached (27× in the newest run) and *is* called with the 512 MiB size
(`d082500 entry … r9 0x20000000`). So the reservation is **not missing — it lands
at a wrong base** (the same high-dword corruption), so the allocator's later
commits fall outside it and fragment. This matches the `FIX120-DIAG` fault family
(`0xffffffff00000008`, `0xffffffff00000000`, `0xfffffffffffffffe`,
`0xffffffffffffffff`) mixed with real-but-fragmented arena addresses
(`State=MEM_RESERVE RegionSize≈4 GiB AllocBase=0x2105fb20000`).

---

## Root-cause hypothesis (one bug, not yet pinned to a source line)

A lifted operation yields a 64-bit value with a **stale `0xffffffff` high dword**
where it should be zero (or a real high dword). The low dword is correct. Leading
candidates, in order:

1. **64-bit read over a 32-bit field.** `[struct+0x20]` holds a 32-bit `int`
   (value 8); the adjacent `[struct+0x24]` is an unrelated `-1`. The original code
   reads `mov eax,[.. +0x20]` (→ 8, zero-extended); the lifter emitted
   `read64(..+0x20)` → `0xffffffff00000008`. (Read-side width bug.)
2. **32-bit store that the consumer reads as 64-bit** — mirror of (1): a
   `write32` left the high 4 bytes stale, a later `read64` picks them up.
3. **A specific opcode the lifter sign-/garbage-extends.** The generic register
   writes *do* zero-extend (`rX = (uint32_t)(...)` promotes correctly — see
   `fn_d94c50_cpu.c:197,205,228`), so this is a **specific instruction/addressing
   form**, not the generic path. `movsxd`/`cdqe` on a value that should stay
   unsigned, or a 32-bit `lea`/`sub` whose result is used as a 64-bit pointer, are
   the suspects.

The `CONFUSED-PTR` (high dword off by exactly `0x2_00000000`) points at (1)/(2):
the arena lives >4 GiB in the recomp, so a value that round-trips through a
32-bit-width access loses/garbles the high dword — a width bug, exposed because
the harness places guest memory above 4 GiB (`harness.c:79`).

---

## Decisive next step (pins it in one instrumented run)

The runtime masks make this hard to see end-to-end; pin the **producer** instead:

1. In the live harness, extend the `FIX121` producer trace to log the **guest rip
   of the store** that writes `0xffffffff` into `[struct+0x24]` (or the 64-bit
   read of `[struct+0x20]`). That rip → `supp/fn_<rva>_cpu.c` names the exact
   lifted line.
2. Inspect that line in the lifted C and the matching bytes in `ffxv_s.exe`
   (`.arch` is plaintext — disassemble the guest instruction directly). Confirm
   width mismatch vs. the original.
3. **Fix at the lifter** (`lift.py` codegen for that instruction form): emit the
   correct access width / zero-extension. This is the permanent fix; retire
   FIX122 (high-dword mask) and let `fn_d082500`'s 512 MiB reserve land correctly,
   which should also clear Wall B's fragmentation.

**Verification (the "checked by").** Rebuild (MSVC) and run the boot march with
FIX122 and the FIX118 reactive reserves **disabled**. Success = dispatch advances
past ~1,130,118 with **no `0xffffffff…` faults** and **no err-487 storm**, i.e.
the guest allocator backs its own arena. Keep differential tests green for every
touched lifted function.

---

## Status

- Root cause characterized and unified across both walls with primary evidence.
- Exact mis-lifted instruction **not yet pinned to a source line** — needs the one
  instrumented producer-trace run above (could not be done here: boot build is
  external MSVC, and the run must reach ~1.03M dispatches).
- Current runtime mitigations (FIX118/120/122) advance the boot but mask, not
  cure; Wall B cannot be cured reactively (proven).
