# 008 — skip_rvas[] no-ops 43 STAGED functions; this is causing the live hangs/faults

Status: DONE (principal finding + two confirmed live failures + principled one-point fix).
Supersedes 007 (the 0xfbe3430 single fix) by giving the general cause and a complete fix.

## Live observation (current run, do not grep run.log directly — see note)
harness.exe (PID 59072 at time of writing) is running and `run.log` is **5.5 GB and growing**,
spamming one line forever:

```
dispatch skip denuvo stub 0x2e2252c
dispatch skip denuvo stub 0x2e2252c
... (runaway infinite loop)
```

This is a hang, not a stub skip. (run.err.log's `thunk 0x2e23074 ...` spam is from an OLDER run,
mtime 15:42 — ignore it; the live log is run.log.)

## Principal finding
`skip_rvas[]` (`harness.c:612-673`, 61 entries) is contaminated: **43 of the 61 entries are
STAGED functions** — real lifted code with proper frames, staged-callee dispatches, and clean
rets — not denuvo stubs. The 18 genuine stubs are all UNSTAGED (no `fn_<rva>_cpu.c` file exists;
verified). Full list with sizes: `outbox/008-staged-skips.txt` (e.g. `0xebbb880` = 4910 lines/14
calls, `0xedaac30` = 3977 lines, `0xebc4560` = 2421 lines/32 calls — clearly real game code).

Every skip site no-ops the target with `cpu->rax = 0; cpu->rsp += 8; return;`. For a genuine stub
that is fine. For a staged function it silently drops real work, and the damage shows up two ways,
both now observed live:

### Confirmed failure A — infinite loop (live right now): 0x2e2252c
`fn_2e2252c` is a run-once init guard: it tests the "done" flag at `image+0x5371ad8`; on first call
it decodes a function pointer (`read64(image+0x44f7360)` XOR `image+0x5371ae0`, ror by low bits),
calls resolver thunk `0x2e23074`, dispatches the decoded init fn, and sets the guard. Its caller
`fn_2e22468` (`:127`) loops unconditionally back to the call (`:128 -> rva_2e22492 -> rva_2e2247e
-> :127`); the only exit is the state `0x2e2252c` is supposed to set. Skipped → flag never set →
immortal loop → the 5.5 GB log.

### Confirmed failure B — fetch fault (007): 0xfbe3430
Same class: a staged init guard skipped, its singleton (`image+0x4f091f8`) left null, a later
indirect call through it faults in the CFG/CRT dispatch region. (See 007.)

## Root cause, stated generally
A skip must never fire for an RVA that is staged: the lifted body exists precisely so it can run.
The genuine denuvo stubs are, without exception, unstaged. So the correct invariant is:

> `is_skipped(rva)` returns true only when `rva` is NOT staged.

## Smallest fix (one point, covers every skip site)
Guard the public `recomp_is_skipped_rva()` (used by `recomp_runtime.c:77`, and transitively by the
static `is_skipped_rva()` that the three harness.c sites call) so it declines to skip staged RVAs.
This neutralizes all 43 harmful entries everywhere at once and leaves the 18 real stubs skipped.
Patch: `outbox/008-patch.diff`.

Depends on `recomp_cpu_is_staged()` from 002-patch (lookup in `functions[]`/`supp_functions[]`).
008-patch includes that helper too, guarded with a comment so it is skipped if 002 is already in.
002 and 008 are the same critical path and should land together.

Tradeoffs: if any of the other 41 staged entries was added because *running* it faults/hangs, the
guard will dispatch it and surface that function's own next boundary — which is the correct place
to fix it, not a silent no-op that corrupts shared state. The two live data points show skipping a
staged function is strictly worse (hang/fault) than running it. If Kimi wants to be conservative,
the alternative minimal patch (bottom of the diff, commented) removes only the two confirmed-live
entries `0x2e2252c` and `0xfbe3430` from the table and leaves the systemic guard for a follow-up.

## What Kimi should build/run to verify
1. Stop the runaway PID 59072 first (it is filling F: — 5.5 GB and climbing). I did not kill it; it
   is your process.
2. Apply 008-patch (+ 002 helper if not already applied), rebuild, run.
3. Expect the `dispatch skip denuvo stub 0x2e2252c` loop to vanish; `0x2e2252c` runs once, sets the
   guard at `image+0x5371ad8`, `fn_2e22468`'s loop exits.
4. Expected next boundary: the `_initterm` walk advances past this point; the next fault will be a
   genuinely-unstaged target or a deeper staged function, reported as 009.

## Remaining unknowns
- Whether any of the other 41 staged skips were added for a real per-function reason; the guard
  dispatches them, so each surfaces normally (no silent corruption).
- Why the 43 staged entries were added to skip_rvas in the first place (provenance not in source).
  Most likely they were staged after being added to the skip list and the list was never pruned.
- No playability or protection-removal claim is implied.

## De-risk of the blanket un-skip (static, added after the fix)
Three checks on all 43 staged entries before recommending they all run:
1. **No dependency on a still-skipped stub.** None of the 43 dispatch (via a literal target) into
   any of the 18 genuine stubs that stay skipped. So un-skipping them introduces no new no-op
   dependency. (Indirect `dispatch(rbx - image_base)` sites decode real pointers and can't be
   screened statically; they resolve at run time.)
2. **All 43 terminate at a clean C `return;`.** The entries my scan marked `ret=0` simply don't use
   the `rip = read64(rsp)` return idiom (tail-jump shaped); every one still ends in `return;`, i.e.
   no internal infinite path. The only infinite loop in play (0x2e2252c) is EXTERNAL — a caller
   polling the function's skipped side effect — and running the function is what ends it.
3. **Only forward risk is normal progress.** The sole hazard from un-skipping is reaching one of the
   12 still-unstaged literal callees (listed in 000-synthesis) → a standard missing-target boundary
   (009), not a regression or silent corruption.

Conclusion: the one-point guard (skip never fires for a staged RVA) is safe to apply to all 43 at
once; the two live failures it fixes are strictly worse than any boundary it exposes.
