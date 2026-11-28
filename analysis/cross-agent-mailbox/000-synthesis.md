# 000 — Synthesis & live roadmap (updated to the 19:36 run)

Analysis-only; nothing built or run here (Kimi executes). Updated after watching the live run move.

## Where the live run actually is (19:36, harness PID 59072)
- 002 ctor-walk fix is WORKING: `_initterm` now runs far past the old abort (reached ctor 0x55ac990).
- 006 spin is GONE.
- Current state: **runaway infinite loop**, run.log 5.5 GB and growing, spamming
  `dispatch skip denuvo stub 0x2e2252c`. (F: has 1.7 TB free — wasteful, not yet a disk threat.
  run.err.log's thunk spam is an OLD run; ignore it.)

## The one thing to fix now — 008 (supersedes 007)
`skip_rvas[]` contains **43 STAGED functions** (real lifted code), not denuvo stubs. No-op'ing them
is the cause of the live failures:
- **0x2e2252c** (staged run-once init guard) skipped → caller `fn_2e22468` polls its unset flag
  forever → the 5.5 GB loop (live now).
- **0xfbe3430** (staged init guard) skipped → null singleton → CFG/CRT fetch fault (007's boundary).
The 18 genuine stubs are all UNSTAGED (no lifted file). Fix = one guard in `recomp_is_skipped_rva`:
return 0 for any staged RVA (`008-patch.diff`, needs 002's `recomp_cpu_is_staged`). This clears all
43 at every skip site at once and leaves the 18 real stubs skipped. Full list: `008-staged-skips.txt`.

## Recommended order for Kimi
IMPORTANT correction (verified against live source 19:4x): the `_initterm` walk already runs past
the old `exit(1)` because you replaced it with the byte-decoder in `recomp_cpu_unresolved` — NOT
because 002-patch was applied. `recomp_cpu_is_staged` is absent from the source. So:
1. Stop the runaway PID 59072 (your process; I did not touch it).
2. Apply **008-patch** (all three hunks — it defines `recomp_cpu_is_staged` itself). Do NOT also
   apply 002-patch; its walk goal is already met. Rebuild; run. 008 fixes BOTH the dispatch skip
   (`dispatch skip denuvo stub 0x2e2252c`, the live loop) AND the ctor-walk skip
   (`emulated_initterm` also calls `is_skipped_rva`), since staged ctors in the 43 were being
   skipped too.
3. **001** frame probe (`RECOMP_RSP_PROBE=1`) + `fn_5bad6d0` slot-watch — the 0xd006 stomp
   (intermittent; may already be masked). Robustness.
4. **005 P1** ABI fixes (TEB StackBase/StackLimit switch + 16-align + entry assert) before any
   deeper native call with a large frame. Robustness.
5. **003** skip-table cleanup is now largely subsumed by 008; keep its stack-balance assertion.
6. **004** is tooling, not a blocker. 002-patch is superseded (walk already completes); its
   ctor-staging list may still help stage the 12 next callees below.

## Live progression observed (19:36 -> 19:54) and division of labor
Watching the live run across Kimi's rebuilds:
- 19:36: runaway loop on skipped staged `0x2e2252c` (5.5 GB log). Kimi stopped it; log reset.
- 19:47: fault in native `_aligned_free` via `0xfbde070 -> 0x2dbbb50` on a stale captured singleton
  (`0x4f09240`), deleter global `0x4f5b868` null -> **009** (result + `009-patch.diff`: skip native
  free of image-range pointers).
- 19:53: `missing target 0x55acee0` (unstaged ctor). Kimi's 19:54 build already registered
  `fn_55acee0_cpu` -> this boundary is self-resolving as Kimi stages ctors.

**Division of labor is now clear.** Kimi is staging missing ctors in real time, one per rebuild,
faster than per-boundary analysis adds value. The durable analysis contribution is the SYSTEMIC
issues Kimi would otherwise rediscover the slow way:
- **008** — skip_rvas[] no-ops 43 staged functions (the 0x2e2252c hang, 0xfbe3430 fault). One-point
  guard. Not yet applied in Kimi's builds (verified 19:54).
- **009** — stale captured `.data` singletons handed to native free/_aligned_free (task-004 class).
  Image-range free guard. Not yet applied.
Apply those two and the class of hangs/faults they cover stops recurring, independent of the ctor
staging grind.

## Earlier predicted set (still valid as staging targets)
Once the 43 run, these 12 literal callees of theirs are still UNSTAGED and will hit
`recomp_cpu_unresolved`/missing-target (except 0x2e23074, the resolver thunk, already handled via
slot 0x3067e90 -> image rva 0x35160):
`0x2d614a0 0x2dbe700 0x2e538e4 0xbaf42a8 0xcabb5be 0xed7d5e0 0xed7ec50 0xed7f010 0xed7f6d0
0xede1120 0xf1b0000`. The `0xed7d5e0/ec50/f010/f6d0` cluster looks like one vtable family — stage
them together. (Indirect `dispatch(rbx - image_base)` sites can't be predicted statically; they
surface at run time.)

## Confirmed vs hypothesis
Confirmed from source + live log: the 43-staged-skip contamination, the two failure mechanisms
(0x2e2252c hang, 0xfbe3430 fault), the 18 stubs being unstaged, the 12 unstaged next-callees.
Hypothesis needing a run: that un-skipping all 43 clears cleanly rather than surfacing a per-function
boundary deeper in (expected and correct if so). No playability or protection-removal claim.
