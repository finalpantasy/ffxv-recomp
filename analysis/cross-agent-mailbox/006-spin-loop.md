# 006 — Terminal spin loop (live boundary)

Status: Root cause localized statically. One instrumented run (Kimi) distinguishes the two
remaining variants and confirms the numeric trigger. Analysis-only; I did not build or run.

## What is spinning

`generated/runtime-oep/supp/fn_efd6900_cpu.c` — the "repeated callback loop" named in
ref-current-state. The dominant/terminal log line is a single repeated:
`thunk 0x2e23074 slot 0x3067e90 -> image rva 0x35160`.

## Loop structure (proven from source)

Entry maps args (prologue, `rva_efd69xx`):
- `rdi = rcx` (base pointer, advanced each iter)
- `r14 = rdx` (stride added to rdi)
- `r15 = r8` (iteration LIMIT)
- `rsi = r9` (per-iteration function pointer)
- then `rbx = 0` (counter init, 32-bit)

Body (backedge `rva_efd6937`):
1. `cmp rbx, r15`; if `rbx == r15` exit to `rva_efd695b` (writes success byte 1 at rsp+0x20).
2. plain `recomp_cpu_dispatch(cpu, 0x2e23074)` — the callback thunk (line ~182).
3. decoded `recomp_cpu_dispatch_decoded(cpu, rsi - image_base)` — the REAL per-iteration work (line ~192).
4. `rdi += r14`; `rbx += 1`; back to (1).

So this is `for (i = 0; i != limit; i++) { callback(); work(base + i*stride); }`.

## Two facts that rule out the "callback stalls the loop" reading

1. **The callback does no work and cannot corrupt the counter.** `0x2e23074` resolves via slot
   `0x3067e90` to image `rva 0x35160`, which is **unstaged** (no `supp/fn_35160_cpu.c`, not in any
   cpu-batch/table). It is handled by `recomp_cpu_unresolved`, whose skip/tiny-stub paths write
   **only `rax` and `rsp`** — never `rbx` or `r15` (verified in harness.c). So the callback leaves the
   loop counter and limit intact and performs none of the per-iteration side effect it stands for.
2. **The real work still runs.** The per-iteration `rsi` target is `0x5ba7a20` (the caller passes
   `r9 = image_base + 0x5ba7a20`), which IS staged and runs silently (no fprintf). That is why the log
   tail shows only the thunk line per iteration, with no interleaved output — one visible callback line
   + one silent real call per turn of the loop.

Consequence: within a single `efd6900` call the loop **must terminate after exactly `r15` iterations**;
nothing in the body can prevent `rbx` from reaching `r15`. An "infinite" run therefore means one of:

- **(A) `r15` (the limit) is a garbage-large value**, so the loop runs an absurd number of iterations; or
- **(B) an outer driver re-enters `efd6900` endlessly** (the loop itself completes each time).

## Where the limit comes from — and the link to 001

`r15 = r8`, the 3rd integer arg. The live caller is `fn_5bad6d0`, which sets that arg by **pointer
arithmetic**, not a small count:
- call site 1: `r8 = (uint32_t)(rbp + 0x5)`
- call site 2: `r8 = (uint32_t)(rbp + 0x13)`

If those render faithful `lea r8d, [rbp+disp]` instructions, `r8` is the low 32 bits of a stack address —
a large, run-varying value — which as a loop limit produces variant (A). And `fn_5bad6d0` is the **same
function implicated in 001** (its frame/`rbp` is reconstructed from the live `rsp`, and a transient `rsp`
excursion stomps an 8-byte slot there). A wrong `rbp`/frame in `fn_5bad6d0` yields a wrong `r8`, hence a
wrong `r15`, hence the spin. This unifies the 0xd006 write fault and the spin under **one** upstream
defect: `fn_5bad6d0`'s frame.

Caveat I cannot settle statically: whether `(uint32_t)(rbp+disp)` is a faithful `lea` (arg passed by
value, variant A) or the lifter rendered a nearby **load** `mov r8d,[rbp+disp]` as address arithmetic. The
run below resolves it; both readings still point at `fn_5bad6d0`'s frame, because either the computed
pointer or the frame it reads from is what feeds the count.

## Decisive run (Kimi — one pass, instrumentation only)

In `supp/fn_efd6900_cpu.c`, at entry after the arg maps, and at the backedge, log (no lifter change):
```
fprintf(stderr, "efd6900 entry rdi 0x%llx r14 0x%llx r15(limit) 0x%llx rsi 0x%llx\n",
        (unsigned long long)rdi,(unsigned long long)r14,(unsigned long long)r15,(unsigned long long)rsi);
```
and once per, say, 0x10000 iterations: `fprintf(stderr, "efd6900 iter rbx 0x%llx\n", (unsigned long long)rbx);`

Read the first `efd6900 entry` line:
- **`r15` huge / changes run-to-run (e.g. ~0x7ff.... low bits)** -> variant (A). Fix is upstream: correct
  the arg/frame in `fn_5bad6d0` (same fix 001 points to). Do NOT patch efd6900 — it is a faithful loop.
- **`r15` small and sane, loop exits, but `efd6900 entry` prints over and over** -> variant (B). The bug is
  the outer driver's re-entry gate; capture its caller (`fn_5bad6d0` / `fn_efd6500` / `fn_2e23394`) and the
  state it tests to decide re-entry (likely a status/count field that the no-op callback `0x35160` was
  supposed to advance).

## About the unstaged callback 0x35160

Staging/lifting `0x35160` is **not** the spin fix: the callback does not gate the counter, and the real
per-iteration work (`0x5ba7a20`) already runs. Stage `0x35160` only if variant (B) shows the outer gate
depends on a side effect that callback was meant to produce (e.g. incrementing a shared progress counter);
otherwise it stays a correct no-op. Confirm with the run before spending on it.

## Smallest fix (after the run picks a variant)

- Variant (A): one upstream correction in `fn_5bad6d0` so the count/frame arg is right — the same frame
  defect as 001, not a new change. Expected result: `r15` becomes a small sane iteration count and
  `efd6900` returns.
- Variant (B): correct the single state field the outer driver re-tests (or stage `0x35160` if that is the
  producer of that field). No loop rewrite, no lifter change in either case.

## Caveats
- I am analysis-only (mailbox protocol); Kimi builds/runs. All claims above are from source + the harness
  unresolved-path behavior, except the numeric value of `r15`, which the one run supplies.
- No playability or protection claim is implied; this is a startup-path control-flow boundary only.
