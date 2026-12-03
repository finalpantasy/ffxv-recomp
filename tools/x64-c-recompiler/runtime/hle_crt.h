#pragma once

/* hle_crt.h -- principled HLE redirect layer for the game's statically-inlined
 * MSVC C runtime (ucrtbase/vcruntime bodies compiled into .arch/.edata, which
 * are NOT PE imports and so are not covered by the harness's import forwarding).
 *
 * This replaces the ad-hoc FIX## intercept chain that had accreted at the top of
 * recomp_cpu_dispatch with one table-driven dispatch: inlined-CRT guest RVA ->
 * clean host-C implementation, the same pattern the harness already uses for the
 * 630 real imports and for _initterm/_initterm_e.
 *
 * Integration (see hle_crt.c header comment for the exact edit): call once near
 * the top of recomp_cpu_dispatch, in place of the removed FIX## blocks:
 *
 *     if (recomp_hle_try(cpu, target) == RECOMP_HLE_HANDLED) return;
 *
 * Depends only on recomp_cpu.h + the C standard library, so it builds both under
 * the external MSVC boot toolchain and under a plain `clang -fsyntax-only` check.
 */

#include "recomp_cpu.h"

/* Disposition of an HLE probe for one dispatch target. */
enum {
    /* Not fully emulated here: the dispatcher proceeds to its normal
     * skip-check + lifted/supp function lookup. A CONTINUE result MAY still
     * have mutated `cpu` (a pre-adjust hook, e.g. the argument parser). */
    RECOMP_HLE_CONTINUE = 0,
    /* Fully emulated here: registers and the guest stack are already adjusted
     * to match this CRT function's own `ret` / tail-`jmp` convention, so the
     * dispatcher MUST `return` immediately without running any body. */
    RECOMP_HLE_HANDLED  = 1
};

int recomp_hle_try(RecompCpu *cpu, uint64_t target);
