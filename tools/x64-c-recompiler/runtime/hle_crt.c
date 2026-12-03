/* hle_crt.c -- HLE redirect for the game's statically-inlined MSVC CRT.
 *
 * WHY THIS EXISTS
 *   The boot harness already HLEs the 630 PE imports (LoadLibrary/GetProcAddress
 *   forwarding) and emulates _initterm/_initterm_e. It does NOT HLE the CRT that
 *   the compiler inlined into .arch/.edata (ucrtbase/vcruntime bodies), because
 *   those are not imports. That inlined CRT is exactly where the boot stalls, and
 *   recomp_cpu_dispatch had grown ~7 ad-hoc `FIX##` band-aids that each
 *   hand-patched one inlined-CRT function. This file turns that pile into one
 *   principled, reviewable redirect, keyed by RVA.
 *
 * FAITHFUL MIGRATION -- these handlers reproduce the EXACT semantics (including
 * each one's stack convention, verified by the boot runs that reached dispatch
 * ~1.13M) of the blocks they replace:
 *
 *   always-fire full replacements (emulate body + `ret`, so rsp += 8):
 *     0x2e22468  _Init_thread_header          (was FIX36)
 *     0x2e22408  _Init_thread_footer          (was FIX36)
 *     0x560ef83  EnterCriticalSection wrapper (was FIX46, no-op)
 *     0x5b6b170  __local_stdio_printf_options (was FIX47)
 *     0x2df7df0  Win32-error -> CRT errno map  (was FIX51)
 *
 *   conditional poison-guard (fires ONLY on poisoned args; NO rsp adjust because
 *   these are `jmp [import_slot]` thunks -- the real import path, taken on valid
 *   args, balances the stack itself):
 *     0x2e538b4  memcpy thunk                 (was FIX72 + FIX143)
 *     0x2e538c0  memmove thunk                (was FIX143)
 *
 *   pre-adjust fall-through (mutates a register then lets the real lifted body
 *   run; returns CONTINUE, does NOT pop):
 *     0x4d1fa0   startup argument parser      (was FIX50)
 *
 * NOT MIGRATED: the FIX44/70/75/92/96 "-DIAG" blocks are pure tracing (they only
 * fprintf and fall through). Leave them in recomp_cpu_dispatch; they are not HLE.
 *
 * INTEGRATION (one edit in recomp_cpu_dispatch):
 *   1. #include "hle_crt.h"
 *   2. Delete the seven behavior-changing FIX blocks listed above (the memcpy
 *      guards ~L293-340 and the FIX36/46/47/50/51 blocks ~L442-556 in
 *      analysis/claude-review-20261124/recomp_runtime.c).
 *   3. In their place -- positioned AFTER the *-DIAG prints and BEFORE the
 *      recomp_is_skipped_rva() check, so diagnostics still observe the original
 *      register values -- insert:
 *          if (recomp_hle_try(cpu, target) == RECOMP_HLE_HANDLED) return;
 *   Net dispatch behavior is unchanged; the ad-hoc pile is now one clean layer.
 *
 * Depends only on recomp_cpu.h + stdlib. Flat host addressing: the harness maps
 * the guest image at its native VA, so (void*)(uintptr_t)guest_addr is a valid
 * host pointer inside these handlers.
 */

#include "hle_crt.h"

#include <stdint.h>
#include <string.h>

/* Set RECOMP_HLE_VERBOSE to 0 at build time to silence the first-N-calls traces
 * (kept from the original FIX blocks for parity). Logging is behavior-neutral. */
#ifndef RECOMP_HLE_VERBOSE
#define RECOMP_HLE_VERBOSE 1
#endif

#if RECOMP_HLE_VERBOSE
#include <stdio.h>
#define HLE_LOGN(counter, cap, ...)                                            \
    do {                                                                       \
        static volatile long counter = 0;                                      \
        if (++(counter) <= (cap)) {                                            \
            fprintf(stderr, __VA_ARGS__);                                      \
            fflush(stderr);                                                    \
        }                                                                      \
    } while (0)
#else
#define HLE_LOGN(counter, cap, ...) ((void)0)
#endif

/* ---- inlined-CRT guest RVAs (image-relative) ---------------------------- */
#define HLE_RVA_INIT_THREAD_HEADER      UINT64_C(0x2e22468)
#define HLE_RVA_INIT_THREAD_FOOTER      UINT64_C(0x2e22408)
#define HLE_RVA_ENTER_CRITICAL_SECTION  UINT64_C(0x560ef83)
#define HLE_RVA_LOCAL_STDIO_PRINTF_OPTS UINT64_C(0x5b6b170)
#define HLE_RVA_WIN32_TO_ERRNO          UINT64_C(0x2df7df0)
#define HLE_RVA_MEMCPY_THUNK            UINT64_C(0x2e538b4)
#define HLE_RVA_MEMMOVE_THUNK           UINT64_C(0x2e538c0)
#define HLE_RVA_ARG_PARSER              UINT64_C(0x4d1fa0)

/* Lowest plausible guest address. The image lives at 0x140000000, so anything
 * below 64 KiB is a null-based/garbage pointer, never a real guest address. */
#define HLE_GUEST_MIN                   UINT64_C(0x10000)
/* Non-canonical ceiling for a user-mode pointer (x86-64 48-bit VA). */
#define HLE_NONCANONICAL                UINT64_C(0x800000000000)
/* No legitimate config/registration string copy exceeds 1 MiB. */
#define HLE_MAX_SANE_COPY               UINT64_C(0x100000)

/* Emulate a normal `ret`: pop the call's pushed return address. */
static void hle_ret_pop(RecompCpu *cpu) { cpu->rsp += 8; }

/* -------------------------------------------------------------------------
 * _Init_thread_header / _Init_thread_footer  (was FIX36)
 *
 * MSVC thread-safe-static guards. The auto-skipper wrongly flagged them as
 * Denuvo stubs (they tail into the Denuvo-wrapped _Init_thread_lock), and
 * skipping them left the guard int stuck so magic-static init mis-sequenced and
 * the boot quietly ExitProcess(0)'d during _initterm. Emulate the single-
 * threaded protocol on the guard int in rcx: header claims 0 -> -1; footer
 * settles -> 1. Self-contained -- no dependency on the possibly-uninitialized
 * CRT _Init_thread_lock. ret convention: rsp += 8.
 * ------------------------------------------------------------------------- */
static int hle_init_thread_header(RecompCpu *cpu) {
    uint64_t g = cpu->rcx;
    if (g >= HLE_GUEST_MIN) {
        volatile int *pg = (volatile int *)(uintptr_t)g;
        if (*pg == 0) *pg = -1;
    }
    cpu->rax = 0;
    hle_ret_pop(cpu);
    return RECOMP_HLE_HANDLED;
}

static int hle_init_thread_footer(RecompCpu *cpu) {
    uint64_t g = cpu->rcx;
    if (g >= HLE_GUEST_MIN) {
        volatile int *pg = (volatile int *)(uintptr_t)g;
        *pg = 1;
    }
    cpu->rax = 0;
    hle_ret_pop(cpu);
    return RECOMP_HLE_HANDLED;
}

/* -------------------------------------------------------------------------
 * EnterCriticalSection wrapper 0x560ef83  (was FIX46)
 *
 * The Denuvo VM-mutation wrapper the EnterCriticalSection import slot routes
 * into at runtime; executing its ~50 KB lifted VM stub page-walks a null base
 * and spins (the engine thread-pool-init wall). On this single-threaded boot an
 * uncontended ECS is a no-op, and the target CS may never have been natively
 * initialized, so call nothing -- just emulate a successful return. ret: rsp+=8.
 *
 * FUTURE (needs RE): once the game's lock-init path is reversed, replace this
 * with a host EnterCriticalSection on a harness-owned CRITICAL_SECTION keyed by
 * the guest lock pointer, for correctness under real multithreading.
 * ------------------------------------------------------------------------- */
static int hle_enter_critical_section(RecompCpu *cpu) {
    cpu->rax = 0;
    hle_ret_pop(cpu);
    return RECOMP_HLE_HANDLED;
}

/* -------------------------------------------------------------------------
 * __local_stdio_printf_options 0x5b6b170  (was FIX47)
 *
 * The CRT helper every *printf_s wrapper calls to get the options-qword pointer.
 * Its `lea rax,[rip-disp]` resolves into .pdata (garbage as options), so native
 * vsprintf_s AVs and the game ExitProcess(1)'s during an error-log format. The
 * correct ucrtbase behavior is options == 0: return a pointer to a stable,
 * module-owned zero qword (same address every call so the rare
 * _set_printf_count_output write stays coherent). ret: rsp += 8.
 * ------------------------------------------------------------------------- */
static int hle_local_stdio_printf_options(RecompCpu *cpu) {
    static uint64_t options_value = 0;
    cpu->rax = (uint64_t)(uintptr_t)&options_value;
    hle_ret_pop(cpu);
    return RECOMP_HLE_HANDLED;
}

/* -------------------------------------------------------------------------
 * Win32-error -> CRT errno mapper 0x2df7df0  (was FIX51)
 *
 * A small mapper the recompiler left UNLIFTED (it ends in a computed `jmp rcx`
 * jump table). The harness exit(1)'d on the missing target -- that, not the
 * game, terminated the boot at ~dispatch 1.13M. The real caller (a
 * FindFirstFileA wrapper for GraphicsConfig.ini) has a graceful not-found
 * fallback that simply never ran. Reached both by a tail `jmp` and a normal
 * `call`; the terminal-ret convention (rax = result, rsp += 8) is correct for
 * both. Table decoded from the retail image: ECX 0..0xB7 -> signed EAX; `ja`
 * default and any unlisted index -> -14. Result written as 32-bit EAX
 * (zero-extended into RAX).
 * ------------------------------------------------------------------------- */
static int hle_win32_to_errno(RecompCpu *cpu) {
    uint32_t in = (uint32_t)cpu->rcx;
    int32_t out;
    switch (in) {
        case 0x00: out = 0; break;
        case 0x05: case 0x13: out = -1; break;
        case 0x02: case 0x03: case 0x35: out = -2; break;
        case 0x19: case 0x6E: case 0x83: case 0x84: out = -5; break;
        case 0x08: case 0x0E: out = -12; break;
        case 0x20: case 0x21: case 0x6C: out = -13; break;
        case 0x10: case 0x15: case 0xAA: out = -16; break;
        case 0x50: case 0xB7: out = -17; break;
        case 0x42: out = -18; break;
        case 0x0F: case 0x37: out = -19; break;
        case 0x90: out = -20; break;
        case 0x0C: case 0x0D: case 0x57: case 0x7B: out = -22; break;
        case 0x12: out = -23; break;
        case 0x04: out = -24; break;
        case 0x27: case 0x70: out = -28; break;
        case 0x71: out = -34; break;
        case 0x18: out = -38; break;
        case 0x01: case 0x0B: case 0x32: out = -40; break;
        case 0x91: out = -41; break;
        default: out = -14; break;
    }
    cpu->rax = (uint64_t)(uint32_t)out;   /* mov eax,imm zero-extends into rax */
    hle_ret_pop(cpu);                      /* emulate the mapper's terminal ret */
    return RECOMP_HLE_HANDLED;
}

/* -------------------------------------------------------------------------
 * memcpy / memmove thunk poison-guard 0x2e538b4 / 0x2e538c0  (was FIX72+FIX143)
 *
 * Both are `jmp [import_slot]` thunks; ABI rcx=dst, rdx=src, r8=len. Base-
 * confusion in the config/registration string builders delivers a null-based
 * src (null_base + small member offset), a near-(-1) sentinel src, or a
 * heap-pointer-as-length; the native copy then walks wild memory, the VEH
 * exec-heals it byte by byte, and the boot either spins (watchdog ~1.13M) or
 * dies at teardown. The builders pre-init dst as an empty SSO string, so
 * skipping a poisoned copy leaves a VALID empty std::string the teardown can
 * destruct cleanly. On poisoned args: return dst in rax and signal HANDLED,
 * WITHOUT touching rsp (the thunk never ran its tail-jmp, and the real import's
 * own `ret` convention does not apply to the skipped path). On sane args: return
 * CONTINUE so the dispatcher falls through to the real import path untouched.
 *
 * Poison test (FIX143 superset, covers FIX72's null-src case for both thunks):
 *   dst is a real pointer AND (src null-based OR src non-canonical OR len absurd)
 * ------------------------------------------------------------------------- */
static int hle_copy_thunk_guard(RecompCpu *cpu, uint64_t target) {
    uint64_t dst = cpu->rcx, src = cpu->rdx, len = cpu->r8;
#if !RECOMP_HLE_VERBOSE
    (void)target;   /* only read by the trace log, which is compiled out here */
#endif
    int poisoned = (dst >= HLE_GUEST_MIN) &&
                   (src < HLE_GUEST_MIN ||
                    src >= HLE_NONCANONICAL ||
                    len > HLE_MAX_SANE_COPY);
    if (!poisoned) return RECOMP_HLE_CONTINUE;  /* valid copy: real import path */
    HLE_LOGN(g_copy_guard, 32,
             "HLE copy-guard skip poisoned tgt=0x%llx dst=0x%llx src=0x%llx len=0x%llx\n",
             (unsigned long long)target, (unsigned long long)dst,
             (unsigned long long)src, (unsigned long long)len);
    cpu->rax = dst;                 /* memcpy/memmove ABI: return dst */
    return RECOMP_HLE_HANDLED;       /* NO rsp adjust -- see block header */
}

/* -------------------------------------------------------------------------
 * Startup argument parser 0x4d1fa0  (was FIX50) -- PRE-ADJUST, FALL THROUGH
 *
 * The parser loops over argv[i]; one argv entry is NULL (a count/vector
 * mismatch), so it dereferences [NULL] every iteration -- the infinite null-src
 * copy loop that froze dispatch at ~1.13M. For a no-launch-flag boot the correct
 * behavior is zero args. The caller at 0x4d3b7e returns to 0x4d3b83; for that
 * caller only, zero the count (edx) so the parser takes its existing zero-count
 * branch around the loop. We do NOT stub the function -- it runs normally with
 * count 0 and pops its own return address -- so this returns CONTINUE and never
 * touches rsp. Other callers (valid args) are untouched.
 * ------------------------------------------------------------------------- */
static int hle_arg_parser_preadjust(RecompCpu *cpu) {
    uint64_t return_rva = 0;
    memcpy(&return_rva, (const void *)(uintptr_t)cpu->rsp, sizeof(return_rva));
    if (return_rva == UINT64_C(0x4d3b83)) {
        cpu->rdx = 0;
        HLE_LOGN(g_arg_parser, 4,
                 "HLE arg-parser count zeroed (caller 0x4d3b83)\n");
    }
    return RECOMP_HLE_CONTINUE;      /* let the real lifted body run with edx=0 */
}

/* ------------------------------------------------------------------------- */
int recomp_hle_try(RecompCpu *cpu, uint64_t target) {
    switch (target) {
        case HLE_RVA_INIT_THREAD_HEADER:      return hle_init_thread_header(cpu);
        case HLE_RVA_INIT_THREAD_FOOTER:      return hle_init_thread_footer(cpu);
        case HLE_RVA_ENTER_CRITICAL_SECTION:  return hle_enter_critical_section(cpu);
        case HLE_RVA_LOCAL_STDIO_PRINTF_OPTS: return hle_local_stdio_printf_options(cpu);
        case HLE_RVA_WIN32_TO_ERRNO:          return hle_win32_to_errno(cpu);
        case HLE_RVA_MEMCPY_THUNK:
        case HLE_RVA_MEMMOVE_THUNK:           return hle_copy_thunk_guard(cpu, target);
        case HLE_RVA_ARG_PARSER:              return hle_arg_parser_preadjust(cpu);
        default:                              return RECOMP_HLE_CONTINUE;
    }
}

/* =========================================================================
 * FRONTIER -- clean-room handlers for Wall A and Wall B.  NOT YET ENABLED.
 *
 * These are the next inlined-CRT functions to HLE, but their ABIs are not yet
 * reverse-engineered, so they are compiled out (`#if 0`) and are NOT wired into
 * recomp_hle_try. Enabling either one before its ABI is confirmed AND its C
 * behavior is differential-tested against the lifted original would regress the
 * boot. Each needs: (1) exact parameter/return registers and stack convention;
 * (2) a clean-room host implementation (no pasted decompiled source); (3) a
 * dispatch-counter window + register dump proving the replacement matches the
 * original's observable effects at the fault site.
 * ========================================================================= */
#if 0
/* WALL A -- CRT environment-block walk (fn_d94c50 and its producers
 * fn_2dbba80 / fn_2dbbb50). A copy/SSE leaf dereferences the value
 * 0xffffffff00000008 as an address while walking the environment block. RE
 * TODO: determine whether 0xffffffff00000008 is (a) a lifter zero-extension bug
 * on a 32-bit write, or (b) a legitimately packed field the walk never expects
 * as a pointer. Then HLE a clean host environment query (fixed, minimal env:
 * the few vars the boot reads) that returns well-formed entries and never
 * produces that sentinel. Convention: TBD. */
static int hle_env_walk(RecompCpu *cpu) {
    (void)cpu;
    return RECOMP_HLE_CONTINUE;
}

/* WALL B -- game region allocator (fn_2dbba80 / fn_2dbbb50). Faults on a
 * sub-64 KiB page-backing reservation gap (GetLastError 487, the 64 KiB
 * allocation-granularity boundary). RE TODO: reverse the allocator's request
 * ABI (rcx=this/size, rdx/r8=params per the FIX75-DIAG probe) and its expected
 * return shape, then HLE a clean host allocator (VirtualAlloc/HeapAlloc-backed)
 * honoring 64 KiB granularity, so reservations never straddle the gap.
 * Convention: TBD. */
static int hle_region_alloc(RecompCpu *cpu) {
    (void)cpu;
    return RECOMP_HLE_CONTINUE;
}
#endif /* frontier */
