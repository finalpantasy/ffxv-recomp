/* debugger.c -- mini debugger for harness/game exes (2026-11-22, 2026-11-30).
 *
 * Catches deaths a harness cannot explain from the inside (fastfail bypasses
 * VEH/atexit/UEF), names the caller of any clean ExitProcess path, and traces
 * CreateFileW paths (what does the game read right before it quits?).
 *
 * Techniques: DEBUG_PROCESS event loop, int3 breakpoints planted on module
 * load (base from LOAD_DLL), trap-flag single-step + re-arm for hot
 * breakpoints, dbghelp module/symbol resolution, StackWalk64 with module
 * names. No windows: CREATE_NO_WINDOW, BelowNormal child.
 *
 * Usage: debugger.exe target.exe
 */
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

static void log_stack(HANDLE hProcess, HANDLE hThread, const CONTEXT *ctx)
{
    STACKFRAME64 frame;
    int i;
    memset(&frame, 0, sizeof(frame));
    frame.AddrPC.Offset = ctx->Rip;
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Offset = ctx->Rbp;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Offset = ctx->Rsp;
    frame.AddrStack.Mode = AddrModeFlat;
    for (i = 0; i < 24; i++) {
        if (!StackWalk64(IMAGE_FILE_MACHINE_AMD64, hProcess, hThread, &frame,
                (CONTEXT *)ctx, NULL, SymFunctionTableAccess64, SymGetModuleBase64, NULL)) break;
        if (!frame.AddrPC.Offset) break;
        {
            IMAGEHLP_MODULE64 mod;
            memset(&mod, 0, sizeof(mod));
            mod.SizeOfStruct = sizeof(mod);
            if (SymGetModuleInfo64(hProcess, frame.AddrPC.Offset, &mod)) {
                const char *slash = strrchr(mod.ImageName, '\\');
                fprintf(stderr, "    [%d] %s + 0x%llx\n", i,
                    slash ? slash + 1 : mod.ImageName,
                    (unsigned long long)(frame.AddrPC.Offset - mod.BaseOfImage));
            } else {
                fprintf(stderr, "    [%d] 0x%llx\n", i, (unsigned long long)frame.AddrPC.Offset);
            }
        }
    }
    fflush(stderr);
}

typedef struct {
    uint64_t addr;
    unsigned char orig;
    int armed;
    int done;          /* one-shot breakpoints stop after the first hit */
    int one_shot;
    int step_pending;  /* re-arm after the trap-flag step */
    const char *tag;
} Breakpoint;

static Breakpoint g_exit_bp;
static Breakpoint g_createfile_bp;
static Breakpoint g_watch[8];
static int g_watch_count;
static unsigned g_cf_hits;
static DWORD g_game_pid;
static DWORD g_pids[16];
static int g_pid_count;
static void pid_add(DWORD pid)
{
    int i;
    for (i = 0; i < g_pid_count; i++) if (g_pids[i] == pid) return;
    if (g_pid_count < 16) g_pids[g_pid_count++] = pid;
}
static int pid_remove(DWORD pid)
{
    int i, alive = 0;
    for (i = 0; i < g_pid_count; i++) if (g_pids[i] == pid) g_pids[i] = 0;
    for (i = 0; i < g_pid_count; i++) if (g_pids[i]) alive++;
    return alive;
}

static BOOL CALLBACK park_debuggee_window(HWND window, LPARAM unused)
{
    static HWND observed[64];
    static int observed_count;
    DWORD pid = 0;
    int i, j, known = 0;
    (void)unused;
    GetWindowThreadProcessId(window, &pid);
    for (i = 0; i < g_pid_count; i++) {
        if (g_pids[i] == pid) {
            SetWindowPos(window, NULL, -3000, -3000, 0, 0,
                SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_ASYNCWINDOWPOS);
            for (j = 0; j < observed_count; j++) if (observed[j] == window) known = 1;
            if (!known) {
                if (observed_count < 64) observed[observed_count++] = window;
                fprintf(stderr, "debugger: parked window 0x%p pid %lu offscreen\n",
                    (void *)window, (unsigned long)pid);
                fflush(stderr);
            }
            break;
        }
    }
    return TRUE;
}

static void contain_debuggee_windows(void)
{
    EnumWindows(park_debuggee_window, 0);
}

static void plant(HANDLE hProcess, Breakpoint *bp)
{
    unsigned char int3 = 0xCC;
    SIZE_T rw = 0;
    DWORD oldp;
    if (!bp->addr || bp->armed) return;
    ReadProcessMemory(hProcess, (LPCVOID)(uintptr_t)bp->addr, &bp->orig, 1, &rw);
    VirtualProtectEx(hProcess, (LPVOID)(uintptr_t)bp->addr, 1, PAGE_EXECUTE_READWRITE, &oldp);
    WriteProcessMemory(hProcess, (LPVOID)(uintptr_t)bp->addr, &int3, 1, &rw);
    VirtualProtectEx(hProcess, (LPVOID)(uintptr_t)bp->addr, 1, oldp, &oldp);
    bp->armed = 1;
}

static void disarm(HANDLE hProcess, Breakpoint *bp)
{
    SIZE_T rw = 0;
    DWORD oldp;
    if (!bp->armed) return;
    VirtualProtectEx(hProcess, (LPVOID)(uintptr_t)bp->addr, 1, PAGE_EXECUTE_READWRITE, &oldp);
    WriteProcessMemory(hProcess, (LPVOID)(uintptr_t)bp->addr, &bp->orig, 1, &rw);
    VirtualProtectEx(hProcess, (LPVOID)(uintptr_t)bp->addr, 1, oldp, &oldp);
    bp->armed = 0;
}

static void on_breakpoint_hit(HANDLE hProcess, HANDLE hThread, Breakpoint *bp, DEBUG_EVENT *ev)
{
    CONTEXT ctx;
    ctx.ContextFlags = CONTEXT_FULL | CONTEXT_CONTROL;
    GetThreadContext(hThread, &ctx);
    fprintf(stderr, "debugger: %s hit rip 0x%llx rsp 0x%llx\n", bp->tag,
        (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp);
    if (bp->tag[0] == 'W') {
        /* gate watch: just record the result register */
        fprintf(stderr, "    %s RAX 0x%llx RCX 0x%llx\n", bp->tag,
            (unsigned long long)ctx.Rax, (unsigned long long)ctx.Rcx);
    } else if (bp == &g_createfile_bp) {
        /* CreateFileW(rcx = path) */
        wchar_t path[520];
        SIZE_T got = 0;
        if (ReadProcessMemory(hProcess, (LPCVOID)(uintptr_t)ctx.Rcx, path, 1024, &got)) {
            path[got / 2] = 0;
            fprintf(stderr, "    CREATEFILE %ls\n", path);
        }
        if (++g_cf_hits == 1) fflush(stderr);
    } else {
        log_stack(hProcess, hThread, &ctx);
        /* raw stack too: FPO truncates StackWalk quickly */
        {
            uint64_t words[16];
            SIZE_T got = 0;
            if (ReadProcessMemory(hProcess, (LPCVOID)(uintptr_t)ctx.Rsp, words, sizeof(words), &got)) {
                unsigned wi;
                for (wi = 0; wi < got / 8; wi++) {
                    IMAGEHLP_MODULE64 mod;
                    memset(&mod, 0, sizeof(mod));
                    mod.SizeOfStruct = sizeof(mod);
                    if (SymGetModuleInfo64(hProcess, words[wi], &mod)) {
                        const char *slash = strrchr(mod.ImageName, '\\');
                        fprintf(stderr, "    stack[%02u] %s + 0x%llx\n", wi,
                            slash ? slash + 1 : mod.ImageName,
                            (unsigned long long)(words[wi] - mod.BaseOfImage));
                    } else {
                        fprintf(stderr, "    stack[%02u] 0x%llx\n", wi, (unsigned long long)words[wi]);
                    }
                }
            }
        }
    }
    fflush(stderr);
    disarm(hProcess, bp);
    if (bp->one_shot) {
        bp->done = 1;
        ctx.Rip = bp->addr;
        SetThreadContext(hThread, &ctx);
    } else {
        /* re-execute the entry instruction, then re-arm on the single step */
        ctx.Rip = bp->addr;
        ctx.EFlags |= 0x100;
        bp->step_pending = 1;
        SetThreadContext(hThread, &ctx);
    }
}

int main(int argc, char **argv)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DEBUG_EVENT ev;
    DWORD exit_code = 0;
    if (argc < 2) { fprintf(stderr, "usage: debugger.exe <target>\n"); return 2; }
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    g_exit_bp.one_shot = 1;
    g_exit_bp.tag = "RtlExitUserProcess";
    g_createfile_bp.tag = "CreateFileW";
    if (!CreateProcessA(NULL, argv[1], NULL, NULL, TRUE,
            DEBUG_PROCESS | CREATE_NO_WINDOW | BELOW_NORMAL_PRIORITY_CLASS,
            NULL, NULL, &si, &pi)) {
        fprintf(stderr, "CreateProcess failed %lu\n", GetLastError());
        return 1;
    }
    fprintf(stderr, "debugger: attached pid %lu\n", pi.dwProcessId);
    SymInitialize(pi.hProcess, NULL, FALSE);
    for (;;) {
        if (!WaitForDebugEvent(&ev, 50)) {
            if (GetLastError() == ERROR_SEM_TIMEOUT) {
                contain_debuggee_windows();
                continue;
            }
            break;
        }
        switch (ev.dwDebugEventCode) {
        case EXCEPTION_DEBUG_EVENT: {
            DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            uint64_t addr = (uint64_t)(uintptr_t)ev.u.Exception.ExceptionRecord.ExceptionAddress;
            HANDLE ht = OpenThread(THREAD_ALL_ACCESS, FALSE, ev.dwThreadId);
            Breakpoint *hit = NULL;
            if (code == 0x80000003) {
                int wi;
                if (g_exit_bp.armed && addr == g_exit_bp.addr) hit = &g_exit_bp;
                else if (g_createfile_bp.armed && addr == g_createfile_bp.addr) hit = &g_createfile_bp;
                else {
                    for (wi = 0; wi < g_watch_count; wi++) {
                        if (g_watch[wi].armed && addr == g_watch[wi].addr) { hit = &g_watch[wi]; break; }
                    }
                }
            }
            if (hit && ht) {
                on_breakpoint_hit(pi.hProcess, ht, hit, &ev);
                CloseHandle(ht);
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                continue;
            }
            if (code == 0x80000004 && ht) { /* STATUS_SINGLE_STEP: re-arm hot bps */
                Breakpoint *bps[2] = { &g_exit_bp, &g_createfile_bp };
                int i;
                for (i = 0; i < 2; i++) {
                    if (bps[i]->step_pending) {
                        CONTEXT ctx;
                        bps[i]->step_pending = 0;
                        plant(pi.hProcess, bps[i]);
                        ctx.ContextFlags = CONTEXT_CONTROL;
                        GetThreadContext(ht, &ctx);
                        ctx.EFlags &= ~0x100u;
                        SetThreadContext(ht, &ctx);
                    }
                }
                CloseHandle(ht);
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                continue;
            }
            fprintf(stderr, "debugger: EXCEPTION tid %lu code 0x%lx addr 0x%p first %d\n",
                (unsigned long)ev.dwThreadId, (unsigned long)code, ev.u.Exception.ExceptionRecord.ExceptionAddress,
                ev.u.Exception.dwFirstChance);
            {
                IMAGEHLP_MODULE64 mod;
                memset(&mod, 0, sizeof(mod));
                mod.SizeOfStruct = sizeof(mod);
                if (SymGetModuleInfo64(pi.hProcess, (DWORD64)(uintptr_t)ev.u.Exception.ExceptionRecord.ExceptionAddress, &mod)) {
                    const char *slash = strrchr(mod.ImageName, '\\');
                    fprintf(stderr, "    exception module: %s + 0x%llx\n",
                        slash ? slash + 1 : mod.ImageName,
                        (unsigned long long)((uint64_t)(uintptr_t)ev.u.Exception.ExceptionRecord.ExceptionAddress - mod.BaseOfImage));
                }
            }
            {
                MEMORY_BASIC_INFORMATION mbi;
                memset(&mbi, 0, sizeof(mbi));
                if (VirtualQueryEx(pi.hProcess, (LPCVOID)(uintptr_t)addr, &mbi, sizeof(mbi))) {
                    fprintf(stderr, "    fault page state 0x%lx protect 0x%lx type 0x%lx base 0x%p size 0x%llx\n",
                        (unsigned long)mbi.State, (unsigned long)mbi.Protect, (unsigned long)mbi.Type,
                        mbi.BaseAddress, (unsigned long long)mbi.RegionSize);
                }
            }
            if ((code == 0xc0000005 || code == 0xc0000374 || code == 0xc0000409 || code == 0xc00000fd || code == 0xc06d007f) && !ev.u.Exception.dwFirstChance && ht) {
                CONTEXT ctx;
                ctx.ContextFlags = CONTEXT_FULL;
                GetThreadContext(ht, &ctx);
                fprintf(stderr,
                    "    regs rip 0x%llx rsp 0x%llx rbp 0x%llx rax 0x%llx rbx 0x%llx rcx 0x%llx rdx 0x%llx rsi 0x%llx rdi 0x%llx\n",
                    (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp,
                    (unsigned long long)ctx.Rbp, (unsigned long long)ctx.Rax,
                    (unsigned long long)ctx.Rbx, (unsigned long long)ctx.Rcx,
                    (unsigned long long)ctx.Rdx, (unsigned long long)ctx.Rsi,
                    (unsigned long long)ctx.Rdi);
                if (code == 0xc0000005 && ev.u.Exception.ExceptionRecord.NumberParameters >= 2) {
                    fprintf(stderr, "    access %s address 0x%llx\n",
                        ev.u.Exception.ExceptionRecord.ExceptionInformation[0] == 8 ? "execute" :
                        ev.u.Exception.ExceptionRecord.ExceptionInformation[0] ? "write" : "read",
                        (unsigned long long)ev.u.Exception.ExceptionRecord.ExceptionInformation[1]);
                }
                {
                    DWORD param_index;
                    for (param_index = 0; param_index < ev.u.Exception.ExceptionRecord.NumberParameters; param_index++) {
                        fprintf(stderr, "    exception parameter[%lu] 0x%llx\n", (unsigned long)param_index,
                            (unsigned long long)ev.u.Exception.ExceptionRecord.ExceptionInformation[param_index]);
                    }
                    if (code == 0xc06d007f && ev.u.Exception.ExceptionRecord.NumberParameters > 0) {
                        uint64_t delay_info[8];
                        SIZE_T got = 0;
                        if (ReadProcessMemory(pi.hProcess,
                                (LPCVOID)(uintptr_t)ev.u.Exception.ExceptionRecord.ExceptionInformation[0],
                                delay_info, sizeof(delay_info), &got) && got >= 32) {
                            char dll[256];
                            SIZE_T name_got = 0;
                            memset(dll, 0, sizeof(dll));
                            if (ReadProcessMemory(pi.hProcess, (LPCVOID)(uintptr_t)delay_info[3],
                                    dll, sizeof(dll) - 1, &name_got)) {
                                fprintf(stderr, "    delay-load DLL: %s\n", dll);
                            }
                        }
                    }
                }
                log_stack(pi.hProcess, ht, &ctx);
            }
            if (ht) CloseHandle(ht);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_EXCEPTION_NOT_HANDLED);
            continue;
        }
        case LOAD_DLL_DEBUG_EVENT: {
            char image_name[MAX_PATH] = "";
            if (ev.u.LoadDll.hFile)
                GetFinalPathNameByHandleA(ev.u.LoadDll.hFile, image_name, MAX_PATH, 0);
            _strlwr(image_name);
            if (!g_exit_bp.addr && strstr(image_name, "ntdll.dll")) {
                SymLoadModuleEx(pi.hProcess, NULL, image_name, NULL,
                    (DWORD64)(uintptr_t)ev.u.LoadDll.lpBaseOfDll, 0, NULL, 0);
                {
                    SYMBOL_INFO si;
                    memset(&si, 0, sizeof(si));
                    si.SizeOfStruct = sizeof(si);
                    if (SymFromName(pi.hProcess, "RtlExitUserProcess", &si)) g_exit_bp.addr = si.Address;
                }
                if (g_exit_bp.addr) {
                    plant(pi.hProcess, &g_exit_bp);
                    fprintf(stderr, "debugger: exit breakpoint armed at 0x%llx\n", (unsigned long long)g_exit_bp.addr);
                }
            }
            /* Display-takeover containment (owner constraint: never grab the
             * monitor). Neuter user32 display-mode changers in the DEBUGGEE:
             * SetDisplayConfig / ChangeDisplaySettings(W/ExW) become
             * `return 0` (SUCCESS), so the game's fullscreen switch is a
             * no-op it believes succeeded. */
            if (strstr(image_name, "user32.dll") && !GetEnvironmentVariableA("DBG_NO_NEUTER", NULL, 0)) {
                static const char *display_apis[] = {
                    "SetDisplayConfig", "ChangeDisplaySettingsW", "ChangeDisplaySettingsExW"
                };
                unsigned di;
                SymLoadModuleEx(pi.hProcess, NULL, image_name, NULL,
                    (DWORD64)(uintptr_t)ev.u.LoadDll.lpBaseOfDll, 0, NULL, 0);
                for (di = 0; di < 3; di++) {
                    SYMBOL_INFO si;
                    memset(&si, 0, sizeof(si));
                    si.SizeOfStruct = sizeof(si);
                    if (SymFromName(pi.hProcess, display_apis[di], &si)) {
                        static const unsigned char stub[] = { 0x33, 0xC0, 0xC3 }; /* xor eax,eax; ret */
                        SIZE_T rw = 0;
                        DWORD oldp;
                        VirtualProtectEx(pi.hProcess, (LPVOID)(uintptr_t)si.Address, 3, PAGE_EXECUTE_READWRITE, &oldp);
                        WriteProcessMemory(pi.hProcess, (LPVOID)(uintptr_t)si.Address, stub, 3, &rw);
                        VirtualProtectEx(pi.hProcess, (LPVOID)(uintptr_t)si.Address, 3, oldp, &oldp);
                        fprintf(stderr, "debugger: display API neutered %s at 0x%llx\n",
                            display_apis[di], (unsigned long long)si.Address);
                    }
                }
            }
            if (!g_createfile_bp.addr && strstr(image_name, "kernelbase")) {                SymLoadModuleEx(pi.hProcess, NULL, image_name, NULL,
                    (DWORD64)(uintptr_t)ev.u.LoadDll.lpBaseOfDll, 0, NULL, 0);
                {
                    SYMBOL_INFO si;
                    memset(&si, 0, sizeof(si));
                    si.SizeOfStruct = sizeof(si);
                    if (SymFromName(pi.hProcess, "CreateFileW", &si)) g_createfile_bp.addr = si.Address;
                }
                if (g_createfile_bp.addr && !GetEnvironmentVariableA("DBG_NO_CREATEFILE", NULL, 0)) {
                    plant(pi.hProcess, &g_createfile_bp);
                    fprintf(stderr, "debugger: createfile breakpoint armed at 0x%llx\n", (unsigned long long)g_createfile_bp.addr);
                }
            }
            break;
        }
        case CREATE_PROCESS_DEBUG_EVENT: {
            HANDLE hp = ev.u.CreateProcessInfo.hProcess;
            char exe_name[MAX_PATH] = "";
            int is_game;
            pid_add(ev.dwProcessId);
            GetModuleFileNameExA(hp, NULL, exe_name, MAX_PATH);
            _strlwr(exe_name);
            is_game = strstr(exe_name, "ffxv") != NULL;
            if (is_game) g_game_pid = ev.dwProcessId;
            /* Inject the frame-capture DLL before the game creates its
             * swapchain (kernel32 is already mapped at the initial break). */
            {
                char dll[MAX_PATH];
                char *slash;
                DWORD attr;
                GetModuleFileNameA(NULL, dll, MAX_PATH);
                slash = strrchr(dll, '\\');
                if (slash) _snprintf(slash + 1, MAX_PATH - (size_t)(slash + 1 - dll), "framecap.dll");
                attr = GetFileAttributesA(dll);
                if (attr != INVALID_FILE_ATTRIBUTES && is_game) {
                    SIZE_T len = strlen(dll) + 1;
                    LPVOID mem = VirtualAllocEx(hp, NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                    if (mem) {
                        SIZE_T rw = 0;
                        WriteProcessMemory(hp, mem, dll, len, &rw);
                        {
                            HANDLE rt = CreateRemoteThread(hp, NULL, 0,
                                (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryA"),
                                mem, 0, NULL);
                            if (rt) {
                                WaitForSingleObject(rt, 5000);
                                CloseHandle(rt);
                                fprintf(stderr, "debugger: framecap injected\n");
                            }
                        }
                    }
                }
            }
            /* gate watches: return values around the Steam init wrapper */
            {
                static const struct { uint64_t rva; const char *tag; } watches[] = {
                    { 0x2c7f14d, "W1 after RestartAppIfNecessary" },
                    { 0x2c7f163, "W2 after SteamAPI_Init" },
                    { 0x2c7f1ab, "W3 after context vtable check" },
                };
                uint64_t base = (uint64_t)(uintptr_t)ev.u.CreateProcessInfo.lpBaseOfImage;
                unsigned wi;
                for (wi = 0; is_game && wi < 3 && g_watch_count < 8; wi++) {
                    Breakpoint *bp = &g_watch[g_watch_count++];
                    memset(bp, 0, sizeof(*bp));
                    bp->addr = base + watches[wi].rva;
                    bp->tag = watches[wi].tag;
                    bp->one_shot = 1;
                    plant(hp, bp);
                }
                fprintf(stderr, "debugger: %d gate watches planted (base 0x%llx)\n", g_watch_count,
                    (unsigned long long)base);
            }
            /* The demo imports IsDebuggerPresent and quits when debugged.
             * Clear PEB.BeingDebugged + NtGlobalFlag before it runs. */
            {
                typedef LONG (WINAPI *NtQIP)(HANDLE, ULONG, PVOID, ULONG, PULONG);
                typedef struct { PVOID Reserved1; PVOID PebBaseAddress; PVOID Reserved2[2]; ULONG_PTR UniqueProcessId; PVOID Reserved3; } PBI;
                NtQIP qip = (NtQIP)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
                PBI pbi;
                if (qip && qip(hp, 0 /*ProcessBasicInformation*/, &pbi, sizeof(pbi), NULL) == 0) {
                    SIZE_T rw = 0;
                    unsigned char being_debugged = 0;
                    unsigned int global_flag = 0;
                    WriteProcessMemory(hp, (LPVOID)((uintptr_t)pbi.PebBaseAddress + 2), &being_debugged, 1, &rw);
                    if (ReadProcessMemory(hp, (LPCVOID)((uintptr_t)pbi.PebBaseAddress + 0xBC), &global_flag, 4, &rw)) {
                        global_flag &= ~0x70u;
                        WriteProcessMemory(hp, (LPVOID)((uintptr_t)pbi.PebBaseAddress + 0xBC), &global_flag, 4, &rw);
                    }
                    fprintf(stderr, "debugger: anti-debug flags cleared (PEB %p)\n", pbi.PebBaseAddress);
                } else {
                    fprintf(stderr, "debugger: could not clear anti-debug flags\n");
                }
            }
            (void)is_game;
            break;
        }
        case CREATE_THREAD_DEBUG_EVENT:
            break;
        case EXIT_THREAD_DEBUG_EVENT:
            break;
        case EXIT_PROCESS_DEBUG_EVENT:
            fprintf(stderr, "debugger: EXIT_PROCESS pid %lu code 0x%lx\n",
                (unsigned long)ev.dwProcessId, (unsigned long)ev.u.ExitProcess.dwExitCode);
            exit_code = ev.u.ExitProcess.dwExitCode;
            /* Detach instead of returning: a returning debugger kills every
             * debuggee, including a Steam-relaunched child instance. */
            DebugActiveProcessStop(ev.dwProcessId);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            if (pid_remove(ev.dwProcessId) == 0) {
                fprintf(stderr, "debugger: all debugged processes exited\n");
                return (int)exit_code;
            }
            continue;
        default:
            break;
        }
        contain_debuggee_windows();
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
    return (int)exit_code;
}
