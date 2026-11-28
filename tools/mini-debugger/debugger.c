/* debugger.c -- mini debugger for harness.exe (2026-11-22).
 * The harness dies with exit code 0 and no diagnostic; every ring-3 probe is
 * silent. This debugger catches EXIT_PROCESS (exit code + final thread
 * context + native stack walk) and thread create/exit events (which thread
 * exits, when). Definitive attribution for the silent exit.
 *
 * Usage: debugger.exe harness.exe
 */
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

static void log_stack(HANDLE hProcess, HANDLE hThread, const CONTEXT *ctx)
{
    STACKFRAME64 frame;
    DWORD machine = IMAGE_FILE_MACHINE_AMD64;
    int i;
    memset(&frame, 0, sizeof(frame));
    frame.AddrPC.Offset = ctx->Rip;
    frame.AddrPC.Mode = AddrModeFlat;
    frame.AddrFrame.Offset = ctx->Rbp;
    frame.AddrFrame.Mode = AddrModeFlat;
    frame.AddrStack.Offset = ctx->Rsp;
    frame.AddrStack.Mode = AddrModeFlat;
    SymInitialize(hProcess, NULL, TRUE);
    for (i = 0; i < 32; i++) {
        if (!StackWalk64(machine, hProcess, hThread, &frame, (CONTEXT *)ctx,
                NULL, SymFunctionTableAccess64, SymGetModuleBase64, NULL)) break;
        if (!frame.AddrPC.Offset) break;
        fprintf(stderr, "    [%d] 0x%llx\n", i, (unsigned long long)frame.AddrPC.Offset);
    }
    fflush(stderr);
}

int main(int argc, char **argv)
{
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DEBUG_EVENT ev;
    DWORD exit_code = 0;
    if (argc < 2) { fprintf(stderr, "usage: debugger.exe <target>\n"); return 2; }
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    if (!CreateProcessA(NULL, argv[1], NULL, NULL, FALSE,
            DEBUG_PROCESS | CREATE_NEW_CONSOLE,
            NULL, NULL, &si, &pi)) {
        fprintf(stderr, "CreateProcess failed %lu\n", GetLastError());
        return 1;
    }
    fprintf(stderr, "debugger: attached pid %lu\n", pi.dwProcessId);
    while (WaitForDebugEvent(&ev, INFINITE)) {
        switch (ev.dwDebugEventCode) {
        case EXCEPTION_DEBUG_EVENT:
            fprintf(stderr, "debugger: EXCEPTION code 0x%lx addr 0x%p first %d\n",
                (unsigned long)ev.u.Exception.ExceptionRecord.ExceptionCode,
                ev.u.Exception.ExceptionRecord.ExceptionAddress,
                ev.u.Exception.dwFirstChance);
            if (ev.u.Exception.ExceptionRecord.ExceptionCode == 0xc0000409 &&
                !ev.u.Exception.dwFirstChance) {
                HANDLE ht = OpenThread(THREAD_ALL_ACCESS, FALSE, ev.dwThreadId);
                if (ht) {
                    CONTEXT ctx;
                    ctx.ContextFlags = CONTEXT_FULL | CONTEXT_DEBUG_REGISTERS;
                    if (GetThreadContext(ht, &ctx)) {
                        uint64_t stack_words[64];
                        SIZE_T read = 0;
                        unsigned si;
                        fprintf(stderr, "  fastfail thread rip 0x%llx rsp 0x%llx rbp 0x%llx\n",
                            (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp,
                            (unsigned long long)ctx.Rbp);
                        if (ReadProcessMemory(pi.hProcess, (LPCVOID)(uintptr_t)ctx.Rsp,
                                stack_words, sizeof(stack_words), &read)) {
                            for (si = 0; si < read / 8; si++) {
                                fprintf(stderr, "    rsp+%03x 0x%llx\n", si * 8,
                                    (unsigned long long)stack_words[si]);
                            }
                        }
                        log_stack(pi.hProcess, ht, &ctx);
                    }
                    CloseHandle(ht);
                }
            }
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_EXCEPTION_NOT_HANDLED);
            continue;
        case CREATE_THREAD_DEBUG_EVENT:
            fprintf(stderr, "debugger: CREATE_THREAD tid %lu start 0x%p\n",
                ev.dwThreadId, ev.u.CreateThread.lpStartAddress);
            break;
        case EXIT_THREAD_DEBUG_EVENT:
            fprintf(stderr, "debugger: EXIT_THREAD tid %lu code 0x%lx\n",
                ev.dwThreadId, (unsigned long)ev.u.ExitThread.dwExitCode);
            break;
        case CREATE_PROCESS_DEBUG_EVENT:
            fprintf(stderr, "debugger: CREATE_PROCESS entry 0x%p\n",
                ev.u.CreateProcessInfo.lpStartAddress);
            break;
        case EXIT_PROCESS_DEBUG_EVENT: {
            HANDLE ht = OpenThread(THREAD_ALL_ACCESS, FALSE, ev.dwThreadId);
            fprintf(stderr, "debugger: EXIT_PROCESS code 0x%lx (last tid %lu)\n",
                (unsigned long)ev.u.ExitProcess.dwExitCode, ev.dwThreadId);
            if (ht) {
                CONTEXT ctx;
                ctx.ContextFlags = CONTEXT_FULL;
                if (SuspendThread(ht) != (DWORD)-1) {
                    if (GetThreadContext(ht, &ctx)) {
                        fprintf(stderr, "  final thread rip 0x%llx rsp 0x%llx\n",
                            (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp);
                        log_stack(pi.hProcess, ht, &ctx);
                    }
                    ResumeThread(ht);
                }
                CloseHandle(ht);
            }
            exit_code = ev.u.ExitProcess.dwExitCode;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            fprintf(stderr, "debugger: done\n");
            return (int)exit_code;
        }
        case LOAD_DLL_DEBUG_EVENT:
        case UNLOAD_DLL_DEBUG_EVENT:
        case OUTPUT_DEBUG_STRING_EVENT:
        case RIP_EVENT:
        default:
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
    return (int)exit_code;
}
