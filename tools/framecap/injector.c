/* injector.c -- poll for FFXV game processes and inject framecap.dll.
 * No DEBUG_PROCESS anywhere: Steam and the game see no debugger. The DLL
 * neuters display-mode APIs in-process and captures backbuffers.
 *
 * Usage: injector.exe            (run before launching the game; Ctrl-C to stop)
 * Build: cl /nologo /O2 injector.c /Fe:injector.exe psapi.lib
 */
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>

static const char *dll = "F:\\AI\\Recomps\\final-fantasy-xv\\generated\\runtime-oep\\framecap.dll";
static DWORD injected_pids[32];
static int injected_count;

static int already(DWORD pid)
{
    int i;
    for (i = 0; i < injected_count; i++) if (injected_pids[i] == pid) return 1;
    return 0;
}

static void try_inject(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
    if (!h) return;
    {
        SIZE_T len = strlen(dll) + 1;
        LPVOID mem = VirtualAllocEx(h, NULL, len, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (mem) {
            SIZE_T rw = 0;
            WriteProcessMemory(h, mem, dll, len, &rw);
            {
                HANDLE rt = CreateRemoteThread(h, NULL, 0,
                    (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryA"),
                    mem, 0, NULL);
                if (rt) {
                    WaitForSingleObject(rt, 5000);
                    CloseHandle(rt);
                    printf("injected framecap into pid %lu\n", (unsigned long)pid);
                    fflush(stdout);
                }
            }
        }
    }
    CloseHandle(h);
    if (injected_count < 32) injected_pids[injected_count++] = pid;
}

int main(void)
{
    printf("injector: watching for ffxv processes\n");
    for (;;) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        PROCESSENTRY32 pe;
        pe.dwSize = sizeof(pe);
        if (snap != INVALID_HANDLE_VALUE) {
            if (Process32First(snap, &pe)) {
                do {
                    char *n = pe.szExeFile;
                    if (!_stricmp(n, "ffxv_s_denuvo_free.exe") && !already(pe.th32ProcessID)) {
                        try_inject(pe.th32ProcessID);
                    }
                } while (Process32Next(snap, &pe));
            }
            CloseHandle(snap);
        }
        Sleep(100);
    }
    return 0;
}
