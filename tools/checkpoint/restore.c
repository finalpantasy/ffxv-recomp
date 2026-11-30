/* restore.c -- checkpoint restore prototype (Track B).
 *
 * Maps every checkpoint region at its original base, then recreates threads
 * with their captured CONTEXTs (TEB contents patched to the new TEB address,
 * PEB left pointing at the dumped PEB). Logs the first failures so the
 * restore can be iterated. BelowNormal, no windows.
 *
 * Build: cl /nologo /O2 restore.c /Fe:restore.exe
 * Usage: restore.exe <checkpoint-dir>
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef struct { uint64_t base, size; uint32_t protect, type; uint64_t file_offset; uint32_t bytes, pad; } Region;

static DWORD prot_from_ckpt(uint32_t p)
{
    /* checkpoint stores PAGE_* in Protect; NOACCESS/GUARD filtered already */
    return p ? p : PAGE_READWRITE;
}

static int compare_regions(const void *a, const void *b)
{
    const Region *ra = (const Region *)a;
    const Region *rb = (const Region *)b;
    return ra->base < rb->base ? -1 : ra->base > rb->base ? 1 : 0;
}

static uint64_t captured_teb_offset(const char *ckpt_dir, unsigned long tid)
{
    char path[MAX_PATH];
    HANDLE f;
    DWORD size, got = 0, k;
    unsigned char *table;
    uint64_t result = 0xFFFFFFFFFFFFFFFFULL;
    _snprintf(path, sizeof(path), "%s\\tebs.bin", ckpt_dir);
    f = CreateFileA(path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return result;
    size = GetFileSize(f, NULL);
    table = (unsigned char *)malloc(size);
    if (!table || !ReadFile(f, table, size, &got, NULL)) {
        CloseHandle(f);
        free(table);
        return result;
    }
    CloseHandle(f);
    for (k = 0; k + 12 <= got; k += 12) {
        uint32_t entry_tid;
        uint64_t entry_offset;
        memcpy(&entry_tid, table + k, 4);
        memcpy(&entry_offset, table + k + 4, 8);
        if (entry_tid == tid) {
            result = entry_offset;
            break;
        }
    }
    free(table);
    return result;
}

static void sample_restored_threads(HANDLE *threads, unsigned long *ids, unsigned count)
{
    unsigned i;
    for (i = 0; i < count; i++) {
        CONTEXT ctx;
        uint64_t stack[6] = { 0 };
        SIZE_T got = 0;
        if (SuspendThread(threads[i]) == (DWORD)-1) continue;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (GetThreadContext(threads[i], &ctx)) {
            ReadProcessMemory(GetCurrentProcess(), (LPCVOID)(uintptr_t)ctx.Rsp,
                stack, sizeof(stack), &got);
            fprintf(stderr,
                "  sample original-tid %lu rip 0x%llx rsp 0x%llx stack 0x%llx 0x%llx 0x%llx 0x%llx\n",
                ids[i], (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp,
                (unsigned long long)stack[0], (unsigned long long)stack[1],
                (unsigned long long)stack[2], (unsigned long long)stack[3]);
        }
        ResumeThread(threads[i]);
    }
}

int main(int argc, char **argv)
{
    char path[MAX_PATH];
    HANDLE f;
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc < 2) { fprintf(stderr, "usage: restore.exe <ckpt-dir>\n"); return 2; }
    _snprintf(path, sizeof(path), "%s\\manifest.bin", argv[1]);
    f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) { fprintf(stderr, "no manifest\n"); return 1; }
    uint32_t magic, count;
    DWORD rd;
    ReadFile(f, &magic, 4, &rd, NULL);
    ReadFile(f, &count, 4, &rd, NULL);
    Region *regions = malloc(count * sizeof(Region));
    ReadFile(f, regions, count * sizeof(Region), &rd, NULL);
    CloseHandle(f);
    _snprintf(path, sizeof(path), "%s\\memory.bin", argv[1]);
    HANDLE mem = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (mem == INVALID_HANDLE_VALUE) { fprintf(stderr, "no memory.bin\n"); return 1; }
    fprintf(stderr, "restore: %u regions\n", count);
    uint32_t i;
    unsigned mapped = 0, failed = 0;
    qsort(regions, count, sizeof(Region), compare_regions);
    i = 0;
    while (i < count) {
        uint64_t span_base = regions[i].base & ~0xFFFFULL;
        uint64_t span_end = (regions[i].base + regions[i].size + 0xFFFFULL) & ~0xFFFFULL;
        uint32_t j = i + 1;
        while (j < count) {
            uint64_t next_base = regions[j].base & ~0xFFFFULL;
            uint64_t next_end;
            if (next_base >= span_end) break;
            next_end = (regions[j].base + regions[j].size + 0xFFFFULL) & ~0xFFFFULL;
            if (next_end > span_end) span_end = next_end;
            j++;
        }
        {
            void *p = VirtualAlloc((void *)(uintptr_t)span_base, (size_t)(span_end - span_base),
                MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            uint32_t k;
            if (!p) {
                if (failed < 20) fprintf(stderr, "  map FAIL 0x%llx span 0x%llx regions %u err %lu\n",
                    (unsigned long long)span_base, (unsigned long long)(span_end - span_base), j - i, GetLastError());
                failed += j - i;
                i = j;
                continue;
            }
            for (k = i; k < j; k++) {
                Region *r = &regions[k];
                LARGE_INTEGER off;
                DWORD oldp, got = 0;
                void *dst = (void *)(uintptr_t)r->base;
                off.QuadPart = r->file_offset;
                SetFilePointerEx(mem, off, NULL, FILE_BEGIN);
                if (!ReadFile(mem, dst, r->bytes, &got, NULL) || got != r->bytes) {
                    fprintf(stderr, "  read FAIL base 0x%llx expected %u got %lu err %lu\n",
                        (unsigned long long)r->base, r->bytes, got, GetLastError());
                    failed++;
                    continue;
                }
                VirtualProtect(dst, r->size, prot_from_ckpt(r->protect), &oldp);
                mapped++;
            }
        }
        i = j;
    }
    CloseHandle(mem);
    fprintf(stderr, "restore: mapped %u regions, %u failed\n", mapped, failed);
    /* whitelist: only threads carrying real game frames (the rest are
     * ntdll-wait workers that just crash the restore). */
    unsigned long whitelist[64];
    int whitelist_count = 0;
    {
        char wpath[MAX_PATH];
        _snprintf(wpath, sizeof(wpath), "%s\\restore_threads.txt", argv[1]);
        HANDLE wf = CreateFileA(wpath, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (wf != INVALID_HANDLE_VALUE) {
            char wbuf[4096];
            DWORD wr = 0;
            ReadFile(wf, wbuf, sizeof(wbuf) - 1, &wr, NULL);
            wbuf[wr] = 0;
            CloseHandle(wf);
            char *tok = strtok(wbuf, "\r\n");
            while (tok && whitelist_count < 64) {
                whitelist[whitelist_count++] = strtoul(tok, NULL, 10);
                tok = strtok(NULL, "\r\n");
            }
        }
    }
    fprintf(stderr, "restore: whitelist %d entries\n", whitelist_count);
    /* thread restore */
    _snprintf(path, sizeof(path), "%s\\threads", argv[1]);
    WIN32_FIND_DATAA fd;
    HANDLE find = FindFirstFileA(strcat(path, "\\*.ctx"), &fd);
    unsigned tcount = 0;
    HANDLE restored_threads[64];
    unsigned long restored_ids[64];
    if (find != INVALID_HANDLE_VALUE) {
        do {
            unsigned long tid_num = (unsigned long)atoi(fd.cFileName);
            int wl, ok = 0;
            uint64_t teb_off;
            char ctxpath[MAX_PATH];
            for (wl = 0; wl < whitelist_count; wl++) if (whitelist[wl] == tid_num) ok = 1;
            if (!ok) continue;
            teb_off = captured_teb_offset(argv[1], tid_num);
            if (teb_off == 0xFFFFFFFFFFFFFFFFULL) {
                fprintf(stderr, "  skip thread %s: no captured TEB\n", fd.cFileName);
                continue;
            }
            _snprintf(ctxpath, sizeof(ctxpath), "%s\\threads\\%s", argv[1], fd.cFileName);
            HANDLE cf = CreateFileA(ctxpath, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (cf == INVALID_HANDLE_VALUE) continue;
            unsigned char ctxbuf[0x1000];
            DWORD got = 0;
            ReadFile(cf, ctxbuf, sizeof(ctxbuf), &got, NULL);
            CloseHandle(cf);
            CONTEXT *ctx = (CONTEXT *)ctxbuf;
            DWORD tid = 0;
            fprintf(stderr, "  restoring thread %s rip 0x%llx\n", fd.cFileName, (unsigned long long)ctx->Rip);
            HANDLE th = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)(uintptr_t)ctx->Rip, NULL, CREATE_SUSPENDED, &tid);
            if (!th) {
                fprintf(stderr, "  thread create for ctx %s failed %lu\n", fd.cFileName, GetLastError());
                continue;
            }
            /* TEB restore from the offline tebs.bin table: copy the captured
             * TEB into the new thread's TEB, fixing Self and keeping the
             * dumped PEB pointer. */
            {
                typedef LONG (WINAPI *NtQIT)(HANDLE, ULONG, PVOID, ULONG, PULONG);
                NtQIT qit = (NtQIT)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
                unsigned char tbi[64];
                if (qit && qit(th, 0, tbi, sizeof(tbi), NULL) == 0) {
                    void *new_teb = *(void **)(uintptr_t)(tbi + 8);
                    HANDLE mf;
                    char mpath[MAX_PATH];
                    _snprintf(mpath, sizeof(mpath), "%s\\memory.bin", argv[1]);
                    mf = CreateFileA(mpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                    if (mf != INVALID_HANDLE_VALUE) {
                        unsigned char oldteb[0x1000];
                        LARGE_INTEGER off;
                        DWORD old_teb_got = 0;
                        off.QuadPart = teb_off;
                        SetFilePointerEx(mf, off, NULL, FILE_BEGIN);
                        ReadFile(mf, oldteb, 0x1000, &old_teb_got, NULL);
                        CloseHandle(mf);
                        if (old_teb_got == 0x1000) {
                            void *old_peb = *(void **)(uintptr_t)(oldteb + 0x60);
                            memcpy(new_teb, oldteb, 0x1000);
                            *(void **)(uintptr_t)((unsigned char *)new_teb + 0x30) = new_teb;
                            *(void **)(uintptr_t)((unsigned char *)new_teb + 0x60) = old_peb;
                        }
                    }
                }
            }
            CONTEXT fresh;
            fresh.ContextFlags = CONTEXT_ALL;
            GetThreadContext(th, &fresh);
            /* copy general registers from the captured context */
            fresh.Rax = ctx->Rax; fresh.Rbx = ctx->Rbx; fresh.Rcx = ctx->Rcx;
            fresh.Rdx = ctx->Rdx; fresh.Rsi = ctx->Rsi; fresh.Rdi = ctx->Rdi;
            fresh.Rbp = ctx->Rbp; fresh.Rsp = ctx->Rsp;
            fresh.R8 = ctx->R8; fresh.R9 = ctx->R9; fresh.R10 = ctx->R10;
            fresh.R11 = ctx->R11; fresh.R12 = ctx->R12; fresh.R13 = ctx->R13;
            fresh.R14 = ctx->R14; fresh.R15 = ctx->R15;
            fresh.Rip = ctx->Rip;
            fresh.EFlags = ctx->EFlags;
            SetThreadContext(th, &fresh);
            fprintf(stderr, "  resume tid %lu\n", (unsigned long)tid);
            ResumeThread(th);
            restored_threads[tcount] = th;
            restored_ids[tcount] = tid_num;
            tcount++;
        } while (FindNextFileA(find, &fd));
        FindClose(find);
    }
    fprintf(stderr, "restore: %u threads resumed\n", tcount);
    Sleep(5000);
    sample_restored_threads(restored_threads, restored_ids, tcount);
    Sleep(55000);
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}
