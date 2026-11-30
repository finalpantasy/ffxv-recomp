/* restore.c -- checkpoint restore prototype (Track B).
 *
 * Maps every checkpoint region at its original base, then recreates threads
 * with their captured CONTEXTs (TEB contents patched to the new TEB address and
 * retaining the captured PEB). Logs the first failures so the restore can be
 *
 * Build: cl /nologo /O2 restore.c /Fe:restore.exe
 * Usage: restore.exe <checkpoint-dir>
 */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

typedef struct { uint64_t base, size; uint32_t protect, type; uint64_t file_offset; uint32_t bytes, pad; } Region;

static uint64_t g_game_code_start, g_game_code_end;

typedef struct {
    CONTEXT ctx;
    unsigned char teb[0x1000];
} ThreadStart;

static DWORD WINAPI restored_thread_entry(LPVOID parameter)
{
    ThreadStart *start = (ThreadStart *)parameter;
    unsigned char *teb = (unsigned char *)NtCurrentTeb();
    typedef VOID (WINAPI *RestoreContextFn)(PCONTEXT, PVOID);
    RestoreContextFn restore_context = (RestoreContextFn)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "RtlRestoreContext");
    if (!restore_context) return 1;
    memcpy(teb, start->teb, 0x1000);
    *(void **)(teb + 0x30) = teb;
    restore_context(&start->ctx, NULL);
    return 1;
}


static DWORD prot_from_ckpt(uint32_t p)
{
    /* checkpoint stores PAGE_* in Protect; NOACCESS/GUARD filtered already */
    return p ? p : PAGE_READWRITE;
}

static int read64_checked(uint64_t address, uint64_t *value)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery((LPCVOID)(uintptr_t)address, &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT || (mbi.Protect & 0xFF) == PAGE_NOACCESS ||
        (mbi.Protect & PAGE_GUARD)) return 0;
    *value = *(uint64_t *)(uintptr_t)address;
    return 1;
}

static int repair_multi_handle_group(HANDLE source, CONTEXT *ctx)
{
    uint64_t old_wait[5], old_all[7], new_all[7];
    uint64_t stack, end, candidate;
    MEMORY_BASIC_INFORMATION stack_mbi;
    static const uint16_t offsets[7] = { 0x60, 0x68, 0x70, 0x78, 0x80, 0x88, 0x90 };
    int i;
    if (ctx->Rcx != 5) return 0;
    for (i = 0; i < 5; i++) if (!read64_checked(ctx->Rdx + i * 8, &old_wait[i])) return 0;
    if (!VirtualQuery((LPCVOID)(uintptr_t)ctx->Rsp, &stack_mbi, sizeof(stack_mbi))) return 0;
    stack = ctx->Rsp;
    end = (uint64_t)(uintptr_t)stack_mbi.BaseAddress + stack_mbi.RegionSize;
    for (; stack + 8 <= end; stack += 8) {
        uint64_t object;
        if (!read64_checked(stack, &candidate)) continue;
        object = candidate;
        for (i = 0; i < 7; i++) if (!read64_checked(object + offsets[i], &old_all[i])) break;
        if (i != 7) continue;
        if (old_all[3] != old_wait[0] || old_all[0] != old_wait[1] ||
            old_all[1] != old_wait[2] || old_all[2] != old_wait[3] ||
            old_all[5] != old_wait[4]) continue;
        for (i = 0; i < 7; i++) {
            HANDLE duplicated = NULL;
            if (!DuplicateHandle(source, (HANDLE)(uintptr_t)old_all[i], GetCurrentProcess(),
                    &duplicated, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                int j;
                for (j = 0; j < i; j++) CloseHandle((HANDLE)(uintptr_t)new_all[j]);
                fprintf(stderr, "  duplicate handle 0x%llx failed %lu\n",
                    (unsigned long long)old_all[i], GetLastError());
                return -1;
            }
            new_all[i] = (uint64_t)(uintptr_t)duplicated;
        }
        for (i = 0; i < 7; i++) *(uint64_t *)(uintptr_t)(object + offsets[i]) = new_all[i];
        *(uint64_t *)(uintptr_t)(ctx->Rdx + 0 * 8) = new_all[3];
        *(uint64_t *)(uintptr_t)(ctx->Rdx + 1 * 8) = new_all[0];
        *(uint64_t *)(uintptr_t)(ctx->Rdx + 2 * 8) = new_all[1];
        *(uint64_t *)(uintptr_t)(ctx->Rdx + 3 * 8) = new_all[2];
        *(uint64_t *)(uintptr_t)(ctx->Rdx + 4 * 8) = new_all[5];
        fprintf(stderr, "  repaired seven-handle group at 0x%llx\n",
            (unsigned long long)object);
        return 1;
    }
    return 0;
}

static int resume_wait_multiple_at_game(CONTEXT *ctx)
{
    uint64_t host_rsp = ctx->Rsp + 8;
    uint64_t frame = host_rsp + 0x2C0;
    uint64_t values[9];
    int i;
    for (i = 0; i < 9; i++) if (!read64_checked(frame + i * 8, &values[i])) return 0;
    if (!read64_checked(frame + 0x40, &ctx->Rbx) ||
        !read64_checked(frame + 0x48, &ctx->Rsi) ||
        !read64_checked(frame + 0x50, &ctx->Rdi)) return 0;
    if (values[5] < g_game_code_start || values[5] >= g_game_code_end) return 0;
    ctx->R15 = values[0];
    ctx->R14 = values[1];
    ctx->R13 = values[2];
    ctx->R12 = values[3];
    ctx->Rdi = values[4];
    ctx->Rip = values[5];
    ctx->Rsp = frame + 0x30;
    ctx->Rax = 0x102;
    fprintf(stderr, "  resumed past host wait frame to game rip 0x%llx rsp 0x%llx\n",
        (unsigned long long)ctx->Rip, (unsigned long long)ctx->Rsp);
    return 1;
}

static int resume_wait_single_at_game(CONTEXT *ctx)
{
    uint64_t host_rsp = ctx->Rsp + 8;
    uint64_t values[4];
    int i;
    for (i = 0; i < 4; i++) if (!read64_checked(host_rsp + 0x80 + i * 8, &values[i])) return 0;
    if (values[3] < g_game_code_start || values[3] >= g_game_code_end) return 0;
    if (!read64_checked(host_rsp + 0xA0, &ctx->Rbx)) return 0;
    ctx->R14 = values[0];
    ctx->Rdi = values[1];
    ctx->Rsi = values[2];
    ctx->Rip = values[3];
    ctx->Rsp = host_rsp + 0xA0;
    ctx->Rax = 0;
    fprintf(stderr, "  resumed past single wait to game rip 0x%llx rsp 0x%llx\n",
        (unsigned long long)ctx->Rip, (unsigned long long)ctx->Rsp);
    return 1;
}

static int address_in_module(uint64_t address, const wchar_t *name)
{
    HMODULE module = GetModuleHandleW(name);
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS64 *nt;
    if (!module) return 0;
    dos = (IMAGE_DOS_HEADER *)module;
    nt = (IMAGE_NT_HEADERS64 *)((unsigned char *)module + dos->e_lfanew);
    return address >= (uint64_t)(uintptr_t)module &&
        address < (uint64_t)(uintptr_t)module + nt->OptionalHeader.SizeOfImage;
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
    HANDLE source_process = NULL;
    setvbuf(stderr, NULL, _IONBF, 0);
    if (argc < 2) { fprintf(stderr, "usage: restore.exe <ckpt-dir> [source-pid]\n"); return 2; }
    if (argc >= 3) {
        source_process = OpenProcess(PROCESS_DUP_HANDLE, FALSE, strtoul(argv[2], NULL, 0));
        if (!source_process) { fprintf(stderr, "source OpenProcess failed %lu\n", GetLastError()); return 1; }
    }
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
    {
        uint64_t largest = 0;
        for (i = 0; i < count; i++) {
            if (regions[i].type == MEM_IMAGE && (regions[i].protect & 0xFF) == PAGE_EXECUTE_READ &&
                regions[i].size > largest) {
                largest = regions[i].size;
                g_game_code_start = regions[i].base;
                g_game_code_end = regions[i].base + regions[i].size;
            }
        }
        {
            char image_path[MAX_PATH];
            char image_info[128];
            HANDLE image_file;
            DWORD image_got = 0;
            unsigned long long image_base, image_size;
            _snprintf(image_path, sizeof(image_path), "%s\\image.txt", argv[1]);
            image_file = CreateFileA(image_path, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (image_file != INVALID_HANDLE_VALUE) {
                ReadFile(image_file, image_info, sizeof(image_info) - 1, &image_got, NULL);
                image_info[image_got] = 0;
                CloseHandle(image_file);
                if (sscanf(image_info, "%llx %llx", &image_base, &image_size) == 2) {
                    g_game_code_start = image_base;
                    g_game_code_end = image_base + image_size;
                }
            }
        }
        fprintf(stderr, "restore: executable image 0x%llx..0x%llx\n",
            (unsigned long long)g_game_code_start, (unsigned long long)g_game_code_end);
    }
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
    unsigned long skip_list[64];
    int skip_count = 0;
    {
        char spath[MAX_PATH];
        _snprintf(spath, sizeof(spath), "%s\\skip_threads.txt", argv[1]);
        HANDLE sf = CreateFileA(spath, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (sf != INVALID_HANDLE_VALUE) {
            char sbuf[4096];
            DWORD sr = 0;
            ReadFile(sf, sbuf, sizeof(sbuf) - 1, &sr, NULL);
            sbuf[sr] = 0;
            CloseHandle(sf);
            char *tok = strtok(sbuf, "\r\n");
            while (tok && skip_count < 64) {
                skip_list[skip_count++] = strtoul(tok, NULL, 10);
                tok = strtok(NULL, "\r\n");
            }
        }
    }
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
            for (wl = 0; wl < skip_count; wl++) if (skip_list[wl] == tid_num) {
                fprintf(stderr, "  skip thread %s: checkpoint skip list\n", fd.cFileName);
                ok = 0;
            }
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
            uint64_t wait_multiple_rip = (uint64_t)(uintptr_t)GetProcAddress(
                GetModuleHandleW(L"ntdll.dll"), "NtWaitForMultipleObjects") + 0x14;
            uint64_t wait_single_rip = (uint64_t)(uintptr_t)GetProcAddress(
                GetModuleHandleW(L"ntdll.dll"), "NtWaitForSingleObject") + 0x14;
            if (ctx->Rip == wait_single_rip && !resume_wait_single_at_game(ctx)) {
                fprintf(stderr, "  skip thread %s: unrecognized single-wait frame\n", fd.cFileName);
                continue;
            }
            if (ctx->Rip == wait_multiple_rip) {
                int repaired = source_process ? repair_multi_handle_group(source_process, ctx) : 0;
                if (repaired != 1) {
                    fprintf(stderr, "  skip thread %s: unrepaired multi-handle wait\n", fd.cFileName);
                    continue;
                }
                if (!resume_wait_multiple_at_game(ctx)) {
                    fprintf(stderr, "  skip thread %s: unrecognized host wait frame\n", fd.cFileName);
                    continue;
                }
            }
            if (!address_in_module(ctx->Rip, L"ntdll.dll") &&
                (ctx->Rip < g_game_code_start || ctx->Rip >= g_game_code_end)) {
                fprintf(stderr, "  skip thread %s: captured non-ntdll wait\n", fd.cFileName);
                continue;
            }
            ThreadStart *start = (ThreadStart *)malloc(sizeof(ThreadStart));
            HANDLE mf;
            char mpath[MAX_PATH];
            LARGE_INTEGER off;
            DWORD old_teb_got = 0;
            if (!start) continue;
            memcpy(&start->ctx, ctx, sizeof(CONTEXT));
            _snprintf(mpath, sizeof(mpath), "%s\\memory.bin", argv[1]);
            mf = CreateFileA(mpath, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
            if (mf == INVALID_HANDLE_VALUE) { free(start); continue; }
            off.QuadPart = teb_off;
            SetFilePointerEx(mf, off, NULL, FILE_BEGIN);
            ReadFile(mf, start->teb, 0x1000, &old_teb_got, NULL);
            CloseHandle(mf);
            if (old_teb_got != 0x1000) { free(start); continue; }
            fprintf(stderr, "  restoring thread %s rip 0x%llx\n", fd.cFileName, (unsigned long long)ctx->Rip);
            HANDLE th = CreateThread(NULL, 0, restored_thread_entry, start, CREATE_SUSPENDED, &tid);
            if (!th) {
                fprintf(stderr, "  thread create for ctx %s failed %lu\n", fd.cFileName, GetLastError());
                free(start);
                continue;
            }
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
