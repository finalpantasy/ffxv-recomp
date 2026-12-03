#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#define MEM_COMMITED 0x1000
#define MAX_ADDRESS 0x7FFFFFFEFFFFULL
#define INVALID_OFFSET 0xFFFFFFFFFFFFFFFFULL

typedef struct { uint64_t base, size; uint32_t protect, type; uint64_t file_offset; uint32_t bytes, pad; } Region;
typedef struct {
    DWORD tid;
    HANDLE handle;
    int suspended;
    uint64_t teb;
    unsigned char *context;
} ThreadInfo;

static char g_output[MAX_PATH];

static void make_path(char *path, const char *name)
{
    _snprintf(path, MAX_PATH, "%s\\%s", g_output, name);
}

static int add_region(Region **regions, uint32_t *count, uint32_t *capacity, const MEMORY_BASIC_INFORMATION *mbi)
{
    if (*count == *capacity) {
        uint32_t next = *capacity ? *capacity * 2 : 1024;
        Region *resized = (Region *)realloc(*regions, next * sizeof(Region));
        if (!resized) return 0;
        *regions = resized;
        *capacity = next;
    }
    Region *region = &(*regions)[(*count)++];
    memset(region, 0, sizeof(*region));
    region->base = (uint64_t)(uintptr_t)mbi->BaseAddress;
    region->size = mbi->RegionSize;
    region->protect = mbi->Protect;
    region->type = mbi->Type;
    return 1;
}

static int add_thread(ThreadInfo **threads, uint32_t *count, uint32_t *capacity, DWORD tid)
{
    if (*count == *capacity) {
        uint32_t next = *capacity ? *capacity * 2 : 256;
        ThreadInfo *resized = (ThreadInfo *)realloc(*threads, next * sizeof(ThreadInfo));
        if (!resized) return 0;
        *threads = resized;
        *capacity = next;
    }
    ThreadInfo *thread = &(*threads)[(*count)++];
    memset(thread, 0, sizeof(*thread));
    thread->tid = tid;
    return 1;
}

static Region *find_region(Region *regions, uint32_t count, uint64_t address, uint64_t size)
{
    uint32_t i;
    for (i = 0; i < count; i++) {
        if (regions[i].base <= address && address + size <= regions[i].base + regions[i].bytes)
            return &regions[i];
    }
    return NULL;
}

int main(int argc, char **argv)
{
    HANDLE process = NULL, snapshot = INVALID_HANDLE_VALUE, memory_file = INVALID_HANDLE_VALUE;
    FILE *memory = NULL;
    ThreadInfo *threads = NULL;
    Region *regions = NULL;
    uint32_t thread_count = 0, thread_capacity = 0, region_count = 0, region_capacity = 0;
    uint32_t suspended_count = 0, captured_count = 0, selected_count = 0;
    uint64_t image_base = 0, image_size = 0, total = 0;
    int status = 1, i;
    char path[MAX_PATH], thread_dir[MAX_PATH];
    typedef LONG (WINAPI *NtQueryThreadFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    NtQueryThreadFn query_thread;
    if (argc < 3 || argc > 5) {
        fprintf(stderr, "usage: checkpoint.exe <pid> <new-output-dir> [image-base image-size]\n");
        return 2;
    }
    if (sizeof(Region) != 40) return 3;
    SetPriorityClass(GetCurrentProcess(), BELOW_NORMAL_PRIORITY_CLASS);
    _snprintf(g_output, MAX_PATH, "%s", argv[2]);
    if (!CreateDirectoryA(g_output, NULL)) {
        fprintf(stderr, "output directory must not already exist\n");
        return 1;
    }
    _snprintf(thread_dir, MAX_PATH, "%s\\threads", g_output);
    if (!CreateDirectoryA(thread_dir, NULL)) return 1;
    if (argc == 5) {
        image_base = strtoull(argv[3], NULL, 0);
        image_size = strtoull(argv[4], NULL, 0);
    }
    process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, strtoul(argv[1], NULL, 0));
    if (!process) {
        fprintf(stderr, "OpenProcess failed %lu\n", GetLastError());
        goto cleanup;
    }
    snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snapshot == INVALID_HANDLE_VALUE) goto cleanup;
    {
        THREADENTRY32 entry;
        entry.dwSize = sizeof(entry);
        if (Thread32First(snapshot, &entry)) {
            do {
                if (entry.th32OwnerProcessID == strtoul(argv[1], NULL, 0) &&
                    !add_thread(&threads, &thread_count, &thread_capacity, entry.th32ThreadID)) goto cleanup;
            } while (Thread32Next(snapshot, &entry));
        }
    }
    CloseHandle(snapshot);
    snapshot = INVALID_HANDLE_VALUE;
    for (i = 0; i < (int)thread_count; i++) {
        threads[i].handle = OpenThread(0x005A, FALSE, threads[i].tid);
        if (threads[i].handle && SuspendThread(threads[i].handle) != (DWORD)-1) {
            threads[i].suspended = 1;
            suspended_count++;
        }
    }
    query_thread = (NtQueryThreadFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread");
    for (i = 0; i < (int)thread_count; i++) {
        if (!threads[i].suspended) continue;
        threads[i].context = (unsigned char *)_aligned_malloc(0x1000, 16);
        if (!threads[i].context) goto cleanup;
        memset(threads[i].context, 0, 0x1000);
        ((CONTEXT *)threads[i].context)->ContextFlags = CONTEXT_ALL;
        if (GetThreadContext(threads[i].handle, (CONTEXT *)threads[i].context)) {
            HANDLE file;
            DWORD written = 0;
            _snprintf(path, MAX_PATH, "%s\\%lu.ctx", thread_dir, (unsigned long)threads[i].tid);
            file = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL);
            if (file == INVALID_HANDLE_VALUE) goto cleanup;
            WriteFile(file, threads[i].context, 0x1000, &written, NULL);
            CloseHandle(file);
            captured_count++;
        }
        if (query_thread) {
            unsigned char tbi[48];
            memset(tbi, 0, sizeof(tbi));
            if (query_thread(threads[i].handle, 0, tbi, sizeof(tbi), NULL) == 0)
                memcpy(&threads[i].teb, tbi + 8, 8);
        }
    }
    make_path(path, "memory.bin");
    memory = fopen(path, "wb");
    if (!memory) goto cleanup;
    {
        uint64_t address = 0;
        const DWORD chunk_size = 0x100000;
        unsigned char *buffer = (unsigned char *)malloc(chunk_size);
        if (!buffer) goto cleanup;
        while (address < MAX_ADDRESS) {
            MEMORY_BASIC_INFORMATION mbi;
            memset(&mbi, 0, sizeof(mbi));
            if (!VirtualQueryEx(process, (LPCVOID)(uintptr_t)address, &mbi, sizeof(mbi))) {
                address += 0x10000;
                continue;
            }
            uint64_t base = (uint64_t)(uintptr_t)mbi.BaseAddress;
            uint64_t size = mbi.RegionSize;
            if (mbi.State == MEM_COMMITED && (mbi.Protect & 0xFF) != PAGE_NOACCESS && !(mbi.Protect & PAGE_GUARD)) {
                uint64_t offset = 0;
                Region *region;
                if (!add_region(&regions, &region_count, &region_capacity, &mbi)) {
                    free(buffer);
                    goto cleanup;
                }
                region = &regions[region_count - 1];
                region->file_offset = total;
                while (offset < size) {
                    DWORD amount = (DWORD)((size - offset > chunk_size) ? chunk_size : size - offset);
                    SIZE_T got = 0;
                    memset(buffer, 0, amount);
                    ReadProcessMemory(process, (LPCVOID)(uintptr_t)(base + offset), buffer, amount, &got);
                    if (fwrite(buffer, 1, amount, memory) != amount) {
                        free(buffer);
                        goto cleanup;
                    }
                    offset += amount;
                    total += amount;
                }
                region->bytes = (uint32_t)size;
            }
            address = size ? base + size : address + 0x10000;
        }
        free(buffer);
    }
    fclose(memory);
    memory = NULL;
    make_path(path, "manifest.bin");
    {
        FILE *manifest = fopen(path, "wb");
        uint32_t magic = 0x4B504354;
        if (!manifest) goto cleanup;
        fwrite(&magic, 4, 1, manifest);
        fwrite(&region_count, 4, 1, manifest);
        fwrite(regions, sizeof(Region), region_count, manifest);
        fclose(manifest);
    }
    make_path(path, "tebs.bin");
    {
        FILE *tebs = fopen(path, "wb");
        if (!tebs) goto cleanup;
        for (i = 0; i < (int)thread_count; i++) {
            uint64_t offset = INVALID_OFFSET;
            Region *region = find_region(regions, region_count, threads[i].teb, 0x1000);
            if (region) offset = region->file_offset + threads[i].teb - region->base;
            fwrite(&threads[i].tid, 4, 1, tebs);
            fwrite(&offset, 8, 1, tebs);
        }
        fclose(tebs);
    }
    if (image_base && image_size) {
        FILE *selected;
        make_path(path, "image.txt");
        selected = fopen(path, "w");
        if (!selected) goto cleanup;
        fprintf(selected, "0x%llx 0x%llx\n", (unsigned long long)image_base, (unsigned long long)image_size);
        fclose(selected);
        make_path(path, "restore_threads.txt");
        selected = fopen(path, "w");
        if (!selected) goto cleanup;
        for (i = 0; i < (int)thread_count; i++) {
            CONTEXT *context = (CONTEXT *)threads[i].context;
            int found = 0;
            if (!context) continue;
            if (context->Rip >= image_base && context->Rip < image_base + image_size) found = 1;
            if (!found) {
                MEMORY_BASIC_INFORMATION mbi;
                if (VirtualQueryEx(process, (LPCVOID)(uintptr_t)context->Rsp, &mbi, sizeof(mbi))) {
                    uint64_t available = (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize - context->Rsp;
                    DWORD amount = (DWORD)(available > 0x10000 ? 0x10000 : available);
                    unsigned char *stack = (unsigned char *)malloc(amount);
                    SIZE_T got = 0;
                    if (!stack) {
                        fclose(selected);
                        goto cleanup;
                    }
                    if (ReadProcessMemory(process, (LPCVOID)(uintptr_t)context->Rsp, stack, amount, &got)) {
                        DWORD p;
                        for (p = 0; p + 8 <= got; p += 8) {
                            uint64_t value;
                            memcpy(&value, stack + p, 8);
                            if (value >= image_base && value < image_base + image_size) {
                                found = 1;
                                break;
                            }
                        }
                    }
                    free(stack);
                }
            }
            if (found) {
                fprintf(selected, "%lu\n", (unsigned long)threads[i].tid);
                selected_count++;
            }
        }
        fclose(selected);
    }
    status = 0;
cleanup:
    if (memory) fclose(memory);
    for (i = 0; i < (int)thread_count; i++) {
        if (threads[i].suspended) ResumeThread(threads[i].handle);
        if (threads[i].handle) CloseHandle(threads[i].handle);
        if (threads[i].context) _aligned_free(threads[i].context);
    }
    if (snapshot != INVALID_HANDLE_VALUE) CloseHandle(snapshot);
    if (process) CloseHandle(process);
    free(threads);
    free(regions);
    if (!status) {
        printf("checkpoint complete: %llu bytes in %lu regions; %u/%u threads suspended; %u contexts; %u game-frame threads\n",
            (unsigned long long)total, (unsigned long)region_count, suspended_count, thread_count,
            captured_count, selected_count);
    }
    return status;
}
