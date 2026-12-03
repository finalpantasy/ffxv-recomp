#include "recomp_profile.h"
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROFILE_SLOTS 65536

typedef struct {
    uint64_t rva;
    volatile LONG64 hits;
    volatile LONG64 cycles;
    volatile LONG64 self_cycles;
} ProfileEntry;

typedef struct {
    uint64_t rva;
    uint64_t started;
    uint64_t child_cycles;
} ProfileFrame;

static ProfileEntry g_entries[PROFILE_SLOTS];
static volatile LONG64 g_overflow_hits;
static volatile LONG64 g_overflow_cycles;
static volatile LONG64 g_overflow_self_cycles;
static volatile LONG64 g_dispatch_entries;
static uint64_t g_dump_interval = 1048576;
static volatile LONG g_initialized;
static __declspec(thread) ProfileFrame g_frames[256];
static __declspec(thread) unsigned g_frame_depth;

static uint64_t profile_clock(void)
{
    uint64_t cycles;
    return QueryThreadCycleTime(GetCurrentThread(), &cycles) ? cycles : __rdtsc();
}

static ProfileEntry *entry_for(uint64_t rva)
{
    size_t slot = (size_t)((rva >> 2) & (PROFILE_SLOTS - 1));
    size_t probe;
    for (probe = 0; probe < PROFILE_SLOTS; probe++) {
        ProfileEntry *entry = &g_entries[(slot + probe) & (PROFILE_SLOTS - 1)];
        uint64_t observed = (uint64_t)InterlockedCompareExchange64(
            (volatile LONG64 *)&entry->rva, (LONG64)rva, 0);
        if (observed == rva || observed == 0) return entry;
    }
    return NULL;
}

uint64_t recomp_profile_enter(uint64_t rva)
{
    ProfileEntry *entry;
    if (InterlockedCompareExchange(&g_initialized, 1, 0) == 0) {
        const char *interval = getenv("RECOMP_PROFILE_INTERVAL");
        if (interval) {
            uint64_t value = strtoull(interval, NULL, 0);
            if (value && !(value & (value - 1))) g_dump_interval = value;
        }
        atexit(recomp_profile_dump);
    }
    entry = entry_for(rva);
    if (entry) InterlockedIncrement64(&entry->hits);
    else InterlockedIncrement64(&g_overflow_hits);
    if ((InterlockedIncrement64(&g_dispatch_entries) & (g_dump_interval - 1)) == 0) recomp_profile_dump();
    {
        uint64_t started = profile_clock();
        if (g_frame_depth < 256) {
            ProfileFrame *frame = &g_frames[g_frame_depth++];
            frame->rva = rva;
            frame->started = started;
            frame->child_cycles = 0;
        }
        return started;
    }
}

void recomp_profile_leave(uint64_t rva, uint64_t started)
{
    uint64_t inclusive = profile_clock() - started;
    uint64_t self = inclusive;
    ProfileEntry *entry;
    if (g_frame_depth && g_frames[g_frame_depth - 1].rva == rva) {
        ProfileFrame *frame = &g_frames[g_frame_depth - 1];
        self = inclusive >= frame->child_cycles ? inclusive - frame->child_cycles : 0;
        g_frame_depth--;
        if (g_frame_depth) g_frames[g_frame_depth - 1].child_cycles += inclusive;
    }
    entry = entry_for(rva);
    if (entry) {
        InterlockedExchangeAdd64(&entry->cycles, (LONG64)inclusive);
        InterlockedExchangeAdd64(&entry->self_cycles, (LONG64)self);
    } else {
        InterlockedExchangeAdd64(&g_overflow_cycles, (LONG64)inclusive);
        InterlockedExchangeAdd64(&g_overflow_self_cycles, (LONG64)self);
    }
}

static int compare_entries(const void *left, const void *right)
{
    const ProfileEntry *a = *(const ProfileEntry * const *)left;
    const ProfileEntry *b = *(const ProfileEntry * const *)right;
    uint64_t ac = (uint64_t)a->self_cycles, bc = (uint64_t)b->self_cycles;
    return ac < bc ? 1 : ac > bc ? -1 :
        a->cycles < b->cycles ? 1 : a->cycles > b->cycles ? -1 :
        a->rva < b->rva ? -1 : a->rva > b->rva;
}

void recomp_profile_dump(void)
{
    ProfileEntry **used;
    size_t count = 0, i;
    char path[MAX_PATH];
    char *slash;
    FILE *file;
    if (!g_initialized) return;
    GetModuleFileNameA(NULL, path, MAX_PATH);
    slash = strrchr(path, '\\');
    if (slash) *slash = 0;
    {
        size_t length = strlen(path);
        if (length < MAX_PATH) _snprintf_s(path + length, MAX_PATH - length, _TRUNCATE, "\\recomp-profile.csv");
    }
    used = (ProfileEntry **)malloc(PROFILE_SLOTS * sizeof(*used));
    if (!used) return;
    for (i = 0; i < PROFILE_SLOTS; i++) if (g_entries[i].rva) used[count++] = &g_entries[i];
    qsort(used, count, sizeof(*used), compare_entries);
    if (fopen_s(&file, path, "w") == 0 && file) {
        fprintf(file, "rva,hits,inclusive_cycles,exclusive_cycles,cycles_per_hit,exclusive_per_hit\n");
        for (i = 0; i < count; i++) {
            uint64_t hits = (uint64_t)used[i]->hits;
            uint64_t cycles = (uint64_t)used[i]->cycles;
            uint64_t self = (uint64_t)used[i]->self_cycles;
            fprintf(file, "0x%llx,%llu,%llu,%llu,%.3f,%.3f\n",
                (unsigned long long)used[i]->rva, (unsigned long long)hits,
                (unsigned long long)cycles, (unsigned long long)self,
                hits ? (double)cycles / hits : 0.0, hits ? (double)self / hits : 0.0);
        }
        if (g_overflow_hits) {
            fprintf(file, "overflow,%llu,%llu,%llu,0,0\n",
                (unsigned long long)g_overflow_hits, (unsigned long long)g_overflow_cycles,
                (unsigned long long)g_overflow_self_cycles);
        }
        fclose(file);
    }
    free(used);
}
