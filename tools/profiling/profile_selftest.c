#include "recomp_profile.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>

static void csv_path(char *path)
{
    char *slash;
    GetModuleFileNameA(NULL, path, MAX_PATH);
    slash = strrchr(path, '\\');
    if (slash) *slash = 0;
    _snprintf(path + strlen(path), MAX_PATH - strlen(path), "\\recomp-profile.csv");
}

int main(void)
{
    int i, found_a = 0, found_b = 0, found_nested = 0;
    char path[MAX_PATH], line[512];
    FILE *file;
    for (i = 0; i < 1000; i++) {
        uint64_t start = recomp_profile_enter(0x1000);
        recomp_profile_leave(0x1000, start - 100);
    }
    for (i = 0; i < 100; i++) {
        uint64_t start = recomp_profile_enter(0x2000);
        recomp_profile_leave(0x2000, start - 200);
    }
    {
        uint64_t outer = recomp_profile_enter(0x3000);
        uint64_t inner = recomp_profile_enter(0x4000);
        recomp_profile_leave(0x4000, inner - 1000);
        recomp_profile_leave(0x3000, outer - 2000);
    }
    recomp_profile_dump();
    csv_path(path);
    file = fopen(path, "r");
    if (!file) return 1;
    while (fgets(line, sizeof(line), file)) {
        unsigned long long rva, hits, cycles, self;
        if (sscanf(line, "%llx,%llu,%llu,%llu", &rva, &hits, &cycles, &self) == 4) {
            if (rva == 0x1000 && hits == 1000 && cycles >= 100000) found_a = 1;
            if (rva == 0x2000 && hits == 100 && cycles >= 20000) found_b = 1;
            if (rva == 0x3000 && self < cycles) found_nested |= 1;
            if (rva == 0x4000 && self == cycles) found_nested |= 2;
        }
    }
    fclose(file);
    if (!found_a || !found_b || found_nested != 3) return 1;
    printf("profile selftest ok\n");
    return 0;
}
