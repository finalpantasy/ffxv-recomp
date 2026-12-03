#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct { uint64_t base, size; uint32_t protect, type; uint64_t file_offset; uint32_t bytes, pad; } Region;

int main(int argc, char **argv)
{
    char path[MAX_PATH];
    HANDLE manifest_file, memory_file, mapping;
    FILE *manifest;
    uint32_t magic, count, i;
    Region *regions;
    uint64_t value, matches = 0;
    unsigned char *memory;
    LARGE_INTEGER file_size;
    if (argc != 3) {
        fprintf(stderr, "usage: scan_qword.exe <checkpoint-dir> <hex-qword>\n");
        return 2;
    }
    value = strtoull(argv[2], NULL, 0);
    _snprintf(path, MAX_PATH, "%s\\manifest.bin", argv[1]);
    manifest = fopen(path, "rb");
    if (!manifest || fread(&magic, 4, 1, manifest) != 1 || fread(&count, 4, 1, manifest) != 1 || magic != 0x4B504354)
        return 1;
    regions = (Region *)malloc(count * sizeof(Region));
    if (!regions || fread(regions, sizeof(Region), count, manifest) != count) return 1;
    fclose(manifest);
    _snprintf(path, MAX_PATH, "%s\\memory.bin", argv[1]);
    memory_file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (memory_file == INVALID_HANDLE_VALUE) return 1;
    if (!GetFileSizeEx(memory_file, &file_size)) return 1;
    mapping = CreateFileMappingA(memory_file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!mapping) return 1;
    memory = (unsigned char *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    if (!memory) return 1;
    for (i = 0; i < count; i++) {
        Region *region = &regions[i];
        uint64_t offset;
        if (region->file_offset + region->bytes > (uint64_t)file_size.QuadPart) continue;
        for (offset = 0; offset + 8 <= region->bytes; ) {
            const unsigned char *start = memory + region->file_offset + offset;
            const unsigned char *first = (const unsigned char *)memchr(start, (int)(value & 0xFF), region->bytes - offset - 7);
            uint64_t found;
            if (!first) break;
            found = (uint64_t)(first - start) + offset;
            if (memcmp(first, &value, 8) == 0) {
                printf("0x%llx region 0x%llx protect 0x%x type 0x%x\n",
                    (unsigned long long)(region->base + found),
                    (unsigned long long)region->base, region->protect, region->type);
                matches++;
            }
            offset = found + 1;
        }
    }
    printf("matches %llu\n", (unsigned long long)matches);
    UnmapViewOfFile(memory);
    CloseHandle(mapping);
    CloseHandle(memory_file);
    free(regions);
    return 0;
}
