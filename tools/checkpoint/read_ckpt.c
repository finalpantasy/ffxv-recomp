#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

typedef struct { uint64_t base, size; uint32_t protect, type; uint64_t file_offset; uint32_t bytes, pad; } Region;

int main(int argc, char **argv)
{
    char path[MAX_PATH];
    FILE *manifest;
    HANDLE file, mapping;
    LARGE_INTEGER file_size;
    uint32_t magic, count, i;
    uint64_t address, size, p;
    Region *regions;
    unsigned char *memory = NULL;
    if (argc != 4) {
        fprintf(stderr, "usage: read_ckpt.exe <checkpoint-dir> <hex-address> <hex-size>\n");
        return 2;
    }
    address = strtoull(argv[2], NULL, 0);
    size = strtoull(argv[3], NULL, 0);
    _snprintf(path, MAX_PATH, "%s\\manifest.bin", argv[1]);
    manifest = fopen(path, "rb");
    if (!manifest || fread(&magic, 4, 1, manifest) != 1 || fread(&count, 4, 1, manifest) != 1 || magic != 0x4B504354)
        return 1;
    regions = (Region *)malloc(count * sizeof(Region));
    if (!regions || fread(regions, sizeof(Region), count, manifest) != count) return 1;
    fclose(manifest);
    _snprintf(path, MAX_PATH, "%s\\memory.bin", argv[1]);
    file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return 1;
    GetFileSizeEx(file, &file_size);
    mapping = CreateFileMappingA(file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (mapping) memory = (unsigned char *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    if (!memory) return 1;
    for (p = 0; p < size; p += 8) {
        uint64_t current = address + p;
        for (i = 0; i < count; i++) {
            Region *region = &regions[i];
            if (region->base <= current && current + 8 <= region->base + region->bytes &&
                region->file_offset + current - region->base + 8 <= (uint64_t)file_size.QuadPart) {
                uint64_t value;
                memcpy(&value, memory + region->file_offset + current - region->base, 8);
                printf("0x%llx 0x%llx\n", (unsigned long long)current, (unsigned long long)value);
                break;
            }
        }
    }
    UnmapViewOfFile(memory);
    CloseHandle(mapping);
    CloseHandle(file);
    free(regions);
    return 0;
}
