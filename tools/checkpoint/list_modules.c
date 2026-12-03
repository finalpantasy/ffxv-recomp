#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

typedef struct { uint64_t base, size; uint32_t protect, type; uint64_t file_offset; uint32_t bytes, pad; } Region;

static Region *regions;
static uint32_t region_count;
static unsigned char *memory;
static uint64_t memory_size;

static unsigned char *at(uint64_t address, uint64_t size)
{
    uint32_t i;
    for (i = 0; i < region_count; i++) {
        Region *region = &regions[i];
        if (region->base <= address && address + size <= region->base + region->bytes) {
            uint64_t offset = region->file_offset + address - region->base;
            return offset + size <= memory_size ? memory + offset : NULL;
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    char path[MAX_PATH];
    FILE *manifest;
    HANDLE file, mapping;
    LARGE_INTEGER file_size;
    uint32_t magic, i;
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: list_modules.exe <checkpoint-dir> [name-substring]\n");
        return 2;
    }
    _snprintf(path, MAX_PATH, "%s\\manifest.bin", argv[1]);
    manifest = fopen(path, "rb");
    if (!manifest || fread(&magic, 4, 1, manifest) != 1 || fread(&region_count, 4, 1, manifest) != 1 || magic != 0x4B504354)
        return 1;
    regions = (Region *)malloc(region_count * sizeof(Region));
    if (!regions || fread(regions, sizeof(Region), region_count, manifest) != region_count) return 1;
    fclose(manifest);
    _snprintf(path, MAX_PATH, "%s\\memory.bin", argv[1]);
    file = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (file == INVALID_HANDLE_VALUE) return 1;
    GetFileSizeEx(file, &file_size);
    memory_size = file_size.QuadPart;
    mapping = CreateFileMappingA(file, NULL, PAGE_READONLY, 0, 0, NULL);
    if (mapping) memory = (unsigned char *)MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
    if (!memory) return 1;
    for (i = 0; i < region_count; i++) {
        Region *region = &regions[i];
        unsigned char *header, *export_directory, *name;
        uint32_t pe, optional, export_rva, name_rva, image_size;
        char lower[256];
        int c;
        if (region->type != MEM_IMAGE || region->bytes < 0x1000) continue;
        header = at(region->base, 0x1000);
        if (!header || header[0] != 'M' || header[1] != 'Z') continue;
        pe = *(uint32_t *)(header + 0x3C);
        if (pe + 0x108 > 0x1000 || memcmp(header + pe, "PE\0\0", 4)) continue;
        optional = pe + 24;
        image_size = *(uint32_t *)(header + optional + 56);
        export_rva = *(uint32_t *)(header + optional + 112);
        if (!export_rva) continue;
        export_directory = at(region->base + export_rva, 40);
        if (!export_directory) continue;
        name_rva = *(uint32_t *)(export_directory + 12);
        name = at(region->base + name_rva, 1);
        if (!name) continue;
        _snprintf(lower, sizeof(lower), "%s", name);
        for (c = 0; lower[c]; c++) lower[c] = (char)tolower((unsigned char)lower[c]);
        if (argc == 3 && !strstr(lower, argv[2])) continue;
        printf("0x%llx 0x%x %s\n", (unsigned long long)region->base, image_size, lower);
    }
    UnmapViewOfFile(memory);
    CloseHandle(mapping);
    CloseHandle(file);
    free(regions);
    return 0;
}
