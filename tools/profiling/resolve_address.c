#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    uint64_t address;
    HMODULE module;
    char path[MAX_PATH];
    if (argc != 2) {
        fprintf(stderr, "usage: resolve_address.exe <hex-address-in-current-process>\n");
        return 2;
    }
    address = strtoull(argv[1], NULL, 0);
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCSTR)(uintptr_t)address, &module)) {
        fprintf(stderr, "no module contains address; error %lu\n", GetLastError());
        return 1;
    }
    if (!GetModuleFileNameA(module, path, MAX_PATH)) return 1;
    printf("%s + 0x%llx\n", path, (unsigned long long)(address - (uint64_t)(uintptr_t)module));
    return 0;
}
