#include "recomp_overrides.h"
#include <stdint.h>
#include <string.h>

static uint32_t read32(uint64_t address)
{
    uint32_t value;
    memcpy(&value, (const void *)(uintptr_t)address, sizeof(value));
    return value;
}

static uint64_t read64(uint64_t address)
{
    uint64_t value;
    memcpy(&value, (const void *)(uintptr_t)address, sizeof(value));
    return value;
}

static void write32(uint64_t address, uint32_t value)
{
    memcpy((void *)(uintptr_t)address, &value, sizeof(value));
}

static void write64(uint64_t address, uint64_t value)
{
    memcpy((void *)(uintptr_t)address, &value, sizeof(value));
}

void recomp_override_890f0e0(RecompCpu *cpu)
{
    uint64_t pointer;
    uint64_t result;
    uint32_t count;
    cpu->rsp -= 8;
    write64(cpu->rsp, cpu->rbx);
    result = cpu->rsp - 0x20;
    cpu->zf = result == 0;
    cpu->rsp = result;
    pointer = read64(cpu->rcx + 0x10);
    cpu->zf = pointer == 0;
    cpu->rbx = cpu->rcx;
    if (!pointer) {
        cpu->rsp -= 8;
        write64(cpu->rsp, 0x890f0f4);
        recomp_cpu_dispatch(cpu, 0x890f7d0);
    }
    cpu->rax = read64(cpu->rbx + 0x10);
    cpu->rdx = read64(cpu->rax);
    result = cpu->rdx;
    count = read32(cpu->rbx + 0x18) + 1;
    cpu->zf = count == 0;
    write32(cpu->rbx + 0x18, count);
    write64(cpu->rbx + 0x10, result);
    result = cpu->rsp + 0x20;
    cpu->zf = result == 0;
    cpu->rsp = result;
    cpu->rbx = read64(cpu->rsp);
    cpu->rsp += 8;
    cpu->rip = read64(cpu->rsp);
    cpu->rsp += 8;
}
