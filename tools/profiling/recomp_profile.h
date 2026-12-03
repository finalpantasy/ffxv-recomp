#pragma once
#include <stdint.h>

uint64_t recomp_profile_enter(uint64_t rva);
void recomp_profile_leave(uint64_t rva, uint64_t started);
void recomp_profile_dump(void);
