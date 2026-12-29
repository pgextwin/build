/* pgextwin Windows compatibility header, force-included ahead of
 * the unmodified upstream src/hll.c when compiling with MSVC.
 * hll.c uses __builtin_ctzll (only on a non-zero argument) and
 * __builtin_offsetof; MSVC provides neither spelling. Map both onto MSVC
 * equivalents. No upstream file is modified. */
#pragma once
#include <stddef.h>
#include <intrin.h>
static __inline int pgextwin_ctzll(unsigned long long x)
{
    unsigned long index;
    _BitScanForward64(&index, x);
    return (int)index;
}
#define __builtin_ctzll(x) pgextwin_ctzll(x)
#define __builtin_offsetof(type, member) offsetof(type, member)
