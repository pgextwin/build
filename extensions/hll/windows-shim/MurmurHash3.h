/* pgextwin Windows shim header.
 * The upstream include/MurmurHash3.h, under _MSC_VER, typedefs uint32_t as
 * unsigned long and uint64_t as unsigned __int64, which conflicts with the
 * <stdint.h> typedefs already included via postgres.h when compiling hll.c.
 * This header only restates the same three function declarations with
 * <stdint.h> types for the hll.c compilation unit. MurmurHash3.cpp itself is
 * compiled against the unmodified upstream header. No upstream file is
 * modified. MurmurHash3 was written by Austin Appleby and is placed in the
 * public domain (see THIRD-PARTY-NOTICES.md). */
#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
void MurmurHash3_x86_32(const void *key, int len, uint32_t seed, void *out);
void MurmurHash3_x86_128(const void *key, int len, uint32_t seed, void *out);
void MurmurHash3_x64_128(const void *key, int len, uint32_t seed, void *out);
#ifdef __cplusplus
}
#endif
