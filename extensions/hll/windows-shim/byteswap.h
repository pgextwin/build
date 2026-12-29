/* pgextwin Windows shim: MSVC has no <byteswap.h>.
 * Upstream hll.c includes <byteswap.h> on non-Apple/FreeBSD platforms and
 * uses bswap_64; map it to the MSVC intrinsic. No upstream file is modified. */
#pragma once
#include <intrin.h>
#define bswap_64(x) _byteswap_uint64(x)
