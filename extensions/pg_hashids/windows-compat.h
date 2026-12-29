/* pgextwin Windows compatibility header, force-included ahead of
 * the unmodified upstream pg_hashids.c when compiling with MSVC.
 * Upstream forward-declares the four entry points without PGDLLEXPORT,
 * while PG_FUNCTION_INFO_V1 defines them with __declspec(dllexport);
 * MSVC rejects that as C2375 (redefinition; different linkage).
 * Declaring them with PGDLLEXPORT first makes the linkage consistent.
 * No upstream file is modified. */
#pragma once
#include "postgres.h"
#include "fmgr.h"
extern PGDLLEXPORT Datum id_encode(PG_FUNCTION_ARGS);
extern PGDLLEXPORT Datum id_encode_array(PG_FUNCTION_ARGS);
extern PGDLLEXPORT Datum id_decode(PG_FUNCTION_ARGS);
extern PGDLLEXPORT Datum id_decode_once(PG_FUNCTION_ARGS);
