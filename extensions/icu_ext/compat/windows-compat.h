/*
 * windows-compat.h - force-included MSVC compatibility shim for the
 * icu_ext . pgextwin addition; no upstream source file is
 * modified.
 *
 * PostgreSQL 18's fmgrprotos.h declares icu_unicode_version()
 * (a core SQL function name that icu_ext also provides) as a plain
 * extern, while PG_FUNCTION_INFO_V1 declares it PGDLLEXPORT
 * (__declspec(dllexport) on Windows, defined unconditionally in
 * port/win32.h). With the plain declaration seen first, MSVC
 * rejects the dllexport redeclaration as C2375 "redefinition;
 * different linkage".
 *
 * Declaring the function PGDLLEXPORT first (here, before any
 * upstream header pulls in fmgrprotos.h) makes the later plain
 * declaration inherit the dllexport linkage instead of clashing
 * with it.
 */
#ifndef ICU_EXT_WINDOWS_COMPAT_H
#define ICU_EXT_WINDOWS_COMPAT_H

#include "postgres.h"
#include "fmgr.h"

extern PGDLLEXPORT Datum icu_unicode_version(PG_FUNCTION_ARGS);

/*
 * Same clash, upstream-internal: icu_ext.h declares these two
 * plain extern, PG_FUNCTION_INFO_V1 in icu_interval.c declares
 * them PGDLLEXPORT. Pre-declaring them PGDLLEXPORT here makes
 * the icu_ext.h declarations inherit the dllexport linkage.
 */
extern PGDLLEXPORT Datum icu_timestamptz_add_interval(PG_FUNCTION_ARGS);
extern PGDLLEXPORT Datum icu_timestamptz_sub_interval(PG_FUNCTION_ARGS);

#endif /* ICU_EXT_WINDOWS_COMPAT_H */
