/* pgextwin Windows compatibility header, force-included ahead of
 * the unmodified upstream zhparser.c when compiling with MSVC.
 *
 * 1. Includes postgres.h and fmgr.h before zhparser.h -> scws.h so that
 *    PostgreSQL's Win32/socket headers initialize first and PG's pstrdup()
 *    declaration is established cleanly before zhparser.h temporarily maps
 *    pstrdup -> scws_pstrdup around scws.h.
 * 2. Forward-declares the four PG_FUNCTION_INFO_V1 entry points with
 *    PGDLLEXPORT so MSVC does not reject subsequent non-PGDLLEXPORT
 *    declarations/definitions with C2375.
 *
 * No upstream file is modified. */
#pragma once
#include "postgres.h"
#include "fmgr.h"
#if PG_VERSION_NUM >= 190000
/* PG19 moved get_database_name() to lsyscache.h. Keep its char * declaration
 * visible when compiling the unchanged upstream zhparser.c. */
#include "utils/lsyscache.h"
#endif
extern PGDLLEXPORT Datum zhprs_start(PG_FUNCTION_ARGS);
extern PGDLLEXPORT Datum zhprs_getlexeme(PG_FUNCTION_ARGS);
extern PGDLLEXPORT Datum zhprs_end(PG_FUNCTION_ARGS);
extern PGDLLEXPORT Datum zhprs_lextype(PG_FUNCTION_ARGS);
