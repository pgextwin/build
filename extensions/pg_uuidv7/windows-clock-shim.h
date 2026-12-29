/*
 * pgextwin Windows build shim for pg_uuidv7.
 *
 * Upstream pg_uuidv7.c calls clock_gettime(CLOCK_REALTIME, ...), which
 * MSVC does not provide.  This header is force-included (/FI) ahead of
 * the unmodified upstream source and supplies a CLOCK_REALTIME shim on
 * top of the C11 timespec_get(TIME_UTC) that MSVC does provide.
 * No upstream source file is modified.
 */
#ifndef PGEXTWIN_PG_UUIDV7_WINDOWS_CLOCK_SHIM_H
#define PGEXTWIN_PG_UUIDV7_WINDOWS_CLOCK_SHIM_H

#include <time.h>

#ifndef CLOCK_REALTIME
#define CLOCK_REALTIME 0
#endif

static __inline int pgextwin_clock_gettime_realtime(struct timespec *ts)
{
    return timespec_get(ts, TIME_UTC) == TIME_UTC ? 0 : -1;
}

#define clock_gettime(clock_id, ts) \
    pgextwin_clock_gettime_realtime(ts)

#endif /* PGEXTWIN_PG_UUIDV7_WINDOWS_CLOCK_SHIM_H */
