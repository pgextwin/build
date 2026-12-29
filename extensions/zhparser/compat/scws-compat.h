/* pgextwin Windows compatibility header, force-included ahead of
 * each unmodified upstream hightman/scws 1.2.3 libscws/*.c translation unit
 * when compiling with MSVC for static linking into zhparser.dll.
 *
 * 1. Includes <windows.h> (with WIN32_LEAN_AND_MEAN so lock.c's <winsock.h>
 *    does not conflict), <io.h>, <fcntl.h>, <stdarg.h>, and <math.h> before
 *    SCWS's config_win32.h (which defines `#define logf(x) ...` that would
 *    otherwise collide with MSVC <math.h>'s logf declaration).
 * 2. Renames SCWS pool.c's `pstrdup` to `scws_pstrdup` so static linking into
 *    zhparser.dll cannot collide with PostgreSQL's `pstrdup` in postgres.lib
 *    (matching zhparser.h's `#define pstrdup scws_pstrdup`).
 * 3. Wraps POSIX `open()` (used only in libscws/xdb.c for binary .xdb files)
 *    to include _O_BINARY on Windows, preventing MSVC CRT text-mode translation
 *    (CRLF / 0x1A EOF truncation) from corrupting dict.utf8.xdb reads.
 *
 * No upstream file is modified. */
#pragma once
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <io.h>
#include <fcntl.h>
#include <stdarg.h>
#include <math.h>

#define pstrdup scws_pstrdup

static __inline int scws_win32_open(const char *path, int oflag, ...)
{
    if (oflag & _O_CREAT)
    {
        int pmode;
        va_list ap;
        va_start(ap, oflag);
        pmode = va_arg(ap, int);
        va_end(ap);
        return _open(path, oflag | _O_BINARY, pmode);
    }
    return _open(path, oflag | _O_BINARY);
}

#define open scws_win32_open
