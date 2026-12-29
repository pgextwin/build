/* pgextwin Windows compatibility header, force-included ahead of
 * the unmodified upstream hashids.c when compiling with MSVC.
 * hashids.c uses the POSIX type ssize_t once; MSVC does not provide it.
 * No upstream file is modified. */
#pragma once
typedef __int64 ssize_t;
