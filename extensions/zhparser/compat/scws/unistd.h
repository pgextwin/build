/* pgextwin Windows shim header for compiling unmodified upstream
 * hightman/scws 1.2.3 libscws/xdict.c with MSVC.
 * SCWS 1.2.3 added an unconditional `#include <unistd.h>` in libscws/xdict.c
 * outside `#ifndef WIN32`. Placed on the include path for libscws only.
 * No upstream file is modified. */
#pragma once
#include <io.h>
#include <process.h>
