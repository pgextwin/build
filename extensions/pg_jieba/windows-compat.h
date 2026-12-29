/* pgextwin Windows compatibility header, force-included ahead of
 * the unmodified upstream pg_jieba.cpp when compiling with MSVC.
 *
 * 1. Define NOMINMAX before Windows headers (pulled in via postgres.h) so
 *    min/max macros do not break C++ std::min / std::numeric_limits::min().
 * 2. Include <sys/stat.h> with fstat/stat renamed to microsoft_native_*
 *    (matching PostgreSQL's port/win32_port.h) ahead of C++ STL headers,
 *    preventing MSVC UCRT's struct stat from conflicting with win32_port.h's
 *    redefinition of struct stat (MSVC C2011).
 * 3. Pre-include cppjieba/Jieba.hpp (and its C++ STL and limonp header
 *    dependencies) ahead of postgres.h so PostgreSQL's Win32 C compatibility
 *    macros (open, stat, vsnprintf, ERROR, etc.) do not collide with MSVC C++
 *    standard library headers (<fstream>, <cstdio>, <locale>) or cppjieba/limonp.
 * 4. Undefine limonp's convenience macro `print` afterwards so it cannot
 *    collide with PostgreSQL headers.
 *
 * No upstream file is modified. */
#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define fstat microsoft_native_fstat
#define stat microsoft_native_stat
#include <sys/stat.h>
#undef fstat
#undef stat
#include "cppjieba/Jieba.hpp"
#ifdef print
#undef print
#endif
