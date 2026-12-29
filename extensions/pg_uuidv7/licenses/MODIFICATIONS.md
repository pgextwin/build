Modifications relative to upstream fboulnois/pg_uuidv7 v1.8.0
(commit a1632a27e8de149c5bad4a40e11d0c4a8db41804, tree 1a6d44954a01b37cf101ae681d62008bb20b511c)

Upstream source files: UNMODIFIED. pg_uuidv7.c, pg_uuidv7.control and
sql/pg_uuidv7--1.8.sql are byte-identical to the pinned upstream tree.

Additions made by pgextwin for the Windows build:
1. windows-clock-shim.h - new file, force-included ahead of the
   unmodified pg_uuidv7.c at compile time. MSVC has no
   clock_gettime(CLOCK_REALTIME, ...); the shim maps that call onto the
   C11 timespec_get(TIME_UTC) provided by MSVC. This is the only
   behavioural addition and it only supplies the realtime clock read
   that upstream already performs on other platforms.
2. adapter.ps1 - MSVC build; build-source-bundle.py - source packaging;
   extension.json - central package declaration; tests/ - smoke test.
3. NOTICE / MODIFICATIONS.md - new files; origin and change notices.
4. A linker .def export list (Pg_magic_func plus the five
   PG_FUNCTION_INFO_V1 functions and their pg_finfo_ symbols) generated
   by adapter.ps1; no source change.
