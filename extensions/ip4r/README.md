# ip4r Windows x64 candidate

Source: https://github.com/RhodiumToad/ip4r/tree/261341b1a4119226d22c2758f38bf63ac9e3a446

Redistributed under the upstream PostgreSQL License, included verbatim. No external runtime library beyond the PostgreSQL distribution and the Windows C runtime is declared. The targeted majors are PostgreSQL 15–19. No preload is required.

Uses clang-cl and the MSVC ABI to support upstream GNU attributes without patching sources. SQL extension version is 2.4, distinct from the 2.4.3 upstream release. The package includes upstream upgrade scripts, but verifies fresh installation only: the pinned tree does not include historical install SQL to seed an upgrade trial.
