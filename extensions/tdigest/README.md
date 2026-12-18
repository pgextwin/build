# tdigest Windows x64 candidate

Source: https://github.com/tvondra/tdigest/tree/c0af713163e78fe7d7717559fd4862adcb8162d7

Redistributed under the upstream PostgreSQL License, included verbatim. No external runtime library beyond the PostgreSQL distribution and the Windows C runtime is declared. The targeted majors are PostgreSQL 15–19. No preload is required.

Uses MSVC strict floating point to disable contraction. The original base install script and full upgrade chain are included; PostgreSQL applies that chain to reach 1.4.7. The smoke test covers default installation and an upgrade from the included 1.0.0 SQL.
