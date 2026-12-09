# system_stats

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [EnterpriseDB/system_stats](https://github.com/EnterpriseDB/system_stats) (`v4.1`, version `4.1`, SQL `default_version` `4.0`, OS-level CPU/memory/disk/network/process monitoring DLL + SQL extension built via direct MSVC `cl`/`link` adapter).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Installation: copy `lib/system_stats.dll` and `share/extension/*` to the respective PostgreSQL directories and run `CREATE EXTENSION system_stats;` (no `shared_preload_libraries` required; grant `monitor_system_stats` to non-superuser roles that need access)
- License: PostgreSQL License; see [licenses/LICENSE](licenses/LICENSE)
