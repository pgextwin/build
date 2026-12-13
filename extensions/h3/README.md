# h3

[日本語](README_ja.md) | English

Central pgextwin Windows x64 declaration for [zachasme/h3-pg](https://github.com/zachasme/h3-pg) (commit `04227cb62a7338eb2a655fff875b125de2f043f4`, CMake project version `4.2.3`, SQL `default_version` `unreleased`, Uber H3 hexagonal hierarchical geospatial indexing DLL + SQL extension built via CMake/MSVC adapter; `h3_postgis` is excluded due to PostGIS dependency).

- Target PostgreSQL majors: `15`, `16`, `17`, `18`, `19`
- Installation: copy `lib/h3.dll` and `share/extension/*` to the respective PostgreSQL directories and run `CREATE EXTENSION h3;` (no `shared_preload_libraries` required)
- License: Apache-2.0; see [licenses/LICENSE](licenses/LICENSE) (`h3-pg`) and [licenses/NOTICE-h3-core](licenses/NOTICE-h3-core) (bundled Uber H3 core `v4.2.0` NOTICE)
