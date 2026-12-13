# pglogical for Windows

Unofficial Windows x64 binary packages of [2ndQuadrant/pglogical](https://github.com/2ndQuadrant/pglogical) built by `pgextwin/build` for PostgreSQL 15–19.

## Requirements

Add the following settings to `postgresql.conf` and restart PostgreSQL before running `CREATE EXTENSION pglogical;`:

```conf
shared_preload_libraries = 'pglogical'
wal_level = logical
```

On PostgreSQL minors that expose `output_plugin_libraries` (15.19+, 16.15+, 17.11+, 18.6+, 19+), also add `pglogical_output` to `output_plugin_libraries`.

## License

`pglogical` is distributed under the PostgreSQL License (`COPYRIGHT`). Windows compatibility patches and frontend shim build files are likewise PostgreSQL-licensed.
