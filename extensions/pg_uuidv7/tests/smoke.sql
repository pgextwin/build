CREATE EXTENSION pg_uuidv7;
SELECT 'extversion=' || extversion FROM pg_extension WHERE extname = 'pg_uuidv7';
-- generation: version/variant bits and recency
SELECT 'generate_version_variant=' ||
       (uuid_generate_v7()::text ~ '^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$');
SELECT 'generate_recent=' ||
       (abs(extract(epoch FROM (uuid_v7_to_timestamptz(uuid_generate_v7()) - clock_timestamp()))) < 120);
-- extraction: upstream known vector (test/sql/003)
SELECT 'extract_timestamptz_vector=' ||
       (uuid_v7_to_timestamptz('018570bb-4a7d-7000-8000-000000000000'::uuid)
        = '2023-01-02 04:26:40.637+00'::timestamptz);
SELECT 'extract_timestamp_vector=' ||
       (uuid_v7_to_timestamp('018570bb-4a7d-7000-8000-000000000000'::uuid)
        = '2023-01-02 04:26:40.637'::timestamp);
-- construction: zeroed random bits reproduce the upstream vector (test/sql/004)
SELECT 'construct_timestamptz_zero=' ||
       (uuid_timestamptz_to_v7('2023-01-02 04:26:40.637+00'::timestamptz, true)
        = '018570bb-4a7d-7000-8000-000000000000'::uuid);
SELECT 'construct_timestamp_zero=' ||
       (uuid_timestamp_to_v7('2023-01-02 04:26:40.637'::timestamp, true)
        = '018570bb-4a7d-7000-8000-000000000000'::uuid);
-- round trips
SELECT 'roundtrip_timestamptz=' ||
       (uuid_v7_to_timestamptz(uuid_timestamptz_to_v7('2026-01-02 03:04:05.123+00'::timestamptz, true))
        = '2026-01-02 03:04:05.123+00'::timestamptz);
SELECT 'roundtrip_timestamp=' ||
       (uuid_v7_to_timestamp(uuid_timestamp_to_v7('2026-01-02 03:04:05.123'::timestamp, true))
        = '2026-01-02 03:04:05.123'::timestamp);
SELECT 'sample=' || uuid_generate_v7()::text;
