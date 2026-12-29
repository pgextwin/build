CREATE EXTENSION pg_hashids;
SELECT 'extversion=' || extversion FROM pg_extension WHERE extname = 'pg_hashids';
SELECT 'encode_1001=' || id_encode(1001);
SELECT 'encode_salt=' || id_encode(1234567, 'This is my salt');
SELECT 'encode_salt_minlen=' || id_encode(1234567, 'This is my salt', 10);
SELECT 'decode_roundtrip=' ||
       (id_decode(id_encode(1234567, 'This is my salt'), 'This is my salt')
        = ARRAY[1234567]::bigint[]);
SELECT 'decode_once=' ||
       (id_decode_once(id_encode(1001)) = 1001);
SELECT 'array_roundtrip=' ||
       (id_decode(id_encode(ARRAY[1, 2, 3]::bigint[], 'salt'), 'salt')
        = ARRAY[1, 2, 3]::bigint[]);
SELECT 'legacy_hash_encode=' || (hash_encode(1001) = id_encode(1001));
