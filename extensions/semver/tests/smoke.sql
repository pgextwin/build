SET statement_timeout = '30s';
CREATE EXTENSION semver;
DO $regression$
BEGIN
    IF (SELECT extversion FROM pg_extension WHERE extname = 'semver') IS DISTINCT FROM '0.43.0' THEN
        RAISE EXCEPTION 'wrong installed semver SQL version';
    END IF;
    IF NOT ('1.0.0-alpha.2'::semver < '1.0.0-alpha.11'::semver AND '1.0.0-alpha.11'::semver < '1.0.0'::semver) THEN
        RAISE EXCEPTION 'wrong prerelease precedence';
    END IF;
    IF NOT is_semver('1.0.0-rc.1+build.42') OR is_semver('1.0.0-rc.01') OR is_semver('1.0.0+one..two') THEN
        RAISE EXCEPTION 'semver 0.43.0 parser contract mismatch';
    END IF;
    IF NOT is_semver('2147483647.0.0')
       OR is_semver('2147483648.0.0')
       OR is_semver('1.2147483648.0')
       OR is_semver('1.2.2147483648') THEN
        RAISE EXCEPTION 'semver version components must be within the advertised 31-bit range';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_extension_update_paths('semver')
                   WHERE source = '0.42.0' AND target = '0.43.0' AND path = '0.42.0--0.43.0') THEN
        RAISE EXCEPTION 'missing upstream semver 0.42.0 to 0.43.0 SQL upgrade path';
    END IF;
END
$regression$;
CREATE TABLE versions (version semver PRIMARY KEY);
INSERT INTO versions VALUES ('2.0.0'), ('1.0.0'), ('1.0.0-rc.1');
SET enable_seqscan = off;
DO $index$
BEGIN
    IF (SELECT array_agg(version::text ORDER BY version) FROM versions WHERE version < '2.0.0'::semver)
       IS DISTINCT FROM ARRAY['1.0.0-rc.1', '1.0.0'] THEN
        RAISE EXCEPTION 'wrong indexed comparison results';
    END IF;
END
$index$;
