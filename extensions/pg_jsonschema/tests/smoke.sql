-- Candidate-only SQL; derived from the pinned v0.3.4 upstream src/lib.rs tests and README API.
-- No network, keys, production data, or permanent table/extension changes.
BEGIN;
CREATE EXTENSION IF NOT EXISTS pg_jsonschema WITH SCHEMA public;
SET LOCAL search_path = pg_catalog, public, pg_temp;
CREATE TEMP TABLE jsc_functional_results (id text PRIMARY KEY) ON COMMIT DROP;
CREATE FUNCTION pg_temp.jsc_assert(case_id text, ok boolean) RETURNS void
LANGUAGE plpgsql AS $assert$
BEGIN
    IF ok IS DISTINCT FROM TRUE THEN
        RAISE EXCEPTION 'pg_jsonschema functional case failed: %', case_id;
    END IF;
    INSERT INTO pg_temp.jsc_functional_results VALUES (case_id);
END;
$assert$;

SELECT pg_temp.jsc_assert('extversion', (SELECT extversion = '0.3.4' FROM pg_extension WHERE extname='pg_jsonschema'));
SELECT pg_temp.jsc_assert('json-max-length-accept', json_matches_schema('{"maxLength":5}'::json,'"foo"'::json));
SELECT pg_temp.jsc_assert('json-max-length-reject', NOT json_matches_schema('{"maxLength":5}'::json,'"foobar"'::json));
SELECT pg_temp.jsc_assert('json-object-accept', json_matches_schema('{"type":"object"}'::json,'{}'::json));
SELECT pg_temp.jsc_assert('json-object-reject', NOT json_matches_schema('{"type":"object"}'::json,'1'::json));
SELECT pg_temp.jsc_assert('precision-0-1', json_matches_schema('{"type":"number","multipleOf":0.1}'::json,'17.2'::json));
SELECT pg_temp.jsc_assert('precision-0-2', json_matches_schema('{"type":"number","multipleOf":0.2}'::json,'17.2'::json));
SELECT pg_temp.jsc_assert('precision-0-3', NOT json_matches_schema('{"type":"number","multipleOf":0.3}'::json,'17.2'::json));
SELECT pg_temp.jsc_assert('jsonb-max-length-accept', jsonb_matches_schema('{"maxLength":5}'::json,'"foo"'::jsonb));
SELECT pg_temp.jsc_assert('jsonb-max-length-reject', NOT jsonb_matches_schema('{"maxLength":5}'::json,'"foobar"'::jsonb));
SELECT pg_temp.jsc_assert('jsonb-object-accept', jsonb_matches_schema('{"type":"object"}'::json,'{}'::jsonb));
SELECT pg_temp.jsc_assert('jsonb-object-reject', NOT jsonb_matches_schema('{"type":"object"}'::json,'1'::jsonb));
SELECT pg_temp.jsc_assert('schema-valid', jsonschema_is_valid('{"type":"object"}'::json));
SELECT pg_temp.jsc_assert('schema-invalid-type', NOT jsonschema_is_valid('{"type":"obj"}'::json));
SELECT pg_temp.jsc_assert('schema-invalid-draft', NOT jsonschema_is_valid('{"$schema":"invalid-uri","type":"string"}'::json));
SELECT pg_temp.jsc_assert('errors-empty', cardinality(jsonschema_validation_errors('{"maxLength":4}'::json,'"foo"'::json)) = 0);
SELECT pg_temp.jsc_assert('errors-one', jsonschema_validation_errors('{"maxLength":4}'::json,'"123456789"'::json) = ARRAY['"123456789" is longer than 4 characters']::text[]);
SELECT pg_temp.jsc_assert('draft04-accept', json_matches_schema('{"$schema":"http://json-schema.org/draft-04/schema#","minimum":5,"exclusiveMinimum":true}'::json,'6'::json));
SELECT pg_temp.jsc_assert('draft04-reject', NOT json_matches_schema('{"$schema":"http://json-schema.org/draft-04/schema#","minimum":5,"exclusiveMinimum":true}'::json,'5'::json));
SELECT pg_temp.jsc_assert('draft07-accept', json_matches_schema('{"$schema":"http://json-schema.org/draft-07/schema#","exclusiveMinimum":5}'::json,'6'::json));
SELECT pg_temp.jsc_assert('draft07-reject', NOT json_matches_schema('{"$schema":"http://json-schema.org/draft-07/schema#","exclusiveMinimum":5}'::json,'5'::json));
SELECT pg_temp.jsc_assert('draft202012-accept', jsonb_matches_schema('{"$schema":"https://json-schema.org/draft/2020-12/schema","prefixItems":[{"type":"integer"}],"items":false}'::json,'[1]'::jsonb));
SELECT pg_temp.jsc_assert('draft202012-reject', NOT jsonb_matches_schema('{"$schema":"https://json-schema.org/draft/2020-12/schema","prefixItems":[{"type":"integer"}],"items":false}'::json,'[1,2]'::jsonb));
SELECT pg_temp.jsc_assert('strict-null', json_matches_schema(NULL::json,'{}'::json) IS NULL AND jsonb_matches_schema('{}'::json,NULL::jsonb) IS NULL AND jsonschema_is_valid(NULL::json) IS NULL AND jsonschema_validation_errors('{}'::json,NULL::json) IS NULL);

DO $errors$
DECLARE
    actual text[];
    bad_schema text[];
BEGIN
    actual := jsonschema_validation_errors(
        '{"type":"object","properties":{"foo":{"type":"string"},"bar":{"type":"number"},"baz":{"type":"boolean"}},"additionalProperties":false}'::json,
        '{"foo":1,"bar":[],"baz":"1"}'::json
    );
    PERFORM pg_temp.jsc_assert('errors-multiple',
        cardinality(actual) = 3 AND actual @> ARRAY[
            '[] is not of type "number"',
            '"1" is not of type "boolean"',
            '1 is not of type "string"'
        ]::text[]);
    bad_schema := jsonschema_validation_errors('{"type":"obj"}'::json, '{}'::json);
    PERFORM pg_temp.jsc_assert('errors-invalid-schema',
        cardinality(bad_schema) = 1 AND length(bad_schema[1]) > 0);
END;
$errors$;

CREATE TEMP TABLE jsc_json_rows (
    metadata json NOT NULL,
    CONSTRAINT jsc_json_check CHECK (json_matches_schema(
        '{"type":"object","properties":{"tags":{"type":"array","items":{"type":"string","maxLength":16}}}}'::json,
        metadata))
) ON COMMIT DROP;
CREATE TEMP TABLE jsc_jsonb_rows (
    metadata jsonb NOT NULL,
    CONSTRAINT jsc_jsonb_check CHECK (jsonb_matches_schema(
        '{"type":"object","properties":{"tags":{"type":"array","items":{"type":"string","maxLength":16}}}}'::json,
        metadata))
) ON COMMIT DROP;

DO $checks$
DECLARE
    rejected_json boolean := FALSE;
    rejected_jsonb boolean := FALSE;
    constraint_id text;
BEGIN
    INSERT INTO pg_temp.jsc_json_rows VALUES ('{"tags":["vip","darkmode-ui"]}'::json);
    BEGIN
        INSERT INTO pg_temp.jsc_json_rows VALUES ('{"tags":[1,3]}'::json);
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS constraint_id = CONSTRAINT_NAME;
        rejected_json := constraint_id = 'jsc_json_check';
    END;
    PERFORM pg_temp.jsc_assert('check-json-constraint',
        rejected_json AND (SELECT count(*) = 1 FROM pg_temp.jsc_json_rows));
    INSERT INTO pg_temp.jsc_jsonb_rows VALUES ('{"tags":["vip","darkmode-ui"]}'::jsonb);
    BEGIN
        INSERT INTO pg_temp.jsc_jsonb_rows VALUES ('{"tags":[1,3]}'::jsonb);
    EXCEPTION WHEN check_violation THEN
        GET STACKED DIAGNOSTICS constraint_id = CONSTRAINT_NAME;
        rejected_jsonb := constraint_id = 'jsc_jsonb_check';
    END;
    PERFORM pg_temp.jsc_assert('check-jsonb-constraint',
        rejected_jsonb AND (SELECT count(*) = 1 FROM pg_temp.jsc_jsonb_rows));
END;
$checks$;

DO $large$
DECLARE
    schema_json json := '{"type":"object","required":["rows"],"properties":{"rows":{"type":"array","minItems":4096,"items":{"type":"object","required":["id","name","active"],"properties":{"id":{"type":"integer"},"name":{"type":"string","maxLength":16},"active":{"type":"boolean"}}}}}}'::json;
    instance_jsonb jsonb;
BEGIN
    SELECT jsonb_build_object('rows', jsonb_agg(jsonb_build_object(
        'id', i, 'name', 'item-' || i::text, 'active', (i % 2 = 0)) ORDER BY i))
    INTO instance_jsonb FROM generate_series(1,4096) AS g(i);
    PERFORM pg_temp.jsc_assert('large-jsonb-accept',
        octet_length(instance_jsonb::text) > 131072 AND jsonb_matches_schema(schema_json, instance_jsonb));
    PERFORM pg_temp.jsc_assert('large-jsonb-reject',
        NOT jsonb_matches_schema(schema_json, jsonb_set(instance_jsonb, '{rows,4095,id}', '"invalid"'::jsonb, false)));
END;
$large$;

SELECT 'FUNCTIONAL_OK:' || id FROM pg_temp.jsc_functional_results ORDER BY id;
ROLLBACK;
