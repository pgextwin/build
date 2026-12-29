\set ON_ERROR_STOP on
CREATE EXTENSION pg_graphql;
DO $$
DECLARE r jsonb;
BEGIN
 IF (SELECT extversion FROM pg_extension WHERE extname='pg_graphql') IS DISTINCT FROM '1.6.3' THEN
  RAISE EXCEPTION 'Wrong pg_graphql version';
 END IF;
 r := graphql.resolve('{ __typename }');
 IF r->'data'->>'__typename' IS DISTINCT FROM 'Query' OR r ? 'errors' THEN
  RAISE EXCEPTION 'GraphQL representative query failed: %', r;
 END IF;
END $$;

-- Fixed upstream test/sql/resolve_error_query_no_field.sql: unknown Query field.
DO $$
DECLARE r jsonb;
BEGIN
 r := graphql.resolve('{ account { id } }');
 IF r->'data' IS DISTINCT FROM 'null'::jsonb OR
    r #>> '{errors,0,message}' IS DISTINCT FROM 'Unknown field "account" on type Query' THEN
  RAISE EXCEPTION 'GraphQL invalid field rejection failed: %', r;
 END IF;
END $$;

-- Fixed upstream test/sql/resolve_one.sql: local account/blog node and relationship.
BEGIN;
-- Match fixed upstream test/fixtures.sql without installing its test-only helper.
COMMENT ON SCHEMA public IS '@graphql({"inflect_names": true})';
CREATE TABLE public.account(id int PRIMARY KEY, is_verified bool, name text);
INSERT INTO public.account VALUES (1,true,'foo'),(2,true,'bar'),(3,false,'baz');
CREATE TABLE public.blog(id serial PRIMARY KEY, owner_id integer NOT NULL REFERENCES public.account(id), name varchar(255) NOT NULL);
INSERT INTO public.blog(owner_id,name) VALUES (1,'Blog 1'),(2,'Blog 2'),(2,'Blog 3'),(3,'Blog 4');
DO $$
DECLARE r jsonb; blog_ids jsonb;
BEGIN
 IF pg_catalog.encode(pg_catalog.convert_to('["public", "account", 2]'::jsonb::text, 'utf-8'), 'base64') IS DISTINCT FROM 'WyJwdWJsaWMiLCAiYWNjb3VudCIsIDJd' THEN
  RAISE EXCEPTION 'GraphQL nodeId encoding failed';
 END IF;
 r := graphql.resolve($gql$
 { node(nodeId: "WyJwdWJsaWMiLCAiYWNjb3VudCIsIDJd") {
   nodeId ... on Account { id blogCollection { edges { node { id name } } } }
 }}$gql$);
 IF r ? 'errors' OR r #>> '{data,node,id}' IS DISTINCT FROM '2' OR
    r #>> '{data,node,nodeId}' IS DISTINCT FROM 'WyJwdWJsaWMiLCAiYWNjb3VudCIsIDJd' THEN
  RAISE EXCEPTION 'GraphQL node query failed: %', r;
 END IF;
 SELECT jsonb_agg((value #>> '{node,id}')::int ORDER BY (value #>> '{node,id}')::int)
 INTO blog_ids FROM jsonb_array_elements(r #> '{data,node,blogCollection,edges}') AS edge(value);
 IF blog_ids IS DISTINCT FROM '[2,3]'::jsonb THEN
  RAISE EXCEPTION 'GraphQL relationship query failed: %', r;
 END IF;
END $$;
ROLLBACK;

SELECT 'PROBE_OK';
