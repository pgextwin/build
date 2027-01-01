CREATE EXTENSION pgsodium;
DO $body$ BEGIN
 IF (SELECT extversion FROM pg_extension WHERE extname='pgsodium') IS DISTINCT FROM '3.1.11' THEN RAISE EXCEPTION 'extension version mismatch'; END IF;
 IF octet_length(pgsodium.randombytes_buf(32)) IS DISTINCT FROM 32 THEN RAISE EXCEPTION 'random length mismatch'; END IF;
 IF encode(pgsodium.crypto_generichash('abc'::bytea,NULL::bytea),'hex') IS DISTINCT FROM 'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319' THEN RAISE EXCEPTION 'BLAKE2b-256 mismatch'; END IF;
 IF position('pgsodium' in current_setting('shared_preload_libraries')) = 0 THEN RAISE EXCEPTION 'pgsodium not in shared_preload_libraries'; END IF;
 IF coalesce(current_setting('pgsodium.getkey_script'), '') = '' THEN RAISE EXCEPTION 'pgsodium.getkey_script empty'; END IF;
END $body$;

-- Server Key Management basic scenario
SELECT id AS smoke_key_id FROM pgsodium.create_key('aead-det', 'win32_smoke_key') \gset
SELECT set_config('pgsodium_smoke.key_id', :'smoke_key_id', false);
DO $body$
DECLARE
 v_key_id uuid := current_setting('pgsodium_smoke.key_id')::uuid;
 v_found_id uuid;
 v_key_type pgsodium.key_type;
 v_ct bytea;
 v_pt bytea;
BEGIN
 SELECT id, key_type INTO v_found_id, v_key_type FROM pgsodium.get_key_by_name('win32_smoke_key');
 IF v_found_id IS DISTINCT FROM v_key_id OR v_key_type IS DISTINCT FROM 'aead-det'::pgsodium.key_type THEN
  RAISE EXCEPTION 'get_key_by_name mismatch';
 END IF;
 v_ct := pgsodium.crypto_aead_det_encrypt('win32-server-key-msg'::bytea, 'aad-ctx'::bytea, v_key_id);
 IF v_ct IS NULL OR v_ct = 'win32-server-key-msg'::bytea THEN
  RAISE EXCEPTION 'crypto_aead_det_encrypt failed';
 END IF;
 v_pt := pgsodium.crypto_aead_det_decrypt(v_ct, 'aad-ctx'::bytea, v_key_id);
 IF v_pt IS DISTINCT FROM 'win32-server-key-msg'::bytea THEN
  RAISE EXCEPTION 'crypto_aead_det_decrypt round-trip mismatch';
 END IF;
END $body$;

-- Transparent Column Encryption (TCE) basic scenario
CREATE SCHEMA tce_smoke;
CREATE TABLE tce_smoke.secrets (
 id integer PRIMARY KEY,
 secret text,
 associated text DEFAULT 'ctx'
);
SELECT format(
 'SECURITY LABEL FOR pgsodium ON COLUMN tce_smoke.secrets.secret IS %L',
 'ENCRYPT WITH KEY ID ' || :'smoke_key_id' || ' ASSOCIATED (id, associated)'
) \gexec

INSERT INTO tce_smoke.secrets (id, secret, associated) VALUES (1, 'win32-tce-plaintext', 'row-1');
DO $body$
DECLARE
 v_raw text;
 v_dec text;
BEGIN
 IF to_regclass('tce_smoke.decrypted_secrets') IS NULL THEN
  RAISE EXCEPTION 'TCE decrypted view not created by event trigger';
 END IF;
 SELECT secret INTO v_raw FROM tce_smoke.secrets WHERE id = 1;
 IF v_raw IS NULL OR v_raw = 'win32-tce-plaintext' THEN
  RAISE EXCEPTION 'TCE base table column was not encrypted';
 END IF;
 SELECT decrypted_secret INTO v_dec FROM tce_smoke.decrypted_secrets WHERE id = 1;
 IF v_dec IS DISTINCT FROM 'win32-tce-plaintext' THEN
  RAISE EXCEPTION 'TCE decrypted view value mismatch';
 END IF;
END $body$;

UPDATE tce_smoke.decrypted_secrets SET secret = 'win32-tce-updated' WHERE id = 1;
DO $body$
DECLARE
 v_raw text;
 v_dec text;
BEGIN
 SELECT secret INTO v_raw FROM tce_smoke.secrets WHERE id = 1;
 IF v_raw IS NULL OR v_raw = 'win32-tce-updated' THEN
  RAISE EXCEPTION 'TCE updated base column was not encrypted';
 END IF;
 SELECT decrypted_secret INTO v_dec FROM tce_smoke.decrypted_secrets WHERE id = 1;
 IF v_dec IS DISTINCT FROM 'win32-tce-updated' THEN
  RAISE EXCEPTION 'TCE updated decrypted view value mismatch';
 END IF;
END $body$;

DROP SCHEMA tce_smoke CASCADE;
