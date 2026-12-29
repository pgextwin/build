CREATE EXTENSION pg_similarity;
SELECT 'extversion=' || extversion FROM pg_extension WHERE extname = 'pg_similarity';
-- upstream test1 known vector
SELECT 'qgram_vector=' || (abs(qgram('Euler Taveira de Oliveira', 'Euler T Oliveira')
       - 0.711111111111111) < 1e-12);
-- empty / one-character strings (patch 0001)
SELECT 'qgram_empty_empty=' || (qgram('', '') = 1);
SELECT 'qgram_empty_euler=' || (qgram('', 'euler') = 0);
SELECT 'qgram_a_b=' || (qgram('a', 'b') = 0);
SELECT 'qgram_a_a=' || (qgram('a', 'a') = 1);
-- non-ASCII (UTF-8, byte-wise n-grams)
SELECT 'qgram_japanese_same=' || (qgram('あいう', 'あいう') = 1);
SELECT 'qgram_japanese_prefix=' || (abs(qgram('あ', 'い') - 0.4) < 1e-12);
-- case-sensitive tokenization is the shipped, documented limitation:
-- upstream README claims lowercase tokens, but block() does not fold case
SELECT 'block_case_sensitive=' || (block('EULER', 'euler') = 0);
-- GIN index scan agrees with the operator (patch 0001)
CREATE TABLE smoke_t (a text);
INSERT INTO smoke_t VALUES (''), ('a'), ('abcdefghij'), ('abcdefghijk'),
       ('euler'), ('!!'), ('??'), ('あいうえお'), ('あいうえか');
CREATE INDEX smoke_i ON smoke_t USING gin (a gin_similarity_ops);
SET enable_seqscan = off;
SELECT 'gin_qgram_match=' || (count(*) = 2) FROM smoke_t WHERE a ~~~ 'abcdefghij';
SELECT 'gin_qgram_empty=' || (count(*) = 1) FROM smoke_t WHERE a ~~~ '';
SELECT 'gin_qgram_japanese=' || (count(*) = 2) FROM smoke_t WHERE a ~~~ 'あいうえお';
SELECT 'gin_block_no_tokens=' || (count(*) = 5) FROM smoke_t WHERE a ~++ '!!';
SET enable_seqscan = on;
DROP TABLE smoke_t;
