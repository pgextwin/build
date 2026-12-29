SET client_encoding = 'UTF8';
CREATE EXTENSION pg_jieba;
SELECT 'extversion=' || extversion FROM pg_extension WHERE extname = 'pg_jieba';
SELECT 'lextype_count=' || count(*) FROM ts_token_type('jieba');
SELECT 'ts_parse_jieba=' || string_agg(token, '/' ORDER BY ord)
  FROM ts_parse('jieba', '小明硕士毕业于中国科学院计算所，后在日本京都大学深造') WITH ORDINALITY AS t(tokid, token, ord);
SELECT 'ts_parse_jiebaqry=' || string_agg(token, '/' ORDER BY ord)
  FROM ts_parse('jiebaqry', '小明硕士毕业于中国科学院计算所，后在日本京都大学深造') WITH ORDINALITY AS t(tokid, token, ord);
SELECT 'to_tsvector_jiebacfg=' || to_tsvector('jiebacfg', '小明硕士毕业于中国科学院计算所，后在日本京都大学深造')::text;
SELECT 'to_tsvector_jiebaqry_match=' ||
       (to_tsvector('jiebaqry', '小明硕士毕业于中国科学院计算所，后在日本京都大学深造')
        @@ to_tsquery('jiebacfg', '京都 & 大学'))::text;
SELECT 'user_dict_cloud=' ||
       (to_tsvector('jiebacfg', '李小福是创新办主任也是云计算方面的专家')
        @@ to_tsquery('jiebacfg', '李小福 & 云计算 & 专家'))::text;
SELECT 'user_dict_blockchain=' ||
       (to_tsvector('jiebacfg', '区块链技术')
        @@ to_tsquery('jiebacfg', '区块链'))::text;
SELECT 'stopwords_filtered=' ||
       (NOT ('，' = ANY(tsvector_to_array(to_tsvector('jiebacfg', '小明硕士毕业于中国科学院计算所，后在日本京都大学深造'))))
        AND NOT ('于' = ANY(tsvector_to_array(to_tsvector('jiebacfg', '小明硕士毕业于中国科学院计算所，后在日本京都大学深造')))))::text;
