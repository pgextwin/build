\encoding UTF8
CREATE EXTENSION zhparser;
SELECT 'extversion=' || extversion FROM pg_extension WHERE extname = 'zhparser';

SELECT 'tokentypes_count=' || count(*) FROM ts_token_type('zhparser');
SELECT 'tokentype_n=' || alias || ':' || description FROM ts_token_type('zhparser') WHERE alias = 'n';

CREATE TEXT SEARCH CONFIGURATION testzhcfg (PARSER = zhparser);
ALTER TEXT SEARCH CONFIGURATION testzhcfg ADD MAPPING FOR n,v,a,i,e,l WITH simple;

-- Grounded in #1782 baseline: dict.utf8.xdb multiword segmentation & rules.utf8.ini special rule
SELECT 'parse_tokens=' || string_agg(tokid::text || ':' || token, '|' ORDER BY ord)
FROM ts_parse('zhparser', 'hello world! 2010年保障房建设在全国范围内获全面启动') WITH ORDINALITY AS t(tokid, token, ord);

SELECT 'dict_multiword_ok=' || (
    EXISTS (SELECT 1 FROM ts_parse('zhparser', '2010年保障房建设在全国范围内获全面启动') WHERE token = '保障')
    AND EXISTS (SELECT 1 FROM ts_parse('zhparser', '2010年保障房建设在全国范围内获全面启动') WHERE token = '全国')
    AND EXISTS (SELECT 1 FROM ts_parse('zhparser', '2010年保障房建设在全国范围内获全面启动') WHERE token = '范围')
    AND EXISTS (SELECT 1 FROM ts_parse('zhparser', '2010年保障房建设在全国范围内获全面启动') WHERE token = '全面')
    AND EXISTS (SELECT 1 FROM ts_parse('zhparser', '2010年保障房建设在全国范围内获全面启动') WHERE token = '启动')
);

SELECT 'rules_special_cpp=' || EXISTS (
    SELECT 1 FROM ts_parse('zhparser', 'C++编程语言') WHERE token = 'C++'
);

SELECT 'fts_match=' || (
    to_tsvector('testzhcfg', '“今年保障房新开工数量虽然有所下调，但实际的年度在建规模以及竣工规模会超以往年份，相对应的对资金的需求也会创历史纪录。”陈国强说。在他看来，与2011年相比，2012年的保障房建设在资金配套上的压力将更为严峻。')
    @@ plainto_tsquery('testzhcfg', '保障 资金 压力')
);

SELECT 'fts_tsquery=' || to_tsquery('testzhcfg', '保障房资金压力')::text;
SELECT 'fts_tsvector=' || to_tsvector('testzhcfg', '保障房建设在全国范围内全面启动')::text;

-- GUC toggles grounded in #1782 and #1867 functional-guarantee checklist
SET zhparser.punctuation_ignore = true;
SELECT 'punct_ignored=' || NOT EXISTS (
    SELECT 1 FROM ts_parse('zhparser', 'hello world! 保障房建设。') WHERE token IN ('!', '。')
);
RESET zhparser.punctuation_ignore;

SET zhparser.multi_short = true;
SELECT 'multi_short_ok=' || (
    SELECT count(*) >= 2 FROM ts_parse('zhparser', '保障房建设')
);
RESET zhparser.multi_short;

DROP EXTENSION zhparser CASCADE;
SELECT 'dropped_clean=' || NOT EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'zhparser');
