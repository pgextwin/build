CREATE EXTENSION icu_ext;
SELECT 'extversion=' || extversion FROM pg_extension WHERE extname = 'icu_ext';
SELECT 'icu_version=' || icu_version();
SELECT 'icu_version_nonempty=' || (length(icu_version()) > 0);
SELECT 'icu_unicode_version=' || icu_unicode_version();
SELECT 'icu_unicode_version_nonempty=' || (length(icu_unicode_version()) > 0);
-- collation compare with an explicit ICU collator
SELECT 'compare_lt=' || (icu_compare('abc', 'abd', 'en') < 0);
SELECT 'compare_eq_primary=' ||
       (icu_compare('abc', 'ABC', 'en@colStrength=primary') = 0);
SELECT 'sort_key_order=' ||
       (icu_sort_key('abc', 'en') < icu_sort_key('abd', 'en'));
-- character properties
SELECT 'char_name_a=' || (icu_char_name('A') = 'LATIN CAPITAL LETTER A');
-- normalization: e + combining acute (U+0301) composes under NFC
SELECT 'normalize_nfc=' ||
       (icu_normalize(U&'e\0301', 'nfc') = U&'\00E9');
SELECT 'is_normalized_nfc=' || icu_is_normalized(U&'\00E9', 'nfc');
-- number spellout / transform / boundaries exercise icuin + icuuc data
SELECT 'spellout_en=' || (icu_number_spellout(42, 'en') = 'forty-two');
SELECT 'transform_upper=' || (icu_transform('abc', 'Upper') = 'ABC');
SELECT 'locales_nonempty=' || (count(*) > 100) FROM icu_locales_list();
SELECT 'word_boundaries_nonempty=' ||
       (count(*) > 0) FROM icu_word_boundaries('hello world', 'en');
