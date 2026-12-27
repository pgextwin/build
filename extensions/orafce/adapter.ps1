#Requires -Version 7.0
<#
.SYNOPSIS
    Builds the orafce Windows package for one PostgreSQL major.

.DESCRIPTION
    Builds upstream orafce VERSION_4_17_3 (version 4.17.3, commit
    c03eefe5fcfe59c4a5b564676be3ffb33e191e5d) with MSVC x64 and the pinned
    Meson 1.8.3 and Ninja 1.11.1.4 installed from PyPI, following the
    upstream Meson route
    (python -m mesonbuild.mesonmain setup --buildtype release --backend ninja,
    then python -m mesonbuild.mesonmain compile).

    The export surface is a checked-in audit, not a scan of whatever the
    source happens to declare: the adapter verifies the 257 PG_FUNCTION_INFO_V1()
    declarations listed in this file against the root *.c files and cross-checks
    them against all 42 install and upgrade SQL scripts (254 SQL-referenced C
    entry points plus 3 audited C-only PG_FUNCTION_INFO_V1 declarations:
    dbms_alert_defered_signal, dbms_sql_describe_columns, ora_concat). It fails
    on any missing, duplicate, unapproved or newly discovered declaration. It
    also verifies both PG_MODULE_MAGIC_EXT and PG_MODULE_MAGIC branches in
    magic.c and the _PG_init definition in orafce.c, generates
    pgextwin.exports.def (LIBRARY orafce, Pg_magic_func, _PG_init and the
    audited function / pg_finfo_<function> pairs), and inserts
    vs_module_defs: 'pgextwin.exports.def' into the single expected Meson
    module_lib = shared_module(...) block. The upstream source is copied to a
    disposable directory first, so the checked-out source is never patched in
    place; the copy's meson.build is the only file changed, and the build
    directory is disposable as well.

    For PostgreSQL 19 the build passes -Dc_std=c11, because PostgreSQL 19
    headers use C11 constructs rejected by Meson's default mode.
    The built orafce.dll is copied to the build output directory for
    packaging. The control file and the 42 SQL files are shipped from the
    pinned upstream checkout by the packaging step, not by this adapter;
    this adapter only verifies that they report SQL version 4.17 and match
    the expected SQL file set.

    Legacy PG14-specific compatibility shims are not applied: central builds
    target PostgreSQL 15-19 only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$PgRoot,

    [Parameter(Mandatory = $true)]
    [string]$UpstreamDir,

    [Parameter(Mandatory = $true)]
    [string]$BuildOutputDir,

    [Parameter(Mandatory = $true)]
    [int]$PostgreSqlMajor
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:PinnedName = 'orafce'
$script:PinnedUpstreamRepository = 'orafce/orafce'
$script:PinnedUpstreamRef = 'VERSION_4_17_3'
$script:PinnedUpstreamVersion = '4.17.3'
$script:PinnedUpstreamCommit = 'c03eefe5fcfe59c4a5b564676be3ffb33e191e5d'
$script:PinnedSqlVersion = '4.17'
$script:ExpectedSqlFileCount = 42
$script:MesonVersion = '1.8.3'
$script:NinjaVersion = '1.11.1.4'

# Export audit for the pinned commit above. Do not carry this list forward
# to a different pin; regenerate and review it when the source changes.
$script:AuditedFunctions = @(
    'add_months',
    'dbms_alert_defered_signal',
    'dbms_alert_register',
    'dbms_alert_remove',
    'dbms_alert_removeall',
    'dbms_alert_set_defaults',
    'dbms_alert_signal',
    'dbms_alert_waitany',
    'dbms_alert_waitany_maxwait',
    'dbms_alert_waitone',
    'dbms_alert_waitone_maxwait',
    'dbms_assert_enquote_literal',
    'dbms_assert_enquote_name',
    'dbms_assert_noop',
    'dbms_assert_object_name',
    'dbms_assert_qualified_sql_name',
    'dbms_assert_schema_name',
    'dbms_assert_simple_sql_name',
    'dbms_output_disable',
    'dbms_output_enable',
    'dbms_output_enable_default',
    'dbms_output_get_line',
    'dbms_output_get_lines',
    'dbms_output_new_line',
    'dbms_output_put',
    'dbms_output_put_line',
    'dbms_output_serveroutput',
    'dbms_pipe_create_pipe',
    'dbms_pipe_create_pipe_1',
    'dbms_pipe_create_pipe_2',
    'dbms_pipe_list_pipes',
    'dbms_pipe_next_item_type',
    'dbms_pipe_pack_message_bigint',
    'dbms_pipe_pack_message_bytea',
    'dbms_pipe_pack_message_date',
    'dbms_pipe_pack_message_integer',
    'dbms_pipe_pack_message_number',
    'dbms_pipe_pack_message_record',
    'dbms_pipe_pack_message_text',
    'dbms_pipe_pack_message_timestamp',
    'dbms_pipe_purge',
    'dbms_pipe_receive_message',
    'dbms_pipe_remove_pipe',
    'dbms_pipe_reset_buffer',
    'dbms_pipe_send_message',
    'dbms_pipe_unique_session_name',
    'dbms_pipe_unpack_message_bytea',
    'dbms_pipe_unpack_message_date',
    'dbms_pipe_unpack_message_number',
    'dbms_pipe_unpack_message_record',
    'dbms_pipe_unpack_message_text',
    'dbms_pipe_unpack_message_timestamp',
    'dbms_random_initialize',
    'dbms_random_normal',
    'dbms_random_random',
    'dbms_random_seed_int',
    'dbms_random_seed_varchar',
    'dbms_random_string',
    'dbms_random_terminate',
    'dbms_random_value',
    'dbms_random_value_range',
    'dbms_sql_bind_array_3',
    'dbms_sql_bind_array_5',
    'dbms_sql_bind_variable',
    'dbms_sql_bind_variable_f',
    'dbms_sql_close_cursor',
    'dbms_sql_column_value',
    'dbms_sql_column_value_f',
    'dbms_sql_debug_cursor',
    'dbms_sql_define_array',
    'dbms_sql_define_column',
    'dbms_sql_describe_columns',
    'dbms_sql_describe_columns_f',
    'dbms_sql_execute',
    'dbms_sql_execute_and_fetch',
    'dbms_sql_fetch_rows',
    'dbms_sql_is_open',
    'dbms_sql_last_row_count',
    'dbms_sql_open_cursor',
    'dbms_sql_parse',
    'dbms_utility_format_call_stack0',
    'dbms_utility_format_call_stack1',
    'dbms_utility_get_time',
    'last_day',
    'months_between',
    'months_between_timestamp',
    'months_between_timestamptz',
    'next_day',
    'next_day_by_index',
    'nvarchar2',
    'nvarchar2in',
    'nvarchar2out',
    'nvarchar2recv',
    'ora_concat',
    'ora_date_round',
    'ora_date_trunc',
    'ora_decode',
    'ora_get_full_version_num',
    'ora_get_major_version',
    'ora_get_major_version_num',
    'ora_get_platform',
    'ora_get_status',
    'ora_greatest',
    'ora_least',
    'ora_lnnvl',
    'ora_nlssort',
    'ora_nvl',
    'ora_nvl2',
    'ora_set_nls_sort',
    'ora_timestamp_round',
    'ora_timestamp_trunc',
    'ora_timestamptz_round',
    'ora_timestamptz_trunc',
    'ora_to_date',
    'oracle_substr2',
    'oracle_substr3',
    'oracle_substrb2',
    'oracle_substrb3',
    'orafce_bpcharlen',
    'orafce_concat2',
    'orafce_dbtimezone',
    'orafce_dump',
    'orafce_listagg1_transfn',
    'orafce_listagg2_transfn',
    'orafce_listagg_finalfn',
    'orafce_lpad',
    'orafce_median4_finalfn',
    'orafce_median4_transfn',
    'orafce_median8_finalfn',
    'orafce_median8_transfn',
    'orafce_regexp_instr',
    'orafce_regexp_instr_no_endoption',
    'orafce_regexp_instr_no_flags',
    'orafce_regexp_instr_no_n',
    'orafce_regexp_instr_no_start',
    'orafce_regexp_instr_no_subexpr',
    'orafce_reminder_bigint',
    'orafce_reminder_int',
    'orafce_reminder_numeric',
    'orafce_reminder_smallint',
    'orafce_replace_empty_strings',
    'orafce_replace_null_strings',
    'orafce_rpad',
    'orafce_sessiontimezone',
    'orafce_sys_extract_utc',
    'orafce_sys_extract_utc_oracle_date',
    'orafce_sys_guid',
    'orafce_sysdate',
    'orafce_textregexreplace',
    'orafce_textregexreplace_extended',
    'orafce_textregexreplace_extended_no_flags',
    'orafce_textregexreplace_extended_no_n',
    'orafce_textregexreplace_noopt',
    'orafce_to_char_float4',
    'orafce_to_char_float8',
    'orafce_to_char_int4',
    'orafce_to_char_int8',
    'orafce_to_char_numeric',
    'orafce_to_char_timestamp',
    'orafce_to_multi_byte',
    'orafce_to_number',
    'orafce_to_single_byte',
    'orafce_unistr',
    'orafce_utl_raw_bit_and',
    'orafce_utl_raw_bit_or',
    'orafce_utl_raw_bit_xor',
    'orafce_varchar_transform',
    'orafce_wm_concat_transfn',
    'plunit_assert_equals',
    'plunit_assert_equals_message',
    'plunit_assert_equals_range',
    'plunit_assert_equals_range_message',
    'plunit_assert_false',
    'plunit_assert_false_message',
    'plunit_assert_not_equals',
    'plunit_assert_not_equals_message',
    'plunit_assert_not_equals_range',
    'plunit_assert_not_equals_range_message',
    'plunit_assert_not_null',
    'plunit_assert_not_null_message',
    'plunit_assert_null',
    'plunit_assert_null_message',
    'plunit_assert_true',
    'plunit_assert_true_message',
    'plunit_fail',
    'plunit_fail_message',
    'plvchr_char_name',
    'plvchr_first',
    'plvchr_is_kind_a',
    'plvchr_is_kind_i',
    'plvchr_last',
    'plvchr_nth',
    'plvdate_add_bizdays',
    'plvdate_bizdays_between',
    'plvdate_days_inmonth',
    'plvdate_default_holidays',
    'plvdate_include_start',
    'plvdate_including_start',
    'plvdate_isbizday',
    'plvdate_isleapyear',
    'plvdate_nearest_bizday',
    'plvdate_next_bizday',
    'plvdate_prev_bizday',
    'plvdate_set_nonbizday_day',
    'plvdate_set_nonbizday_dow',
    'plvdate_unset_nonbizday_day',
    'plvdate_unset_nonbizday_dow',
    'plvdate_use_easter',
    'plvdate_use_great_friday',
    'plvdate_using_easter',
    'plvdate_using_great_friday',
    'plvdate_version',
    'plvlex_tokens',
    'plvstr_betwn_c',
    'plvstr_betwn_i',
    'plvstr_instr2',
    'plvstr_instr3',
    'plvstr_instr4',
    'plvstr_is_prefix_int',
    'plvstr_is_prefix_int64',
    'plvstr_is_prefix_text',
    'plvstr_left',
    'plvstr_lpart',
    'plvstr_lstrip',
    'plvstr_normalize',
    'plvstr_right',
    'plvstr_rpart',
    'plvstr_rstrip',
    'plvstr_rvrs',
    'plvstr_substr2',
    'plvstr_substr3',
    'plvstr_swap',
    'plvsubst_setsubst',
    'plvsubst_setsubst_default',
    'plvsubst_string_array',
    'plvsubst_string_string',
    'plvsubst_subst',
    'utl_file_fclose',
    'utl_file_fclose_all',
    'utl_file_fcopy',
    'utl_file_fflush',
    'utl_file_fgetattr',
    'utl_file_fopen',
    'utl_file_fremove',
    'utl_file_frename',
    'utl_file_get_line',
    'utl_file_get_nextline',
    'utl_file_is_open',
    'utl_file_new_line',
    'utl_file_put',
    'utl_file_put_line',
    'utl_file_putf',
    'utl_file_tmpdir',
    'varchar2',
    'varchar2in',
    'varchar2out',
    'varchar2recv'
)

# Audited PG_FUNCTION_INFO_V1() declarations present in the pinned C sources
# and builtins.h PGDLLEXPORT declarations that are not directly referenced by
# MODULE_PATHNAME in the 42 install/upgrade SQL scripts.
$script:AuditedNonSqlFunctions = @(
    'dbms_alert_defered_signal',
    'dbms_sql_describe_columns',
    'ora_concat'
)

function Fail {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Message
    )
    throw $Message
}

function Test-Executable {
    param(
        [Parameter(Mandatory = $true)]
        [string] $Path
    )
    return (Test-Path -LiteralPath $Path -PathType Leaf)
}

function Get-ExtensionDeclaration {
    param(
        [Parameter(Mandatory = $true)]
        [string] $ExtensionRoot
    )
    $declarationPath = Join-Path -Path $ExtensionRoot -ChildPath 'extension.json'
    if (-not (Test-Path -LiteralPath $declarationPath -PathType Leaf)) {
        Fail "Extension declaration was not found at '$declarationPath'."
    }
    $raw = Get-Content -LiteralPath $declarationPath -Raw -Encoding utf8
    $declaration = $raw | ConvertFrom-Json
    if ($null -eq $declaration) {
        Fail "Extension declaration at '$declarationPath' could not be parsed."
    }
    return $declaration
}

function Confirm-PinnedExtensionIdentity {
    param(
        [Parameter(Mandatory = $true)]
        [object] $Declaration
    )
    if ($Declaration.name -ne $script:PinnedName) {
        Fail "Extension name '$($Declaration.name)' does not match the pinned name '$script:PinnedName'."
    }
    if ($Declaration.upstream.repository -ne $script:PinnedUpstreamRepository) {
        Fail "Upstream repository '$($Declaration.upstream.repository)' does not match the pinned repository '$script:PinnedUpstreamRepository'."
    }
    if ($Declaration.upstream.ref -ne $script:PinnedUpstreamRef) {
        Fail "Upstream ref '$($Declaration.upstream.ref)' does not match the pinned ref '$script:PinnedUpstreamRef'."
    }
    if ($Declaration.upstream.version -ne $script:PinnedUpstreamVersion) {
        Fail "Upstream version '$($Declaration.upstream.version)' does not match the pinned version '$script:PinnedUpstreamVersion'."
    }
    if ($Declaration.upstream.commit -ne $script:PinnedUpstreamCommit) {
        Fail "Upstream commit '$($Declaration.upstream.commit)' does not match the pinned commit '$script:PinnedUpstreamCommit'."
    }
    if ([string]$Declaration.packaging.sqlVersion -ne $script:PinnedSqlVersion) {
        Fail "Packaging SQL version '$($Declaration.packaging.sqlVersion)' does not match the pinned SQL version '$script:PinnedSqlVersion'."
    }
}

function Get-UpstreamHeadCommit {
    param(
        [Parameter(Mandatory = $true)]
        [string] $UpstreamDir
    )
    $output = & git.exe -C $UpstreamDir rev-parse HEAD 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "Failed to read the upstream source HEAD: $($output -join [Environment]::NewLine)"
    }
    return ($output | Out-String).Trim()
}

function Get-PgMajorFromConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string] $PgConfigPath
    )
    $output = & $PgConfigPath --version 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "pg_config.exe --version failed: $($output -join [Environment]::NewLine)"
    }
    $versionText = ($output | Out-String).Trim()
    if ($versionText -notmatch 'PostgreSQL\s+(\d+)\.') {
        Fail "Could not determine the PostgreSQL major from pg_config output: '$versionText'."
    }
    return [int] $Matches[1]
}

function Get-SqlCallableFunctions {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $sourceFiles = @(Get-ChildItem -LiteralPath $SourceRoot -Filter '*.c' -File -ErrorAction Stop)
    if ($sourceFiles.Count -eq 0) {
        Fail "No C source files were found in '$SourceRoot'."
    }
    $functions = @()
    foreach ($sourceFile in $sourceFiles) {
        $content = Get-Content -LiteralPath $sourceFile.FullName -Raw -Encoding utf8
        if ($null -eq $content) {
            $content = ''
        }
        $matches = [regex]::Matches($content, 'PG_FUNCTION_INFO_V1\(\s*([A-Za-z0-9_]+)\s*\)')
        foreach ($match in $matches) {
            $functions += $match.Groups[1].Value
        }
    }
    if ($functions.Count -eq 0) {
        Fail 'No PG_FUNCTION_INFO_V1() declarations were found in the upstream sources.'
    }
    $unique = @($functions | Sort-Object -Unique)
    if ($unique.Count -ne $functions.Count) {
        Fail 'Duplicate PG_FUNCTION_INFO_V1() declarations were found in the upstream sources.'
    }
    return $unique
}

function Confirm-ExportAudit {
    param(
        [Parameter(Mandatory = $true)]
        [string[]] $DiscoveredFunctions
    )
    $missing = @($script:AuditedFunctions | Where-Object { $DiscoveredFunctions -notcontains $_ })
    if ($missing.Count -gt 0) {
        Fail "Audited functions are missing from the upstream sources: $($missing -join ', ')."
    }
    $unapproved = @($DiscoveredFunctions | Where-Object { $script:AuditedFunctions -notcontains $_ })
    if ($unapproved.Count -gt 0) {
        Fail "Unapproved PG_FUNCTION_INFO_V1() declarations were found in the upstream sources; the export audit must be regenerated and reviewed: $($unapproved -join ', ')."
    }
}

function Test-ModuleMagicAndInit {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceRoot
    )
    $magicPath = Join-Path -Path $SourceRoot -ChildPath 'magic.c'
    if (-not (Test-Path -LiteralPath $magicPath -PathType Leaf)) {
        Fail "Module magic source was not found at '$magicPath'."
    }
    $magicContent = Get-Content -LiteralPath $magicPath -Raw -Encoding utf8
    if ($magicContent -notmatch 'PG_MODULE_MAGIC_EXT') {
        Fail 'PG_MODULE_MAGIC_EXT was not found in magic.c.'
    }
    if ($magicContent -notmatch '"orafce"') {
        Fail 'The module name "orafce" was not found in magic.c.'
    }
    if ($magicContent -notmatch '"4\.17\.3"') {
        Fail 'The module version "4.17.3" was not found in magic.c.'
    }
    if ($magicContent -notmatch '#elif\s+defined\s+PG_MODULE_MAGIC' -or $magicContent -notmatch 'PG_MODULE_MAGIC;') {
        Fail 'The fallback PG_MODULE_MAGIC branch was not found in magic.c.'
    }

    $initPath = Join-Path -Path $SourceRoot -ChildPath 'orafce.c'
    if (-not (Test-Path -LiteralPath $initPath -PathType Leaf)) {
        Fail "Module init source was not found at '$initPath'."
    }
    $initContent = Get-Content -LiteralPath $initPath -Raw -Encoding utf8
    if ($initContent -notmatch 'void\s+_PG_init\s*\(') {
        Fail '_PG_init was not found in orafce.c.'
    }
}

function Confirm-SqlEntryPoints {
    param(
        [Parameter(Mandatory = $true)]
        [string[]] $SqlPaths
    )
    $sqlReferenced = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($sqlPath in $SqlPaths) {
        # Upstream ships empty (0-byte) upgrade scripts (orafce--3.12--3.13.sql
        # and orafce--4.4--4.5.sql); Get-Content -Raw returns $null for 0-byte
        # files, so coerce $null to '' before invoking [regex]::Matches().
        $sql = Get-Content -LiteralPath $sqlPath -Raw -Encoding utf8
        if ($null -eq $sql) {
            $sql = ''
        }
        # Two-argument form: AS 'MODULE_PATHNAME', 'c_symbol'
        $explicitMatches = [regex]::Matches(
            $sql,
            "AS\s+'MODULE_PATHNAME'\s*,\s*'([A-Za-z_][A-Za-z0-9_]*)'",
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
        )
        foreach ($m in $explicitMatches) {
            [void]$sqlReferenced.Add($m.Groups[1].Value)
        }
        # Single-argument form: CREATE [OR REPLACE] FUNCTION [schema.]name(...) ... AS 'MODULE_PATHNAME'
        $implicitMatches = [regex]::Matches(
            $sql,
            "CREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*?\bAS\s+'MODULE_PATHNAME'(?!\s*,)",
            [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor [System.Text.RegularExpressions.RegexOptions]::Singleline
        )
        foreach ($m in $implicitMatches) {
            [void]$sqlReferenced.Add($m.Groups[1].Value)
        }
    }

    if ($sqlReferenced.Count -eq 0) {
        Fail 'No MODULE_PATHNAME C entry points were discovered in the install or upgrade SQL.'
    }

    $missingInAudit = @($sqlReferenced | Where-Object { $script:AuditedFunctions -notcontains $_ } | Sort-Object)
    if ($missingInAudit.Count -gt 0) {
        Fail "SQL references C entry points missing from the export audit: $($missingInAudit -join ', ')."
    }

    $unreferencedInSql = @($script:AuditedFunctions | Where-Object { -not $sqlReferenced.Contains($_) } | Sort-Object)
    $expectedNonSql = @($script:AuditedNonSqlFunctions | Sort-Object)
    $unexpectedNonSql = @($unreferencedInSql | Where-Object { $expectedNonSql -notcontains $_ })
    $missingNonSql = @($expectedNonSql | Where-Object { $unreferencedInSql -notcontains $_ })
    if ($unexpectedNonSql.Count -gt 0 -or $missingNonSql.Count -gt 0) {
        Fail "SQL/C entry-point cross-check mismatch. Unexpected non-SQL declarations: [$($unexpectedNonSql -join ', ')]; expected non-SQL declarations now referenced or missing: [$($missingNonSql -join ', ')]."
    }
}

# The Ninja binary reports its own version (1.11.1.git.kitware.jobserver-1),
# not the pip package version, so verify the installed package metadata
# instead of the binary --version output.
function Get-PythonModuleVersion {
    param(
        [Parameter(Mandatory = $true)]
        [string] $PythonPath,

        [Parameter(Mandatory = $true)]
        [string] $Package,

        [Parameter(Mandatory = $true)]
        [string] $ExpectedVersion,

        [Parameter(Mandatory = $true)]
        [string] $Label
    )
    $output = & $PythonPath -c "import importlib.metadata,sys; print(importlib.metadata.version(sys.argv[1]))" $Package 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "$Label version check failed: $($output -join [Environment]::NewLine)"
    }
    $version = ($output | Out-String).Trim()
    if ($version -ne $ExpectedVersion) {
        Fail "$Label version '$version' does not match the pinned version '$ExpectedVersion'."
    }
}

function New-ExportDefinition {
    param(
        [Parameter(Mandatory = $true)]
        [string] $DefinitionPath
    )
    $exports = @('Pg_magic_func', '_PG_init') + $script:AuditedFunctions
    foreach ($function in $script:AuditedFunctions) {
        $exports += "pg_finfo_$function"
    }
    $definitionLines = @('LIBRARY orafce', 'EXPORTS') + $exports
    Set-Content -LiteralPath $DefinitionPath -Value $definitionLines -Encoding ascii
}

function Add-MesonModuleDefs {
    param(
        [Parameter(Mandatory = $true)]
        [string] $SourceCopy
    )
    $mesonPath = Join-Path -Path $SourceCopy -ChildPath 'meson.build'
    if (-not (Test-Path -LiteralPath $mesonPath -PathType Leaf)) {
        Fail "Upstream meson.build was not found at '$mesonPath'."
    }
    $lines = Get-Content -LiteralPath $mesonPath -Encoding utf8
    if (($lines -join "`n") -match 'vs_module_defs') {
        Fail 'Upstream meson.build already contains vs_module_defs; refusing to patch it.'
    }
    $moduleLibIndices = @(0..($lines.Count - 1) | Where-Object { $lines[$_] -match '^\s*module_lib\s*=\s*shared_module\s*\(\s*$' })
    if ($moduleLibIndices.Count -ne 1) {
        Fail 'Upstream meson.build module_lib = shared_module(...) block has changed (expected exactly one match); refusing to patch it.'
    }
    $dependencyIndices = @(0..($lines.Count - 1) | Where-Object { $lines[$_] -eq '  dependencies: postgres_lib,' })
    if ($dependencyIndices.Count -ne 1) {
        Fail 'Upstream meson.build dependencies: postgres_lib, line has changed (expected exactly one match); refusing to patch it.'
    }
    $patched = @()
    for ($i = 0; $i -lt $lines.Count; $i++) {
        $patched += $lines[$i]
        if ($i -eq $dependencyIndices[0]) {
            $patched += "  vs_module_defs: 'pgextwin.exports.def',"
        }
    }
    Set-Content -LiteralPath $mesonPath -Value $patched -Encoding utf8
}

function Get-DllExports {
    param(
        [Parameter(Mandatory = $true)]
        [string] $DllPath
    )
    $output = & dumpbin.exe /EXPORTS $DllPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "dumpbin /EXPORTS failed for '$DllPath': $($output -join [Environment]::NewLine)"
    }
    $exports = @()
    foreach ($line in ($output -split "`n")) {
        $match = [regex]::Match($line, '^\s*\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(\S+)\s*$')
        if ($match.Success) {
            $exports += $match.Groups[1].Value
        }
    }
    return @($exports | Sort-Object -Unique)
}

function Confirm-DllExports {
    param(
        [Parameter(Mandatory = $true)]
        [string] $DllPath,

        [Parameter(Mandatory = $true)]
        [string] $PgRoot
    )
    $expected = @('Pg_magic_func', '_PG_init') + $script:AuditedFunctions
    foreach ($function in $script:AuditedFunctions) {
        $expected += "pg_finfo_$function"
    }
    $expected = @($expected | Sort-Object -Unique)
    $actual = Get-DllExports -DllPath $DllPath
    $missing = @($expected | Where-Object { $actual -notcontains $_ })
    if ($missing.Count -gt 0) {
        Fail "The built DLL is missing expected exports: $($missing -join ', ')."
    }
    $extra = @($actual | Where-Object { $expected -notcontains $_ })
    if ($extra.Count -gt 0) {
        Fail "The built DLL has unexpected exports: $($extra -join ', ')."
    }
    $dependents = & dumpbin.exe /DEPENDENTS $DllPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        Fail "dumpbin /DEPENDENTS failed for '$DllPath': $($dependents -join [Environment]::NewLine)"
    }
    $dependentsText = ($dependents | Out-String)
    if ($dependentsText -notmatch 'postgres\.exe' -and $dependentsText -notmatch 'postgres\.dll') {
        Fail 'The built DLL does not depend on postgres.exe or postgres.dll.'
    }
    $icuMatches = [regex]::Matches($dependentsText, '(?im)^\s*(icu[A-Za-z0-9_]*\.dll)\s*$')
    foreach ($icuMatch in $icuMatches) {
        $icuDll = $icuMatch.Groups[1].Value
        $pgBinIcu = Join-Path -Path (Join-Path -Path $PgRoot -ChildPath 'bin') -ChildPath $icuDll
        if (-not (Test-Path -LiteralPath $pgBinIcu -PathType Leaf)) {
            Fail "The built DLL depends on '$icuDll', which was not found in the selected PostgreSQL bin directory '$pgBinIcu'."
        }
    }
}

$extensionRoot = $PSScriptRoot

$declaration = Get-ExtensionDeclaration -ExtensionRoot $extensionRoot
Confirm-PinnedExtensionIdentity -Declaration $declaration

if ($PostgreSqlMajor -lt 15 -or $PostgreSqlMajor -gt 19) {
    Fail "PostgreSQL major $PostgreSqlMajor is not supported by orafce (supported majors: 15-19)."
}

$pgConfigPath = Join-Path -Path $PgRoot -ChildPath 'bin\pg_config.exe'
if (-not (Test-Executable -Path $pgConfigPath)) {
    Fail "pg_config.exe was not found at '$pgConfigPath'."
}

$pgMajor = Get-PgMajorFromConfig -PgConfigPath $pgConfigPath
if ($pgMajor -ne $PostgreSqlMajor) {
    Fail "pg_config.exe reports PostgreSQL $pgMajor, but PostgreSQL $PostgreSqlMajor was requested."
}

$upstreamHead = Get-UpstreamHeadCommit -UpstreamDir $UpstreamDir
if ($upstreamHead -ne $script:PinnedUpstreamCommit) {
    Fail "Upstream source HEAD '$upstreamHead' does not match the pinned commit '$script:PinnedUpstreamCommit'."
}

$controlPath = Join-Path -Path $UpstreamDir -ChildPath 'orafce.control'
if (-not (Test-Path -LiteralPath $controlPath -PathType Leaf)) {
    Fail "Upstream control file was not found at '$controlPath'."
}
$control = Get-Content -LiteralPath $controlPath -Raw -Encoding utf8
if ($control -notmatch "(?m)^\s*default_version\s*=\s*'4\.17'\s*$") {
    Fail "Upstream control file does not report default_version = '4.17'."
}

$sqlFiles = @(Get-ChildItem -Path $UpstreamDir -Filter 'orafce--*.sql' -File)
if ($sqlFiles.Count -ne $script:ExpectedSqlFileCount) {
    Fail "Expected $($script:ExpectedSqlFileCount) SQL files in the upstream checkout, but found $($sqlFiles.Count)."
}
$installSqlPath = Join-Path -Path $UpstreamDir -ChildPath 'orafce--4.17.sql'
if (-not (Test-Path -LiteralPath $installSqlPath -PathType Leaf)) {
    Fail "Upstream install SQL was not found at '$installSqlPath'."
}

$discoveredFunctions = Get-SqlCallableFunctions -SourceRoot $UpstreamDir
Confirm-ExportAudit -DiscoveredFunctions $discoveredFunctions
Test-ModuleMagicAndInit -SourceRoot $UpstreamDir
Confirm-SqlEntryPoints -SqlPaths $sqlFiles.FullName

. (Join-Path -Path $PSScriptRoot -ChildPath '..\..\scripts\msvc-direct-build.ps1')
Initialize-MsvcEnvironment -RequiredTools @('cl.exe', 'link.exe', 'dumpbin.exe')

# Meson and Ninja are not Visual Studio tools, so install the pinned
# versions from PyPI with the Python available on the runner instead of
# asking the MSVC helper to look for them.
$python = (Get-Command python.exe -ErrorAction Stop).Source
$wheelHelper = Join-Path -Path $PSScriptRoot -ChildPath '..\..\scripts\pinned-meson-ninja-wheels.py'
& $python $wheelHelper --extension 'orafce' --pg-major $PostgreSqlMajor
if ($LASTEXITCODE -ne 0) { Fail 'Pinned Meson/Ninja installation failed.' }

Get-PythonModuleVersion -PythonPath $python -Package 'meson' -ExpectedVersion $script:MesonVersion -Label 'Meson'
Get-PythonModuleVersion -PythonPath $python -Package 'ninja' -ExpectedVersion $script:NinjaVersion -Label 'Ninja'

$env:PATH = (Join-Path -Path $PgRoot -ChildPath 'bin') + [IO.Path]::PathSeparator + $env:PATH

$temporaryRoot = New-Item -ItemType Directory -Path (Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ('orafce-' + [Guid]::NewGuid().ToString('N')))
$sourceCopy = Join-Path -Path $temporaryRoot.FullName -ChildPath 'src'
$buildDir = Join-Path -Path $temporaryRoot.FullName -ChildPath 'build'
try {
    New-Item -ItemType Directory -Force -Path $sourceCopy | Out-Null
    Get-ChildItem -LiteralPath $UpstreamDir | Where-Object { $_.Name -ne '.git' } | Copy-Item -Destination $sourceCopy -Recurse -Force

    New-ExportDefinition -DefinitionPath (Join-Path -Path $sourceCopy -ChildPath 'pgextwin.exports.def')
    Add-MesonModuleDefs -SourceCopy $sourceCopy

    New-Item -ItemType Directory -Force -Path $buildDir | Out-Null
    $setupArgs = @('setup', $buildDir, $sourceCopy, '--buildtype=release', '--backend', 'ninja', '--wipe')
    if ($PostgreSqlMajor -eq 19) {
        $setupArgs += '-Dc_std=c11'
    }
    & $python -m mesonbuild.mesonmain @setupArgs
    if ($LASTEXITCODE -ne 0) {
        Fail "meson setup failed with exit code $LASTEXITCODE."
    }

    & $python -m mesonbuild.mesonmain compile -C $buildDir
    if ($LASTEXITCODE -ne 0) {
        Fail "ninja failed with exit code $LASTEXITCODE."
    }

    $dllPath = Join-Path -Path $buildDir -ChildPath 'orafce.dll'
    if (-not (Test-Path -LiteralPath $dllPath -PathType Leaf)) {
        Fail "Build output was not found at '$dllPath'."
    }
    $dllFiles = @(Get-ChildItem -LiteralPath $buildDir -Filter 'orafce.dll' -File)
    if ($dllFiles.Count -ne 1 -or $dllFiles[0].Name -cne 'orafce.dll') {
        Fail 'The build output module is not exactly orafce.dll.'
    }
    Confirm-DllExports -DllPath $dllPath -PgRoot $PgRoot

    New-Item -ItemType Directory -Force -Path $BuildOutputDir | Out-Null
    Copy-Item -LiteralPath $dllPath -Destination (Join-Path -Path $BuildOutputDir -ChildPath 'orafce.dll') -Force
}
finally {
    if ($null -ne $temporaryRoot -and (Test-Path -LiteralPath $temporaryRoot.FullName)) {
        Remove-Item -LiteralPath $temporaryRoot.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Write-Host "Built orafce 4.17.3 for PostgreSQL $PostgreSqlMajor."
