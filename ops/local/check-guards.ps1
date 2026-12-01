# Synthetic Windows-only qualification. Never starts WildFly, Docker, Flyway or PostgreSQL.
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'guards.ps1')
$checks = 0
function Reject {
    param([ScriptBlock]$Action)
    try { & $Action | Out-Null } catch { $script:checks++; return }
    throw 'Expected guard rejection'
}

$id = 'b' * 64
$target = "$id|true|tupletrace-dev-ab|db"
if ((Get-DevContainerId $target '127.0.0.1:5432') -ne $id) { throw 'Development target rejected' }
$checks++
Reject { Get-DevContainerId $target '127.0.0.1:55432' }
Reject { Get-DevContainerId "$id|true|tupletrace-it-c|db" '127.0.0.1:5432' }
Reject { Get-DevContainerId "$id|true|tupletrace-dev-ab|other" '127.0.0.1:5432' }
Assert-DevPoolResponse '{"outcome":"success","result":[true]}'
$checks++
Reject { Assert-DevPoolResponse '{"outcome":"success","result":[false]}' }
Reject { Assert-DevPoolResponse '{"outcome":"success","result":["true"]}' }
Reject { Assert-DevPoolResponse '{"outcome":"failed","result":[true]}' }

$secrets = 'TT_MARKING_KEYSTORE_PASSWORD','TT_APP_PASSWORD','TT_MIGRATION_PASSWORD','POSTGRES_PASSWORD','TT_AUDIT_READER_PASSWORD','PGPASSWORD'
foreach ($name in $secrets) { [Environment]::SetEnvironmentVariable($name,'test-fixture','Process') }
try {
    $info = New-Object Diagnostics.ProcessStartInfo
    Set-DevWildFlyEnvironment $info
    if (!$info.EnvironmentVariables.ContainsKey('TT_APP_PASSWORD')) { throw 'Application secret omitted' }
    foreach ($name in $secrets[2..5]) {
        if ($info.EnvironmentVariables.ContainsKey($name)) { throw 'Operator secret would reach WildFly' }
    }
    if (!$info.EnvironmentVariables.ContainsKey('TT_MARKING_KEYSTORE_PASSWORD')) {
        throw 'Marking store secret omitted'
    }
    $checks += 2
} finally {
    foreach ($name in $secrets) { [Environment]::SetEnvironmentVariable($name,$null,'Process') }
}

$testRoot = Join-Path ([IO.Path]::GetTempPath()) ('tt-guard-'+[guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($testRoot)
$archive = Join-Path $testRoot 'fixture.dump'
try {
    Reject { Assert-ProtectedArchivePath 'relative.dump' $testRoot }
    Reject { Assert-ProtectedArchivePath $archive $testRoot }
    # Simulate an already-qualified storage provider for the receipt unit cases.
    function Assert-ProtectedStorage([string]$Path) {}
    Reject { Assert-BackupReceipt $archive $id }
    [IO.File]::WriteAllText($archive,'synthetic archive fixture')
    New-BackupReceipt $archive $id
    Assert-BackupReceipt $archive $id
    $checks++
    Reject { Assert-BackupReceipt $archive ('a' * 64) }
    $receiptPath = "$archive.validation.json"
    $receipt = Get-Content -Raw -LiteralPath $receiptPath | ConvertFrom-Json
    $oldDate = $receipt.validatedUtc
    $receipt.validatedUtc = [DateTimeOffset]::UtcNow.AddHours(-1).ToString('o')
    $receipt | ConvertTo-Json | Set-Content -LiteralPath $receiptPath
    Reject { Assert-BackupReceipt $archive $id }
    $receipt.validatedUtc = $oldDate
    $receipt | ConvertTo-Json | Set-Content -LiteralPath $receiptPath
    [IO.File]::AppendAllText($archive,'tampered')
    Reject { Assert-BackupReceipt $archive $id }
} finally {
    foreach ($path in @($archive,"$archive.validation.json")) {
        if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path }
    }
    Remove-Item -LiteralPath $testRoot
}
"PowerShell guard checks passed: $checks"
