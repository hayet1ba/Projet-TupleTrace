[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Checkpoint','Purge','Health')][string]$Action,
    [Parameter(Mandatory)][string]$Config
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$configPath = (Resolve-Path -LiteralPath $Config).Path
if (!$configPath -or $configPath.StartsWith($repo + '\',[StringComparison]::OrdinalIgnoreCase)) {
    throw 'Scheduler configuration must be outside the repository'
}
$settings = Get-Content -Raw -LiteralPath $configPath | ConvertFrom-Json
. (Join-Path $PSScriptRoot 'secrets.ps1')
. (Join-Path $PSScriptRoot 'guards.ps1')
$secrets = $tupleTraceApplicationSecrets + @('POSTGRES_PASSWORD','TT_MIGRATION_PASSWORD','TT_AUDIT_READER_PASSWORD','PGPASSWORD')
foreach ($name in $secrets) { [Environment]::SetEnvironmentVariable($name,$null,'Process') }
Get-ChildItem Env: | ForEach-Object {
    if ($_.Name -match '^(PG|DOCKER_)') { [Environment]::SetEnvironmentVariable($_.Name,$null,'Process') }
}
$postgresBin = if ($settings.postgresBin) { $settings.postgresBin } else { 'C:\TupleTrace-local\postgresql17\pgsql\bin' }
$originalPath = $env:PATH
Push-Location $repo
try {
    if ($Action -ne 'Checkpoint') { Add-DevPostgresTools $postgresBin }
    switch ($Action) {
        'Checkpoint' {
            $null = Assert-DevDatabase
            Read-TupleTraceSecrets -File $settings.vault -Names TT_AUDIT_READER_PASSWORD
            $env:TT_AUDIT_READER_USER = $settings.checkpoint.reader
            $env:TT_AUDIT_JDBC_URL = 'jdbc:postgresql://127.0.0.1:5432/tupletrace'
            $taskArguments = @('ops/sre/maintenance.py','checkpoint','--classpath',$settings.checkpoint.classpath,
                '--source','ops/audit/AuditCheckpoint.java','--journal',$settings.checkpoint.journal,
                '--ring',$settings.checkpoint.ring,'--kid',$settings.checkpoint.kid,'--key',$settings.checkpoint.key,
                '--anchor-directory',$settings.checkpoint.anchor)
            & python @taskArguments
            if ($LASTEXITCODE -ne 0) { throw 'Checkpoint failed' }
        }
        'Purge' {
            $null = Assert-DevDatabase
            Read-TupleTraceSecrets -File $settings.vault -Names TT_MIGRATION_PASSWORD
            $env:PGPASSWORD = $env:TT_MIGRATION_PASSWORD
            Remove-Item Env:TT_MIGRATION_PASSWORD
            & python ops/sre/maintenance.py purge --host 127.0.0.1 --port 5432 --database tupletrace
            if ($LASTEXITCODE -ne 0) { throw 'OAuth purge failed' }
        }
        'Health' {
            & python ops/sre/health.py $settings.health.host --port 8443 --ca $settings.health.ca
            $https = $LASTEXITCODE -eq 0
            & pg_isready -q -h 127.0.0.1 -p 5432 -d tupletrace -t 3
            $database = $LASTEXITCODE -eq 0
            @{component='postgresql';ok=$database} | ConvertTo-Json -Compress
            if (!$https -or !$database) { throw 'Health probe failed' }
        }
    }
} finally {
    Pop-Location
    $env:PATH = $originalPath
    foreach ($name in $secrets) { [Environment]::SetEnvironmentVariable($name,$null,'Process') }
}
