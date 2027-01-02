[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Backup','Migrate','Build','Start','Stop','Pool')][string]$Action,
    [ValidateSet('dev-ab','lab')][string]$Target = 'dev-ab',
    [string]$WildFly = 'C:\TupleTrace-local\wildfly-42.0.0.Final',
    [string]$Configuration = "$env:LOCALAPPDATA\TupleTrace\backend-ab",
    [string]$TlsKeyStore = $env:TT_TLS_KEYSTORE,
    [string]$Archive = $env:TT_DEV_BACKUP_ARCHIVE,
    [string]$PostgresBin = 'C:\TupleTrace-local\postgresql17\pgsql\bin',
    [switch]$WithRegistry,
    [switch]$WithReport,
    [switch]$WithSeal,
    [string]$SigningSecretFile
)
$ErrorActionPreference = 'Stop'
$Target = $Target.ToLowerInvariant()
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$secretFile = Join-Path $Configuration 'secrets.clixml'
$driver = Join-Path $repo 'db\target\wildfly-driver\postgresql.jar'
$war = Join-Path $repo 'tupletrace-api\target\tupletrace.war'
$WildFly = (Resolve-Path -LiteralPath $WildFly).Path
$cli = Join-Path $WildFly 'bin\jboss-cli.bat'
. (Join-Path $PSScriptRoot 'secrets.ps1')
$operatorSecrets = @('TT_MIGRATION_PASSWORD','POSTGRES_PASSWORD','TT_AUDIT_READER_PASSWORD',
    'PGPASSWORD','PGPASSFILE','TT_AUDIT_JDBC_URL','TT_AUDIT_READER_USER')
foreach ($name in ($tupleTraceApplicationSecrets + $operatorSecrets)) {
    [Environment]::SetEnvironmentVariable($name, $null, 'Process')
}
Get-ChildItem Env: | ForEach-Object {
    if ($_.Name -match '^(FLYWAY_|PG|DOCKER_|MAVEN_|JDK_JAVA_OPTIONS$|JAVA_OPTS$|JAVA_TOOL_OPTIONS$|_JAVA_OPTIONS$|JBOSS_BASE_DIR$|JBOSS_HOME$)') {
        [Environment]::SetEnvironmentVariable($_.Name, $null, 'Process')
    }
}
. (Join-Path $PSScriptRoot 'guards.ps1')
Assert-DevTargetAction $Target $Action
$targetPaths = @($WildFly,$Configuration)
if ($Action -eq 'Start') { $targetPaths += @($TlsKeyStore,$SigningSecretFile | Where-Object { $_ }) }
Assert-DevTargetPaths $Target $targetPaths
$originalPath = $env:PATH

function Invoke-Checked {
    param([string]$Program, [string[]]$Arguments)
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Operation failed ($Action, exit $LASTEXITCODE)" }
}

function Assert-DevWildFly {
    [xml]$xml = Get-Content -Raw -LiteralPath (Join-Path $WildFly 'standalone\configuration\standalone.xml')
    $datasource = $xml.SelectSingleNode('//*[local-name()="datasource" and @jndi-name="java:/jdbc/TupleTraceDS" and @pool-name="TupleTraceDS"]')
    if (!$datasource -or $datasource.'connection-url' -cne '${env.TT_JDBC_URL}' -or $datasource.jta -eq 'false') {
        throw 'Expected development datasource and loopback URL expression are missing'
    }
}

function Assert-DevManagement {
    Assert-DevWildFly
    $listener = @(Get-NetTCPConnection -State Listen -LocalAddress 127.0.0.1 -LocalPort 9990 -ErrorAction SilentlyContinue)
    if ($listener.Count -ne 1) { throw 'Expected loopback management listener is unavailable' }
    $java = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener[0].OwningProcess)"
    if (!$java.CommandLine -or $java.CommandLine -notmatch [regex]::Escape($WildFly) -or
        $java.CommandLine -notmatch 'org\.jboss\.as\.standalone' -or
        $java.CommandLine -match 'jboss\.server\.(base|config)\.dir|\s--server-config|\s-c[=\s]') {
        throw 'Management listener does not belong to the expected standalone instance'
    }
}

function Assert-DevStopped {
    if (Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object LocalPort -in 8080,8443,9990) { throw 'A WildFly port is already in use' }
}

function Start-DevWildFly {
    $launcher = Join-Path $WildFly 'bin\standalone.bat'
    if ($launcher -match '[%!"^&|<>]') { throw 'Unsafe WildFly launcher path' }
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $info.Arguments = '/d /s /c ""' + $launcher + '" -b 127.0.0.1 -bmanagement 127.0.0.1"'
    $info.UseShellExecute = $false
    $info.WorkingDirectory = $WildFly
    $child = Invoke-DevWildFlyLaunch -Info $info -File $secretFile -SigningFile $SigningSecretFile `
        -WithRegistry:$WithRegistry -WithReport:$WithReport -WithSeal:$WithSeal -Launch {
            param($startInfo)
            $deploy = Join-Path $WildFly 'standalone\deployments'
            Copy-Item -LiteralPath $driver -Destination $deploy
            Copy-Item -LiteralPath $war -Destination $deploy
            [Diagnostics.Process]::Start($startInfo)
        }
    try {
        $child.WaitForExit()
        if ($child.ExitCode -ne 0) { throw 'WildFly exited with an error' }
    } finally { $child.Dispose() }
}

Push-Location $repo
try {
    switch ($Action) {
        'Backup' {
            $identity = Assert-DevDatabase
            Assert-DevStopped
            Add-DevPostgresTools $PostgresBin
            $archivePath = Assert-ProtectedArchivePath $Archive $repo
            if ((Test-Path -LiteralPath $archivePath) -or (Test-Path -LiteralPath "$archivePath.validation.json")) {
                throw 'Archive and validation receipt must be new'
            }
            Read-TupleTraceSecrets -File $secretFile -Names TT_MIGRATION_PASSWORD
            $env:PGPASSWORD = $env:TT_MIGRATION_PASSWORD
            Remove-Item Env:TT_MIGRATION_PASSWORD
            Invoke-Checked 'python' @('ops/sre/backup.py','dump',$archivePath,'--port','5432')
            Assert-ProtectedFile $archivePath
            $source = Assert-DevDatabase
            if ($source -ne $identity) { throw 'Development container changed during backup' }
            New-BackupReceipt $archivePath $identity
        }
        'Migrate' {
            $identity = Assert-DevDatabase
            Assert-DevStopped
            $archivePath = Assert-ProtectedArchivePath $Archive $repo
            Assert-BackupReceipt $archivePath $identity
            Read-TupleTraceSecrets -File $secretFile -Names TT_MIGRATION_PASSWORD
            Invoke-Checked '.\mvnw.cmd' @('-B','-ntp','-f','db/pom.xml','flyway:info','flyway:migrate','flyway:validate')
        }
        'Build' {
            Invoke-Checked '.\mvnw.cmd' @('-B','-ntp','-DskipTests','package')
            Invoke-Checked '.\mvnw.cmd' @('-B','-ntp','-f','db/pom.xml','-Ppostgres-it','dependency:copy@prepare-wildfly-driver')
        }
        'Start' {
            $null = Assert-DevDatabase $Target
            Assert-DevWildFly
            Assert-DevStopped
            Assert-DevDeployments ([xml](Get-Content -Raw -LiteralPath (Join-Path $WildFly 'standalone\configuration\standalone.xml')))
            if (!(Test-Path -LiteralPath $war) -or !(Test-Path -LiteralPath $driver)) {
                throw 'Run Build before Start'
            }
            if (!$TlsKeyStore -or ![IO.Path]::IsPathRooted($TlsKeyStore) -or
                !(Test-Path -LiteralPath $TlsKeyStore -PathType Leaf)) {
                throw 'Provide the existing TLS key store via TT_TLS_KEYSTORE or -TlsKeyStore'
            }
            $env:TT_TLS_KEYSTORE = $TlsKeyStore
            $env:TT_KEY_DIR = Join-Path $Configuration 'keys'
            $env:TT_DATASET_DIR = Join-Path $Configuration 'datasets'
            if (!(Test-Path -LiteralPath (Join-Path $env:TT_KEY_DIR 'marking.p12') -PathType Leaf)) {
                throw 'The separate marking.p12 key store is required for dataset protection'
            }
            Assert-DevSettings
            $env:TT_PROFILE = 'production'
            if ($env:TT_IAM_DELIVERY -ceq 'local-outbox') { $env:TT_PROFILE = 'isolated-development' }
            Start-DevWildFly
        }
        'Pool' {
            $null = Assert-DevDatabase $Target
            Assert-DevManagement
            $client = Join-Path $WildFly 'bin\client\jboss-cli-client.jar'
            $cliConfig = Join-Path $WildFly 'bin\jboss-cli.xml'
            $argsForPool = @("-Djboss.cli.config=$cliConfig",'-jar',$client,'--connect',
                '--controller=127.0.0.1:9990','--output-json','--no-color-output','--command-timeout=10',
                '--command=/subsystem=datasources/data-source=TupleTraceDS:test-connection-in-pool')
            $output = & java @argsForPool 2>$null
            if ($LASTEXITCODE -ne 0) { throw 'Datasource check failed' }
            Assert-DevPoolResponse ($output -join [Environment]::NewLine)
            'TupleTraceDS connection OK'
        }
        'Stop' {
            Assert-DevManagement
            Invoke-Checked $cli @('--connect','--controller=127.0.0.1:9990','--command=:shutdown')
        }
    }
} finally {
    Pop-Location
    $env:PATH = $originalPath
    foreach ($name in ($tupleTraceApplicationSecrets + $operatorSecrets)) {
        [Environment]::SetEnvironmentVariable($name, $null, 'Process')
    }
}
