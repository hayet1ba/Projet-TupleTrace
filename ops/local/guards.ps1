# Closed catalog. Project, port and database are never accepted separately.
function Get-DevTarget {
    param([string]$Name)
    switch -CaseSensitive ($Name) {
        'dev-ab' { return @{ Name='dev-ab'; Project='tupletrace-dev-ab'; Port=5432; Database='tupletrace' } }
        'lab' { return @{ Name='lab'; Project='tupletrace-lab'; Port=25432; Database='tupletrace_test' } }
    }
    throw 'Unknown development target'
}

# The disposable target stays in its own directory, and the others stay out of it.
function Assert-DevTargetPaths {
    param([string]$Target,[string[]]$Paths)
    $null = Get-DevTarget $Target
    if (!$env:LOCALAPPDATA) { throw 'LOCALAPPDATA is required' }
    $root = [IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'TupleTrace-lab'))
    foreach ($path in $Paths) {
        if ($path -notmatch '^[A-Za-z]:[\\/]' -or $path -match '~') { throw 'Target paths must be absolute local paths' }
        $full = [IO.Path]::GetFullPath($path)
        $inside = $full.Equals($root,[StringComparison]::OrdinalIgnoreCase) -or
            $full.StartsWith($root + '\',[StringComparison]::OrdinalIgnoreCase)
        if ($inside -ne ($Target -ceq 'lab')) { throw 'Path does not belong to the selected target' }
    }
}

function Assert-DevTargetAction {
    param([string]$Target,[string]$Action)
    $null = Get-DevTarget $Target
    if ($Target -cne 'dev-ab' -and $Action -in 'Backup','Migrate') {
        throw 'Backup and Migrate are limited to the default development target'
    }
}

function Get-DevContainerId {
    param([string]$Identity,[string]$Binding,[string]$Target = 'dev-ab')
    $expected = Get-DevTarget $Target
    if ($Identity -cnotmatch ('^[0-9a-f]{64}\|true\|' + [regex]::Escape($expected.Project) + '\|db$')) {
        throw 'Unexpected development Compose container'
    }
    if ($Binding -cne "127.0.0.1:$($expected.Port)") { throw 'Expected only the loopback development port' }
    return $Identity.Split('|')[0]
}

function Assert-DevDatabase {
    param([string]$Target = 'dev-ab')
    $expected = Get-DevTarget $Target
    $project = $expected.Project
    $container = "$project-db-1"
    $dockerEndpoint = 'npipe:////./pipe/docker_engine'
    # Label filters avoid quoted Go-template expressions in Windows PowerShell 5.
    $labels = @('--filter',"name=^/$container$",'--filter',"label=com.docker.compose.project=$project",
        '--filter','label=com.docker.compose.service=db')
    $containerIds = @(& docker --host $dockerEndpoint ps --no-trunc --quiet @labels 2>$null)
    if ($LASTEXITCODE -ne 0 -or $containerIds.Count -ne 1 -or $containerIds[0] -cnotmatch '^[0-9a-f]{64}$') {
        throw 'Expected development container is unavailable'
    }
    $identity = $containerIds[0] + "|true|$project|db"
    $binding = & docker --host $dockerEndpoint port $container '5432/tcp' 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Development binding is unavailable' }
    $containerId = Get-DevContainerId $identity $binding $Target
    $env:TT_JDBC_URL = "jdbc:postgresql://127.0.0.1:$($expected.Port)/$($expected.Database)"
    $null = & docker --host $dockerEndpoint exec $container pg_isready -q -h 127.0.0.1 -d $expected.Database 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL is not ready' }
    return $containerId
}

function Assert-DevPoolResponse {
    param([string]$Json)
    # The standalone CLI client prints this fixed notice before the JSON document.
    $notice = '\AWarning! The CLI is running in a non-modular environment[^\r\n]*\r?\n'
    $result = $Json -creplace $notice | ConvertFrom-Json -ErrorAction Stop
    if ($result.outcome -cne 'success' -or @($result.result).Count -ne 1 -or
        $result.result[0] -isnot [bool] -or !$result.result[0]) { throw 'Datasource connection failed' }
}

# Mirrors the application checks that would otherwise fail only at the first request.
function Assert-DevSettings {
    foreach ($name in 'TT_TOKEN_ISSUER','TT_TOKEN_AUDIENCE','TT_OAUTH_CALLBACKS') {
        if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name,'Process'))) {
            throw "Required parameter is missing: $name"
        }
    }
    foreach ($callback in $env:TT_OAUTH_CALLBACKS.Trim() -split '\s+') {
        $uri = $null
        if ($callback.Length -gt 2048 -or $callback -cnotmatch '^https://[^/\\@?#*]+(/[^\\?#*]*)?$' -or
            ![Uri]::TryCreate($callback,[UriKind]::Absolute,[ref]$uri) -or !$uri.Host) {
            throw 'Invalid TT_OAUTH_CALLBACKS'
        }
    }
    $timeout = $env:TT_VALIDATION_TIMEOUT_MINUTES
    if (![string]::IsNullOrWhiteSpace($timeout) -and
        ($timeout.Trim() -notmatch '^[0-9]{1,4}$' -or [int]$timeout -lt 1 -or [int]$timeout -gt 1440)) {
        throw 'TT_VALIDATION_TIMEOUT_MINUTES must be between 1 and 1440'
    }
    $web = $env:TT_WEB_ROOT
    if ($web -and ($web -notmatch '^[A-Za-z]:[\\/]' -or !(Test-Path -LiteralPath $web -PathType Container))) {
        throw 'TT_WEB_ROOT must be an existing absolute directory'
    }
    $required = switch -CaseSensitive ($env:TT_IAM_DELIVERY) {
        'smtp' { 'TT_IAM_LINK_ORIGIN','TT_IAM_FROM' }
        'local-outbox' { 'TT_IAM_LINK_ORIGIN','TT_IAM_OUTBOX' }
        'disabled' { }
        default { if ($_) { throw 'Unknown TT_IAM_DELIVERY mode' } }
    }
    foreach ($name in $required) {
        if ([string]::IsNullOrWhiteSpace([Environment]::GetEnvironmentVariable($name,'Process'))) {
            throw "Required parameter is missing: $name"
        }
    }
}

# Start copies the WAR to the deployment scanner. A deployment registered by jboss-cli under the
# same name aborts the boot, and any other registered version would serve an outdated API.
function Assert-DevDeployments {
    param([xml]$Configuration)
    $names = @($Configuration.SelectNodes('/*[local-name()="server"]/*[local-name()="deployments"]/*[local-name()="deployment"]') |
        ForEach-Object { $_.GetAttribute('name') } | Where-Object { $_ -match '^tupletrace.*\.war$' })
    if ($names.Count) { throw "Undeploy the registered TupleTrace archives first: $($names -join ', ')" }
}

# Appended, so that tools already on PATH keep their precedence.
function Add-DevPostgresTools {
    param([string]$Directory)
    $tools = 'pg_dump','pg_restore','psql','pg_isready'
    $missing = @($tools | Where-Object { !(Get-Command $_ -CommandType Application -ErrorAction SilentlyContinue) })
    if (!$missing.Count) { return }
    if ($Directory -notmatch '^[A-Za-z]:\\' -or $Directory.Contains(';')) {
        throw 'PostgreSQL client tools require an absolute local directory'
    }
    foreach ($tool in $tools) {
        if (!(Test-Path -LiteralPath (Join-Path $Directory "$tool.exe") -PathType Leaf)) {
            throw "PostgreSQL client tool is missing: $tool"
        }
    }
    $env:PATH = $env:PATH.TrimEnd(';') + ';' + $Directory
}

function Set-DevWildFlyEnvironment {
    param([Diagnostics.ProcessStartInfo]$Info)
    $info.EnvironmentVariables.Clear()
    # standalone.bat resolves its own directory only when OS is set.
    $allowed = @('OS','SystemRoot','SystemDrive','ComSpec','PATH','PATHEXT','TEMP','TMP','JAVA_HOME',
        'LOCALAPPDATA','APPDATA','USERPROFILE',
        'TT_JDBC_URL','TT_TLS_KEYSTORE','TT_KEY_DIR','TT_DATASET_DIR','TT_PROFILE',
        'TT_TOKEN_ISSUER','TT_TOKEN_AUDIENCE','TT_OAUTH_CALLBACKS',
        'TT_VALIDATION_TIMEOUT_MINUTES','TT_WEB_ROOT')
    if ($env:TT_IAM_DELIVERY -ceq 'smtp') {
        $allowed += @('TT_IAM_DELIVERY','TT_IAM_LINK_ORIGIN','TT_IAM_FROM')
    }
    if ($env:TT_IAM_DELIVERY -ceq 'local-outbox') {
        $allowed += @('TT_IAM_DELIVERY','TT_IAM_LINK_ORIGIN','TT_IAM_OUTBOX')
    }
    foreach ($name in $allowed) {
        $value = [Environment]::GetEnvironmentVariable($name,'Process')
        if ($null -ne $value) { $info.EnvironmentVariables[$name] = $value }
    }
}

function Invoke-DevWildFlyLaunch {
    param(
        [Diagnostics.ProcessStartInfo]$Info, [string]$File, [string]$SigningFile,
        [switch]$WithRegistry, [switch]$WithReport, [switch]$WithSeal,
        [scriptblock]$Launch
    )
    try {
        Set-DevWildFlyEnvironment $Info
        $signing = @(Get-TupleTraceSigningSecrets -WithRegistry:$WithRegistry -WithReport:$WithReport -WithSeal:$WithSeal)
        if ($signing.Count -and $SigningFile) {
            # Validate both locations before deserializing either vault.
            $File = Assert-TupleTraceSecretPath -File $File
            $SigningFile = Assert-TupleTraceSecretPath -File $SigningFile
            Read-TupleTraceSecrets -File $File -Names $tupleTraceBaseSecrets -WildFlyProcess $Info
            Read-TupleTraceSecrets -File $SigningFile -Names $signing -WildFlyProcess $Info
        } else {
            Read-TupleTraceSecrets -File $File -Names ($tupleTraceBaseSecrets + $signing) -WildFlyProcess $Info
        }
        & $Launch $Info
    } finally {
        # The child has its own copy as soon as Process.Start returns.
        $Info.EnvironmentVariables.Clear()
    }
}

# The development backup requires EFS and an owner-only NTFS ACL.
function Assert-ProtectedStorage {
    param([string]$Path)
    $item = Get-Item -Force -LiteralPath $Path
    $encrypted = [IO.FileAttributes]::Encrypted
    $reparse = [IO.FileAttributes]::ReparsePoint
    if (!($item.Attributes -band $encrypted) -or ($item.Attributes -band $reparse)) {
        throw 'Backup storage must be EFS encrypted and cannot be a reparse point'
    }
    $acl = Get-Acl -LiteralPath $item.FullName
    $sidType = [Security.Principal.SecurityIdentifier]
    $current = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $other = $acl.GetAccessRules($true,$true,$sidType) | Where-Object {
        $_.AccessControlType -eq 'Allow' -and $_.IdentityReference -ne $current
    }
    if ($acl.GetOwner($sidType) -ne $current -or $other) {
        throw 'Backup storage must grant access only to the current owner'
    }
}

function Assert-ProtectedArchivePath {
    param([string]$Path,[string]$Repo)
    if (!$Path -or $Path -notmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':')) {
        throw 'Set TT_DEV_BACKUP_ARCHIVE to an absolute local Windows file path'
    }
    $full = [IO.Path]::GetFullPath($Path)
    $root = $Repo.TrimEnd('\') + '\'
    if ($full.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)) { throw 'Backup must be outside the repository' }
    $directory = Get-Item -Force -LiteralPath (Split-Path -Parent $full)
    if (!$directory.PSIsContainer) { throw 'Backup parent directory is missing' }
    Assert-ProtectedStorage $directory.FullName
    $ancestor = $directory.Parent
    while ($ancestor) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Backup path ancestors cannot be reparse points'
        }
        $ancestor = $ancestor.Parent
    }
    return $full
}

function Assert-ProtectedFile {
    param([string]$Path)
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'Validated backup file is missing' }
    Assert-ProtectedStorage $Path
}

function New-BackupReceipt {
    param([string]$Path,[string]$Source)
    $receipt = [ordered]@{
        source = $Source
        database = 'tupletrace'
        sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
        validatedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($receipt | ConvertTo-Json -Compress))
    $file = [IO.File]::Open("$Path.validation.json", 'CreateNew', 'Write', 'None')
    try { $file.Write($bytes,0,$bytes.Length) } finally { $file.Dispose() }
    Assert-ProtectedFile "$Path.validation.json"
}

function Assert-BackupReceipt {
    param([string]$Path,[string]$Source)
    Assert-ProtectedFile $Path
    Assert-ProtectedFile "$Path.validation.json"
    $receipt = Get-Content -Raw -LiteralPath "$Path.validation.json" | ConvertFrom-Json
    $age = [DateTimeOffset]::UtcNow - [DateTimeOffset]::ParseExact($receipt.validatedUtc,'o',[Globalization.CultureInfo]::InvariantCulture)
    if ($receipt.source -cne $Source -or $receipt.database -cne 'tupletrace' -or
        $age.TotalSeconds -lt 0 -or $age.TotalMinutes -gt 30 -or
        (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -cne $receipt.sha256) {
        throw 'Backup receipt is stale, belongs to another target, or does not match the archive'
    }
}
