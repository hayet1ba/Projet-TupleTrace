function Get-DevContainerId {
    param([string]$Identity,[string]$Binding)
    if ($Identity -cnotmatch '^[0-9a-f]{64}\|true\|tupletrace-dev-ab\|db$') {
        throw 'Unexpected development Compose container'
    }
    if ($Binding -cne '127.0.0.1:5432') { throw 'Expected only the loopback development port' }
    return $Identity.Split('|')[0]
}

function Assert-DevDatabase {
    $container = 'tupletrace-dev-ab-db-1'
    $dockerEndpoint = 'npipe:////./pipe/docker_engine'
    # Label filters avoid quoted Go-template expressions in Windows PowerShell 5.
    $labels = @('--filter',"name=^/$container$",'--filter','label=com.docker.compose.project=tupletrace-dev-ab',
        '--filter','label=com.docker.compose.service=db')
    $containerIds = @(& docker --host $dockerEndpoint ps --no-trunc --quiet @labels 2>$null)
    if ($LASTEXITCODE -ne 0 -or $containerIds.Count -ne 1 -or $containerIds[0] -cnotmatch '^[0-9a-f]{64}$') {
        throw 'Expected development container is unavailable'
    }
    $identity = $containerIds[0] + '|true|tupletrace-dev-ab|db'
    $binding = & docker --host $dockerEndpoint port $container '5432/tcp' 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'Development binding is unavailable' }
    $containerId = Get-DevContainerId $identity $binding
    $env:TT_JDBC_URL = 'jdbc:postgresql://127.0.0.1:5432/tupletrace'
    $null = & docker --host $dockerEndpoint exec $container pg_isready -q -h 127.0.0.1 -d tupletrace 2>$null
    if ($LASTEXITCODE -ne 0) { throw 'PostgreSQL is not ready' }
    return $containerId
}

function Assert-DevPoolResponse {
    param([string]$Json)
    $result = $Json | ConvertFrom-Json -ErrorAction Stop
    if ($result.outcome -cne 'success' -or @($result.result).Count -ne 1 -or
        $result.result[0] -isnot [bool] -or !$result.result[0]) { throw 'Datasource connection failed' }
}

function Set-DevWildFlyEnvironment {
    param([Diagnostics.ProcessStartInfo]$Info)
    $info.EnvironmentVariables.Clear()
    $allowed = @('SystemRoot','SystemDrive','ComSpec','PATH','PATHEXT','TEMP','TMP','JAVA_HOME',
        'LOCALAPPDATA','APPDATA','USERPROFILE',
        'TT_JDBC_URL','TT_TLS_KEYSTORE','TT_KEY_DIR','TT_DATASET_DIR','TT_PROFILE',
        'TT_TOKEN_ISSUER','TT_TOKEN_AUDIENCE','TT_OAUTH_CALLBACKS')
    if ($env:TT_IAM_DELIVERY -eq 'local-outbox') {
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
