# Synthetic Windows-only qualification. Never starts WildFly, Docker, Flyway or PostgreSQL.
param([switch]$InMemory)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'guards.ps1')
. (Join-Path $PSScriptRoot 'secrets.ps1')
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

function Test-LauncherSecrets {
    # Exercise Windows SecureString serialization without opening any real vault.
    $stores = @{}
    $root = 'C:\Fixture\Private'
    $userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $trace = @{ prompts=0; imports=0; launches=0 }
    $fake = @{}
    $trustedInstallerSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
    function Get-TupleTraceWindowsSystemRoot {
        if ($fake.systemRootError) { throw 'synthetic Windows volume failure' }
        if (!$fake.noSystemRoot) { $fake.systemRoot }
    }
    function Resolve-TupleTraceTrustedInstallerSid {
        if ($fake.sidError) { throw 'synthetic SID resolution failure' }
        if ($fake.sidMismatch) { return 'S-1-5-18' }
        $trustedInstallerSid
    }
    function Get-PSDrive($Name, $PSProvider, $ErrorAction) {
        [pscustomobject]@{ Root=($Name + ':\'); DisplayRoot=$fake.mapping }
    }
    function Get-CimInstance($ClassName, $Filter, $ErrorAction) {
        if ($fake.cimError) { throw 'synthetic CIM failure' }
        if ($fake.unknownVolume) { return [pscustomobject]@{ DriveType=3 } }
        if ($fake.noVolume) { return }
        if ($fake.remote) { return [pscustomobject]@{DriveType=4; FileSystem='NTFS'} }
        if ($fake.fat) { return [pscustomobject]@{DriveType=3; FileSystem='FAT32'} }
        [pscustomobject]@{DriveType=3; FileSystem='NTFS'}
    }
    function Get-TupleTraceSecretNode($Path) {
        if ($Path -eq $fake.absent) { return }
        $isFile = $Path.EndsWith('.clixml')
        if ($isFile -and !$stores.ContainsKey($Path)) { return }
        $attr = if ($Path -eq $fake.link) { 1024 } else { 0 }
        $linkType = if ($isFile) { $fake.linkType }
        [pscustomobject]@{ PSIsContainer=(!$isFile -or $Path -eq $fake.folder); Attributes=$attr; LinkType=$linkType }
    }
    function Get-Acl($LiteralPath, $ErrorAction) {
        if ($LiteralPath -eq $fake.unreadable) { throw 'synthetic-private-detail' }
        $owner = if ($LiteralPath -eq $fake.foreign) { 'S-1-5-32-545' } else { $userSid }
        if ($LiteralPath -eq $fake.ownerPath) { $owner = $fake.ownerSid }
        $extraAce = if ($LiteralPath -eq $fake.target) { $fake.ace } else { '' }
        $descriptor = if ($LiteralPath.EndsWith('.clixml')) {
            [Security.AccessControl.FileSecurity]::new()
        } else { [Security.AccessControl.DirectorySecurity]::new() }
        $descriptor.SetSecurityDescriptorSddlForm("O:$owner" + "D:(A;;FA;;;$userSid)$extraAce")
        return $descriptor
    }
    function Read-Host($Prompt, [switch]$AsSecureString) {
        $trace.prompts++
        if (!$AsSecureString) { throw 'Unprotected prompt' }
        ConvertTo-SecureString "fixture-$Prompt" -AsPlainText -Force
    }
    function Export-Clixml($InputObject, $LiteralPath, [switch]$NoClobber, $ErrorAction) {
        if ($fake.race) { $stores[$LiteralPath] = 'other-writer' }
        if (!$NoClobber -or $stores.ContainsKey($LiteralPath)) { throw 'Unsafe vault write' }
        $stores[$LiteralPath] = [Management.Automation.PSSerializer]::Serialize($InputObject)
        if ($fake.badAfterExport) { $fake.foreign = $LiteralPath }
    }
    function Import-Clixml($LiteralPath, $ErrorAction) {
        $trace.imports++
        if ($LiteralPath -eq $fake.broken) { throw 'synthetic-private-detail' }
        [Management.Automation.PSSerializer]::Deserialize($stores[$LiteralPath])
    }
    $base = 'TT_APP_PASSWORD','TT_KEYSTORE_PASSWORD','TT_DATASET_KEYSTORE_PASSWORD',
        'TT_MARKING_KEYSTORE_PASSWORD','TT_TLS_STORE_PASSWORD'
    $registry = 'TT_REGISTRY_KEYSTORE_PASSWORD'
    $report = 'TT_REPORT_KEYSTORE_PASSWORD'
    $seal = 'TT_SEAL_KEYSTORE_PASSWORD'
    $operators = 'TT_MIGRATION_PASSWORD','POSTGRES_PASSWORD','TT_AUDIT_READER_PASSWORD'
    $all = $base + @($registry,$report,$seal) + $operators
    $legacy = "$root\original.clixml"
    $extra = "$root\signing.clixml"
    $full = "$root\full.clixml"
    Read-TupleTraceSecrets -File $legacy -Names ($base + $operators) -Initialize
    Read-TupleTraceSecrets -File $extra -Names $registry,$report,$seal -Initialize
    Read-TupleTraceSecrets -File $full -Names $all -Initialize
    $original = $stores[$legacy]
    $info = New-Object Diagnostics.ProcessStartInfo
    $probe = {
        param($child)
        $trace.launches++
        foreach ($key in $inherited) {
            if ($key -in $expected) {
                if ($child.EnvironmentVariables[$key] -cne "fixture-$key") { throw "Incorrect secret: $key" }
            } elseif ($child.EnvironmentVariables.ContainsKey($key)) { throw "Unexpected secret: $key" }
            if ([Environment]::GetEnvironmentVariable($key,'Process') -cne 'inherited-fixture') {
                throw 'Launcher environment changed'
            }
        }
        if ($child.Arguments -match 'fixture') { throw 'Secret in arguments' }
        $script:checks++
    }
    function Assert-LaunchFailure([scriptblock]$Operation, [string]$Message) {
        try { & $Operation *>&1 | ForEach-Object { throw 'Unexpected output during refusal' } }
        catch {
            if ($_.Exception.Message -cne $Message -or $info.EnvironmentVariables.Count) {
                throw 'Unexpected error or incomplete cleanup'
            }
            $script:checks++
            return
        }
        throw "Expected launch refusal at line $($Operation.Ast.Extent.StartLineNumber)"
    }
    $inherited = $all + @('PGPASSWORD','PGPASSFILE','TT_ELYTRON_STORE_PASSWORD')
    foreach ($key in $inherited) { [Environment]::SetEnvironmentVariable($key,'inherited-fixture','Process') }
    try {
        # C1-T01..05: legacy, supplementary vault, combined vault, seal only on request.
        $expected = $base
        Invoke-DevWildFlyLaunch $info $legacy -Launch $probe
        $expected = $base + $registry
        Invoke-DevWildFlyLaunch $info $legacy -SigningFile $extra -WithRegistry -Launch $probe
        $expected = $base + $registry + $report
        Invoke-DevWildFlyLaunch $info $full -WithReport -Launch $probe
        $expected = $base + $seal
        Invoke-DevWildFlyLaunch $info $legacy -SigningFile $extra -WithSeal -Launch $probe
        $expected = $base
        Invoke-DevWildFlyLaunch $info $full -Launch $probe
        # C1-T06: reject operator secrets even if explicitly requested for the child.
        Reject { Read-TupleTraceSecrets -File $full -Names TT_MIGRATION_PASSWORD -WildFlyProcess $info }
        # C1-T07..09: no launch, no overwrite, no raw import error.
        $deny = { throw 'Launch should not have been reached' }
        Assert-LaunchFailure { Invoke-DevWildFlyLaunch $info $extra -Launch $deny } 'Required secret is missing: TT_APP_PASSWORD'
        Assert-LaunchFailure { Invoke-DevWildFlyLaunch $info $legacy -WithRegistry -Launch $deny } "Required secret is missing: $registry"
        Assert-LaunchFailure { Invoke-DevWildFlyLaunch $info $legacy -WithSeal -Launch $deny } "Required secret is missing: $seal"
        Read-TupleTraceSecrets -File "$root\registry.clixml" -Names $registry -Initialize
        Assert-LaunchFailure {
            Invoke-DevWildFlyLaunch $info $legacy -SigningFile "$root\registry.clixml" -WithReport -Launch $deny
        } "Required secret is missing: $report"
        Assert-LaunchFailure { Read-TupleTraceSecrets -File $legacy -Names $base -Initialize } 'Existing secret store must be preserved'
        if ($stores[$legacy] -cne $original) { throw 'Existing vault changed' }
        $fake.broken = $extra
        Assert-LaunchFailure {
            Invoke-DevWildFlyLaunch $info $legacy -SigningFile $extra -WithSeal -Launch $deny
        } 'Cannot load the protected secret store'
        $fake = @{}
        # C1-T10: cleanup after successful launch and launch failure.
        $expected = $base + $registry + $report + $seal
        Invoke-DevWildFlyLaunch $info $full -WithReport -WithSeal -Launch $probe
        if ($info.EnvironmentVariables.Count) { throw 'Child environment retained' }
        Assert-LaunchFailure { Invoke-DevWildFlyLaunch $info $full -Launch { throw 'Launch failed' } } 'Launch failed'

        function Check-StorePath($Id, $Path, $fake, $ExpectedError = '') {
            $reason = ''
            try { $result = Assert-TupleTraceSecretPath -File $Path }
            catch { $reason = $_.Exception.Message }
            if ($reason -cne $ExpectedError -or (!$reason -and $result -cne $Path)) {
                throw "D01-T$Id unexpected path decision ($reason)"
            }
            $script:checks++
        }
        $syntax = 'Invalid absolute secret store path'
        $volumeError = 'Secret store requires a local NTFS volume outside the repository'
        $directoryError = 'Invalid secret store directory'
        $aclError = 'Secret store ownership or permissions are not trusted'
        $repoRoot = [IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot,'..\..'))
        $neighbor = "$repoRoot-private\vault.clixml"
        $stores[$neighbor] = $original
        Check-StorePath 01 $legacy @{}
        Check-StorePath 02 '.\vault.clixml' @{} $syntax
        Check-StorePath 03 'C:vault.clixml' @{} $syntax
        Check-StorePath 04 '\\server\share\vault.clixml' @{} $syntax
        Check-StorePath 05 $legacy @{remote=$true} $volumeError
        Check-StorePath 06 "$repoRoot\vault.clixml" @{} $volumeError
        Check-StorePath 07 "$repoRoot\ops\..\vault.clixml" @{} $syntax
        Check-StorePath 08 $neighbor @{}
        Check-StorePath 09 ($legacy + ':stream') @{} $syntax
        Check-StorePath 10 '\\?\C:\vault.clixml' @{} $syntax
        Check-StorePath 11 $legacy @{fat=$true} $volumeError
        Check-StorePath 12 $legacy @{absent=$root} $directoryError
        Check-StorePath 13 $legacy @{}
        Check-StorePath 14 $legacy @{target=$legacy; ace='(A;;FA;;;SY)'}
        Check-StorePath 15 $legacy @{target=$legacy; ace='(A;;FA;;;BA)'}
        Check-StorePath 16 $legacy @{foreign=$legacy} $aclError
        Check-StorePath 17 $legacy @{target=$legacy; ace='(A;;FR;;;WD)'} $aclError
        Check-StorePath 18 $legacy @{target=$legacy; ace='(A;;FW;;;BU)'} $aclError
        Check-StorePath 19 $legacy @{target=$legacy; ace='(A;ID;FR;;;AU)'} $aclError
        Check-StorePath 20 $legacy @{target=$root; ace='(A;;0x40;;;BU)'} $aclError
        Check-StorePath 21 $legacy @{unreadable=$legacy} $aclError
        Check-StorePath 22 $legacy @{link=$legacy} 'Invalid secret store file'
        Check-StorePath 23 $legacy @{link=$root} $directoryError
        Check-StorePath 24 $legacy @{link='C:\Fixture'} $directoryError
        Check-StorePath 25 $legacy @{target=$root; ace='(A;OICIIO;FA;;;CO)'}

        # D01-T26..27: operator-only use and conditional two-vault launch.
        Read-TupleTraceSecrets -File $legacy -Names TT_MIGRATION_PASSWORD
        if ($env:TT_MIGRATION_PASSWORD -cne 'fixture-TT_MIGRATION_PASSWORD') { throw 'D01-T26 operator load' }
        $env:TT_MIGRATION_PASSWORD = 'inherited-fixture'
        $script:checks++
        $before = $trace.imports
        $expected = $base + $registry + $report
        Invoke-DevWildFlyLaunch $info $legacy -SigningFile $extra -WithReport -Launch $probe
        if ($trace.imports -ne ($before + 2)) { throw 'D01-T27 expected both stores' }

        # D01-T28..32: reject before import, prompt or launch. Simulate a competing writer.
        $before = $trace.imports
        $launched = $trace.launches
        $fake = @{foreign=$extra}
        Assert-LaunchFailure { Invoke-DevWildFlyLaunch $info $legacy -SigningFile $extra -WithSeal -Launch $probe } $aclError
        if ($trace.imports -ne $before -or $trace.launches -ne $launched) { throw 'D01-T28 premature use' }
        $fake = @{}
        $asked = $trace.prompts
        Assert-LaunchFailure { Read-TupleTraceSecrets -File $legacy -Names $base -Initialize } 'Existing secret store must be preserved'
        if ($stores[$legacy] -cne $original -or $trace.prompts -ne $asked) { throw 'D01-T29 existing store' }
        $fake = @{race=$true}
        $racePath = "$root\race.clixml"
        Assert-LaunchFailure { Read-TupleTraceSecrets -File $racePath -Names $registry -Initialize } 'Cannot create the protected secret store'
        if ($stores[$racePath] -cne 'other-writer') { throw 'D01-T30 competing store overwritten' }
        $asked = $trace.prompts
        $fake = @{target=$root; ace='(A;OIIO;FR;;;WD)'}
        Assert-LaunchFailure { Read-TupleTraceSecrets -File "$root\new.clixml" -Names $registry -Initialize } $aclError
        if ($trace.prompts -ne $asked) { throw 'D01-T31 premature prompt' }
        $fake = @{target=$legacy; ace='(A;;FA;;;BU)'}
        Assert-LaunchFailure { Read-TupleTraceSecrets -File $legacy -Names $base } $aclError
        if ($trace.imports -ne $before) { throw 'D01-T32 premature import' }

        # D01-T33..35: second import fails, diagnostic is sanitized, unused store ignored.
        $fake = @{broken=$extra}
        Assert-LaunchFailure {
            Invoke-DevWildFlyLaunch $info $legacy -SigningFile $extra -WithSeal -Launch $probe
        } 'Cannot load the protected secret store'
        if ($trace.imports -ne ($before + 2) -or $trace.launches -ne $launched) { throw 'D01-T33 wrong failure stage' }
        $fake = @{unreadable=$extra}
        Assert-LaunchFailure { Read-TupleTraceSecrets -File $extra -Names $seal } $aclError
        $expected = $base
        Invoke-DevWildFlyLaunch $info $legacy -SigningFile $extra -Launch $probe
        if ($trace.imports -ne ($before + 3) -or $trace.launches -ne ($launched + 1)) { throw 'D01-T35 unused store' }
        $fake = @{badAfterExport=$true}
        Assert-LaunchFailure { Read-TupleTraceSecrets -File "$root\post.clixml" -Names $seal -Initialize } $aclError
        Check-StorePath 'parent-owner' $legacy @{foreign=$root} $aclError
        Check-StorePath 'wrong-type' $legacy @{folder=$legacy} 'Invalid secret store file'
        Check-StorePath 'directory-only' $legacy @{target=$root; ace='(A;CIIO;FR;;;BU)'}
        Check-StorePath 'ancestor' $legacy @{target='C:\Fixture'; ace='(A;;WD;;;BU)'} $aclError
        Check-StorePath 'mapping' $legacy @{mapping='\\server\share'} $volumeError
        Check-StorePath 'no-volume' $legacy @{noVolume=$true} $volumeError
        Check-StorePath 'short-name' 'C:\TUPLET~1\vault.clixml' @{} $syntax
        'D01-T01..T35 and additional vault checks passed'

        $ancestor = 'C:\Fixture'
        Check-StorePath 'R01-ancestor' $legacy @{foreign=$ancestor} $aclError
        Check-StorePath 'R01-root' $legacy @{ownerPath='C:\'; ownerSid='S-1-5-21-1-2-3-999'} $aclError
        Check-StorePath 'R01-system' $legacy @{ownerPath='C:\'; ownerSid='S-1-5-18'}
        Check-StorePath 'R01-admin' $legacy @{ownerPath=$ancestor; ownerSid='S-1-5-32-544'}
        Check-StorePath 'R01-file' $legacy @{ownerPath=$legacy; ownerSid='S-1-5-18'} $aclError
        foreach ($name in 'CONIN$','CONOUT$','ConIn$.clixml','conout$.x.y','CONIN$\vault.clixml') {
            Check-StorePath "R02-$name" "$root\$name" @{} $syntax
        }

        # R04: one raw access bit per ACE, including the four generic bits.
        foreach ($bit in '80000000','40000000','20000000','10000000','00010000','00040000','00080000','00000001') {
            Check-StorePath "R04-$bit" $legacy @{target=$legacy; ace="(A;;0x$bit;;;BU)"} $aclError
        }
        Check-StorePath 'R04-delete-child' $legacy @{target=$ancestor; ace='(A;;0x40;;;BU)'} $aclError

        # R05: propagation stops after the direct child with NP.
        Check-StorePath 'R05-object' $legacy @{target=$root; ace='(A;OI;FR;;;BU)'} $aclError
        Check-StorePath 'R05-container' $legacy @{target=$root; ace='(A;CI;FR;;;BU)'}
        Check-StorePath 'R05-only' $legacy @{target=$root; ace='(A;CIIO;FW;;;BU)'}
        Check-StorePath 'R05-direct' $legacy @{target=$root; ace='(A;OINPIO;FR;;;BU)'} $aclError
        Check-StorePath 'R05-ancestor' $legacy @{target=$ancestor; ace='(A;OINPIO;FR;;;BU)'}
        Check-StorePath 'R05-creator' $legacy @{target=$root; ace='(A;OIIO;FA;;;CO)'}
        Check-StorePath 'R05-effective' $legacy @{target=$root; ace='(A;OI;FA;;;CO)'} $aclError

        Check-StorePath 'R06-cim' $legacy @{cimError=$true} $volumeError
        Check-StorePath 'R06-unknown' $legacy @{unknownVolume=$true} $volumeError
        Check-StorePath 'R06-hard' $legacy @{linkType='HardLink'} 'Invalid secret store file'
        Check-StorePath 'R06-symbolic' $legacy @{linkType='SymbolicLink'} 'Invalid secret store file'
        Check-StorePath 'R06-unreadable' $legacy @{unreadable=$ancestor} $aclError

        # NTFS-Q01-R01: ownership is independent of the identities allowed in ACEs.
        $systemRoot = @{
            ownerPath='C:\'
            ownerSid=$trustedInstallerSid
            systemRoot='C:\'
        }
        Check-StorePath 'Q01-R01-system-root' $legacy $systemRoot
        $otherVolumeStore = 'D:\Fixture\Private\original.clixml'
        $stores[$otherVolumeStore] = $original
        $dRoot = @{ownerPath='D:\'; ownerSid=$trustedInstallerSid; systemRoot='C:\'}
        Check-StorePath 'Q01-R01-other-volume' $otherVolumeStore $dRoot $aclError
        $dRoot.systemRoot = 'D:\'
        Check-StorePath 'Q01-R01-dynamic-volume' $otherVolumeStore $dRoot
        foreach ($case in @(
            @{id='ancestor'; path=$ancestor; vault=$legacy}
            @{id='parent'; path=$root; vault=$legacy}
            @{id='main-vault'; path=$legacy; vault=$legacy}
            @{id='signing-vault'; path=$extra; vault=$extra}
        )) {
            $fixture = @{ownerPath=$case.path; ownerSid=$trustedInstallerSid; systemRoot='C:\'}
            Check-StorePath "Q01-R01-$($case.id)" $case.vault $fixture $aclError
        }
        $rootVault = 'C:\fixture.clixml'
        $stores[$rootVault] = $original
        Check-StorePath 'Q01-R01-root-as-parent' $rootVault $systemRoot $aclError
        Check-StorePath 'Q01-R01-third-party' $legacy @{foreign='C:\'; systemRoot='C:\'} $aclError
        Check-StorePath 'Q01-R01-system-lookup-error' $legacy ($systemRoot + @{systemRootError=$true}) $aclError
        Check-StorePath 'Q01-R01-no-system-root' $legacy ($systemRoot + @{noSystemRoot=$true}) $aclError
        Check-StorePath 'Q01-R01-sid-lookup-error' $legacy ($systemRoot + @{sidError=$true}) $aclError
        Check-StorePath 'Q01-R01-sid-mismatch' $legacy ($systemRoot + @{sidMismatch=$true}) $aclError
        foreach ($sid in $userSid,'S-1-5-18','S-1-5-32-544') {
            $fixture = $systemRoot + @{target='C:\'; ace="(A;;WD;;;$sid)"}
            Check-StorePath 'Q01-R01-existing-ACE' $legacy $fixture
        }
        foreach ($sid in $trustedInstallerSid,'S-1-5-32-545') {
            $fixture = $systemRoot + @{target='C:\'; ace="(A;;WD;;;$sid)"}
            Check-StorePath 'Q01-R01-unapproved-ACE' $legacy $fixture $aclError
        }
    } finally {
        foreach ($key in $inherited) { [Environment]::SetEnvironmentVariable($key,$null,'Process') }
    }
}
Test-LauncherSecrets
if ($InMemory) {
    "In-memory PowerShell guard checks passed: $checks (archive fixtures skipped)"
    return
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
