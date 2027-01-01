# Dot source only in sessions that launch TupleTrace components.
$tupleTraceBaseSecrets = @('TT_APP_PASSWORD','TT_KEYSTORE_PASSWORD',
    'TT_DATASET_KEYSTORE_PASSWORD','TT_MARKING_KEYSTORE_PASSWORD','TT_TLS_STORE_PASSWORD')
function Get-TupleTraceSigningSecrets {
    param([switch]$WithRegistry, [switch]$WithReport, [switch]$WithSeal)
    # Investigations verify the registry before signing a report.
    if ($WithRegistry -or $WithReport) { 'TT_REGISTRY_KEYSTORE_PASSWORD' }
    if ($WithReport) { 'TT_REPORT_KEYSTORE_PASSWORD' }
    if ($WithSeal) { 'TT_SEAL_KEYSTORE_PASSWORD' }
}
$tupleTraceApplicationSecrets = $tupleTraceBaseSecrets + @(Get-TupleTraceSigningSecrets -WithRegistry -WithReport -WithSeal)

function Get-TupleTraceWindowsSystemRoot {
    $systemDirectory = [Environment]::SystemDirectory
    if ($systemDirectory -notmatch '^[A-Za-z]:\\[^\\]') { throw 'Cannot identify Windows system volume' }
    [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($systemDirectory))
}

function Resolve-TupleTraceTrustedInstallerSid {
    $account = [Security.Principal.NTAccount]::new('NT SERVICE', 'TrustedInstaller')
    $account.Translate([Security.Principal.SecurityIdentifier]).Value
}

function Assert-TupleTraceSecretAcl {
    param([string]$Path, [ValidateSet('File','Parent','Ancestor')][string]$Scope)
    try {
        $user = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $trustedAceSids = @($user, 'S-1-5-18', 'S-1-5-32-544')
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        $sd = [Security.AccessControl.RawSecurityDescriptor]::new($acl.GetSecurityDescriptorBinaryForm(), 0)
        if (!$user -or !$sd.Owner -or $null -eq $sd.DiscretionaryAcl -or
            !$sd.DiscretionaryAcl.Count -or !$acl.AreAccessRulesCanonical) { throw }
        $owner = $sd.Owner.Value
        $ownerAllowed = if ($Scope -eq 'File') { $owner -eq $user } else { $owner -in $trustedAceSids }
        $expectedServiceSid = 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
        if (!$ownerAllowed -and $Scope -eq 'Ancestor' -and $owner -eq $expectedServiceSid -and
            $Path -match '^[A-Za-z]:\\$' -and $Path -eq (Get-TupleTraceWindowsSystemRoot)) {
            # Ownership exception only. The DACL must still pass the normal checks.
            $ownerAllowed = (Resolve-TupleTraceTrustedInstallerSid) -eq $expectedServiceSid
        }
        if (!$ownerAllowed) { throw }

        # Conservative allow-list. Denies never cancel a sensitive grant here.
        $replace = [int][Security.AccessControl.FileSystemRights]'Delete,ChangePermissions,TakeOwnership'
        $write = [int][Security.AccessControl.FileSystemRights]'Write'
        $fileMask = $replace -bor $write -bor [int][Security.AccessControl.FileSystemRights]::ReadData
        $dirMask = $replace -bor [int][Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles
        if ($Scope -eq 'Parent') { $dirMask = $dirMask -bor $write }
        foreach ($ace in $sd.DiscretionaryAcl) {
            if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or !$ace.SecurityIdentifier -or
                $ace.AceType -notin 'AccessAllowed','AccessDenied') { throw }
            if ($ace.AceType -eq 'AccessDenied' -or $ace.SecurityIdentifier.Value -in $trustedAceSids) { continue }
            $applies = !$ace.AceFlags.HasFlag([Security.AccessControl.AceFlags]::InheritOnly)
            $toFile = $Scope -eq 'Parent' -and $ace.AceFlags.HasFlag([Security.AccessControl.AceFlags]::ObjectInherit)
            if (!$applies -and !$toFile) { continue }
            # CREATOR OWNER on the new file resolves to its owner, checked again after export.
            if (!$applies -and $ace.SecurityIdentifier.Value -eq 'S-1-3-0') { continue }
            $mask = if ($Scope -eq 'File') { $fileMask } else { $dirMask }
            if (($ace.AccessMask -band 0xF0000000) -or ($applies -and ($ace.AccessMask -band $mask)) -or
                ($toFile -and ($ace.AccessMask -band $fileMask))) { throw }
        }
    } catch { throw 'Secret store ownership or permissions are not trusted' }
}

function Get-TupleTraceSecretVolume([string]$Letter) {
    $drive = Get-PSDrive -Name $Letter -PSProvider FileSystem -ErrorAction Stop
    if ($drive.Root -ne ($Letter + ':\') -or $drive.DisplayRoot) { throw 'Unexpected drive mapping' }
    # Require a real volume assigned to this letter, not just a mapped path.
    Get-CimInstance -ClassName Win32_Volume -Filter ("DriveLetter='{0}:'" -f $Letter) -ErrorAction Stop
}

function Get-TupleTraceSecretNode([string]$Path) {
    try { $attributes = [IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException] { return $null }
    if ($attributes.HasFlag([IO.FileAttributes]::ReparsePoint)) { throw 'Unexpected link' }
    Get-Item -LiteralPath $Path -Force -ErrorAction Stop
}

function Assert-TupleTraceSecretPath {
    param([Parameter(Mandatory)][string]$File, [switch]$Initialize)
    # Reject ambiguous Win32 names, providers, streams and short-name aliases.
    if ($File -notmatch '^[A-Za-z]:\\' -or $File.Substring(2) -match '[:/~*?"<>|\x00-\x1f]' -or
        $File -match '[. ](\\|$)|\\\\|\\$|\\(CON|CONIN\$|CONOUT\$|PRN|AUX|NUL|COM[0-9\u00b9\u00b2\u00b3]|LPT[0-9\u00b9\u00b2\u00b3])(\.|\\|$)') {
        throw 'Invalid absolute secret store path'
    }
    try {
        $full = [IO.Path]::GetFullPath($File)
        $repo = [IO.Path]::GetFullPath([IO.Path]::Combine($PSScriptRoot, '..\..')).TrimEnd('\')
        if ($full.Equals($repo,[StringComparison]::OrdinalIgnoreCase) -or
            $full.StartsWith($repo + '\',[StringComparison]::OrdinalIgnoreCase)) { throw }
        $volume = @(Get-TupleTraceSecretVolume $full.Substring(0,1))
        if ($volume.Count -ne 1 -or $volume[0].DriveType -ne 3 -or $volume[0].FileSystem -ne 'NTFS') { throw }
        $parent = [IO.Path]::GetDirectoryName($full)
        $dirs = @()
        for ($dir = [IO.DirectoryInfo]::new($parent); $null -ne $dir; $dir = $dir.Parent) {
            $dirs = @($dir.FullName) + $dirs
        }
    } catch { throw 'Secret store requires a local NTFS volume outside the repository' }
    foreach ($dir in $dirs) {
        try {
            $node = Get-TupleTraceSecretNode $dir
            if (!$node.PSIsContainer -or $null -eq $node.Attributes -or
                ([int]$node.Attributes -band [int][IO.FileAttributes]::ReparsePoint)) { throw }
        } catch { throw 'Invalid secret store directory' }
        $scope = if ($dir -eq $parent) { 'Parent' } else { 'Ancestor' }
        Assert-TupleTraceSecretAcl $dir $scope
    }
    try { $item = Get-TupleTraceSecretNode $full }
    catch { throw 'Cannot verify secret store file' }
    if ($Initialize) {
        if ($null -ne $item) { throw 'Existing secret store must be preserved' }
    } else {
        if (!$item -or $item.PSIsContainer -ne $false -or $null -eq $item.Attributes -or $item.LinkType -or
            ([int]$item.Attributes -band [int][IO.FileAttributes]'ReparsePoint,Device,Directory')) {
            throw 'Invalid secret store file'
        }
        Assert-TupleTraceSecretAcl $full File
    }
    return $full
}

function Read-TupleTraceSecrets {
    param(
        [Parameter(Mandatory)][string]$File,
        [Parameter(Mandatory)][string[]]$Names,
        [switch]$Initialize,
        [Diagnostics.ProcessStartInfo]$WildFlyProcess
    )
    $allowed = $tupleTraceApplicationSecrets
    if (!$WildFlyProcess) {
        $allowed += @('POSTGRES_PASSWORD','TT_MIGRATION_PASSWORD','TT_AUDIT_READER_PASSWORD')
    }
    foreach ($name in $Names) {
        if ($name -notin $allowed) { throw 'Unknown secret name' }
    }
    $File = Assert-TupleTraceSecretPath -File $File -Initialize:$Initialize
    if ($Initialize) {
        $data = @{}
        foreach ($name in $Names) {
            $value = Read-Host -Prompt $name -AsSecureString
            if ($value.Length -eq 0) { throw 'Secret is empty' }
            $data[$name] = $value
        }
        # Windows PowerShell CLIXML protects SecureString with current-user DPAPI.
        $null = Assert-TupleTraceSecretPath -File $File -Initialize
        try { Export-Clixml -InputObject $data -LiteralPath $File -NoClobber -ErrorAction Stop }
        catch { throw 'Cannot create the protected secret store' }
        $null = Assert-TupleTraceSecretPath -File $File
        return
    }
    try {
        $data = Import-Clixml -LiteralPath $File -ErrorAction Stop
    } catch { throw 'Cannot load the protected secret store' }
    if ($data -isnot [Collections.IDictionary]) { throw 'Invalid secret store' }
    foreach ($name in $Names) {
        if ($data[$name] -isnot [Security.SecureString] -or $data[$name].Length -eq 0) {
            throw "Required secret is missing: $name"
        }
    }
    foreach ($name in $Names) {
        $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($data[$name])
        try {
            $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
            if ($WildFlyProcess) {
                if ([string]::IsNullOrWhiteSpace($plain) -or $plain.Contains([char]0)) {
                    throw "Invalid required secret: $name"
                }
                $WildFlyProcess.EnvironmentVariables[$name] = $plain
            } else {
                [Environment]::SetEnvironmentVariable($name, $plain, 'Process')
            }
        } finally {
            $plain = $null
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
        }
    }
}
