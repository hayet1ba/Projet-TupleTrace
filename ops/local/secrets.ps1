# Dot source only in sessions that launch TupleTrace components.
function Read-TupleTraceSecrets {
    param(
        [Parameter(Mandatory)][string]$File,
        [Parameter(Mandatory)][string[]]$Names,
        [switch]$Initialize
    )
    $allowed = @('POSTGRES_PASSWORD','TT_MIGRATION_PASSWORD','TT_APP_PASSWORD',
        'TT_KEYSTORE_PASSWORD','TT_DATASET_KEYSTORE_PASSWORD','TT_TLS_STORE_PASSWORD',
        'TT_AUDIT_READER_PASSWORD','TT_MARKING_KEYSTORE_PASSWORD')
    foreach ($name in $Names) {
        if ($name -notin $allowed) { throw 'Unknown secret name' }
    }
    if ($Initialize) {
        if (Test-Path -LiteralPath $File) { throw 'Existing secret store must be preserved' }
        if (!(Test-Path -LiteralPath (Split-Path -Parent $File) -PathType Container)) {
            throw 'Prepare a protected parent directory first'
        }
        $data = @{}
        foreach ($name in $Names) {
            $value = Read-Host -Prompt $name -AsSecureString
            if ($value.Length -eq 0) { throw 'Secret is empty' }
            $data[$name] = $value
        }
        # Windows PowerShell CLIXML protects SecureString with current-user DPAPI.
        Export-Clixml -InputObject $data -LiteralPath $File -NoClobber
        return
    }
    $data = Import-Clixml -LiteralPath $File
    foreach ($name in $Names) {
        if ($data[$name] -isnot [Security.SecureString] -or $data[$name].Length -eq 0) {
            throw "Required secret is missing: $name"
        }
    }
    foreach ($name in $Names) {
        $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($data[$name])
        try {
            [Environment]::SetEnvironmentVariable($name,
                [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr), 'Process')
        } finally {
            [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)
        }
    }
}
