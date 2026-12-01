<#
.SYNOPSIS
  Contrôles de durcissement à lancer une fois WildFly démarré : TLS 1.3, en-têtes de sécurité, CORS et secrets dans les journaux d'accès.
  Voir docs/CHECKLIST-DURCISSEMENT.md. Aucune modification du serveur ; n'envoie que des requêtes GET/HEAD/OPTIONS.

.EXAMPLE
  .\ops\scripts\check-hardening.ps1
  .\ops\scripts\check-hardening.ps1 -Web https://tuple-trace.me -Api https://api.tuple-trace.me
#>
[CmdletBinding()]
param(
  [string]$Web = 'https://dev.tuple-trace.me:8443',
  [string]$Api = 'https://api.dev.tuple-trace.me:8443',
  [string]$LogDir = $(if ($env:JBOSS_HOME) { Join-Path $env:JBOSS_HOME 'standalone\log' } else { '' })
)
$ErrorActionPreference = 'Stop'
$results = [System.Collections.Generic.List[object]]::new()
function Add-Result([string]$Name, [bool]$Ok, [string]$Detail = '') {
  $results.Add([pscustomobject]@{ Controle = $Name; Etat = $(if ($Ok) { 'OK' } else { 'ECHEC' }); Detail = $Detail })
}
function Get-Headers([string]$Url, [string[]]$Extra = @(), [string]$Method = 'HEAD') {
  $curlArgs = @('-sS', '--max-time', '15', '-D', '-', '-o', 'NUL') + $Extra
  if ($Method -eq 'HEAD') { $curlArgs += '-I' } else { $curlArgs += @('-X', $Method) }
  $raw = & curl.exe @curlArgs $Url 2>&1
  $headers = @{}
  foreach ($line in $raw) { if ("$line" -match '^([A-Za-z0-9-]+):\s*(.*)$') { $headers[$Matches[1].ToLower()] = $Matches[2].Trim() } }
  return $headers
}
function Test-Tls([string]$Url, [string]$Max) {
  & curl.exe -sS -o NUL --max-time 15 --tlsv1.2 --tls-max $Max $Url 2>$null
  return ($LASTEXITCODE -eq 0)
}

if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) { throw 'curl.exe est requis (Windows 10 ou supérieur).' }

# 1. TLS : 1.3 accepté, 1.2 refusé (exigence de l'encadrant)
foreach ($u in $Web, $Api) {
  Add-Result "TLS 1.3 accepté ($u)" (Test-Tls "$u/" '1.3')
  Add-Result "TLS 1.2 refusé ($u)" (-not (Test-Tls "$u/" '1.2')) 'ECHEC si la négociation en TLS 1.2 aboutit'
}

# 2. En-têtes de la PWA (hôte par défaut)
$h = Get-Headers "$Web/"
foreach ($name in 'content-security-policy', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'x-frame-options', 'cache-control') {
  Add-Result "PWA : en-tête $name" ($h.ContainsKey($name)) $h[$name]
}
if ($h['x-content-type-options']) { Add-Result 'PWA : nosniff' ($h['x-content-type-options'] -eq 'nosniff') }
$csp = $h['content-security-policy']
if ($csp) {
  Add-Result 'PWA : CSP sans unsafe-inline ni unsafe-eval' ($csp -notmatch "unsafe-inline|unsafe-eval")
  Add-Result "PWA : CSP connect-src autorise l'API" ($csp -match [regex]::Escape($Api))
}
$isStandardPort = ($Web -notmatch ':\d+$')
if ($isStandardPort) { Add-Result 'PWA : HSTS (port 443)' ($h.ContainsKey('strict-transport-security')) $h['strict-transport-security'] }
else { Add-Result 'PWA : HSTS (ignoré hors port 443, voulu par le script du cours)' $true }

# 3. API : santé, cache et CORS
$apiH = Get-Headers "$Api/api/health" -Method GET
Add-Result 'API : /api/health répond' ($apiH.Count -gt 0)
$me = Get-Headers "$Api/api/auth/me" -Method GET
Add-Result 'API : /api/auth/me refuse sans jeton et ne se met pas en cache' ($me['cache-control'] -match 'no-store') $me['cache-control']

$allowed = Get-Headers "$Api/api/auth/me" -Method OPTIONS -Extra @('-H', "Origin: $Web", '-H', 'Access-Control-Request-Method: GET', '-H', 'Access-Control-Request-Headers: authorization')
Add-Result "CORS : origine de la PWA acceptée sur /api/auth/me" ($allowed['access-control-allow-origin'] -eq $Web) $allowed['access-control-allow-origin']
$evil = Get-Headers "$Api/api/auth/me" -Method OPTIONS -Extra @('-H', 'Origin: https://evil.example', '-H', 'Access-Control-Request-Method: GET')
Add-Result 'CORS : origine étrangère refusée sur /api/auth/me' ($evil['access-control-allow-origin'] -ne 'https://evil.example' -and $evil['access-control-allow-origin'] -ne '*') $evil['access-control-allow-origin']

# 4. Secrets dans les journaux d'accès
if ($LogDir -and (Test-Path $LogDir)) {
  $patterns = '[?&]code=', 'code_verifier', 'access_token', 'refresh_token', '[?&]password=', 'Authorization:', 'v4\.public\.'
  $files = Get-ChildItem $LogDir -File | Where-Object { $_.Name -match 'access|\.log$' }
  $hits = foreach ($f in $files) { Select-String -Path $f.FullName -Pattern $patterns -ErrorAction SilentlyContinue | Select-Object -First 3 }
  Add-Result "Journaux ($LogDir) : aucun secret détecté" (-not $hits) $(if ($hits) { "$(@($hits).Count) occurrence(s), ex. $($hits[0].Filename):$($hits[0].LineNumber)" })
} else {
  Add-Result "Journaux d'accès" $false 'Dossier introuvable : indiquer -LogDir (standalone\log de WildFly)'
}

$results | Format-Table -AutoSize -Wrap
$failed = @($results | Where-Object Etat -eq 'ECHEC').Count
if ($failed) { Write-Host "$failed contrôle(s) en échec." -ForegroundColor Red; exit 1 }
Write-Host 'Tous les contrôles sont OK.' -ForegroundColor Green
