<#
.SYNOPSIS
  Compile, vérifie et déploie le frontend React/PWA vers le dossier servi par WildFly (Undertow), avec retour arrière.

.DESCRIPTION
  Chaque déploiement crée un dossier daté dans <WebRoot>.releases et fait pointer la jonction <WebRoot> dessus.
  -Rollback repointe la jonction vers la version précédente. Aucun redémarrage de WildFly n'est nécessaire
  (Undertow lit les fichiers à la demande) ; si le serveur garde des fichiers en cache, voir DEPLOY.md.
  Aucun secret n'est lu ni écrit par ce script.

.PARAMETER WebRoot
  Chemin servi par l'hôte par défaut : la valeur de TT_WEB_ROOT (`default.path` des fichiers .properties). Doit être inexistant ou être une jonction
  créée par ce script. Un vrai dossier existant est refusé pour ne rien écraser.

.EXAMPLE
  .\ops\scripts\deploy-frontend.ps1 -WebRoot C:/wildfly/www/root -ApiBase https://api.dev.tuple-trace.me:8443
  .\ops\scripts\deploy-frontend.ps1 -WebRoot C:/wildfly/www/root -ApiBase https://api.dev.tuple-trace.me:8443 -Rollback
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$WebRoot,
  # Origine HTTPS de l'API (hôte api.* des scripts du cours), incorporée au build : https://api.dev.tuple-trace.me:8443
  [Parameter(Mandatory)][ValidatePattern('^https://[^/\s]+$')][string]$ApiBase,
  [string]$ReleasesDir,
  [int]$Keep = 5,
  [switch]$Rollback,
  [switch]$SkipTests
)
$ErrorActionPreference = 'Stop'
if (-not $ReleasesDir) { $ReleasesDir = "$WebRoot.releases" }
$repo = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$frontend = Join-Path $repo 'frontend'

function Invoke-Native([string]$Label, [scriptblock]$Command) {
  Write-Host "==> $Label"
  & $Command
  if ($LASTEXITCODE -ne 0) { throw "Échec : $Label (code $LASTEXITCODE)" }
}

function Get-Releases { if (Test-Path $ReleasesDir) { Get-ChildItem $ReleasesDir -Directory | Sort-Object Name } else { @() } }

function Get-CurrentTarget {
  if (-not (Test-Path $WebRoot)) { return $null }
  $item = Get-Item $WebRoot -Force
  if ($item.LinkType -ne 'Junction') { throw "$WebRoot existe mais n'est pas une jonction gérée par ce script. Renommez-le ou choisissez un autre -WebRoot." }
  return ($item.Target | Select-Object -First 1)
}

function Set-Current([string]$Target) {
  if (Test-Path $WebRoot) { (Get-Item $WebRoot -Force).Delete() }   # supprime la jonction, jamais son contenu
  New-Item -ItemType Junction -Path $WebRoot -Target $Target | Out-Null
  Write-Host "WebRoot -> $Target"
}

if ($Rollback) {
  $current = Get-CurrentTarget
  $all = Get-Releases
  $previous = $all | Where-Object { $_.FullName -ne $current -and (-not $current -or $_.Name -lt (Split-Path $current -Leaf)) } | Select-Object -Last 1
  if (-not $previous) { throw 'Aucune version précédente disponible pour le retour arrière.' }
  Set-Current $previous.FullName
  Write-Host "Retour arrière effectué vers $($previous.Name). Vérifiez le site (voir frontend/DEPLOY.md)."
  return
}

Push-Location $frontend
try {
  # La production n'embarque ni données simulées ni authentification simulée (les variables du shell priment sur .env.local).
  $env:VITE_USE_MOCKS = 'false'
  $env:VITE_MOCK_AUTH = 'false'
  $env:VITE_API_BASE = $ApiBase
  # Installation reproductible si un package-lock.json est versionné, sinon installation simple.
  if (Test-Path 'package-lock.json') { Invoke-Native 'npm ci' { npm ci } } else { Invoke-Native 'npm install' { npm install } }
  if (-not $SkipTests) { Invoke-Native 'npm test' { npm test } }
  Invoke-Native 'npm run build' { npm run build }
  Invoke-Native 'vérification du build (PWA, cache, mocks)' { node scripts/check-pwa.mjs --no-mocks }
} finally {
  Pop-Location
  Remove-Item Env:VITE_USE_MOCKS, Env:VITE_MOCK_AUTH, Env:VITE_API_BASE -ErrorAction SilentlyContinue
}

$null = Get-CurrentTarget   # refuse un dossier réel avant toute copie
New-Item -ItemType Directory -Force -Path $ReleasesDir | Out-Null
$release = Join-Path $ReleasesDir (Get-Date -Format 'yyyyMMdd-HHmmss')
Copy-Item -Recurse (Join-Path $frontend 'dist') $release
Set-Current $release

# Conserve les $Keep dernières versions ; ne supprime jamais la version active.
$current = Get-CurrentTarget
Get-Releases | Select-Object -SkipLast $Keep | Where-Object { $_.FullName -ne $current } | ForEach-Object {
  Write-Host "Suppression de l'ancienne version $($_.Name)"
  Remove-Item -Recurse -Force $_.FullName
}
Write-Host "Déploiement terminé : $release"
Write-Host 'Étape suivante : vérifications de frontend/DEPLOY.md (en-têtes, stockage, cache, hors ligne, rechargement /datasets/12).'
