<#
.SYNOPSIS
  Configure Undertow avec les scripts du cours (ops/wildfly/course) et déploie le WAR de l'API.

.DESCRIPTION
  -Action Configure : default-host.cli (une seule fois), add-api.cli, frontend-security-headers.cli, http-limits.cli (max-post-size).
  -Action Deploy    : construit le WAR avec Maven, en garde une copie datée (5 dernières) et le déploie sous le nom <api.name>-<api.version>.war attendu par add-api.cli.
  -Action Rollback  : redéploie la copie précédente du WAR (celle qui précède la version actuellement déployée).
  -Action Status    : affiche hôtes Undertow, filtres et déploiements, pour contrôle.
  WildFly doit tourner avec TT_WEB_ROOT, TT_JDBC_URL, TT_APP_PASSWORD, TT_OAUTH_CALLBACKS... dans son environnement
  (voir ops/postgres/README.md et docs/DEV-HTTPS.md). Aucun secret n'est lu ni écrit par ce script.

.EXAMPLE
  $env:JBOSS_HOME = 'C:\wildfly-42'
  .\ops\scripts\wildfly.ps1 -Action Configure -Profile dev
  .\ops\scripts\wildfly.ps1 -Action Deploy -Profile dev
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidateSet('Configure', 'Deploy', 'Rollback', 'Status')][string]$Action,
  [ValidateSet('dev', 'prod')][string]$Profile = 'dev'
)
$ErrorActionPreference = 'Stop'
if (-not $env:JBOSS_HOME) { throw 'JBOSS_HOME doit pointer vers WildFly.' }
$repo = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$cliDir = Join-Path $repo 'ops\wildfly'
$props = Join-Path $cliDir "$Profile.properties"
$cli = Join-Path $env:JBOSS_HOME 'bin\jboss-cli.bat'

function Get-Prop([string]$Name) {
  $line = Get-Content $props | Where-Object { $_ -match "^\s*$([regex]::Escape($Name))\s*=" } | Select-Object -First 1
  if (-not $line) { throw "Propriété $Name absente de $props" }
  return ($line -split '=', 2)[1].Trim()
}
function Invoke-Cli([string[]]$CliArgs) {
  & $cli --connect @CliArgs
  if ($LASTEXITCODE -ne 0) { throw "jboss-cli a échoué (code $LASTEXITCODE) : $($CliArgs -join ' ')" }
}
# Une commande unique passe par un fichier .cli temporaire : évite tout problème de guillemets avec les chemins contenant des espaces.
function Invoke-CliCommand([string]$Command, [switch]$Quiet) {
  $tmp = Join-Path ([IO.Path]::GetTempPath()) "tt-$([guid]::NewGuid().ToString('N')).cli"
  Set-Content -Path $tmp -Value $Command -Encoding ASCII
  try {
    if ($Quiet) { & $cli --connect "--file=$tmp" *> $null } else { & $cli --connect "--file=$tmp" | Out-Host }
    $code = $LASTEXITCODE
  } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
  if (-not $Quiet -and $code -ne 0) { throw "jboss-cli a échoué (code $code) : $Command" }
  return $code
}
$warStore = Join-Path $env:USERPROFILE '.tupletrace\war-releases'
function Get-WarReleases { if (Test-Path $warStore) { Get-ChildItem $warStore -Filter 'tupletrace-*.war' | Sort-Object Name } else { @() } }
function Publish-War([string]$War, [string]$Name) {
  # --force remplace le déploiement existant ; le nom du déploiement reste celui attendu par add-api.cli.
  $null = Invoke-CliCommand ('deploy "{0}" --name={1} --runtime-name={1} --force' -f ($War -replace '\\', '/'), $Name)
}

function Test-Resource([string]$Address) {
  return ((Invoke-CliCommand "${Address}:read-resource" -Quiet) -eq 0)
}

switch ($Action) {
  'Configure' {
    if (Test-Resource '/subsystem=undertow/configuration=filter/response-header=hsts-header') {
      Write-Host 'default-host.cli déjà appliqué (filtre hsts-header présent) : ignoré.'
    } else {
      Invoke-Cli @("--file=$cliDir\course\default-host.cli", "--properties=$props")   # se termine par reload
      Write-Host 'Attendre le rechargement de WildFly avant de continuer...'
      Start-Sleep -Seconds 10
    }
    Invoke-Cli @("--file=$cliDir\course\add-api.cli", "--properties=$props")
    Invoke-Cli @("--file=$cliDir\access-log-privacy.cli", "--properties=$props")
    Invoke-Cli @("--file=$cliDir\frontend-security-headers.cli", "--properties=$props")
    Invoke-Cli @("--file=$cliDir\tls-local.cli")
    Invoke-Cli @("--file=$cliDir\http-limits.cli", "--properties=$props")   # se termine par reload
    Write-Host 'Configuration terminée. Vérifier avec -Action Status.'
  }
  'Deploy' {
    $name = "$(Get-Prop 'api.name')-$(Get-Prop 'api.version').war"
    Push-Location $repo
    try {
      & (Join-Path $repo 'mvnw.cmd') -pl tupletrace-api -am package -DskipTests
      if ($LASTEXITCODE -ne 0) { throw 'Build Maven en échec.' }
    } finally { Pop-Location }
    $war = Join-Path $repo 'tupletrace-api\target\tupletrace.war'
    if (-not (Test-Path $war)) { throw "WAR introuvable : $war" }
    New-Item -ItemType Directory -Force -Path $warStore | Out-Null
    $stored = Join-Path $warStore "tupletrace-$(Get-Date -Format 'yyyyMMdd-HHmmss').war"
    Copy-Item $war $stored
    Publish-War $stored $name
    Set-Content -Path (Join-Path $warStore 'current.txt') -Value (Split-Path $stored -Leaf)
    $current = Split-Path $stored -Leaf
    Get-WarReleases | Select-Object -SkipLast 5 | Where-Object { $_.Name -ne $current } | Remove-Item -Force
    Write-Host "Déployé : $name (copie conservée : $stored)"
  }
  'Rollback' {
    $name = "$(Get-Prop 'api.name')-$(Get-Prop 'api.version').war"
    $marker = Join-Path $warStore 'current.txt'
    if (-not (Test-Path $marker)) { throw 'Aucun déploiement enregistré par ce script : retour arrière impossible.' }
    $currentName = (Get-Content $marker -Raw).Trim()
    $previous = Get-WarReleases | Where-Object { $_.Name -lt $currentName } | Select-Object -Last 1
    if (-not $previous) { throw 'Aucune version précédente du WAR conservée.' }
    Publish-War $previous.FullName $name
    Set-Content -Path $marker -Value $previous.Name
    Write-Host "Retour arrière effectué vers $($previous.Name). Vérifier avec -Action Status et check-hardening.ps1."
  }
  'Status' {
    $null = Invoke-CliCommand '/subsystem=undertow/server=default-server:read-children-names(child-type=host)'
    $null = Invoke-CliCommand 'ls /deployment'
  }
}
