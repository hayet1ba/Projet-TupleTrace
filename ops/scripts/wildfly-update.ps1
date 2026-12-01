<#
.SYNOPSIS
  Met à jour ou restaure WildFly avec Prospero, avec sauvegarde et garde-fous. Voir docs/WILDFLY-MISES-A-JOUR.md.

.DESCRIPTION
  Prérequis : un WildFly géré par Prospero (métadonnées .installation/ et .galleon/) et l'outil Prospero installé.
  Les commandes suivent la documentation officielle (https://docs.wildfly.org/prospero/) ; ce script n'a pas été éprouvé sur notre serveur.
  -ProsperoPath : chemin de prospero.bat (ou prospero.sh sous WSL / Git Bash). Peut aussi venir de la variable PROSPERO_HOME (dossier bin).
  Actions : Check (update list), Prepare (candidat, serveur peut tourner), Apply (serveur arrêté), History, Revert (serveur arrêté, -Revision requis).

.EXAMPLE
  .\ops\scripts\wildfly-update.ps1 -Action Check
  .\ops\scripts\wildfly-update.ps1 -Action Prepare
  # arrêter WildFly
  .\ops\scripts\wildfly-update.ps1 -Action Apply
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory)][ValidateSet('Check', 'Prepare', 'Apply', 'History', 'Revert')][string]$Action,
  [string]$Dir = $env:JBOSS_HOME,
  [string]$ProsperoPath,
  [string]$Candidate = (Join-Path $env:USERPROFILE '.tupletrace\wildfly-candidate'),
  [string]$Revision
)
$ErrorActionPreference = 'Stop'
if (-not $Dir) { throw 'Indiquer -Dir ou définir JBOSS_HOME.' }
if (-not $ProsperoPath -and $env:PROSPERO_HOME) { $ProsperoPath = Join-Path $env:PROSPERO_HOME 'prospero.bat' }
if (-not $ProsperoPath -or -not (Test-Path $ProsperoPath)) { throw 'Prospero introuvable : indiquer -ProsperoPath ou PROSPERO_HOME.' }
if (-not (Test-Path (Join-Path $Dir '.installation'))) {
  throw "$Dir n'est pas géré par Prospero (dossier .installation absent). Voir docs/WILDFLY-MISES-A-JOUR.md §1."
}

function Test-ServerRunning { [bool](Get-NetTCPConnection -LocalPort 9990 -State Listen -ErrorAction SilentlyContinue) }
function Assert-Stopped { if (Test-ServerRunning) { throw 'WildFly écoute encore sur le port 9990 : arrêtez-le avant cette action.' } }
function Invoke-Prospero([string[]]$ProsperoArgs) {
  & $ProsperoPath @ProsperoArgs
  if ($LASTEXITCODE -ne 0) { throw "Prospero a échoué (code $LASTEXITCODE) : $($ProsperoArgs -join ' ')" }
}
function Backup-Server {
  $dest = Join-Path $env:USERPROFILE ".tupletrace\wildfly-backups\$(Get-Date -Format 'yyyyMMdd-HHmmss')"
  New-Item -ItemType Directory -Force -Path $dest | Out-Null
  foreach ($d in 'standalone\configuration', 'standalone\deployments') {
    $src = Join-Path $Dir $d
    if (Test-Path $src) { Copy-Item -Recurse -Force $src (Join-Path $dest (Split-Path $d -Leaf)) }
  }
  Write-Host "Sauvegarde : $dest"
}

switch ($Action) {
  'Check'   { Invoke-Prospero @('update', 'list', '--dir', $Dir) }
  'History' { Invoke-Prospero @('history', '--dir', $Dir) }
  'Prepare' {
    if (Test-Path $Candidate) { Remove-Item -Recurse -Force $Candidate }
    Invoke-Prospero @('update', 'prepare', '--dir', $Dir, '--candidate-dir', $Candidate, '--yes')
    Write-Host "Candidat prêt : $Candidate. Arrêtez WildFly puis lancez -Action Apply."
  }
  'Apply' {
    Assert-Stopped
    if (-not (Test-Path $Candidate)) { throw "Aucun candidat dans $Candidate : lancez d'abord -Action Prepare." }
    Backup-Server
    Invoke-Prospero @('update', 'apply', '--dir', $Dir, '--candidate-dir', $Candidate)
    Write-Host 'Mise à jour appliquée. Redémarrer WildFly, puis wildfly.ps1 -Action Status et check-hardening.ps1.'
  }
  'Revert' {
    if (-not $Revision) { throw 'Indiquer -Revision (identifiant affiché par -Action History).' }
    Assert-Stopped
    Backup-Server
    Invoke-Prospero @('revert', 'perform', '--dir', $Dir, '--revision', $Revision)
    Write-Host 'Retour arrière effectué. Redémarrer WildFly et relancer les contrôles.'
  }
}
