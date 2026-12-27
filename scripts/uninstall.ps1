[CmdletBinding()]
param(
    [string]$InstallDir = $env:INSTALL_DIR
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Stop-Uninstall {
    param([string]$Message)
    Write-Error "Action Firewall uninstaller: $Message"
    exit 1
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if ([string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        Stop-Uninstall 'USERPROFILE is not set. Pass -InstallDir to select the binary directory.'
    }
    $InstallDir = Join-Path $env:USERPROFILE '.local\bin'
}
$InstallDir = [Environment]::ExpandEnvironmentVariables($InstallDir)
$target = Join-Path $InstallDir 'action-firewall.exe'

if (-not (Test-Path -LiteralPath $target)) {
    Write-Host "No action-firewall.exe found in $InstallDir. Nothing removed."
    exit 0
}
if ((Get-Item -LiteralPath $target).PSIsContainer) {
    Stop-Uninstall "refusing to remove directory $target"
}

# Go embeds its module path in the build info. This avoids deleting an unrelated
# executable that happens to use the same filename.
$binaryText = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($target))
if (($binaryText -notmatch 'github\.com/ZhangX-Byte/action-firewall/cmd/action-firewall') -and
    ($binaryText -notmatch 'action-firewall/cmd/action-firewall')) {
    Stop-Uninstall "cannot identify $target as an Action Firewall binary. No files removed."
}

try {
    Remove-Item -LiteralPath $target -Force
    Write-Host "Removed $target"
} catch {
    Stop-Uninstall "could not remove $target. Check whether it is still running or whether the directory is writable."
}
