[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Repository = 'ZhangX-Byte/action-firewall'
$ReleaseBaseUrl = if ([string]::IsNullOrWhiteSpace($env:RELEASE_BASE_URL)) {
    "https://github.com/$Repository/releases/download"
} else {
    $env:RELEASE_BASE_URL.TrimEnd('/')
}

function Stop-Install {
    param([string]$Message)
    Write-Error "Action Firewall installer: $Message"
    exit 1
}

function Assert-VersionTag {
    param([string]$Tag)
    if ($Tag -notmatch '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z-]+)*)?$') {
        Stop-Install "invalid release version tag '$Tag'"
    }
}

function Get-LatestVersion {
    $request = [System.Net.HttpWebRequest]::Create("https://github.com/$Repository/releases/latest")
    $request.Method = 'HEAD'
    $request.AllowAutoRedirect = $false
    $response = $null
    try {
        $response = $request.GetResponse()
    } catch [System.Net.WebException] {
        $response = $_.Exception.Response
    }

    if ($null -eq $response) {
        Stop-Install 'could not resolve the latest GitHub release'
    }

    try {
        $location = $response.Headers['Location']
    } finally {
        $response.Close()
    }

    if ([string]::IsNullOrWhiteSpace($location)) {
        Stop-Install 'GitHub did not return a release redirect'
    }

    $tag = ([Uri]$location).AbsolutePath.TrimEnd('/').Split('/')[-1]
    Assert-VersionTag $tag
    return $tag
}

function Get-InstallDirectory {
    if (-not [string]::IsNullOrWhiteSpace($env:INSTALL_DIR)) {
        return [Environment]::ExpandEnvironmentVariables($env:INSTALL_DIR)
    }
    if ([string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        Stop-Install 'USERPROFILE is not set. Set INSTALL_DIR to a writable directory.'
    }
    return (Join-Path $env:USERPROFILE '.local\bin')
}

function Assert-WritableDirectory {
    param([string]$Directory)
    try {
        New-Item -ItemType Directory -Path $Directory -Force | Out-Null
        $probe = Join-Path $Directory ".action-firewall-write-test-$PID"
        [System.IO.File]::WriteAllText($probe, '')
        Remove-Item -LiteralPath $probe -Force
    } catch {
        Stop-Install "install directory is not writable: $Directory"
    }
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    $arch = if (-not [string]::IsNullOrWhiteSpace($env:PROCESSOR_ARCHITEW6432)) {
        $env:PROCESSOR_ARCHITEW6432
    } else {
        $env:PROCESSOR_ARCHITECTURE
    }
    if ($arch -notin @('AMD64', 'x86_64')) {
        Stop-Install "unsupported architecture '$arch'. Windows AMD64 is currently supported."
    }

    $version = $env:VERSION
    if ([string]::IsNullOrWhiteSpace($version)) {
        $version = Get-LatestVersion
    } else {
        if (-not $version.StartsWith('v')) { $version = "v$version" }
        Assert-VersionTag $version
    }

    $archive = "action-firewall_${version}_windows_amd64.zip"
    $archiveUrl = "$ReleaseBaseUrl/$version/$archive"
    $checksumsUrl = "$ReleaseBaseUrl/$version/checksums.txt"
    $temporaryDirectory = Join-Path ([IO.Path]::GetTempPath()) "action-firewall-install-$([Guid]::NewGuid().ToString('N'))"
    New-Item -ItemType Directory -Path $temporaryDirectory -Force | Out-Null

    try {
        $archivePath = Join-Path $temporaryDirectory $archive
        $checksumsPath = Join-Path $temporaryDirectory 'checksums.txt'
        Write-Host "Downloading Action Firewall $version (windows/amd64)..."
        Invoke-WebRequest -Uri $archiveUrl -OutFile $archivePath -UseBasicParsing
        Invoke-WebRequest -Uri $checksumsUrl -OutFile $checksumsPath -UseBasicParsing

        $checksumLine = Get-Content -LiteralPath $checksumsPath |
            Where-Object {
                $parts = $_ -split '\s+', 2
                $parts.Count -eq 2 -and ($parts[1] -replace '^\*', '') -eq $archive
            } |
            Select-Object -First 1
        if ([string]::IsNullOrWhiteSpace($checksumLine)) {
            Stop-Install "checksum entry not found for $archive"
        }
        $expectedHash = ($checksumLine -split '\s+', 2)[0].ToLowerInvariant()
        if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
            Stop-Install "invalid checksum entry for $archive"
        }
        $actualHash = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            Stop-Install "SHA-256 mismatch for $archive"
        }
        Write-Host 'Verified SHA-256 checksum.'

        $extractDirectory = Join-Path $temporaryDirectory 'extract'
        Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDirectory -Force
        $binary = Join-Path $extractDirectory 'action-firewall.exe'
        if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
            Stop-Install 'archive did not contain action-firewall.exe'
        }

        $installDirectory = Get-InstallDirectory
        Assert-WritableDirectory $installDirectory
        $target = Join-Path $installDirectory 'action-firewall.exe'
        $temporaryBinary = Join-Path $installDirectory ".action-firewall.exe.tmp.$PID"
        Copy-Item -LiteralPath $binary -Destination $temporaryBinary -Force
        Move-Item -LiteralPath $temporaryBinary -Destination $target -Force

        Write-Host "Installed to $target"
        & $target version
        if ($LASTEXITCODE -ne 0) {
            Stop-Install 'installed binary failed the version check'
        }

        $pathEntries = ($env:Path -split ';') | ForEach-Object { $_.TrimEnd('\') }
        if ($pathEntries -notcontains $installDirectory.TrimEnd('\')) {
            Write-Host ''
            Write-Host "Add $installDirectory to your user PATH, then open a new PowerShell window:"
            Write-Host "  [Environment]::SetEnvironmentVariable('Path', '$installDirectory;' + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')"
        }
        Write-Host ''
        Write-Host 'Start the zero-dependency local trial (no Docker or MySQL required):'
        Write-Host '  action-firewall demo'
    } finally {
        Remove-Item -LiteralPath $temporaryDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
} catch {
    Stop-Install $_.Exception.Message
}
