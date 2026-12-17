# whyhttps Windows installer
# Usage: irm https://raw.githubusercontent.com/GBerghoff/whyhttps/main/install.ps1 | iex
param(
    [string]$Version = "",
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "whyhttps\bin")
)

$ErrorActionPreference = "Stop"
$Repo = "GBerghoff/whyhttps"
$Binary = "whyhttps.exe"

$archEnv = $env:PROCESSOR_ARCHITECTURE
if ($env:PROCESSOR_ARCHITEW6432) {
    $archEnv = $env:PROCESSOR_ARCHITEW6432
}
switch ($archEnv.ToUpperInvariant()) {
    "AMD64" { $Arch = "amd64" }
    "ARM64" { $Arch = "arm64" }
    default { throw "Unsupported Windows architecture: $archEnv" }
}

if (-not $Version) {
    $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "whyhttps-installer" }
    $Version = $release.tag_name
}
if (-not $Version) {
    throw "Failed to resolve latest whyhttps release tag."
}

$VerNoV = $Version.TrimStart('v')
$ArchiveName = "whyhttps_${VerNoV}_windows_${Arch}.zip"
$BaseUrl = "https://github.com/$Repo/releases/download/$Version"

$TempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("whyhttps-install-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TempDir | Out-Null

try {
    $ArchivePath = Join-Path $TempDir $ArchiveName
    $ChecksumsPath = Join-Path $TempDir "checksums.txt"

    Write-Host "Downloading whyhttps $Version (windows/$Arch)..."
    Invoke-WebRequest -Uri "$BaseUrl/$ArchiveName" -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath -UseBasicParsing

    $Expected = $null
    foreach ($line in Get-Content $ChecksumsPath) {
        if ($line -match ("^([0-9a-fA-F]{64})\s+" + [regex]::Escape($ArchiveName) + "$")) {
            $Expected = $Matches[1].ToLowerInvariant()
            break
        }
    }
    if (-not $Expected) {
        throw "Checksum entry for $ArchiveName not found in checksums.txt."
    }

    $Actual = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "Checksum mismatch for $ArchiveName (expected $Expected, got $Actual)."
    }

    Expand-Archive -Path $ArchivePath -DestinationPath $TempDir -Force
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -Path (Join-Path $TempDir $Binary) -Destination (Join-Path $InstallDir $Binary) -Force

    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $segments = @()
    if ($userPath) {
        $segments = $userPath -split ';' | Where-Object { $_ -ne "" }
    }
    if ($segments -notcontains $InstallDir) {
        $newPath = (($segments + $InstallDir) -join ';')
        [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to user PATH."
    }

    Write-Host "Installed whyhttps $Version to $(Join-Path $InstallDir $Binary)"
    Write-Host "Run 'whyhttps demo' or 'whyhttps --help' to get started."
} finally {
    Remove-Item -Recurse -Force $TempDir -ErrorAction SilentlyContinue
}
