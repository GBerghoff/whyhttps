# whyhttps Windows installer
# Usage: irm https://raw.githubusercontent.com/GBerghoff/whyhttps/main/install.ps1 | iex
# Optional env vars: $env:WHYHTTPS_VERSION = "v0.1.1"; $env:WHYHTTPS_INSTALL_DIR = "$HOME\.local\bin"
& {
    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue"
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $Repo = "GBerghoff/whyhttps"
    $Binary = "whyhttps.exe"
    $Version = if ($env:WHYHTTPS_VERSION) { $env:WHYHTTPS_VERSION.Trim() } else { "" }
    $InstallDir = if ($env:WHYHTTPS_INSTALL_DIR) { $env:WHYHTTPS_INSTALL_DIR.Trim() } else { Join-Path $env:LOCALAPPDATA "whyhttps\bin" }

    $archEnv = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) {
        $archEnv = $env:PROCESSOR_ARCHITEW6432
    }
    switch ($archEnv.ToUpperInvariant()) {
        "AMD64" { $Arch = "amd64" }
        "ARM64" { $Arch = "arm64" }
        default { throw "Unsupported Windows architecture: $archEnv" }
    }

    if (-not $Version -or $Version -eq "latest") {
        # Resolve latest tag via HTTP 302 redirect on github.com to avoid 60/hr api.github.com rate limits.
        $req = [System.Net.HttpWebRequest]::Create("https://github.com/$Repo/releases/latest")
        $req.AllowAutoRedirect = $false
        $req.UserAgent = "whyhttps-installer"
        try {
            $resp = $req.GetResponse()
        } catch [System.Net.WebException] {
            $resp = $_.Exception.Response
        }
        if ($resp -and $resp.Headers["Location"]) {
            $loc = $resp.Headers["Location"]
            $resp.Close()
            if ($loc -match "/releases/tag/([^/?#]+)") {
                $Version = $Matches[1]
            }
        } elseif ($resp) {
            $resp.Close()
        }
        if (-not $Version -or $Version -eq "latest") {
            $headers = @{ "User-Agent" = "whyhttps-installer" }
            $tok = if ($env:GITHUB_TOKEN) { $env:GITHUB_TOKEN } elseif ($env:GH_TOKEN) { $env:GH_TOKEN } else { "" }
            if ($tok) { $headers["Authorization"] = "Bearer $tok" }
            $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
            $Version = $release.tag_name
        }
    }
    if (-not $Version) {
        throw "Failed to resolve latest whyhttps release tag."
    }

    $VerNoV = $Version.TrimStart('v')
    $Version = "v$VerNoV"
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
        foreach ($line in Get-Content -LiteralPath $ChecksumsPath) {
            if ($line -match ("^([0-9a-fA-F]{64})\s+" + [regex]::Escape($ArchiveName) + "$")) {
                $Expected = $Matches[1].ToLowerInvariant()
                break
            }
        }
        if (-not $Expected) {
            throw "Checksum entry for $ArchiveName not found in checksums.txt."
        }

        $Actual = (Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Actual -ne $Expected) {
            throw "Checksum mismatch for $ArchiveName (expected $Expected, got $Actual)."
        }

        Expand-Archive -LiteralPath $ArchivePath -DestinationPath $TempDir -Force
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        Copy-Item -LiteralPath (Join-Path $TempDir $Binary) -Destination (Join-Path $InstallDir $Binary) -Force

        $normInstall = $InstallDir.TrimEnd('\')
        $regKey = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("Environment", $true)
        try {
            $rawUserPath = ""
            if ($regKey) {
                $val = $regKey.GetValue("Path", "", [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                if ($null -ne $val) { $rawUserPath = [string]$val }
            }
            $segments = @($rawUserPath -split ';' | Where-Object { $_.Trim() -ne "" })
            $alreadyPresent = $false
            foreach ($seg in $segments) {
                $expanded = [Environment]::ExpandEnvironmentVariables($seg).TrimEnd('\')
                if ([string]::Equals($expanded, $normInstall, [System.StringComparison]::OrdinalIgnoreCase)) {
                    $alreadyPresent = $true
                    break
                }
            }
            if (-not $alreadyPresent -and $regKey) {
                $newSegments = @($segments) + @($InstallDir)
                $newPath = ($newSegments -join ';')
                $regKey.SetValue("Path", $newPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
                Write-Host "Added $InstallDir to user PATH (open a new terminal for already-running apps to pick it up)."
            }
        } finally {
            if ($regKey) { $regKey.Dispose() }
        }

        $procSegments = @($env:Path -split ';' | Where-Object { $_.Trim() -ne "" })
        $inProc = $false
        foreach ($seg in $procSegments) {
            if ([string]::Equals($seg.TrimEnd('\'), $normInstall, [System.StringComparison]::OrdinalIgnoreCase)) {
                $inProc = $true
                break
            }
        }
        if (-not $inProc) {
            $env:Path = "$env:Path;$InstallDir"
        }
        if ($env:GITHUB_PATH) {
            Add-Content -LiteralPath $env:GITHUB_PATH -Value $InstallDir
        }

        Write-Host "Installed whyhttps $Version to $(Join-Path $InstallDir $Binary)"
        Write-Host "Run 'whyhttps --help' to get started."
    } finally {
        Remove-Item -Recurse -Force -LiteralPath $TempDir -ErrorAction SilentlyContinue
    }
}
