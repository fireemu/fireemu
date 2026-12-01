# Fireemu standalone binary installer for Windows (PowerShell 5.1+ / pwsh).
# Downloads the prebuilt win32-x64 release archive from GitHub Releases, verifies its
# SHA-256 checksum against SHA256SUMS, extracts the daemon alongside its bundled
# Functions runners, and exposes `fireemu.exe` under %LOCALAPPDATA%\fireemu\bin.
#
# Environment variables:
#   FIREEMU_VERSION             Release version (e.g. "0.74.0" or "v0.74.0") or "latest" (default)
#   FIREEMU_INSTALL_DIR         Installation root (default: "$env:LOCALAPPDATA\fireemu")
#   FIREEMU_REPO                GitHub repository (default: "fireemu/fireemu")
#   FIREEMU_DOWNLOAD_BASE_URL   Override base URL (default: "https://github.com/$Repo/releases")

$ErrorActionPreference = "Stop"

$Repo = if ($env:FIREEMU_REPO) { $env:FIREEMU_REPO } else { "fireemu/fireemu" }
if ($Repo -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
    throw "Invalid FIREEMU_REPO: $Repo"
}

$RequestedVersion = if ($env:FIREEMU_VERSION) { $env:FIREEMU_VERSION } else { "latest" }
$InstallRoot = if ($env:FIREEMU_INSTALL_DIR) { $env:FIREEMU_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "fireemu" }
$BaseUrl = if ($env:FIREEMU_DOWNLOAD_BASE_URL) { $env:FIREEMU_DOWNLOAD_BASE_URL } else { "https://github.com/$Repo/releases" }

$Arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
if ($Arch -ne [System.Runtime.InteropServices.Architecture]::X64) {
    throw "Unsupported Windows architecture: $Arch (fireemu currently publishes win32-x64)"
}
$Platform = "win32-x64"

if ($RequestedVersion -eq "latest") {
    $Latest = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "fireemu-installer" }
    $Version = ($Latest.tag_name -replace '^v', '')
} else {
    $Version = ($RequestedVersion -replace '^v', '')
}

if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$') {
    throw "Invalid semver version: $Version"
}

$Tag = "v$Version"
$Archive = "fireemu-$Version-$Platform.zip"
$ArchiveUrl = "$BaseUrl/download/$Tag/$Archive"
$ChecksumsUrl = "$BaseUrl/download/$Tag/SHA256SUMS"

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("fireemu-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir | Out-Null

try {
    $ArchivePath = Join-Path $TmpDir $Archive
    $ChecksumsPath = Join-Path $TmpDir "SHA256SUMS"

    Write-Host "Downloading $Archive ($Tag)..."
    Invoke-WebRequest -Uri $ArchiveUrl -OutFile $ArchivePath -UseBasicParsing
    Invoke-WebRequest -Uri $ChecksumsUrl -OutFile $ChecksumsPath -UseBasicParsing

    $ExpectedSha = $null
    foreach ($Line in Get-Content -Path $ChecksumsPath) {
        if ($Line -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            if ($Matches[2].Trim() -eq $Archive) {
                $ExpectedSha = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $ExpectedSha) {
        throw "Checksum entry for $Archive not found in SHA256SUMS"
    }

    $ActualSha = (Get-FileHash -Path $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($ActualSha -ne $ExpectedSha) {
        throw "SHA-256 checksum mismatch for ${Archive}: expected $ExpectedSha, got $ActualSha"
    }
    Write-Host "Verified SHA-256 checksum ($ActualSha)."

    $ExtractDir = Join-Path $TmpDir "extract"
    Expand-Archive -Path $ArchivePath -DestinationPath $ExtractDir -Force

    $SrcRoot = Join-Path $ExtractDir $Platform
    if (-not (Test-Path (Join-Path $SrcRoot "bin\fireemu.exe"))) {
        throw "Archive layout mismatch: $Platform\bin\fireemu.exe not found"
    }

    $VersionDir = Join-Path $InstallRoot $Version
    if (Test-Path $VersionDir) {
        Remove-Item -Path $VersionDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $VersionDir -Force | Out-Null
    Copy-Item -Path (Join-Path $SrcRoot "*") -Destination $VersionDir -Recurse -Force

    $CurrentBin = Join-Path $VersionDir "bin"
    Write-Host "Installed fireemu $Version to $(Join-Path $CurrentBin 'fireemu.exe')"
    if ($env:PATH -notlike "*$CurrentBin*") {
        Write-Host ""
        Write-Host "Add to your PATH:"
        Write-Host "  `$env:PATH = `"$CurrentBin;`$env:PATH`""
        Write-Host "Or permanently:"
        Write-Host "  [Environment]::SetEnvironmentVariable('Path', `"$CurrentBin;`" + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')"
    }
} finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force
    }
}
