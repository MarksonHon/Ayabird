# Ayabird Build Script for Windows PowerShell

param(
    [string]$Mode = "build",
    [string]$Version = "1.0.0",
    [string]$CoreRef = "v1.13.0-alpha.27"
)

$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $true

$OutputDir = "dist"
$CoreRepo = "https://github.com/qr243vbi/sing-box.git"

function Get-HostBuildInfo {
    $hostGOOS = (go env GOOS).Trim()
    $hostGOARCH = (go env GOARCH).Trim()
    $exeSuffix = ""
    if ($hostGOOS -eq "windows") {
        $exeSuffix = ".exe"
    }

    return @{
        GOOS = $hostGOOS
        GOARCH = $hostGOARCH
        ExeSuffix = $exeSuffix
    }
}

function Write-Info {
    param([string]$Message)
    Write-Host "[INFO] $Message" -ForegroundColor Green
}

function Write-Warn {
    param([string]$Message)
    Write-Host "[WARN] $Message" -ForegroundColor Yellow
}

function Write-Error-Custom {
    param([string]$Message)
    Write-Host "[ERROR] $Message" -ForegroundColor Red
}

function Test-Dependencies {
    Write-Info "Checking dependencies..."

    go version | Out-Null
    git --version | Out-Null

    $hasYarn = Get-Command yarn -ErrorAction SilentlyContinue
    $hasNpm = Get-Command npm -ErrorAction SilentlyContinue
    if (-not $hasYarn -and -not $hasNpm) {
        throw "Neither yarn nor npm is installed."
    }

    if ($hasYarn) {
        $script:PackageManager = "yarn"
    } else {
        $script:PackageManager = "npm"
    }
}

function Ensure-Core {
    Write-Info "Ensuring core source at fixed ref $CoreRef..."

    if ((Test-Path ".git") -and (Test-Path ".gitmodules") -and (-not (Test-Path "core\go.mod"))) {
        git submodule update --init --recursive core
    }

    if (-not (Test-Path "core\go.mod")) {
        if (Test-Path "core") {
            Remove-Item -Recurse -Force "core"
        }
        git clone --depth 1 --branch $CoreRef $CoreRepo core
    }

    if (-not (Test-Path "core\cmd\sing-box")) {
        throw "core/cmd/sing-box not found, can not build ayabird_core"
    }

    if (Test-Path "core\.git") {
        try {
            git -C core checkout $CoreRef | Out-Null
        } catch {
            git -C core fetch --tags --depth 1 origin | Out-Null
            git -C core checkout $CoreRef | Out-Null
        }
    } else {
        Write-Warn "core has no git metadata, using local pinned source snapshot."
    }
}

function Build-Frontend {
    Write-Info "Building frontend..."
    Push-Location web
    try {
        if ($script:PackageManager -eq "yarn") {
            yarn install
            yarn build
        } else {
            npm install
            npm run build
        }
    } finally {
        Pop-Location
    }
}

function Build-Backend {
    Write-Info "Building ayabird and ayabird_core..."

    if (-not (Test-Path $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir | Out-Null
    }

    @(
        (Join-Path $OutputDir "ayabird"),
        (Join-Path $OutputDir "ayabird.exe"),
        (Join-Path $OutputDir "ayabird_core"),
        (Join-Path $OutputDir "ayabird_core.exe")
    ) | ForEach-Object {
        if (Test-Path $_) {
            Remove-Item $_ -Force
        }
    }

    go mod tidy

    if (Test-Path Env:GOOS) { Remove-Item Env:GOOS }
    if (Test-Path Env:GOARCH) { Remove-Item Env:GOARCH }

    $buildInfo = Get-HostBuildInfo
    $env:GOOS = $buildInfo.GOOS
    $env:GOARCH = $buildInfo.GOARCH

    $ext = $buildInfo.ExeSuffix
    $mainOut = Join-Path $OutputDir "ayabird$ext"
    $coreOut = Join-Path $OutputDir "ayabird_core$ext"

    $env:CGO_ENABLED = "0"
    go build -ldflags "-s -w -X main.version=$Version" -o $mainOut .
    go build -C core -tags "with_quic,with_grpc,with_dhcp,with_wireguard,with_utls,with_clash_api,with_gvisor" -ldflags "-s -w" -o ..\$coreOut ./cmd/sing-box

    Write-Info "Host target: $($buildInfo.GOOS)/$($buildInfo.GOARCH)"
    Write-Info "Built $mainOut"
    Write-Info "Built $coreOut"
}

function New-Release {
    Write-Info "Packaging release..."

    $buildInfo = Get-HostBuildInfo
    $ext = $buildInfo.ExeSuffix
    $archiveName = "ayabird-$($buildInfo.GOOS)-release.zip"

    if (Test-Path $archiveName) {
        Remove-Item $archiveName -Force
    }
    Compress-Archive -Path "dist\ayabird$ext", "dist\ayabird_core$ext", "web\dist\*" -DestinationPath $archiveName -Force
    Write-Info "Created $archiveName"
}

function Clear-Build {
    Write-Info "Cleaning build artifacts..."
    if (Test-Path $OutputDir) {
        Remove-Item -Recurse -Force $OutputDir
    }
    if (Test-Path "web\dist") {
        Remove-Item -Recurse -Force "web\dist"
    }
}

function Start-Build {
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "  Ayabird Build Script" -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan

    Test-Dependencies
    Ensure-Core
    Build-Frontend
    Build-Backend

    if ($Mode -eq "release") {
        New-Release
    }

    Write-Info "Build completed."
}

switch ($Mode) {
    "build" { Start-Build }
    "release" { Start-Build }
    "clean" { Clear-Build }
    default {
        Write-Host "Usage: .\build.ps1 [-Mode <build|release|clean>] [-Version <version>] [-CoreRef <tag>]"
    }
}
