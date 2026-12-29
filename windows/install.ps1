# APGO Windows installer. Builds the Wintun client + the shared tray app,
# fetches wintun.dll, installs to %LOCALAPPDATA%\APGO, adds a startup shortcut,
# and launches it. No admin needed to install (the client elevates itself via
# UAC at Connect). Invoked by install.cmd.
#
#   -Fresh    also delete the existing node identity and settings (~\.apgo).
#             NOT the default: wiping it gives this machine a brand-new node
#             key, so the mesh sees an unknown device and — on a network with
#             admission control — parks it in "pending approval" until an
#             admin re-approves it. Reinstalling should not silently do that.
#   -SkipGo   never download Go; fail if a suitable Go is not already present.
param(
    [switch]$Fresh,
    [switch]$SkipGo
)

$ErrorActionPreference = 'Stop'
$ProgressPreference    = 'SilentlyContinue'   # Write-Progress makes downloads
                                              # and Expand-Archive many times
                                              # slower in Windows PowerShell.
$repo = Split-Path -Parent $PSScriptRoot   # windows/ -> repo root
Write-Host "=== APGO Windows installer ===" -ForegroundColor Cyan

# TLS 1.2+ for older PowerShell/.NET so downloads from go.dev / wintun.net work.
# The type is SecurityProtocolType — the old code named a type that does not
# exist, so the whole line threw into its own catch and TLS 1.2 was NEVER
# enabled. On a stock Windows build whose .NET still defaults to TLS 1.0 that
# made every download in this script fail or hang with no explanation.
try {
    [Net.ServicePointManager]::SecurityProtocol =
        [Net.SecurityProtocolType]::Tls12
} catch {
    Write-Host "  (could not raise the TLS version; downloads may fail on old Windows)"
}

# Download helper. Every download in this script goes through it so that all of
# them get the two things the originals lacked:
#   -UseBasicParsing : Windows PowerShell 5.1's Invoke-WebRequest otherwise
#                      spins up the Internet Explorer engine, which on a
#                      machine where IE's first-run wizard was never completed
#                      either throws or blocks indefinitely. This is the single
#                      most common reason a PowerShell installer "just hangs".
#   -TimeoutSec      : without it a stalled connection waits forever, showing
#                      nothing at all on screen.
#
# -Sha256 pins what may be installed. TLS only proves the bytes came from the
# host; the pin also catches a compromised or mirrored host, and a truncated
# download. Anything that gets executed or loaded (Go, wintun.dll) is pinned.
function Get-File {
    param([string]$Url, [string]$OutFile, [int]$TimeoutSec = 300, [string]$Sha256 = '')
    Write-Host "  downloading $Url"
    try {
        Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing -TimeoutSec $TimeoutSec
    } catch {
        throw "download failed: $Url`n  $($_.Exception.Message)"
    }
    if (-not (Test-Path $OutFile) -or (Get-Item $OutFile).Length -eq 0) {
        throw "download produced an empty file: $Url"
    }
    if ($Sha256) {
        $got = (Get-FileHash -Algorithm SHA256 -Path $OutFile).Hash.ToLowerInvariant()
        if ($got -ne $Sha256.ToLowerInvariant()) {
            Remove-Item $OutFile -Force -ErrorAction SilentlyContinue
            throw "checksum mismatch for $Url`n  expected $Sha256`n  got      $got"
        }
    }
}

# Expand-Archive is very slow on large zips in Windows PowerShell (the Go
# toolchain is ~250 MB and can take minutes with no output, which reads as a
# hang). The .NET extractor does the same job in seconds.
function Expand-Zip {
    param([string]$Zip, [string]$Dest)
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    try {
        New-Item -ItemType Directory -Force -Path $Dest | Out-Null
        # Entry by entry rather than ExtractToDirectory: that helper REFUSES a
        # destination that already exists, which is the normal case here (a
        # reinstall, or the APGO folder we just created). Falling back to
        # Expand-Archive in that case would have quietly given up the whole
        # speed-up, on the one archive — the 250 MB Go toolchain — that needs it.
        $archive = [System.IO.Compression.ZipFile]::OpenRead($Zip)
        try {
            $root = [System.IO.Path]::GetFullPath($Dest)
            foreach ($entry in $archive.Entries) {
                $target = [System.IO.Path]::GetFullPath((Join-Path $root $entry.FullName))
                # Refuse entries that escape the destination (zip-slip). The
                # archives here are trusted, but an extractor that can write
                # anywhere on disk is not something to leave lying in a repo.
                if (-not $target.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { continue }
                if ($entry.FullName.EndsWith('/')) {
                    New-Item -ItemType Directory -Force -Path $target | Out-Null
                    continue
                }
                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
            }
        } finally { $archive.Dispose() }
    } catch {
        Write-Host "  (fast extract unavailable: $($_.Exception.Message); falling back — this is slow)"
        Expand-Archive -Path $Zip -DestinationPath $Dest -Force
    }
}

# --- prerequisites: auto-install Go if missing or too old -------------------
$GoMin    = [version]'1.23.1'
# Matches the go directive in client/ and desktop/go.mod. To bump it, take the
# new hashes from https://go.dev/dl/?mode=json and update both together.
$GoTarget = '1.26.11'
$GoSha256 = @{
    'amd64' = '71ae086f0137e665f855a811cc119152b6a783e0bbc1b906e709f46d80141eb0'
    'arm64' = 'a4c7e96d431ad186392a25e00db525839c6ee3840e80385e3c187e41e4f1f8d2'
}
$arch     = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }

# wintun.dll 0.14.1. The same values are in desktop/wintunpin.go, which checks
# them again in the elevated step.
$WintunDllSha256 = @{
    'amd64' = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
    'arm64' = 'f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80'
}

function Get-GoVersion {
    $cmd = Get-Command go -ErrorAction SilentlyContinue
    if (-not $cmd) { return $null }
    # A broken or half-extracted go.exe can hang forever on `go version`, which
    # would stall the installer before it prints anything useful. Run it with a
    # hard deadline instead of trusting it.
    try {
        $p = Start-Process -FilePath $cmd.Source -ArgumentList 'version' -NoNewWindow -PassThru `
                           -RedirectStandardOutput "$env:TEMP\apgo-gover.txt" `
                           -RedirectStandardError  "$env:TEMP\apgo-gover.err"
        if (-not $p.WaitForExit(15000)) {
            try { $p.Kill() } catch {}
            Write-Host "  (the 'go' on PATH did not respond; treating it as unusable)"
            return $null
        }
        $v = Get-Content "$env:TEMP\apgo-gover.txt" -Raw -ErrorAction SilentlyContinue
    } catch { return $null }
    if ($v -match 'go(\d+)\.(\d+)(?:\.(\d+))?') {
        $patch = if ($matches[3]) { $matches[3] } else { '0' }
        return [version]("{0}.{1}.{2}" -f $matches[1], $matches[2], $patch)
    }
    return $null
}

function Install-Go {
    param([string]$Ver)
    $url  = "https://go.dev/dl/go$Ver.windows-$arch.zip"
    $zip  = Join-Path $env:TEMP "go$Ver.zip"
    Write-Host "Downloading Go $Ver ($arch) — this is a large file, please wait..."
    Get-File -Url $url -OutFile $zip -Sha256 $GoSha256[$arch]
    $dest = Join-Path $env:LOCALAPPDATA 'APGO'
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Remove-Item -Recurse -Force (Join-Path $dest 'go') -ErrorAction SilentlyContinue
    Write-Host "Extracting Go to $dest\go ..."
    Expand-Zip -Zip $zip -Dest $dest     # unpacks to $dest\go
    Remove-Item $zip -ErrorAction SilentlyContinue
    $goBin = Join-Path $dest 'go\bin'
    if (-not (Test-Path (Join-Path $goBin 'go.exe'))) {
        throw "Go extraction did not produce $goBin\go.exe"
    }
    $env:PATH = "$goBin;$env:PATH"
    try {
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        if ($userPath -notlike "*$goBin*") {
            [Environment]::SetEnvironmentVariable('Path', "$goBin;$userPath", 'User')
        }
    } catch {}
}

$go = Get-GoVersion
if (-not $go -or $go -lt $GoMin) {
    if ($SkipGo) { throw "Go >= $GoMin is required and -SkipGo was given (found: $go)." }
    if ($go) { Write-Host "Found Go $go but need >= $GoMin — installing Go $GoTarget..." }
    else     { Write-Host "Go is not installed — downloading and installing Go $GoTarget..." }
    Install-Go -Ver $GoTarget
    $go = Get-GoVersion
    if (-not $go -or $go -lt $GoMin) {
        throw "Go install failed or is still too old ($go). Install Go $GoTarget from https://go.dev/dl/ manually and re-run."
    }
}
Write-Host "Using Go $go"

$install = Join-Path $env:LOCALAPPDATA 'APGO'
$build   = Join-Path $env:TEMP ("apgo-build-" + [guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Force -Path $build | Out-Null

# Stop any running instance.
#
# The old code ran `taskkill` through `Start-Process -Verb RunAs -Wait`, which
# raises a UAC dialog DURING THE INSTALL and then blocks until it is answered.
# That dialog often opens behind the console window, and nobody expects a UAC
# prompt from an installer that advertises itself as not needing admin — so the
# script sat at "Stopping any running APGO..." indefinitely. That is the hang.
#
# Stop what we can as the current user, and if an elevated client is still
# running, SAY so and carry on: the files we are about to copy are only locked
# if it is, and we detect that below where we can report it properly.
Write-Host "Stopping any running APGO..."
Get-Process -Name 'APGO','overlay-client' -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 700
$stillRunning = @(Get-Process -Name 'overlay-client' -ErrorAction SilentlyContinue)
if ($stillRunning.Count -gt 0) {
    Write-Host "  an elevated overlay-client is still running." -ForegroundColor Yellow
    Write-Host "  If the install fails to copy files, disconnect from the APGO tray icon first," -ForegroundColor Yellow
    Write-Host "  or run in an Administrator terminal:  taskkill /F /IM overlay-client.exe" -ForegroundColor Yellow
}

# Node identity and settings are PRESERVED unless -Fresh is given. See the
# param block for why wiping them by default was wrong.
$apgoState = Join-Path $env:USERPROFILE '.apgo'
if ($Fresh) {
    if (Test-Path $apgoState) {
        Write-Host "-Fresh: clearing node identity and settings ($apgoState)..." -ForegroundColor Yellow
        Remove-Item -Recurse -Force $apgoState -ErrorAction SilentlyContinue
    }
} elseif (Test-Path $apgoState) {
    Write-Host "Keeping existing settings and node identity in $apgoState (use -Fresh to reset)."
}

try {
    # `go mod tidy` is deliberately NOT run. go.mod and go.sum are committed, so
    # tidy adds nothing but a mandatory network round-trip on every install —
    # one that hangs rather than fails on a restricted or captive network, and
    # that rewrites the user's go.mod as a side effect. `go build` fetches
    # exactly what the build needs.
    Write-Host "Building overlay client (Wintun data plane)..."
    Push-Location (Join-Path $repo 'client')
    try {
        & go build -trimpath -o (Join-Path $build 'overlay-client.exe') .
        if ($LASTEXITCODE) { throw "client build failed (exit $LASTEXITCODE)" }
    } finally { Pop-Location }

    Write-Host "Building tray app (shared desktop module)..."
    Push-Location (Join-Path $repo 'desktop')
    try {
        # Embed the app icon via a .syso resource. Entirely cosmetic, and it
        # needs the network to fetch rsrc — so it must never be able to stop
        # the install. The old version could: `go install ...@latest` with no
        # timeout hangs on a slow or blocked module proxy.
        $syso = Join-Path $repo 'desktop\rsrc_windows.syso'
        $ico  = Join-Path $repo 'windows\app.ico'
        if (Test-Path $ico) {
            try {
                # A fixed version, which go checks against the public checksum
                # database, built into this run's own folder. Never @latest, and
                # never an rsrc.exe that was already lying in GOPATH\bin.
                $rsrc = Join-Path $build 'rsrc.exe'
                Write-Host "  fetching rsrc (for the exe icon; optional)..."
                $job = Start-Job {
                    param($path, $bin)
                    $env:PATH = $path; $env:GOBIN = $bin
                    $env:GOSUMDB = 'sum.golang.org'; $env:GONOSUMDB = 'none'; $env:GOPRIVATE = 'none'; $env:GOFLAGS = ''
                    & go install github.com/akavel/rsrc@v0.10.2
                } -ArgumentList $env:PATH, $build
                if (Wait-Job $job -Timeout 90) { Receive-Job $job -ErrorAction SilentlyContinue | Out-Null }
                else { Stop-Job $job -ErrorAction SilentlyContinue; Write-Host "  (rsrc fetch timed out; skipping the icon)" }
                Remove-Job $job -Force -ErrorAction SilentlyContinue
                if (Test-Path $rsrc) {
                    # -arch must match the build target, or the linker rejects
                    # the .syso and the whole tray build fails on ARM64 — a
                    # cosmetic feature breaking the actual product.
                    & $rsrc -ico $ico -arch $arch -o $syso 2>$null
                }
            } catch { Write-Host "  (icon embed skipped: $($_.Exception.Message))" }
        }
        # -H=windowsgui: no console window for the tray app.
        & go build -trimpath -ldflags '-H=windowsgui' -o (Join-Path $build 'APGO.exe') .
        $buildRc = $LASTEXITCODE
        # The apgo command: the same program, built for a console. In a folder of
        # its own, as Windows takes APGO.exe and apgo.exe for one name.
        if (-not $buildRc) {
            & go build -trimpath -o (Join-Path $build 'cli\apgo.exe') .
            $buildRc = $LASTEXITCODE
        }
        Remove-Item $syso -ErrorAction SilentlyContinue
        if ($buildRc) { throw "tray app build failed (exit $buildRc)" }
    } finally { Pop-Location }

    Write-Host "Fetching wintun.dll..."
    # In this run's own folder, not a fixed name in TEMP that another program
    # could prepare or swap. The DLL is loaded by the elevated client, so the
    # extracted file is checked as well, on the copy that gets installed.
    $zip  = Join-Path $build 'wintun.zip'
    Get-File -Url 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile $zip `
        -Sha256 '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
    $wdst = Join-Path $build 'wintun-extract'
    Expand-Zip -Zip $zip -Dest $wdst
    $dll = Join-Path $wdst "wintun\bin\$arch\wintun.dll"
    if (-not (Test-Path $dll)) { throw "wintun.dll for $arch not found in the downloaded archive" }
    Copy-Item $dll (Join-Path $build 'wintun.dll') -Force
    $got = (Get-FileHash -Algorithm SHA256 -Path (Join-Path $build 'wintun.dll')).Hash.ToLowerInvariant()
    if ($got -ne $WintunDllSha256[$arch]) { throw "wintun.dll checksum mismatch: expected $($WintunDllSha256[$arch]), got $got" }

    Write-Host "Installing to $install ..."
    New-Item -ItemType Directory -Force -Path (Join-Path $install 'cli') | Out-Null
    foreach ($f in 'overlay-client.exe','APGO.exe','wintun.dll','cli\apgo.exe') {
        try {
            Copy-Item (Join-Path $build $f) (Join-Path $install $f) -Force
        } catch {
            throw "could not replace $install\$f — APGO is probably still running. " +
                  "Disconnect from the tray icon (or run 'taskkill /F /IM overlay-client.exe' " +
                  "in an Administrator terminal) and re-run this installer.`n  $($_.Exception.Message)"
        }
    }

    & (Join-Path $install 'cli\apgo.exe') path add

    Write-Host "Adding to startup..."
    $lnk = Join-Path ([Environment]::GetFolderPath('Startup')) 'APGO.lnk'
    $ws  = New-Object -ComObject WScript.Shell
    $sc  = $ws.CreateShortcut($lnk)
    $sc.TargetPath       = Join-Path $install 'APGO.exe'
    $sc.WorkingDirectory = $install
    $sc.Save()

    Write-Host "Launching APGO..."
    Start-Process -FilePath (Join-Path $install 'APGO.exe') -WorkingDirectory $install

    Write-Host ""
    Write-Host "Installed to $install. The APGO tray icon should appear." -ForegroundColor Green
    Write-Host "Click it -> Settings (create a network, or join one with a join code) -> Connect (UAC prompt)."
    Write-Host "Or use the command line, in a new terminal:  apgo help"
    Write-Host ""
    Write-Host "The client adds its own Windows Firewall rule for inbound UDP the first" -ForegroundColor DarkGray
    Write-Host "time it connects (it is elevated at that point; this installer is not)." -ForegroundColor DarkGray
    if (-not $Fresh) {
        Write-Host "Existing settings were kept. Re-run with -Fresh to start from a new node identity." -ForegroundColor DarkGray
    }
}
finally {
    Remove-Item -Recurse -Force $build -ErrorAction SilentlyContinue
}
