$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "../..")).Path
$Build = Join-Path $Root "artifacts/offline-preview"
$Bundle = Join-Path $Build "bundle"
$Iscc = Join-Path ${env:ProgramFiles(x86)} "Inno Setup 6/ISCC.exe"
if (-not (Test-Path $Iscc)) {
    choco install innosetup --no-progress -y
    if ($LASTEXITCODE -ne 0) { throw "Could not install Inno Setup." }
}
if (-not (Test-Path $Iscc)) { throw "Inno Setup compiler not found." }

python -m PyInstaller --noconfirm --clean --onedir --windowed --name RedNightOfflinePreview `
    --distpath $Bundle --workpath (Join-Path $Build "work") --specpath $Build `
    --add-data "$(Join-Path $Root 'packages/red-night/red_night_app/artwork'):red_night_app/artwork" `
    --paths (Join-Path $Root "packages/red-night") --exclude-module nightrecon_red_engine `
    (Join-Path $PSScriptRoot "offline_preview.py")
if ($LASTEXITCODE -ne 0) { throw "Could not freeze the offline preview." }

$PreviewSource = Join-Path $Bundle "RedNightOfflinePreview"
& $Iscc "/DPreviewSource=$PreviewSource" "/O$Build" (Join-Path $PSScriptRoot "offline-preview.iss")
if ($LASTEXITCODE -ne 0) { throw "Could not compile the offline installer." }

$Setup = Join-Path $Build "RedNightOfflinePreview-Setup.exe"
$App = Join-Path $env:LOCALAPPDATA "Programs/Red Night Offline Preview"
$Exe = Join-Path $App "RedNightOfflinePreview.exe"
$Shortcut = Join-Path ([Environment]::GetFolderPath("Programs")) "Red Night Offline Preview.lnk"
$Marker = Join-Path $env:TEMP "RedNightOfflinePreview.smoke.json"
if ((Test-Path $App) -or (Test-Path $Shortcut)) {
    throw "The smoke test requires a clean Windows user account."
}
Remove-Item $Marker -ErrorAction SilentlyContinue
try {
    $Installed = Start-Process $Setup -ArgumentList "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART" -Wait -PassThru
    if ($Installed.ExitCode -ne 0 -or -not (Test-Path $Exe) -or -not (Test-Path $Shortcut)) {
        throw "The installer did not provide the expected app and Start-menu shortcut."
    }
    $Shell = New-Object -ComObject WScript.Shell
    $Link = $Shell.CreateShortcut($Shortcut)
    if ($Link.TargetPath -ne $Exe.Replace("/", "\")) { throw "Start-menu shortcut points to the wrong executable." }
    $env:REDNIGHT_OFFLINE_PREVIEW_SMOKE = "1"
    $Snapshot = Join-Path $Build "RedNightOfflinePreview-Dashboard.png"
    $env:REDNIGHT_OFFLINE_PREVIEW_SNAPSHOT = $Snapshot
    # Qt resolves the relative virtual-screen config from the shortcut's working directory.
    $VirtualDisplay = Join-Path $Root "red-night-display.json"
    if (Test-Path $VirtualDisplay) { Copy-Item -LiteralPath $VirtualDisplay -Destination $App }
    $Launched = Start-Process -FilePath $Shortcut -WorkingDirectory $App -PassThru
    if ($Launched -and -not $Launched.WaitForExit(60000)) {
        $Launched.Kill()
        throw "The offline preview did not exit after the smoke check."
    }
    $Deadline = [DateTime]::UtcNow.AddSeconds(15)
    while (-not (Test-Path $Marker) -and [DateTime]::UtcNow -lt $Deadline) { Start-Sleep -Milliseconds 250 }
    if (-not (Test-Path $Marker)) { throw "No smoke result from Start-menu launch." }
    if (-not (Test-Path $Snapshot)) { throw "The installed dashboard screenshot was not captured." }
    $Result = Get-Content $Marker -Raw | ConvertFrom-Json
    if (-not $Result.findings -or -not $Result.report_preview -or -not $Result.host_inventory) { throw "Offline UI check failed." }
} finally {
    Remove-Item Env:REDNIGHT_OFFLINE_PREVIEW_SMOKE -ErrorAction SilentlyContinue
    Remove-Item Env:REDNIGHT_OFFLINE_PREVIEW_SNAPSHOT -ErrorAction SilentlyContinue
    Remove-Item $Marker -ErrorAction SilentlyContinue
    $CopiedDisplay = Join-Path $App "red-night-display.json"
    if (Test-Path $CopiedDisplay) { Remove-Item -LiteralPath $CopiedDisplay }
    $Uninstaller = Join-Path $App "unins000.exe"
    if (Test-Path $Uninstaller) {
        $Removed = Start-Process $Uninstaller -ArgumentList "/VERYSILENT","/SUPPRESSMSGBOXES","/NORESTART" -Wait -PassThru
        if ($Removed.ExitCode -ne 0 -or (Test-Path $Exe) -or (Test-Path $Shortcut)) {
            throw "The uninstaller left the app or Start-menu shortcut behind."
        }
    }
}
