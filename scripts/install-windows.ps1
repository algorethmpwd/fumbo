# Fumbo Windows install (free, per-user, no admin, unsigned).
# Run from the unzipped folder:  powershell -ExecutionPolicy Bypass -File install-windows.ps1
$dest = Join-Path $env:LOCALAPPDATA "Fumbo"
New-Item -ItemType Directory -Force $dest | Out-Null
Copy-Item fumbo.exe, fumbo-desktop.exe $dest -Force
$ws = New-Object -ComObject WScript.Shell
$link = $ws.CreateShortcut((Join-Path $env:USERPROFILE "Desktop\Fumbo.lnk"))
$link.TargetPath = Join-Path $dest "fumbo-desktop.exe"
$link.WorkingDirectory = $dest
$link.Save()
Write-Host "Installed to $dest. Double-click Fumbo on your Desktop."
Write-Host "Unsigned binary: SmartScreen may warn. Verify SHA256.txt first."
