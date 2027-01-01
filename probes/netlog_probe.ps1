# NetLog flags probe for Windows (phase 1 Task 2).
# Exe install:   .\netlog_probe.ps1 -Exe "$env:LOCALAPPDATA\Programs\cursor\Cursor.exe" -Log C:\tmp\net.json
# MSIX install:  .\netlog_probe.ps1 -Exe <exe inside the package> -PackageFamilyName Claude_pzs8sxrjxfjjc -AppId <Id from AppxManifest.xml> -Log C:\tmp\net.json
# chromiumFlags: .\netlog_probe.ps1 -Exe <exe> -PackageFamilyName Claude_pzs8sxrjxfjjc -AppId <Id> -Log C:\tmp\net.json -ChromiumFlagsDir "$env:LOCALAPPDATA\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude"
# Prints counts only. The log holds tokens and is deleted at the end.
param(
    [Parameter(Mandatory)] [string] $Exe,
    [Parameter(Mandatory)] [string] $Log,
    [string] $PackageFamilyName,
    [string] $AppId,
    [string] $ChromiumFlagsDir
)
$ErrorActionPreference = 'Stop'
$name = [IO.Path]::GetFileNameWithoutExtension($Exe)
$flags = @("--log-net-log=$Log", '--net-log-capture-mode=Everything')
$argLine = "--log-net-log=`"$Log`" --net-log-capture-mode=Everything"

Get-Process -Name $name -ErrorAction SilentlyContinue | ForEach-Object { [void]$_.CloseMainWindow() }
foreach ($i in 1..60) {
    if (-not (Get-Process -Name $name -ErrorAction SilentlyContinue)) { break }
    if ($i -eq 60) { throw "$name still running after 60 s; quit it fully (tray icon too) and retry" }
    Start-Sleep -Seconds 1
}

$config = $null
try {
    if ($ChromiumFlagsDir) {
        $config = Join-Path $ChromiumFlagsDir 'claude_desktop_config.json'
        Copy-Item -LiteralPath $config -Destination "$config.probe-backup"
        $json = Get-Content -LiteralPath $config -Raw | ConvertFrom-Json
        $json | Add-Member -NotePropertyName chromiumFlags -NotePropertyValue $flags -Force
        $json | ConvertTo-Json -Depth 32 | Set-Content -LiteralPath $config -Encoding utf8
        Start-Process "shell:AppsFolder\$PackageFamilyName!$AppId"
    } elseif ($PackageFamilyName) {
        Invoke-CommandInDesktopPackage -PackageFamilyName $PackageFamilyName -AppId $AppId -Command $Exe -Args $argLine -PreventBreakaway
    } else {
        Start-Process -FilePath $Exe -ArgumentList $argLine
    }

    Start-Sleep -Seconds 5
    Write-Host 'check 3, flags on the main process command line (no --type=):'
    Get-CimInstance Win32_Process -Filter "Name = '$name.exe'" |
        Where-Object { $_.CommandLine -notmatch '--type=' } |
        ForEach-Object { Write-Host "  main pid $($_.ProcessId): --log-net-log $($_.CommandLine -match '--log-net-log='), capture mode $($_.CommandLine -match '--net-log-capture-mode=Everything')" }
    if ($config) {
        $mainLog = Join-Path $ChromiumFlagsDir 'logs\main.log'
        $hits = @(Select-String -LiteralPath $mainLog -Pattern 'log-net-log' -SimpleMatch -ErrorAction SilentlyContinue).Count
        Write-Host "  main.log lines naming log-net-log: $hits"
    }

    $s1 = if (Test-Path -LiteralPath $Log) { (Get-Item -LiteralPath $Log).Length } else { 0 }
    Read-Host 'Send one chat message in the app now, then press Enter'
    $s2 = if (Test-Path -LiteralPath $Log) { (Get-Item -LiteralPath $Log).Length } else { 0 }
    Write-Host "check 1, file grows: $s1 -> $s2 bytes"

    Read-Host 'Quit the app normally (menu Quit, tray icon too), then press Enter'
    if (Test-Path -LiteralPath $Log) {
        $text = Get-Content -LiteralPath $Log -Raw
        $names = ([regex]::Matches($text, 'SOCKET_BYTES_SENT')).Count
        $bytes = ([regex]::Matches($text, '"bytes":"')).Count
        Write-Host "check 2, body bytes: SOCKET_BYTES_SENT names $names, ""bytes"" params $bytes"
        Write-Host "check 4, file ends with ]}: $($text.TrimEnd().EndsWith(']}'))"
        Remove-Item -LiteralPath $Log
        Write-Host 'log deleted'
    } else {
        Write-Host 'no log file was written'
    }
} finally {
    if ($config -and (Test-Path -LiteralPath "$config.probe-backup")) {
        Move-Item -LiteralPath "$config.probe-backup" -Destination $config -Force
        Write-Host 'claude_desktop_config.json restored'
    }
}
