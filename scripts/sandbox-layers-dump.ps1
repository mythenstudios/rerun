# Windows Sandbox helper for SB-L1 (manual): dumps the Layers values of HKCU, both registry
# views, to C:\sandbox\out\layers-<label>.txt, so the Explorer compatibility tab's output can
# be compared before and after. Reads only; Sandbox only.
#
#   powershell -File C:\sandbox\scripts\sandbox-layers-dump.ps1 before
#   (set options in the file's Properties > Compatibility tab, OK)
#   powershell -File C:\sandbox\scripts\sandbox-layers-dump.ps1 after
#
# -Guided (started by sandbox-run.ps1 -Guided, docs/09 "Guided check run"): SB-L1 reduced to the
# two tokens on the add allowlist, no label. This one WRITES the real HKCU of the Sandbox (a
# planted foreign token for a copy of the 32-bit cmd.exe, which the tab then edits) and removes
# it again. It opens the copy's Properties dialog, and the console's WINDOW TITLE tells the one
# checkbox to set; the script polls the Layers value, so there is no key to press and no
# question. Per step it dumps (layers-guided-<step>.txt) and compares the value with the
# fixture row of tests/fixtures/layers/sb-l1-2026-11-07.txt; the verdicts go to guided-l1.json.
param([string]$Label, [switch]$Guided, [string]$Out = 'C:\sandbox\out')

$ErrorActionPreference = 'Stop'
if ($env:USERNAME -ne 'WDAGUtilityAccount' -or $env:USERPROFILE -notmatch '\\WDAGUtilityAccount\\?$') {
    Write-Error 'refusing to run: Windows Sandbox only'
    exit 2
}
if ($Guided) {
    # The stronger guard of the suite (the token account and the mapped script path).
    . (Join-Path $PSScriptRoot 'sandbox-guard.ps1')
    if (-not (Test-SandboxGuard -Script $PSCommandPath -Expected 'C:\sandbox\scripts\sandbox-layers-dump.ps1')) {
        Write-Error 'refusing to run -Guided: not the Windows Sandbox account with its mapped script folder'
        exit 2
    }
} elseif (-not $Label) {
    Write-Error 'a label is required (or -Guided)'
    exit 2
} elseif ($Label -notmatch '^[A-Za-z0-9_.-]+$') {
    Write-Error 'the label may hold letters, digits, _ . - only'
    exit 2
}

# Native stderr is merged as plain text (5.1 throws on redirected stderr under 'Stop').
function Run-Native {
    $ErrorActionPreference = 'Continue'
    $cmd = $args[0]
    $rest = @($args | Select-Object -Skip 1)
    & $cmd @rest 2>&1 | ForEach-Object { "$_" }
}

$layers = 'HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers'
$build = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
function Save-Dump([string]$Label) {
$lines = @("label: $Label", "time: $(Get-Date -Format o)", "build: $build")
foreach ($view in '64', '32') {
    $lines += ''
    $lines += "--- HKCU Layers, /reg:$view"
    $lines += (Run-Native reg.exe query $layers "/reg:$view" | Out-String).TrimEnd()
}
$lines += ''
$lines += '--- raw data, one value per line, quoted (spelling, spacing, case, order)'
$k = Get-Item -LiteralPath 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers' -ErrorAction SilentlyContinue
if ($k) {
    foreach ($n in $k.GetValueNames()) { $lines += ('"{0}" = "{1}"' -f $n, $k.GetValue($n)) }
} else {
    $lines += '<key absent>'
}
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$lines | Set-Content -LiteralPath (Join-Path $Out "layers-$Label.txt") -Encoding UTF8
$lines | ForEach-Object { Write-Host $_ }
}

if (-not $Guided) { Save-Dump $Label; return }

# ---- -Guided: SB-L1 reduced to the two tokens on the add allowlist --------------------------
# A 32-bit exe copy at the path of the old SB-L1 run, with the foreign token planted, so the
# values are comparable with the fixture rows (06-nofso, 10-dpi-app) byte for byte. The
# instruction of each step is the window title; the step ends when the Layers value is exactly the
# expected one (or after 6 minutes: FAIL with what was seen). Everything it writes is removed.
$dir = 'C:\RerunSandbox\l1'
$game = Join-Path $dir 'game.exe'
$layersKey = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers'
function Set-Title([string]$t) { $Host.UI.RawUI.WindowTitle = $t }
function Get-LayerValue {
    $k = Get-Item -LiteralPath $layersKey -ErrorAction SilentlyContinue
    if ($k) { return $k.GetValue($game, $null) }
    return $null
}
function Open-Properties {
    try {
        $sh = New-Object -ComObject Shell.Application
        $sh.Namespace($dir).ParseName('game.exe').InvokeVerb('properties')
    } catch {
        Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList "/select,`"$game`""
    }
}
$steps = @(
    @{ id = 'nofso'; fixture = '06-nofso'; expected = '~ DISABLEDXMAXIMIZEDWINDOWEDMODE RUNASINVOKER'
       title = "SB-L1 step 1 of 2 - Compatibility tab: tick ONLY 'Disable fullscreen optimizations', click OK. It continues by itself." },
    @{ id = 'dpi-app'; fixture = '10-dpi-app'; expected = '~ HIGHDPIAWARE RUNASINVOKER'
       title = "SB-L1 step 2 of 2 - Compatibility tab: UNTICK 'Disable fullscreen optimizations'; 'Change high DPI settings': tick 'Override', choose 'Application', OK, OK. It continues by itself." }
)
$results = @()
try {
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Copy-Item -LiteralPath "$env:SystemRoot\SysWOW64\cmd.exe" -Destination $game -Force
    Run-Native reg.exe add $layers /v $game /t REG_SZ /d '~ RUNASINVOKER' /f '/reg:64' | Out-Null
    Save-Dump 'guided-before'
    foreach ($st in $steps) {
        Set-Title $st.title
        Open-Properties
        $seen = $null
        $deadline = (Get-Date).AddMinutes(6)
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 700
            $seen = Get-LayerValue
            if ($seen -ceq $st.expected) {
                Start-Sleep -Seconds 2   # the tab may still be writing (Apply, then OK)
                $seen = Get-LayerValue
                if ($seen -ceq $st.expected) { break }
            }
        }
        Save-Dump "guided-$($st.id)"
        $results += [pscustomobject]@{ step = $st.id; fixture_row = $st.fixture; expected = $st.expected; seen = "$seen"; pass = ($seen -ceq $st.expected) }
    }
} catch {
    $results += [pscustomobject]@{ step = 'setup'; fixture_row = ''; expected = 'no error'; seen = "$_"; pass = $false }
} finally {
    try {
        Run-Native reg.exe delete $layers /v $game /f '/reg:64' | Out-Null
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
    } catch { }
    New-Item -ItemType Directory -Force -Path $Out | Out-Null
    [ordered]@{ steps = @($results) } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $Out 'guided-l1.json') -Encoding UTF8
}
