# Runs inside Windows Sandbox (LogonCommand of sandbox-test.wsb). Not for the host: the tests
# it starts write to the real HKCU and LocalAppData of the account that runs them. They refuse
# anywhere but the Sandbox (RERUN_SANDBOX=1 and the WDAGUtilityAccount account), and so does
# this script.
#
# Results: C:\sandbox\out\sandbox-test.log (full output) and result.json (exit code, account,
# elevation, OS build, per-test counts, note, and under "cli" the CLI round trip of
# sandbox-cli.ps1 with its log cli.log). result.json is always written, also when the run
# fails. The Sandbox closes when the last window closes; the script ends with the result
# on screen and a pause, so close the Sandbox yourself.
#
# Rerun refuses every apply, revert and forget in an elevated process (S2, P2-13 E3). The
# Sandbox starts with UAC off (EnableLUA = 0): its administrator account has no split token,
# so the LogonCommand is elevated, and neither a scheduled task with the limited run level nor
# `runas /trustlevel:0x20000` gives a token that is not elevated (seen in the first runs,
# build 26100: the Basic User token keeps the high integrity label). So, when the session is
# elevated and UAC is off, the script turns UAC on (HKLM of the Sandbox) and restarts the
# Sandbox from inside; the Sandbox keeps its state across that restart and runs the
# LogonCommand again, now with the filtered token. If the session is still elevated with UAC
# on, the tests run elevated and result.json says so in "note".
#
# Windows PowerShell 5.1: native stderr is never redirected under $ErrorActionPreference =
# 'Stop' (that throws NativeCommandError); native calls go through Run-Native.

# CI (docs/09-testing.md, "Windows Sandbox suite"): scripts/ci-sandbox.ps1 runs this script on a
# disposable GitHub-hosted runner, twice: -Ci alone as the standard user rerunci (the
# non-elevated pass: the Rust tests and the CLI round trips) and -Ci -CliOnly as the runner's
# elevated administrator (the elevated pass: only the refusal of plan, user decision E3).
# With -Ci there is no UAC restart, no probes, no Explorer window and no pause, and the guard
# also accepts the CI accounts.
#
# -Guided (Windows Sandbox only, never with -Ci; docs/09 "Guided check run"): the short hand run
# of two open checks. It keeps the UAC restart and the layer probes (SB-L6 needs the non-elevated
# session), skips the CLI round trip, the Rust tests and the install cases, then, in a console of
# its own whose WINDOW TITLE holds the current instruction, runs sandbox-layers-dump.ps1 -Guided
# (SB-L1 reduced to the two tokens on the add allowlist) and the CN-3 guest check (rerun.exe
# system --cpus and --cpu-dump). The verdict is out\guided-summary.txt (PASS or FAIL per check).
param(
    [switch]$Ci,
    [switch]$CliOnly,
    [switch]$Guided,
    [string]$Out = 'C:\sandbox\out'
)

$ErrorActionPreference = 'Stop'
$out = $Out
$exe = 'C:\sandbox\bin\rerun-core-tests.exe'

# The guard (sandbox-guard.ps1): the environment, the account of the process token (not
# spoofable through the environment) and the script's own path in the mapped (Sandbox) or
# staged (CI) folder. It runs before every write; without -Ci this script writes HKLM and
# restarts the machine.
. (Join-Path $PSScriptRoot 'sandbox-guard.ps1')  # the script's own copy: run from the repo on a host, its guard refuses
function Test-Here { Test-SandboxGuard -Script $PSCommandPath -Expected 'C:\sandbox\scripts\sandbox-run.ps1' -Ci ([bool]$Ci) }
if (-not (Test-Here)) {
    Write-Error "refusing to run: not the Windows Sandbox account and its mapped LogonCommand, nor the CI accounts with -Ci (USERNAME=$env:USERNAME, script $PSCommandPath, ci=$Ci)"
    exit 2
}
if ($Ci -and $Guided) {
    Write-Error 'refusing to run: -Guided is for the Windows Sandbox only, not for -Ci'
    exit 2
}
if ($Ci) { $env:RERUN_CI_SANDBOX = '1' }
if ($Guided) {
    # The layer probes refuse without it; the full run sets it only before the tests it skips.
    $env:RERUN_SANDBOX = '1'
    $Host.UI.RawUI.WindowTitle = 'Rerun Sandbox check: about 8 minutes in total. Do nothing until a window asks you to click.'
    Write-Host 'Rerun guided check: about 8 minutes in total (boot and one automatic restart of the Sandbox about 3, automatic probes about 2, your clicks about 3).'
    Write-Host 'Nothing to do now. After the restart a new window shows what to click in its title.'
}
New-Item -ItemType Directory -Force -Path $out | Out-Null

# Runs a native command with stderr merged into the output as plain text; sets $script:NativeExit.
function Run-Native {
    $ErrorActionPreference = 'Continue'
    $cmd = $args[0]
    $rest = @($args | Select-Object -Skip 1)
    & $cmd @rest 2>&1 | ForEach-Object { "$_" }
    $script:NativeExit = $LASTEXITCODE
}

# Every stage with its time in C:\sandbox\out\status.txt (visible on the host at once): after
# the restart from inside, Windows starts the LogonCommand without a visible window.
$status = Join-Path $out 'status.txt'
function Status([string]$s) {
    Add-Content -LiteralPath $status -Value "$(Get-Date -Format 'HH:mm:ss') $s"
    Write-Host $s
}

# ---- -Guided: the checks and their verdict ---------------------------------------------------
function Set-Title([string]$t) { $Host.UI.RawUI.WindowTitle = $t }

# SB-L6 (automatic part of S5): reads the section of probe-layers.md the probe wrote just before.
# It counts only in a non-elevated session; every row must launch without 740 and hold its tokens
# in __COMPAT_LAYER (case-insensitive: Windows writes mixed case).
function Get-Sbl6Verdict {
    $f = Join-Path $out 'probe-layers.md'
    if (-not (Test-Path -LiteralPath $f)) { return @('FAIL', 'probe-layers.md is missing (the probes did not run)') }
    $lines = @(Get-Content -LiteralPath $f)
    $start = -1
    for ($n = 0; $n -lt $lines.Count; $n++) { if ($lines[$n] -like '## SB-L6*') { $start = $n; break } }
    if ($start -lt 0) { return @('FAIL', 'probe-layers.md has no SB-L6 section') }
    $elev = ''
    $rows = @()
    for ($n = $start + 1; $n -lt $lines.Count -and $lines[$n] -notlike '## *'; $n++) {
        if ($lines[$n] -match 'session elevated: (\w+)') { $elev = $Matches[1] }
        if ($lines[$n] -match '^\| `([^`]+)` \| (x86|x64) \| (.*) \|$') { $rows += , @($Matches[1], $Matches[2], $Matches[3]) }
    }
    if ($elev -ne 'False') { return @('FAIL', "the session was elevated ($elev), so the result does not count") }
    if ($rows.Count -ne 8) { return @('FAIL', "expected 8 rows (4 token sets x x86/x64), found $($rows.Count)") }
    foreach ($r in $rows) {
        if ($r[2] -notmatch '^launched; __COMPAT_LAYER set: (.*)$') { return @('FAIL', "row [$($r[0])] on $($r[1]): $($r[2])") }
        $set = @($Matches[1].Trim() -split '\s+')
        foreach ($tok in (($r[0] -replace '^~\s*', '') -split '\s+')) {
            if ($set -notcontains $tok) { return @('FAIL', "row [$($r[0])] on $($r[1]): __COMPAT_LAYER is '$($set -join ' ')', token $tok missing") }
        }
    }
    return @('PASS', '8 rows (4 token sets, x86 and x64, non-elevated): launched without 740, __COMPAT_LAYER holds the tokens')
}

# CN-3 guest check: the release rerun.exe in a Hyper-V guest. Saves cn3-cpus.txt and
# cn3-cpu-dump.json (raw stdout, a candidate fixture marked measured; the lead reviews it).
function Get-GuestVerdicts {
    $rerun = 'C:\sandbox\bin\rerun.exe'
    if (-not (Test-Path -LiteralPath $rerun)) { return @(, @('FAIL', 'CN-3 system --cpus', "rerun.exe missing: $rerun")) }
    $ErrorActionPreference = 'Continue'
    $cpus = @(& $rerun system --cpus 2>&1 | ForEach-Object { "$_" })
    $c1 = $LASTEXITCODE
    $dumpOut = (& $rerun system --cpu-dump 2>$null | Out-String)
    $c2 = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    Set-Content -LiteralPath (Join-Path $out 'cn3-cpus.txt') -Value $cpus -Encoding UTF8
    [IO.File]::WriteAllText((Join-Path $out 'cn3-cpu-dump.json'), $dumpOut, (New-Object Text.UTF8Encoding($false)))
    $res = @()
    $names = @($cpus | Where-Object { $_ -match '^\s*names: ' }) | Select-Object -First 1
    if ($c1 -ne 0) { $res += , @('FAIL', 'CN-3 system --cpus', "exit code $c1 (expected 0)") }
    elseif ("$names".Trim() -ne 'names: neutral (virtual machine)') { $res += , @('FAIL', 'CN-3 system --cpus', "names line was '$("$names".Trim())' (expected 'names: neutral (virtual machine)')") }
    else { $res += , @('PASS', 'CN-3 system --cpus', 'exit 0, "names: neutral (virtual machine)"') }
    $hv = $null
    try { $hv = ($dumpOut | ConvertFrom-Json).cpuid.hypervisor } catch { }
    if ($c2 -ne 0) { $res += , @('FAIL', 'CN-3 system --cpu-dump', "exit code $c2 (expected 0)") }
    elseif ($hv -ne $true) { $res += , @('FAIL', 'CN-3 system --cpu-dump', "stdout is not JSON with cpuid.hypervisor = true (saw '$hv'); see cn3-cpu-dump.json") }
    else { $res += , @('PASS', 'CN-3 system --cpu-dump', 'exit 0, JSON with cpuid.hypervisor = true, saved as cn3-cpu-dump.json') }
    return $res
}

function Invoke-GuidedChecks {
    $sum = New-Object System.Collections.Generic.List[string]
    $sum.Add("Rerun guided check: build $build, $(Get-Date -Format o), session elevated=$elevated")
    $sum.Add('')
    $all = $true
    $l6 = Get-Sbl6Verdict
    $sum.Add("$($l6[0]) S5 SB-L6 (automatic): $($l6[1])")
    if ($l6[0] -ne 'PASS') { $all = $false }
    foreach ($g in (Get-GuestVerdicts)) {
        $sum.Add("$($g[0]) $($g[1]): $($g[2])")
        if ($g[0] -ne 'PASS') { $all = $false }
    }
    Set-Title 'Rerun Sandbox check: automatic parts done. A second window asks for two clicks in the Properties dialog.'
    # SB-L1 in a console of its own (a visible window with the instruction in its title).
    $l1json = Join-Path $out 'guided-l1.json'
    Remove-Item -LiteralPath $l1json -ErrorAction SilentlyContinue
    Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Wait -ArgumentList @(
        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', 'C:\sandbox\scripts\sandbox-layers-dump.ps1', '-Guided', '-Out', $out) | Out-Null
    if (Test-Path -LiteralPath $l1json) {
        $l1 = Get-Content -LiteralPath $l1json -Raw | ConvertFrom-Json
        foreach ($st in @($l1.steps)) {
            $v = if ($st.pass) { 'PASS' } else { 'FAIL' }
            $sum.Add("$v S5 SB-L1 $($st.step) (fixture row $($st.fixture_row)): expected '$($st.expected)', saw '$($st.seen)'")
            if (-not $st.pass) { $all = $false }
        }
    } else {
        $sum.Add('FAIL S5 SB-L1: the guided part wrote no guided-l1.json')
        $all = $false
    }
    $sum.Add('')
    $sum.Add($(if ($all) { 'RESULT: PASS' } else { 'RESULT: FAIL' }))
    Set-Content -LiteralPath (Join-Path $out 'guided-summary.txt') -Value $sum -Encoding UTF8
    $sum | ForEach-Object { Write-Host $_ }
    Set-Title $(if ($all) { 'Rerun Sandbox check: PASS. Nothing more to do; close the Sandbox.' } else { 'Rerun Sandbox check: FAIL. Details in guided-summary.txt; close the Sandbox.' })
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$build = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuildNumber
$started = Get-Date
$note = ''
Status "start: account $env:USERNAME, elevated=$elevated, build $build"
# P4-0: the UAC state of this machine, measured and logged (it decides what a runner can show:
# file virtualization, the elevation prompt of the helper in phase 4).
$uac = Get-UacState
Status ('UAC: ' + (($uac.Keys | ForEach-Object { "$_=" + $(if ($null -eq $uac[$_]) { '<absent>' } else { $uac[$_] }) }) -join ', '))

# Elevated session with UAC off: turn UAC on and restart the Sandbox (see the header).
$uacKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
# The marker lives on the Sandbox's own disk: it survives the restart from inside, and every
# fresh Sandbox starts without it (a copy in out\ is only for the record; a stale copy there
# from an earlier session blocked the restart once).
$marker = 'C:\RerunSandbox\uac-restart.txt'
if ($elevated -and -not $Ci) {
    $lua = (Get-ItemProperty -LiteralPath $uacKey -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA
    if ($lua -ne 1 -and (Test-Path -LiteralPath $marker)) {
        # Restarted once already and UAC is still off: never loop.
        $note = 'the UAC restart did not take effect (EnableLUA is still off); running elevated, the writing tests are expected to fail'
        Status $note
    } elseif ($lua -ne 1) {
        if (-not (Test-Here)) { Write-Error 'refusing: guard failed before the HKLM write'; exit 2 }
        Set-ItemProperty -LiteralPath $uacKey -Name EnableLUA -Value 1 -Type DWord
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $marker) | Out-Null
        $line = "EnableLUA was $lua; set to 1 and restarted at $(Get-Date -Format o)"
        Set-Content -LiteralPath $marker -Value $line
        Set-Content -LiteralPath (Join-Path $out 'uac-restart.txt') -Value $line
        Status 'elevated and UAC off: UAC turned on, the Sandbox restarts in 10 s and runs again (without a visible window; follow status.txt)'
        Run-Native shutdown.exe /r /t 10 | Out-Null
        exit 0
    } else {
        $note = 'elevated although UAC is on -> Rerun refuses every apply, revert and forget (and the CLI also plan and every dry run); the writing tests are expected to fail'
        Write-Host $note
    }
}

$code = -1
$passed = 0
$failed = 0
$err = ''
# P2-13 (user decision E7 a), P3-3e: the CLI round trip and the launch_method round trip with the release rerun.exe, before the tests
# (its own game folder and registry key; a test that fails cannot block it).
$cli = $null
if ($Guided) {
    Status 'guided run: the CLI round trip is skipped'
} else {
    Status 'CLI round trip and launch_method round trip (cli.log)'
    try {
        $cli = &'C:\sandbox\scripts\sandbox-cli.ps1' -Out $out -Elevated $elevated -Ci:$Ci
    } catch {
        $cli = [ordered]@{ error = "$_"; expected = $false }
        Write-Host "CLI round trip failed: $_"
    }
}
try {
    if ($Guided) { $code = 0; Status 'sandbox tests skipped (-Guided)' }
    elseif ($CliOnly) { $code = 0; Status "sandbox tests skipped (-CliOnly: the elevated pass checks only the refusal of plan)" }
    else {
    if (-not (Test-Path -LiteralPath $exe)) { throw "test binary missing: $exe (run scripts/sandbox-launch.ps1 on the host)" }
    $env:RERUN_SANDBOX = '1'
    $env:RUST_BACKTRACE = '1'
    # One thread: the tests share the real HKCU keys of the VM. `sandbox_` selects the ignored
    # sandbox tests (module sys::win::tests::sandbox); `--ignored` is what makes them run.
    $log = Join-Path $out 'sandbox-test.log'
    Status 'sandbox tests (sandbox-test.log)'
    Run-Native $exe --ignored --test-threads=1 --nocapture 'sandbox_' | Tee-Object -FilePath $log
    $code = $script:NativeExit
    $text = Get-Content -LiteralPath $log -Raw
    $passed = ([regex]::Matches($text, '(?m)^test \S+ \.\.\. ok')).Count
    $failed = ([regex]::Matches($text, '(?m)^test \S+ \.\.\. FAILED')).Count
    }
} catch {
    $err = "$_"
    Write-Host "run failed: $err"
}
# P5-13 (ADR 0030): the alpha's install.ps1 and uninstall.ps1, last (a full uninstall deletes
# %LOCALAPPDATA%\Rerun; the earlier data folder is moved aside first). Elevated (pass 2) only the
# refusal (I9). Results in install.log and result.json "install".
$install = $null
if (-not $Guided) {
    try {
        Status 'install and uninstall cases (install.log)'
        $install = &'C:\sandbox\scripts\sandbox-install.ps1' -Out $out -Elevated $elevated -Ci:$Ci
    } catch {
        $install = [ordered]@{ error = "$_"; expected = $false }
        Write-Host "install cases failed: $_"
    }
}
# result.json is always written (every step above catches its own failure).
& {
    $result = [ordered]@{
        exit_code = $code
        passed    = $passed
        failed    = $failed
        user      = $env:USERNAME
        elevated  = $elevated
        uac       = $uac
        note      = $note
        error     = $err
        os_build  = $build
        started   = $started.ToString('o')
        finished  = (Get-Date).ToString('o')
        cli       = $cli
        ci        = [bool]$Ci
        cli_only  = [bool]$CliOnly
        install   = $install
    }
    $result | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $out 'result.json') -Encoding UTF8
}

# Facts for the compatibility layer (P2-11): a failure here never changes the test result.
if (-not $Ci) { Status 'layer probes (probe-layers.md)' }
if (-not $Ci) { try { & 'C:\sandbox\scripts\sandbox-probe-layers.ps1' -Out $out } catch { Write-Host "probe failed: $_" } }

# -Guided: the guided checks and their verdict (functions below), after the probes of SB-L6.
if ($Guided) { try { Invoke-GuidedChecks } catch { Write-Host "guided checks failed: $_"; Add-Content -LiteralPath (Join-Path $out 'guided-summary.txt') -Value "FAIL guided run: $_" } }
Write-Host ''
Status "done: exit code $code, $passed passed, $failed failed, elevated=$elevated $note"
# A visible end in the Sandbox too: an Explorer window on the results (not in CI).
if (-not $Ci) { try { Start-Process -FilePath "$env:SystemRoot\explorer.exe" -ArgumentList $out } catch { } }
if ($cli) { Write-Host "CLI round trip: expected=$($cli.expected) (details in cli.log)" }
if ($passed -eq 0 -and $code -eq 0) { Write-Host 'WARNING: no test ran' }
# After the restart from inside there is no visible window to wait in (the Explorer window
# shows the end); only the first, visible run pauses.
if (-not $Ci -and -not (Test-Path -LiteralPath $marker)) {
    Read-Host 'Done. Press Enter to leave this window (close the Sandbox yourself)'
}
exit $code
