# Run from Windows PowerShell 5.1. Results are returned to the console only.
[CmdletBinding()]
param(
    [ValidateRange(1,100)][int]$Launches = 5,
    [ValidateRange(65,604800)][int]$RunningSeconds = 125,
    [ValidateRange(5,604800)][int]$StoppedSeconds = 30,
    [ValidateRange(5,604800)][int]$StressSeconds = 90,
    [ValidateRange(1,300)][int]$SampleSeconds = 5
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop' -or ![Environment]::UserInteractive) {
    throw 'Use Windows PowerShell 5.1 in an unlocked desktop session.'
}
if (!('TrayCounters' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class TrayCounters {
    [DllImport("user32.dll", SetLastError=true)]
    public static extern uint GetGuiResources(IntPtr process, uint flags);
}
'@
}

function Get-TraySample([Diagnostics.Process]$Child) {
    $Child.Refresh()
    $gdi = [TrayCounters]::GetGuiResources($Child.Handle, 0)
    $user = [TrayCounters]::GetGuiResources($Child.Handle, 1)
    if (!$gdi -or !$user) { throw 'Expected nonzero GDI and USER counts for a live tray.' }
    [pscustomobject]@{
        CpuMs = $Child.TotalProcessorTime.TotalMilliseconds
        PrivateMiB = $Child.PrivateMemorySize64 / 1MB
        WorkingSetMiB = $Child.WorkingSet64 / 1MB
        Handles = $Child.HandleCount
        GDI = $gdi
        USER = $user
    }
}

function Measure-Window([Diagnostics.Process]$Child, [int]$Seconds) {
    # Exclude startup and JIT work before the first idle callback.
    if ($Child.WaitForExit(3000)) { throw 'Tray exited during warmup.' }
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $first = Get-TraySample $Child
    $counters = 'PrivateMiB','WorkingSetMiB','Handles','GDI','USER'
    $peak = @{}
    foreach ($name in $counters) { $peak[$name] = $first.$name }
    $samples = 1
    do {
        $remaining = $Seconds * 1000 - $watch.ElapsedMilliseconds
        $wait = [Math]::Min([long]($SampleSeconds * 1000), [Math]::Max(0L, $remaining))
        if ($Child.WaitForExit([int]$wait)) { throw 'Tray exited during sampling.' }
        $last = Get-TraySample $Child
        $samples++
        foreach ($name in $counters) {
            if ($last.$name -gt $peak[$name]) { $peak[$name] = $last.$name }
        }
    } while ($watch.Elapsed.TotalSeconds -lt $Seconds)
    $watch.Stop()
    $cpu = $last.CpuMs - $first.CpuMs
    $summary = [ordered]@{
        Seconds = [Math]::Round($watch.Elapsed.TotalSeconds, 3)
        Samples = $samples
        CpuMs = $cpu
        CpuPctOneCore = [Math]::Round(100 * $cpu / $watch.Elapsed.TotalMilliseconds, 5)
    }
    foreach ($name in $counters) {
        $summary[$name] = [pscustomobject]@{
            Start = [Math]::Round([double]$first.$name, 3)
            End = [Math]::Round([double]$last.$name, 3)
            Peak = [Math]::Round([double]$peak[$name], 3)
            Delta = [Math]::Round([double]($last.$name - $first.$name), 3)
        }
    }
    $summary
}

function Invoke-TrayTrial([string]$Mode, [int]$Seconds = 0) {
    $id = [guid]::NewGuid()
    $ready = [Threading.EventWaitHandle]::new($false, 'AutoReset', "Local\TrayTest-$id")
    $child = [Diagnostics.Process]::new()
    $started = $false
    try {
        $lifetime = if ($Seconds) { ($Seconds + 5) * 1000 } else { 100 }
        $worker = Join-Path $PSScriptRoot 'TrayWorker.ps1'
        $child.StartInfo.FileName = Join-Path $PSHOME 'powershell.exe'
        $child.StartInfo.Arguments = '-NoProfile -NonInteractive -STA -File "{0}" -RunId {1} -Mode {2} -LifetimeMs {3}' -f $worker,$id,$Mode,$lifetime
        $child.StartInfo.UseShellExecute = $false
        $child.StartInfo.CreateNoWindow = $true
        $child.StartInfo.RedirectStandardOutput = $true
        $watch = [Diagnostics.Stopwatch]::StartNew()
        $started = $child.Start()
        if (!$started) { throw 'Could not start Windows PowerShell.' }
        while (!$ready.WaitOne(100)) {
            if ($child.HasExited -or $watch.Elapsed.TotalSeconds -ge 30) {
                throw "$Mode worker failed to reach first idle."
            }
        }
        $startup = [Math]::Round($watch.Elapsed.TotalMilliseconds, 1)
        if ($Seconds) { $summary = Measure-Window $child $Seconds }
        if (!$child.WaitForExit(10000) -or $child.ExitCode -ne 0) {
            throw "$Mode worker did not exit cleanly."
        }
        $output = $child.StandardOutput.ReadToEnd().Trim()
        if ($output -notmatch '^\d+$') { throw 'Unexpected worker output.' }
        $batches = [int]$output
        if ($Mode -eq 'Launch') {
            if ($batches) { throw 'Unexpected input during launch.' }
            return $startup
        }
        if (($Mode -eq 'Stopped' -and $batches) -or
            ($Mode -eq 'Running' -and ($batches -lt [Math]::Floor($Seconds / 60) -or
                                      $batches -gt [Math]::Ceiling($lifetime / 60000))) -or
            ($Mode -eq 'Stress' -and $batches -lt $Seconds * 10)) {
            throw "Unexpected timer activity in $Mode ($batches simulated batches)."
        }
        $summary['SimulatedBatches'] = $batches
        [pscustomobject]$summary
    } finally {
        if ($started -and !$child.HasExited) {
            $child.Kill()
            [void]$child.WaitForExit(5000)
        }
        $child.Dispose()
        $ready.Dispose()
    }
}

$times = @(for ($i = 0; $i -lt $Launches; $i++) { Invoke-TrayTrial Launch })
$sorted = @($times | Sort-Object)
$midpoint = ($Launches - 1) / 2
$median = ($sorted[[Math]::Floor($midpoint)] + $sorted[[Math]::Ceiling($midpoint)]) / 2
$running = Invoke-TrayTrial Running $RunningSeconds
$stopped = Invoke-TrayTrial Stopped $StoppedSeconds
$stress = Invoke-TrayTrial Stress $StressSeconds
[pscustomobject]@{
    Version = (Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\..\VERSION') -Raw).Trim()
    WindowsBuild = [Environment]::OSVersion.Version.Build
    PowerShell = $PSVersionTable.PSVersion.ToString()
    Bits = [IntPtr]::Size * 8
    LogicalProcessors = [Environment]::ProcessorCount
    StartupMs = $times
    MedianStartupMs = $median
    Running = $running
    Stopped = $stopped
    Stress = $stress
}
