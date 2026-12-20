# Private child of Measure-Tray.ps1. No application files are written.
param(
    [Parameter(Mandatory)][guid]$RunId,
    [Parameter(Mandatory)][ValidateSet('Launch','Running','Stopped','Stress')][string]$Mode,
    [Parameter(Mandatory)][int]$LifetimeMs
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$signal = [Threading.EventWaitHandle]::OpenExisting("Local\TrayTest-$RunId")
$path = Join-Path $PSScriptRoot '..\..\app\runtime\Teams Always Green.ps1'
$path = (Resolve-Path -LiteralPath $path).Path
$source = [IO.File]::ReadAllText($path)

function Replace-Once([string]$Before, [string]$After) {
    $first = $script:source.IndexOf($Before, [StringComparison]::Ordinal)
    if ($first -lt 0 -or $first -ne $script:source.LastIndexOf($Before, [StringComparison]::Ordinal)) {
        throw 'The runtime changed. Review the performance fixture before testing.'
    }
    $script:source = $script:source.Replace($Before, $After)
}

# Only the in-memory copy is instrumented. Keep the native input boundary inert
# even during long tests or an unexpected UI interaction.
$source = $source.Replace("`r`n", "`n")
Replace-Once @'
    [DllImport("user32.dll")]
    static extern short GetAsyncKeyState(Keys key);
    [DllImport("user32.dll")]
    static extern uint SendInput(uint count, Input[] inputs, int size);
'@.Replace("`r`n", "`n") @'
    public static int Batches;
    static short GetAsyncKeyState(Keys key) { return 0; }
    static uint SendInput(uint count, Input[] inputs, int size) { Batches++; return count; }
'@
Replace-Once 'Local\TeamsAlwaysGreen-BareBones' "Local\TrayTest-$RunId-instance"
Replace-Once '$script:RestartItem.Add_Click({ Restart-App })' '$script:RestartItem.Enabled = $false'
Replace-Once '$script:AppName = "Teams Always Green"' '$script:AppName = "Tray performance test"'
Replace-Once '[System.Windows.Forms.Application]::Run()' 'Start-TestLoop'

function Start-TestLoop {
    $script:iconDisposed = $false
    $script:NotifyIcon.add_Disposed({ $script:iconDisposed = $true })
    if (!$script:Timer.Enabled -or $script:Timer.Interval -ne 60000 -or
        $script:Countdown.Enabled -or $script:RestartTimer.Enabled -or !$script:NotifyIcon.Visible) {
        throw 'Expected an active, unlocked session and a running tray with its menu closed.'
    }
    if ($Mode -eq 'Stopped') {
        $script:StartStopItem.PerformClick()
        if ($script:Timer.Enabled -or $script:Countdown.Enabled -or $script:IsRunning) {
            throw 'Stop did not disable the schedule.'
        }
    }
    if ($Mode -eq 'Stress') { $script:Timer.Interval = 10 }
    # An opened menu or session transition changes the workload. End the
    # trial without setting the completion flag so the driver rejects it.
    $script:Menu.add_Opening({ Exit-App })
    $script:Session.add_Changed({ Exit-App })
    $script:deadline = [System.Windows.Forms.Timer]::new()
    $script:deadline.Interval = $LifetimeMs
    $script:deadline.add_Tick({
        $script:deadline.Stop()
        $script:finished = $true
        $script:ExitItem.PerformClick()
    })
    $script:onIdle = [EventHandler]{
        [System.Windows.Forms.Application]::remove_Idle($script:onIdle)
        $script:deadline.Start()
        [void]$signal.Set()
    }
    [System.Windows.Forms.Application]::add_Idle($script:onIdle)
    try { [System.Windows.Forms.Application]::Run() }
    finally { $script:deadline.Dispose() }
}

$finished = $false
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput($source, $path, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
. $ast.GetScriptBlock()
$signal.Dispose()
if (!$finished -or !$script:Menu.IsDisposed -or $script:Session.Handle -ne [IntPtr]::Zero -or
    $resources.Count -or !$script:iconDisposed) { throw 'Incomplete tray shutdown.' }
$released = $false
$check = [Threading.Mutex]::new($false, $mutexName, [ref]$released)
$check.Dispose()
if (!$released) { throw 'Single-instance handle was not released.' }
[Console]::WriteLine([TagKeyboard]::Batches)
