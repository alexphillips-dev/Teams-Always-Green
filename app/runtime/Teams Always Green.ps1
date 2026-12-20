# Teams Always Green
# Bare-bones tray runtime. Keeps Teams presence active by periodically tapping
# Scroll Lock off/on without leaving the key state changed.

param([guid]$RestartId = [guid]::Empty)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Initialize-WindowsTypes {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    [System.Windows.Forms.Application]::SetCompatibleTextRenderingDefault($false)

    Add-Type -ReferencedAssemblies @("System.Drawing", "System.Windows.Forms") -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Drawing;
using System.Windows.Forms;

public static class TagKeyboard {
    // INPUT contains a pointer-aligned union sized for MOUSEINPUT on both x86 and x64.
    [StructLayout(LayoutKind.Sequential)]
    struct MouseInput {
        public int X, Y;
        public uint Data, Flags, Time;
        public UIntPtr Extra;
    }
    [StructLayout(LayoutKind.Explicit)]
    struct InputData {
        [FieldOffset(0)] public MouseInput Mouse;
        [FieldOffset(0)] public ushort Key;
        [FieldOffset(4)] public uint Flags;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct Input {
        public uint Type;
        public InputData Data;
        public Input(bool up) {
            Type = 1; // INPUT_KEYBOARD
            Data = new InputData { Key = (ushort)Keys.Scroll, Flags = up ? 2u : 0u };
        }
    }

    [DllImport("user32.dll")]
    static extern short GetAsyncKeyState(Keys key);
    [DllImport("user32.dll")]
    static extern uint SendInput(uint count, Input[] inputs, int size);

    static readonly Keys[] GuardKeys = { Keys.Scroll, Keys.ControlKey, Keys.ShiftKey,
                                         Keys.Menu, Keys.LWin, Keys.RWin };
    static readonly Input[] Pair = { new Input(false), new Input(true),
                                     new Input(false), new Input(true) };
    static readonly int Size = Marshal.SizeOf(typeof(Input));

    public static bool Tap() {
        foreach (Keys key in GuardKeys)
            if (GetAsyncKeyState(key) < 0) return false;

        // Two toggles preserve either original state. Send together to avoid
        // interleaving user input or sleeping on the tray thread.
        uint sent = SendInput(4, Pair, Size);
        if (sent == 4) return true;
        while (sent > 0 && sent < 4) {
            // Complete only the missing events, including any pending key-up.
            Input[] remaining = new Input[4 - sent];
            Array.Copy(Pair, sent, remaining, 0, remaining.Length);
            uint added = SendInput((uint)remaining.Length, remaining, Size);
            if (added == 0) break;
            sent += added;
        }
        return false;
    }
}

// Receive power and current-session notifications on the WinForms UI thread.
public sealed class TagSession : NativeWindow, IDisposable {
    [DllImport("wtsapi32.dll")]
    static extern bool WTSRegisterSessionNotification(IntPtr window, int flags);
    [DllImport("wtsapi32.dll")]
    static extern bool WTSUnRegisterSessionNotification(IntPtr window);
    [DllImport("wtsapi32.dll")]
    static extern bool WTSQuerySessionInformationW(IntPtr server, int session, int info,
                                                     out IntPtr data, out int bytes);
    [DllImport("wtsapi32.dll")]
    static extern void WTSFreeMemory(IntPtr data);

    public event EventHandler Changed;
    bool sleeping, registered;
    bool? active;
    public bool Paused { get { return sleeping || active == false; } }

    public TagSession() {
        CreateHandle(new CreateParams());
        registered = WTSRegisterSessionNotification(Handle, 0);
        if (registered) active = IsActive();
    }

    static bool? IsActive() {
        IntPtr data;
        int bytes;
        // WTSSessionInfoEx, current session. Level 1 data starts at the
        // 8-byte union boundary with SessionId, SessionState and SessionFlags.
        if (!WTSQuerySessionInformationW(IntPtr.Zero, -1, 25, out data, out bytes)) return null;
        try {
            if (bytes < 20 || Marshal.ReadInt32(data) != 1) return null;
            return Marshal.ReadInt32(data, 12) == 0 && Marshal.ReadInt32(data, 16) == 1;
        } finally { WTSFreeMemory(data); }
    }

    public bool CanTap() {
        // If notifications or the startup query failed, check at tap time only.
        return !sleeping && (active ?? IsActive()) == true;
    }

    protected override void WndProc(ref Message m) {
        long code = m.WParam.ToInt64();
        if (m.Msg == 0x218 && (code == 4 || code == 7 || code == 18)) { // WM_POWERBROADCAST
            sleeping = code == 4;
        } else if (m.Msg == 0x2B1) { // WM_WTSSESSION_CHANGE
            switch (code) {
                case 2: case 4: case 7: active = false; break; // disconnect or lock
                case 8: active = true; break; // unlock
                case 1: case 3: active = IsActive(); break; // reconnect
                default: base.WndProc(ref m); return;
            }
        } else {
            base.WndProc(ref m);
            return;
        }
        if (Changed != null) Changed(this, EventArgs.Empty);
        base.WndProc(ref m);
    }

    public void Dispose() {
        Changed = null;
        if (registered) WTSUnRegisterSessionNotification(Handle);
        DestroyHandle();
    }
}

public static class NativeIcon {
    [DllImport("user32.dll", SetLastError = true)]
    public static extern bool DestroyIcon(IntPtr hIcon);
}

public class TagMenuColorTable : ProfessionalColorTable {
    private Color backColor;
    private Color borderColor;
    private Color selectedColor;
    private Color separatorColor;

    public TagMenuColorTable(Color backColor, Color borderColor, Color selectedColor, Color separatorColor) {
        this.backColor = backColor;
        this.borderColor = borderColor;
        this.selectedColor = selectedColor;
        this.separatorColor = separatorColor;
    }

    public override Color ToolStripDropDownBackground { get { return backColor; } }
    public override Color ImageMarginGradientBegin { get { return backColor; } }
    public override Color ImageMarginGradientMiddle { get { return backColor; } }
    public override Color ImageMarginGradientEnd { get { return backColor; } }
    public override Color MenuBorder { get { return borderColor; } }
    public override Color MenuItemBorder { get { return selectedColor; } }
    public override Color MenuItemSelected { get { return selectedColor; } }
    public override Color SeparatorDark { get { return separatorColor; } }
    public override Color SeparatorLight { get { return separatorColor; } }
}
"@
}

function Resolve-AppRoot {
    $runtimeDir = $PSScriptRoot
    $appDir = Split-Path -Parent $runtimeDir
    return (Split-Path -Parent $appDir)
}

function Get-BaseIcon {
    $appRoot = Resolve-AppRoot
    $iconPath = Join-Path $appRoot "assets\icons\Tray_Icon.ico"
    if (Test-Path -LiteralPath $iconPath -PathType Leaf) {
        try {
            return New-Object System.Drawing.Icon($iconPath)
        } catch {
            # Fall back to the system icon.
        }
    }
    return [System.Drawing.SystemIcons]::Application.Clone()
}

function New-StatusIcon {
    param(
        [System.Drawing.Icon]$BaseIcon,
        [System.Drawing.Color]$StatusColor
    )

    $bitmap = New-Object System.Drawing.Bitmap 32, 32
    $graphics = $null
    try {
        $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
        $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $graphics.Clear([System.Drawing.Color]::Transparent)
        $graphics.DrawIcon($BaseIcon, (New-Object System.Drawing.Rectangle 0, 0, 32, 32))

        $outlineBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::White)
        $statusBrush = $null
        try {
            $statusBrush = New-Object System.Drawing.SolidBrush($StatusColor)
            $graphics.FillEllipse($outlineBrush, 18, 18, 13, 13)
            $graphics.FillEllipse($statusBrush, 20, 20, 9, 9)
        } finally {
            $outlineBrush.Dispose()
            if ($statusBrush) { $statusBrush.Dispose() }
        }

        $handle = [IntPtr]::Zero
        try {
            $handle = $bitmap.GetHicon()
            $icon = [System.Drawing.Icon]::FromHandle($handle)
            return $icon.Clone()
        } finally {
            if ($handle -ne [IntPtr]::Zero) {
                [NativeIcon]::DestroyIcon($handle) | Out-Null
            }
        }
    } finally {
        if ($graphics) { $graphics.Dispose() }
        $bitmap.Dispose()
    }
}

function Get-NextRunText {
    if (-not $script:IsRunning) { return "Next run: stopped" }
    if ($script:Session.Paused) { return "Next run: paused" }
    $remaining = $script:IntervalSeconds - $script:Elapsed.Elapsed.TotalSeconds
    if ($remaining -le 0) { return "Next run: now" }
    return "Next run: {0}s" -f [Math]::Ceiling($remaining)
}

function Invoke-PresenceTap {
    try {
        if ($script:Session.CanTap() -and [TagKeyboard]::Tap()) {
            $script:LastRunAt = Get-Date
        }
    } catch {
        # Leave the last successful run unchanged.
    }
}

function Reset-Schedule {
    # Keep the user's Start/Stop choice separate from a temporary pause.
    $script:Timer.Stop()
    $script:Countdown.Stop()
    $script:Elapsed.Reset()
    if ($script:IsRunning -and -not $script:Session.Paused) {
        $script:Elapsed.Start()
        $script:Timer.Start()
        if ($script:Menu.Visible) { $script:Countdown.Start() }
    }
    if ($script:Menu.Visible) { Update-RunTimes }
}

function Exit-App {
    $script:Timer.Stop()
    $script:Countdown.Stop()
    [System.Windows.Forms.Application]::ExitThread()
}

function Clear-RestartHandles {
    foreach ($item in @($script:Replacement, $script:RestartReady, $script:RestartGo)) {
        if ($item) { try { $item.Dispose() } catch {} }
    }
    $script:RestartReady = $script:RestartGo = $script:Replacement = $null
}

function Restart-App {
    if ($script:Replacement) { return }
    $script:RestartItem.Enabled = $false
    $id = [guid]::NewGuid()
    try {
        $script:RestartReady = [Threading.EventWaitHandle]::new($false, 'AutoReset', "$mutexName-$id-ready")
        $script:RestartGo = [Threading.EventWaitHandle]::new($false, 'AutoReset', "$mutexName-$id-go")
        # Use the current Windows PowerShell installation and inherited policy.
        $arguments = '-NoProfile -NonInteractive -File "{0}" -RestartId {1}' -f $PSCommandPath, $id
        $script:Replacement = Start-Process -FilePath "$PSHOME\powershell.exe" -ArgumentList $arguments -WindowStyle Hidden -PassThru
        $script:RestartWatch = [Diagnostics.Stopwatch]::StartNew()
        $script:RestartTimer.Start()
    } catch {
        Clear-RestartHandles
        $script:RestartItem.Enabled = $true
    }
}

function Test-WindowsAppsDarkMode {
    try {
        $theme = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize" -Name AppsUseLightTheme -ErrorAction Stop
        return ([int]$theme.AppsUseLightTheme -eq 0)
    } catch {
        return $false
    }
}

function Apply-SystemMenuTheme {
    if (-not $script:Menu) { return }

    $isDark = Test-WindowsAppsDarkMode
    if ($script:AppliedDark -eq $isDark) { return }
    if ($isDark) {
        $backColor = $script:DarkMenuBackColor
        $foreColor = $script:DarkMenuForeColor
        $borderColor = $script:DarkMenuBorderColor
        $selectedColor = $script:DarkMenuSelectedColor
        $separatorColor = $script:DarkMenuSeparatorColor
    } else {
        $backColor = [System.Drawing.SystemColors]::Menu
        $foreColor = [System.Drawing.SystemColors]::MenuText
        $borderColor = [System.Drawing.SystemColors]::ControlDark
        $selectedColor = [System.Drawing.SystemColors]::MenuHighlight
        $separatorColor = [System.Drawing.SystemColors]::ControlDark
    }

    $script:Menu.BackColor = $backColor
    $script:Menu.ForeColor = $foreColor
    $colorTable = New-Object TagMenuColorTable -ArgumentList @($backColor, $borderColor, $selectedColor, $separatorColor)
    $script:Menu.Renderer = New-Object System.Windows.Forms.ToolStripProfessionalRenderer($colorTable)
    foreach ($item in $script:Menu.Items) {
        $item.BackColor = $backColor
        if ($item -isnot [System.Windows.Forms.ToolStripSeparator]) { $item.ForeColor = $foreColor }
    }
    if ($script:StatusPanel) {
        $script:StatusPanel.BackColor = $backColor
    }
    if ($script:StatusPrefixLabel) {
        $script:StatusPrefixLabel.BackColor = $backColor
        $script:StatusPrefixLabel.ForeColor = $foreColor
    }
    if ($script:StatusValueLabel) {
        $script:StatusValueLabel.BackColor = $backColor
    }
    $script:AppliedDark = $isDark
}

function Update-RunTimes {
    $script:NextRunItem.Text = Get-NextRunText
    $script:LastRunItem.Text = if ($script:LastRunAt) { "Last run: {0}" -f $script:LastRunAt.ToString("h:mm:ss tt") } else { "Last run: never" }
}

function Update-Tray {
    $statusText = if ($script:IsRunning) { "Running" } else { "Stopped" }
    $script:StatusValueLabel.Text = $statusText
    $script:StatusValueLabel.ForeColor = if ($script:IsRunning) { $script:RunningTextColor } else { $script:StoppedTextColor }
    $script:NotifyIcon.Icon = if ($script:IsRunning) { $script:GreenIcon } else { $script:RedIcon }
    $script:StartStopItem.Text = if ($script:IsRunning) { "Stop" } else { "Start" }
    $script:NotifyIcon.Text = "{0} - {1}" -f $script:AppName, $statusText
}

function Initialize-Tray {
    $script:AppName = "Teams Always Green"
    $script:IntervalSeconds = 60
    $script:IsRunning = $true
    $script:LastRunAt = $null
    $script:AppliedDark = $null
    $script:Elapsed = [System.Diagnostics.Stopwatch]::new()
    $script:RunningTextColor = [System.Drawing.Color]::FromArgb(34, 197, 94)
    $script:StoppedTextColor = [System.Drawing.Color]::FromArgb(239, 68, 68)
    $script:DarkMenuBackColor = [System.Drawing.Color]::FromArgb(32, 32, 32)
    $script:DarkMenuForeColor = [System.Drawing.Color]::FromArgb(245, 245, 245)
    $script:DarkMenuBorderColor = [System.Drawing.Color]::FromArgb(72, 72, 72)
    $script:DarkMenuSelectedColor = [System.Drawing.Color]::FromArgb(64, 64, 64)
    $script:DarkMenuSeparatorColor = [System.Drawing.Color]::FromArgb(88, 88, 88)

    $script:BaseIcon = Get-BaseIcon
    $resources.Push($script:BaseIcon)
    $script:GreenIcon = New-StatusIcon $script:BaseIcon ([System.Drawing.Color]::FromArgb(34, 197, 94))
    $resources.Push($script:GreenIcon)
    $script:RedIcon = New-StatusIcon $script:BaseIcon ([System.Drawing.Color]::FromArgb(239, 68, 68))
    $resources.Push($script:RedIcon)

    $script:NotifyIcon = New-Object System.Windows.Forms.NotifyIcon
    $resources.Push($script:NotifyIcon)

    $script:Menu = New-Object System.Windows.Forms.ContextMenuStrip
    $resources.Push($script:Menu)
    $script:Menu.ShowImageMargin = $false
    $script:StatusPanel = New-Object System.Windows.Forms.TableLayoutPanel
    $script:StatusPanel.AutoSize = $true
    $script:StatusPanel.AutoSizeMode = [System.Windows.Forms.AutoSizeMode]::GrowAndShrink
    $script:StatusPanel.ColumnCount = 2
    $script:StatusPanel.RowCount = 1
    $script:StatusPanel.Margin = New-Object System.Windows.Forms.Padding(0)
    $script:StatusPanel.Padding = New-Object System.Windows.Forms.Padding(0)
    $script:StatusPanel.RowStyles.Add((New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, 20))) | Out-Null
    $script:StatusPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null
    $script:StatusPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize))) | Out-Null

    $script:StatusPrefixLabel = New-Object System.Windows.Forms.Label
    $script:StatusPrefixLabel.AutoSize = $true
    $script:StatusPrefixLabel.Anchor = [System.Windows.Forms.AnchorStyles]::Left
    $script:StatusPrefixLabel.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 0)
    $script:StatusPrefixLabel.Padding = New-Object System.Windows.Forms.Padding(0)
    $script:StatusPrefixLabel.Text = "Status: "
    $script:StatusPrefixLabel.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft

    $script:StatusValueLabel = New-Object System.Windows.Forms.Label
    $script:StatusValueLabel.AutoSize = $true
    $script:StatusValueLabel.Anchor = [System.Windows.Forms.AnchorStyles]::Left
    $script:StatusValueLabel.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 0)
    $script:StatusValueLabel.Padding = New-Object System.Windows.Forms.Padding(0)
    $script:StatusValueLabel.Text = "Running"
    $script:StatusValueLabel.Font = New-Object System.Drawing.Font($script:StatusValueLabel.Font, [System.Drawing.FontStyle]::Bold)
    $resources.Push($script:StatusValueLabel.Font)
    $script:StatusValueLabel.TextAlign = [System.Drawing.ContentAlignment]::MiddleLeft

    [void]$script:StatusPanel.Controls.Add($script:StatusPrefixLabel, 0, 0)
    [void]$script:StatusPanel.Controls.Add($script:StatusValueLabel, 1, 0)
    $script:StatusItem = New-Object System.Windows.Forms.ToolStripControlHost($script:StatusPanel)
    $script:StatusItem.Margin = New-Object System.Windows.Forms.Padding(0, 1, 0, 1)
    $script:StatusItem.Padding = New-Object System.Windows.Forms.Padding(0)
    $script:NextRunItem = New-Object System.Windows.Forms.ToolStripMenuItem("Next run: 60s")
    $script:NextRunItem.Enabled = $false
    $script:LastRunItem = New-Object System.Windows.Forms.ToolStripMenuItem("Last run: never")
    $script:LastRunItem.Enabled = $false
    $script:StartStopItem = New-Object System.Windows.Forms.ToolStripMenuItem("Stop")
    $script:RunOnceItem = New-Object System.Windows.Forms.ToolStripMenuItem("Run Once Now")
    $script:RestartItem = New-Object System.Windows.Forms.ToolStripMenuItem("Restart")
    $script:ExitItem = New-Object System.Windows.Forms.ToolStripMenuItem("Exit")

    $script:StartStopItem.Add_Click({
        $script:IsRunning = -not $script:IsRunning
        Reset-Schedule
        Update-Tray
    })

    $script:RunOnceItem.Add_Click({
        Invoke-PresenceTap
        Reset-Schedule
    })

    $script:ExitItem.Add_Click({ Exit-App })
    $script:RestartItem.Add_Click({ Restart-App })

    [void]$script:Menu.Items.Add($script:StatusItem)
    [void]$script:Menu.Items.Add($script:NextRunItem)
    [void]$script:Menu.Items.Add($script:LastRunItem)
    [void]$script:Menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void]$script:Menu.Items.Add($script:StartStopItem)
    [void]$script:Menu.Items.Add($script:RunOnceItem)
    [void]$script:Menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void]$script:Menu.Items.Add($script:RestartItem)
    [void]$script:Menu.Items.Add($script:ExitItem)
    $script:NotifyIcon.ContextMenuStrip = $script:Menu
    $script:Menu.Add_Opening({
        Apply-SystemMenuTheme
        Update-RunTimes
    })
}

function Initialize-Timers {
    $script:Timer = New-Object System.Windows.Forms.Timer
    $resources.Push($script:Timer)
    $script:Timer.Interval = $script:IntervalSeconds * 1000
    $script:Timer.Add_Tick({
        if (-not $script:Timer.Enabled) { return }
        $script:Elapsed.Restart()
        Invoke-PresenceTap
        if ($script:Menu.Visible) { Update-RunTimes }
    })

    # Only refresh the countdown while someone can see it.
    $script:Countdown = New-Object System.Windows.Forms.Timer
    $resources.Push($script:Countdown)
    $script:Countdown.Interval = 1000
    $script:Countdown.Add_Tick({ $script:NextRunItem.Text = Get-NextRunText })
    $script:Menu.Add_Opened({ if ($script:Timer.Enabled) { $script:Countdown.Start() } })
    $script:Menu.Add_Closed({ $script:Countdown.Stop() })

    $script:Session = [TagSession]::new()
    $resources.Push($script:Session)
    $script:Session.add_Changed({ Reset-Schedule })

    # Only active during a restart. The old tray stays usable until the new one is ready.
    $script:RestartTimer = [System.Windows.Forms.Timer]::new()
    $resources.Push($script:RestartTimer)
    $script:RestartTimer.Interval = 100
    $script:RestartTimer.Add_Tick({
        if ($script:Replacement.HasExited -or $script:RestartWatch.Elapsed.TotalSeconds -ge 15) {
            $script:RestartTimer.Stop()
            Clear-RestartHandles
            $script:RestartItem.Enabled = $true
        } elseif ($script:RestartReady.WaitOne(0)) {
            $script:RestartTimer.Stop()
            $script:HandOff = $true
            Exit-App
        }
    })
}

# The open handle reserves the name throughout a restart, including the handoff.
$mutexName = "Local\TeamsAlwaysGreen-BareBones"
$createdNew = $false
$instance = [System.Threading.Mutex]::new($false, $mutexName, [ref]$createdNew)
$restarting = $RestartId -ne [guid]::Empty
# Normal launches must be first. A replacement must find its parent.
if (($restarting -and $createdNew) -or (!$restarting -and !$createdNew)) {
    $instance.Dispose()
    return
}

$resources = [System.Collections.Generic.Stack[System.IDisposable]]::new()
$resources.Push($instance)
$script:RestartReady = $script:RestartGo = $script:Replacement = $null
$script:HandOff = $false

try {
    Initialize-WindowsTypes
    Initialize-Tray
    Initialize-Timers
    Update-Tray
    if ($restarting) {
        # Opening both events late prevents a delayed child taking over after timeout.
        $ready = $go = $null
        try {
            $ready = [Threading.EventWaitHandle]::OpenExisting("$mutexName-$RestartId-ready")
            $go = [Threading.EventWaitHandle]::OpenExisting("$mutexName-$RestartId-go")
            [void]$ready.Set()
            if (-not $go.WaitOne(20000)) { return }
        } catch [Threading.WaitHandleCannotBeOpenedException] {
            return
        } finally {
            if ($ready) { $ready.Dispose() }
            if ($go) { $go.Dispose() }
        }
    }
    Reset-Schedule
    $script:NotifyIcon.Visible = $true
    [System.Windows.Forms.Application]::Run()
} finally {
    # Dispose independently, even when initialization failed or a cleanup throws.
    while ($resources.Count) {
        try { $resources.Pop().Dispose() } catch {}
    }
    if ($script:HandOff) { [void]$script:RestartGo.Set() }
    Clear-RestartHandles
}
