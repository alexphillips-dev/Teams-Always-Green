# Teams Always Green 2.1.0

The tray menu stays open while you control the schedule. A smooth countdown shows when the next run is due, and the app keeps status messages inside the menu.

## Download and upgrade

1. Download **Teams-Always-Green-v2.1.0-windows-x64.zip** and its matching SHA-256 file. [Verify the download](https://github.com/alexphillips-dev/Teams-Always-Green/wiki/Installation-and-upgrades) before extracting it.
2. Choose **Exit** on the old tray icon. Extract the ZIP and keep the included MIT license with the executable.
3. Open **Teams Always Green.exe**. If you moved the app, update any Windows Startup shortcut.

## Changes since v2.0.0

### Tray menu and countdown

- The compact menu uses smaller text, tighter spacing and a layout that follows the Windows theme and display scaling. High contrast uses Windows system colors.
- **Start**, **Stop** and **Run Once Now** keep the menu open. A double-click counts once. Click outside or press Escape to dismiss the menu.
- The progress bar moves smoothly between one-second updates. Animation runs only while the menu is open. If rendering fails, the countdown switches to text and retries animation on the next open.
- **Paused** appears in yellow and the bar freezes in place. Windows can pause the schedule during lock, sleep or a disconnected session. When the session becomes available again, a fresh minute starts. **Stop** keeps the schedule off until you choose **Start**.

### Silent operation and recovery

- The app uses no notification pop-ups, balloons, sounds, error dialogs or tray hover tips. Skipped runs leave **Last run** unchanged.
- If a partial key sequence cannot be completed, the app stops and closes the menu to prevent an accidental restart. **Check Scroll Lock** stays visible when you reopen it. Check your keyboard before choosing **Start**.
- If Explorer loses the tray icon, the app dismisses stale menus and holds manual and scheduled taps until registration succeeds. Retries back off to 30 seconds.
- If a restart fails, the original app restores the tray and offers **Retry Restart**. If a required scheduling, session or recovery timer fails, the app exits silently with code 1. A display timer failure leaves scheduling active.

### Build and reliability checks

- The resource compiler embeds the Windows manifest so builds work in checkout paths containing spaces and commas.
- GitHub checks strict MSVC builds on Windows Server 2022 and 2025, scheduling, x64 architecture, x86 rejection, notification APIs and checkout paths.
- Interactive tests cover tray registration, clean exit, keyboard and mouse controls, scaling, multiple monitors, session changes and recovery after failures. Short resource tests check startup time, memory, handles and graphics objects.

### Packaging and release process

- Package checks verify the executable version, release notes, ZIP contents, license, SHA-256 checksum, DLL imports and 256 KiB executable size limit.
- Pull requests to main require the Quality Gate and resolved conversations. Both branches block deletion and force pushes. Workflow syntax, Markdown and local links are checked on changes. External links and Dependabot updates run weekly.
- GitHub cancels superseded builds and retains artifacts for 14 days. The manual release workflow checks for duplicate versions and prepares a draft with the verified ZIP and checksum.

Microsoft Teams controls its own presence. The app cannot confirm a Teams status change.

---

# Teams Always Green 2.0.0

This is the first native Windows release. The portable x64 executable replaces the VBScript launcher and PowerShell runtime from v1.0.2. The 60-second interval and familiar tray controls remain.

## Download and upgrade

1. Use **Windows 10 version 1607 or later, or Windows 11, on x64**. Choose **Teams-Always-Green-v2.0.0-windows-x64.zip** under Assets. The source archives are for building the app.
2. Choose **Exit** on the old tray icon. Both versions use the same single-instance check.
3. Extract the ZIP and open **Teams Always Green.exe**. Replace any old Startup shortcut to the VBS file with a shortcut to the EXE.

The ZIP contains the EXE and the MIT license. Its companion `.sha256` file lets you [verify the download](https://github.com/alexphillips-dev/Teams-Always-Green/wiki/Installation-and-upgrades). The app includes its icon and C++ runtime. It needs no installer, scripting host, .NET runtime or administrator rights.

## Changes since v1.0.2

### Reliability and keyboard behavior

- Lock, disconnect and sleep pause automatic taps. Returning to an available session starts a full minute. Repeated notifications preserve the countdown. If Windows cannot confirm session state, the app pauses and retries while running and awake.
- The app sends two Scroll Lock taps together and skips them while Scroll Lock, Ctrl, Shift, Alt or either Windows key is held. **Last run** records only a complete sequence accepted by Windows.
- If Windows accepts only part of the sequence, the app tries to complete the remaining events. If recovery fails, it stops, disables **Run Once Now** and displays **Check Scroll Lock**. Check the key state before choosing **Start**.
- **Run Once Now** leaves a stopped schedule stopped. A successful **Restart** preserves Running, Stopped and any keyboard warning, and clears the last run time.

### Tray, timing and recovery

- The native menu supports Windows display scaling, light and dark themes, high contrast and accessible item names. The countdown refreshes only while the menu is open and active. If its display timer fails, **scheduled** indicates that the automatic timer remains active.
- Restart prepares the replacement before giving up the original icon. The app waits up to 15 seconds, keeps the menu responsive and allows **Stop** to cancel a pending restart.
- A failed transfer restores the original tray and preserves a future deadline. If it has passed, the app waits a full minute. Missed taps are never replayed.
- If Explorer restarts, even during a transfer, manual and automatic taps wait for confirmed tray registration. The app exits if it cannot restore the icon after bounded retries.
- The app reuses icon rendering resources, releases menu objects on close and avoids continuous session polling during normal operation. It still writes no application logs or settings, sends no telemetry and makes no network requests.

### Development and qualification

- The v1.0.3 reliability work and v1.0.4 performance qualification are included in this release. Both were development milestones. The [original scripts and measurements](https://github.com/alexphillips-dev/Teams-Always-Green/tree/v2.0.0/legacy/v1.0.4) remain available for comparison.
- New CMake and MSVC builds embed the version and license, check x64 architecture and create a ZIP with a SHA-256 checksum. Windows CI runs the automated unit and architecture checks and stages the portable files.
- A separate [native test suite](https://github.com/alexphillips-dev/Teams-Always-Green/blob/v2.0.0/tests/native/README.md) covers simulated keyboard failures, scheduling drift, startup and resource use, accessibility, session changes, Explorer recovery and restart failures. Test tools and legacy scripts stay out of the portable package.
- The README, issue forms and [wiki](https://github.com/alexphillips-dev/Teams-Always-Green/wiki) cover installation, upgrading, daily use and troubleshooting.

Scroll Lock can affect the foreground application. Teams determines presence independently. The tray reports local activity only.

[Full comparison from v1.0.2 to v2.0.0](https://github.com/alexphillips-dev/Teams-Always-Green/compare/v1.0.2...v2.0.0)
