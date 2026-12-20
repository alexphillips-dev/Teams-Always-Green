<p align="center">
  <img src="assets/readme/banner.png" alt="Teams Always Green Banner" width="100%" />
</p>

<h1 align="center"><img src="assets/icons/Tray_Icon.ico" alt="" width="28" height="28"> Teams Always Green</h1>

<p align="center">
  <a href="https://github.com/alexphillips-dev/Teams-Always-Green/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/alexphillips-dev/Teams-Always-Green?label=Release&amp;color=6264A7&amp;logo=github&amp;style=flat-square"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/github/license/alexphillips-dev/Teams-Always-Green?label=License&amp;color=22C55E&amp;style=flat-square"></a>
  <a href="#requirements"><img alt="Windows 10 or 11" src="https://img.shields.io/badge/Windows-10_%7C_11-0078D4?style=flat-square"></a>
  <a href="#requirements"><img alt="Windows PowerShell 5.1" src="https://img.shields.io/badge/PowerShell-5.1-5391FE?style=flat-square"></a>
  <a href="#install-notes"><img alt="Portable" src="https://img.shields.io/badge/Portable-Yes-22C55E?style=flat-square"></a>
  <br>
  <a href="#what-it-does"><img alt="No application logs" src="https://img.shields.io/badge/App_Logging-None-22C55E?style=flat-square"></a>
  <a href="#what-it-does"><img alt="No app telemetry" src="https://img.shields.io/badge/Telemetry-None-22C55E?style=flat-square"></a>
  <a href="https://github.com/alexphillips-dev/Teams-Always-Green"><img alt="GitHub stars" src="https://img.shields.io/github/stars/alexphillips-dev/Teams-Always-Green?label=Stars&amp;color=EAB308&amp;logo=github&amp;style=flat-square"></a>
  <a href="https://github.com/alexphillips-dev/Teams-Always-Green/issues"><img alt="Open issues" src="https://img.shields.io/github/issues/alexphillips-dev/Teams-Always-Green?label=Issues&amp;color=6264A7&amp;style=flat-square"></a>
  <a href="https://github.com/alexphillips-dev/Teams-Always-Green/commits/main/"><img alt="Last commit on main" src="https://img.shields.io/github/last-commit/alexphillips-dev/Teams-Always-Green/main?label=Last%20Commit&amp;color=22C55E&amp;style=flat-square"></a>
</p>

Teams Always Green is a bare-bones Windows tray app that keeps Microsoft Teams presence active by periodically tapping Scroll Lock without leaving Scroll Lock enabled.

## Purpose

Teams Always Green is not designed for malicious use or to help anyone avoid work. It was created after experiencing a workplace where Microsoft Teams presence was treated as a proxy for productivity while working from home. Even when the work was getting done, an automatic `Away` status could lead to unnecessary questions or assumptions. This app is meant to reduce that kind of false signal by keeping presence steady during legitimate work, meetings, reading, calls, and other hands-off tasks.

## What It Does

- Runs quietly from the Windows notification area.
- Shows a green tray icon while running and a red tray icon while stopped.
- Provides a right-click tray menu for status, next run, last run, Start/Stop, Run Once Now, Restart, and Exit.
- Schedules a pair of Scroll Lock taps every 60 seconds while running. The countdown refreshes once per second only while the tray menu is open.
- Skips a tap if Scroll Lock, Ctrl, Shift, Alt, or a Windows key is held down. The two taps are sent together to preserve the original Scroll Lock state.
- Pauses during sleep, session lock, or disconnection. Once the session is available again, the app waits a full minute before the next automatic tap. A manual Stop stays in effect.
- Keeps run times in memory and writes no application logs.
- Sends no application telemetry.

## Requirements

- Windows 10 or Windows 11
- Windows PowerShell 5.1

## Run

Double-click:

```text
Teams Always Green.VBS
```

That launcher starts the PowerShell tray app hidden, with no console window.

Extract the entire ZIP first. If Windows marks the unsigned PowerShell script as downloaded, the launcher asks whether to unblock that file and run it. Choose **Yes** only after reviewing the script and trusting its source. **No** leaves it blocked and exits. Approval applies to that copy of the script. A fresh download may prompt again. The launcher leaves PowerShell execution policies unchanged.

To run it directly from PowerShell:

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "app\runtime\Teams Always Green.ps1"
```

## Usage

Right-click the tray icon:

- `Status`: shows whether the app is running or stopped.
- `Next run`: shows the countdown until the next automatic tap.
- `Last run`: shows the last time Windows accepted the complete tap sequence. The app does not read Teams presence.
- `Start` / `Stop`: enables or disables automatic tapping.
- `Run Once Now`: performs one immediate tap.
- `Restart`: starts a replacement and keeps the current app running if the replacement fails to initialize within 15 seconds.
- `Exit`: closes the tray app.

## Install Notes

There is no installer in this bare-bones version. Keep the folder wherever you want to run it from and launch `Teams Always Green.VBS`.

To start with Windows, create a shortcut to `Teams Always Green.VBS` in:

```text
%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup
```

## Files

```text
Teams Always Green\
  Teams Always Green.VBS
  app\
    runtime\
      Teams Always Green.ps1
  assets\
    icons\
      Tray_Icon.ico
    readme\
      banner.png
  LICENSE
  README.md
  VERSION
```

## Development

The [Windows performance tests](https://github.com/alexphillips-dev/Teams-Always-Green/tree/dev/tests/performance) measure startup, CPU, memory, handles and graphics resources. They run separately from the app and simulate keyboard input without sending keystrokes. Use a Git checkout to run them.

## Uninstall

1. Exit the app from the tray icon.
2. Delete the app folder.
3. If you added a Startup shortcut, delete that shortcut.

## License

MIT License. See `LICENSE`.
