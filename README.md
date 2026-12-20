<p align="center">
  <img src="assets/readme/banner.png" alt="Teams Always Green Banner" width="100%" />
</p>

<h1 align="center"><img src="assets/icons/Tray_Icon.ico" alt="" width="28" height="28"> Teams Always Green</h1>

<p align="center">
  <a href="https://github.com/alexphillips-dev/Teams-Always-Green/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/alexphillips-dev/Teams-Always-Green?label=Release&amp;color=6264A7&amp;logo=github&amp;style=flat-square"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/github/license/alexphillips-dev/Teams-Always-Green?label=License&amp;color=22C55E&amp;style=flat-square"></a>
  <a href="#requirements"><img alt="Windows 10 or 11" src="https://img.shields.io/badge/Windows-10_%7C_11-0078D4?style=flat-square"></a>
  <a href="#requirements"><img alt="Native x64" src="https://img.shields.io/badge/Native-x64-5391FE?style=flat-square"></a>
  <a href="#install-notes"><img alt="Portable" src="https://img.shields.io/badge/Portable-Yes-22C55E?style=flat-square"></a>
  <br>
  <a href="#what-it-does"><img alt="No application logs" src="https://img.shields.io/badge/App_Logging-None-22C55E?style=flat-square"></a>
  <a href="#what-it-does"><img alt="No app telemetry" src="https://img.shields.io/badge/Telemetry-None-22C55E?style=flat-square"></a>
  <a href="https://github.com/alexphillips-dev/Teams-Always-Green"><img alt="GitHub stars" src="https://img.shields.io/github/stars/alexphillips-dev/Teams-Always-Green?label=Stars&amp;color=EAB308&amp;logo=github&amp;style=flat-square"></a>
  <a href="https://github.com/alexphillips-dev/Teams-Always-Green/issues"><img alt="Open issues" src="https://img.shields.io/github/issues/alexphillips-dev/Teams-Always-Green?label=Issues&amp;color=6264A7&amp;style=flat-square"></a>
  <a href="https://github.com/alexphillips-dev/Teams-Always-Green/commits/main/"><img alt="Last commit on main" src="https://img.shields.io/github/last-commit/alexphillips-dev/Teams-Always-Green/main?label=Last%20Commit&amp;color=22C55E&amp;style=flat-square"></a>
</p>

Teams Always Green is a portable Windows tray app that periodically taps Scroll Lock during hands-off work. Teams controls its own presence status.

**[Download the Windows x64 release](https://github.com/alexphillips-dev/Teams-Always-Green/releases/latest)** · [Installation and upgrades](https://github.com/alexphillips-dev/Teams-Always-Green/wiki/Installation-and-upgrades) · [Wiki](https://github.com/alexphillips-dev/Teams-Always-Green/wiki) · [Troubleshooting](https://github.com/alexphillips-dev/Teams-Always-Green/wiki/Troubleshooting) · [Release notes](RELEASE_NOTES.md)

## Purpose

Teams Always Green is not designed for malicious use or to help anyone avoid work. It was created after experiencing a workplace where Microsoft Teams presence was treated as a proxy for productivity while working from home. Even when the work was getting done, an automatic `Away` status could lead to unnecessary questions or assumptions. This app is meant to reduce that kind of false signal by keeping presence steady during legitimate work, meetings, reading, calls, and other hands-off tasks.

## What It Does

- Runs from the Windows notification area. A green dot means running and a red dot means stopped.
- Schedules a pair of Scroll Lock taps every 60 seconds. Sending both taps together preserves the original toggle state when Windows accepts the full sequence.
- Skips a tap while Scroll Lock, Ctrl, Shift, Alt or a Windows key is held down. Applications that respond to Scroll Lock may still react to the taps.
- If Windows accepts only part of a sequence, the app tries to finish the remaining events. If recovery fails, the app stops, disables Run Once Now and shows **Check Scroll Lock**. Check your keyboard state before selecting **Start**. Windows can block even a final key release.
- Pauses on lock, disconnect or sleep. After the session resumes, the next automatic tap is a full minute away. Repeated unlock, reconnect and resume notifications leave the countdown alone. A manual Stop stays in effect.
- If session notifications are unavailable, the running app retries registration and checks session state every five seconds. An unknown state pauses the schedule. Returning from a pause starts a fresh minute. Restoring notifications during uninterrupted use preserves the existing countdown.
- Restores the tray icon after Explorer restarts, including during an app restart. Manual and automatic taps wait until Windows confirms the icon is registered. Only one instance runs per Windows session.
- Keeps the last successful run in memory. The app writes no logs, configuration files or history, sends no telemetry and makes no network requests.

## Requirements

Windows 10 version 1607 or later, or Windows 11, on x64. The native executable includes its icon and C++ runtime. It runs as the current user without PowerShell, VBScript, .NET, a separate runtime installer or administrator rights.

## Run

1. If you already run v1.x, right-click its tray icon and choose **Exit**. Both versions share the single-instance check.
2. Download **Teams-Always-Green-v2.0.0-windows-x64.zip** from [v2.0.0](https://github.com/alexphillips-dev/Teams-Always-Green/releases/tag/v2.0.0) and extract it. The matching `.sha256` file is available for [verification](https://github.com/alexphillips-dev/Teams-Always-Green/wiki/Installation-and-upgrades). Keep the license with any copy you redistribute.
3. Double-click **Teams Always Green.exe**. The app starts running in the notification area.

The [Windows x64 workflow](https://github.com/alexphillips-dev/Teams-Always-Green/actions/workflows/native.yml) builds the portable package. For a development build, select a successful run on `dev` and download the **Teams-Always-Green-windows-x64** artifact. The source archive contains build inputs. See [Development](#development) to compile it locally.

## Usage

Right-click the tray icon to open the menu.

| Item | Behavior |
| --- | --- |
| Status | Shows Running or Stopped. |
| Next run | Counts down only while the menu is open. If Windows cannot start the display timer, “scheduled” means the automatic schedule is still active. |
| Last run | Shows when Windows last accepted a complete tap sequence, including a successful recovery. The app cannot verify Teams presence. |
| Start / Stop | Enables or disables automatic tapping. |
| Run Once Now | Checks availability when session notifications are unavailable, then attempts one tap sequence if the session is active. Restarts the minute interval if running and leaves a stopped schedule stopped. |
| Restart | Preserves Running or Stopped and clears Last Run on success. The original process waits up to 15 seconds for the replacement to take over. If you reopen the menu, the transfer waits for you to close it. On failure the original app restores the tray and keeps the next scheduled time. If that time has passed, the countdown starts at 60 seconds when the tray returns. |
| Exit | Removes the icon and closes the app. |

## Install Notes

The executable can run on its own. For optional startup with Windows, put a shortcut to it in `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`. Replace any old shortcut to the VBScript launcher. The app does not register itself for startup.

To uninstall, exit from the tray and remove the executable and any shortcut you created.

## Development

Install Visual Studio 2022 or newer with the MSVC x64 build tools and Windows SDK, plus CMake 3.24 or newer with support for your Visual Studio version. Use a Git checkout and an unlocked interactive Windows desktop to run the full tests.

```powershell
cmake -S . -B build/native -A x64 -DBUILD_TESTING=ON
cmake --build build/native --config Release --parallel
ctest --test-dir build/native -C Release --output-on-failure
cmake --install build/native --config Release --prefix dist
cpack --config build/native/CPackConfig.cmake -C Release -B build/packages
```

The portable files appear in `dist`. CPack creates the ZIP and its SHA-256 checksum in `build/packages`. Installation and packaging verify the executable's x64 machine type. To build just the application, omit `-DBUILD_TESTING=ON` in a fresh build directory. The [native test guide](tests/native/README.md) covers the separate simulated-input build and resource measurements. The original [v1.0.4 scripts and baseline](legacy/v1.0.4/tests/performance/README.md) remain in the Git checkout for comparison. Neither test files nor legacy scripts ship in the native package.

## License

MIT License. See [LICENSE](LICENSE).
