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

- Runs in the Windows notification area without pop-ups, notification sounds, tray balloons or hover tips. Green means running, red means stopped, and yellow means paused or waiting for a keyboard check. Open the menu for details.
- Schedules a pair of Scroll Lock taps every 60 seconds. Sending both taps together preserves the original toggle state when Windows accepts the full sequence.
- Skips a tap while Scroll Lock, Ctrl, Shift, Alt or a Windows key is held down. Applications that respond to Scroll Lock may still react to the taps.
- If Windows accepts only part of a sequence, the app tries to finish the remaining events. If recovery fails, the app stops, dismisses any open menu and disables Run Once Now. Reopen the menu and check your keyboard state before selecting **Start**. Windows can block even a final key release.
- Pauses on lock, disconnect or sleep. After the session resumes, the next automatic tap is a full minute away. Repeated unlock, reconnect and resume notifications leave the countdown alone. A manual Stop stays in effect.
- If session notifications are unavailable, the running app retries registration and checks session state every five seconds. An unknown state pauses the schedule. Returning from a pause starts a fresh minute. Restoring notifications during uninterrupted use preserves the existing countdown.
- If tray registration fails during an Explorer outage, the app closes the open menu and retries at intervals up to 30 seconds. Manual and automatic taps wait until the tray returns. Only one instance runs per Windows session.
- If Windows cannot start a required scheduling, session check or tray recovery timer, the app closes silently with exit code 1. Reopen the app to retry.
- Keeps the last successful run in memory. The app writes no logs, configuration files or history, sends no telemetry and makes no network requests.

## Requirements

Windows 10 version 1607 or later, or Windows 11, on x64. The native executable includes its icon and C++ runtime. It runs as the current user without PowerShell, VBScript, .NET, a separate runtime installer or administrator rights.

## Run

1. If you already run v1.x, right-click its tray icon and choose **Exit**. Both versions share the single-instance check.
2. Extract **Teams-Always-Green-v2.1.0-windows-x64.zip** from your local build. Published builds and matching SHA-256 files are available on the [releases page](https://github.com/alexphillips-dev/Teams-Always-Green/releases). Check the version before extracting. Keep the license with any copy you redistribute.
3. Double-click **Teams Always Green.exe**. The app starts running in the notification area.

The [Windows x64 workflow](https://github.com/alexphillips-dev/Teams-Always-Green/actions/workflows/native.yml) builds the portable package. For a development build, select a successful run on `dev` and download the **Teams-Always-Green-windows-x64** artifact. The source archive contains build inputs. See [Development](#development) to compile it locally.

## Usage

Right-click the tray icon to open the menu. Start, Stop and Run Once Now work in place. A double-click on one of these controls counts as a single action. Click outside or press Escape to dismiss the menu. Restart, Exit and a keyboard interruption close it.

**Paused** is automatic. Windows locking, sleep, a disconnected session or an unavailable session state can pause the timer. It starts a fresh minute when the session becomes available again. **Stop** turns off the schedule until you choose **Start**, even if the session locks and unlocks.

| Item | Behavior |
| --- | --- |
| Status | Shows Running, Paused or Stopped. A keyboard interruption also shows **Check Scroll Lock**. |
| Next run | The seconds count down while the menu is open. The standard progress bar moves smoothly, freezes in yellow when paused and starts a fresh minute on resume. If graphics fail, the menu switches to text updates once per second and retries animation on the next open. If the display timer fails, “scheduled” means the automatic schedule is still active. |
| Last run | Shows when Windows last accepted a complete tap sequence, including a successful recovery. The app cannot verify Teams presence. |
| Start / Stop | Enables or disables automatic tapping. |
| Run Once Now | Rechecks availability if needed, then attempts one tap sequence. Skipped attempts are silent and leave Last run unchanged. The interval restarts when running. A stopped schedule stays stopped. |
| Restart | Preserves Running or Stopped and clears Last run on success. The original process waits up to 15 seconds for the replacement, including any time the menu stays open. If the restart fails, the original app restores the tray and shows **Retry Restart** in the menu. Cancelling with Stop leaves the normal Restart label. |
| Exit | Removes the icon and closes the app. |

## Install Notes

The executable can run on its own. For optional startup with Windows, put a shortcut to it in `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`. Replace any old shortcut to the VBScript launcher. The app does not register itself for startup.

To uninstall, exit from the tray and remove the executable and any shortcut you created.

## Development

Install Visual Studio 2022 or newer with the MSVC x64 build tools and Windows SDK, plus CMake 3.24 or newer with support for your Visual Studio version. Use a Git checkout and an unlocked interactive Windows desktop to run the full tests.

```powershell
cmake -S . -B build/native -A x64 -DBUILD_TESTING=ON -DSTRICT_BUILD=ON
cmake --build build/native --config Release --parallel
ctest --test-dir build/native -C Release --output-on-failure
cmake --install build/native --config Release --prefix dist
cpack --config build/native/CPackConfig.cmake -C Release -B build/packages/current
./tests/native/VerifyPackage.ps1
```

The portable files appear in `dist`. CPack creates the ZIP and SHA-256 file in `build/packages/current`. Keep prior downloads separate from this directory. Installation and packaging verify the executable's x64 machine type. To build just the application, omit `-DBUILD_TESTING=ON` in a fresh build directory. See the [native test guide](tests/native/README.md) for the simulated-input test build. [Legacy scripts](legacy/v1.0.4/tests/performance/README.md) and test tools stay out of the portable package.

## GitHub checks

The Quality Gate requires both Windows builds, noninteractive tests, package verification, workflow linting, Markdown checks and local links. External links run weekly. Dependabot groups weekly action updates for dev. Build artifacts expire after 14 days.

To prepare an unpublished release, update VERSION, the download filename here and the first section of RELEASE_NOTES.md. After merging, run **Windows x64** on main with **Prepare a draft release** selected. The workflow rejects existing tags and releases and attaches the verified ZIP and checksum. Review the draft and [desktop checks](tests/native/README.md#desktop-qualification) before publishing manually.

## License

MIT License. See [LICENSE](LICENSE).
