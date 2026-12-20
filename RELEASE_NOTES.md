# Teams Always Green v2.0.0

Teams Always Green now runs as a portable native Windows x64 tray app. The ZIP includes the executable and the MIT license. The app needs Windows 10 version 1607 or later, or Windows 11. It requires no installer, PowerShell, VBScript or separate runtime.

## Upgrading from v1.x

1. Choose **Exit** on the old tray icon. Both versions share the same single-instance check.
2. Extract `Teams-Always-Green-v2.0.0-windows-x64.zip` and open **Teams Always Green.exe**.
3. If you previously created a startup shortcut, replace the old VBScript shortcut with one pointing to the executable.

## Changes

- The app pauses during lock, disconnect and sleep. Returning to an available session starts a fresh minute. Duplicate Windows notifications preserve the countdown.
- Restart preserves a manual Stop. If the replacement fails, the original app keeps its next scheduled time or starts a fresh minute if that time has passed.
- If Explorer restarts during the transfer, taps wait for Windows to confirm the tray icon is registered again.
- The tray menu exposes readable names to accessibility tools and releases its fonts and brush when closed.
- If Windows accepts only part of a Scroll Lock sequence and recovery fails, the app stops. Check the keyboard state before choosing **Start**.

The app writes no application logs and sends no telemetry. Other applications can react to Scroll Lock. Teams determines presence independently.
