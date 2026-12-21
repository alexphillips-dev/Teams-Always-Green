# Native Windows qualification

The portable package includes only the production EXE and the MIT license. The test binaries run locally from a build with `BUILD_TESTING=ON`. See the [build instructions](../../README.md#development).

## Functional tests

```powershell
ctest --test-dir build/native -C Release --output-on-failure
```

- **unit** checks deadlines, held modifiers and both initial Scroll Lock states. It simulates each accepted prefix, blocked and transient recovery and a final key release. It also simulates 72 hours with 1 ms of delay per run and checks for skipped, early and overdue deliveries.
- **architecture** reads the PE header and requires AMD64. **reject_x86** checks rejection of a 32-bit Windows binary when available. GitHub Actions runs these checks and the unit suite. Both the install and packaging steps check the staged executable.
- **quiet_ui** checks native source files for explicit Windows notification, sound and dialog APIs. **checkout_path** builds and stages the application under a path containing a comma and a space and checks for both the execution level and DPI settings in the executable.
- **desktop** needs an unlocked interactive Windows session with Explorer running. CI runs it when the runner has an interactive Explorer shell. It verifies accessible names, in-place left and right clicks, double-click suppression, keyboard commands, focus during keyboard interruption, paused progress across menu reopens, animation, resume timing, forced high contrast, simulated 100–200% DPI, screen edges, cache cleanup and silent skipped runs. Keyboard input is simulated.
- Tray loss tests exercise an open menu with both a future and an expired deadline. They verify dismissal, countdown cleanup, input suppression and recovery after 20 registration failures.
- Timer tests check exit code 1 for failures of the scheduling, session polling and tray recovery timers. Those failures are silent. The display timer is optional and its failure does not stop scheduling.
- When Direct2D is active the graphics test forces a frame failure, checks the slower fallback timer and paused label, then reopens the popup and verifies that animation returns.
- Session tests verify a fresh minute after a pause and an unchanged deadline on duplicate unlock, reconnect and resume events. They exercise the five-second retry timer, recovery without a pause, wake while locked and the first manual request after unlocking a stopped app.
- Restart checks cover startup failure, missing icons, timer or tray failure, timeouts on both sides of the tray transfer, manual cancellation and successful replacement. A failed attempt changes the menu command to Retry Restart. Stop cancels without changing that label to a retry. The probe uses shortened timeouts for failure tests.
- During transfer the desktop test removes the replacement's icon, sends both windows the Explorer restart notification and checks registration directly with Windows. It covers immediate and delayed recovery, manual commands and stale timer messages. Failed restarts must preserve a future deadline, renew an expired deadline and respect a session lock.

The probe uses a different window class and single-instance name. Its keyboard path counts simulated batches. Only the probe includes test commands. The shipping app contains no test switch, measurement code, logging or network reporting.

## Desktop qualification

Use `ctest --test-dir build/native -C Release -LE interactive --output-on-failure` on headless systems. After packaging, run `./tests/native/Desktop.ps1` on an unlocked desktop. The script runs the interactive tests and checks tray registration, responsiveness and clean exit of the packaged app. It skips launch when an instance already exists. GitHub reports a skip when no interactive Explorer session is available.

The resources test allows a median startup of one second over 11 launches. After warmup it checks for sustained growth above 12 MiB private memory, 16 handles or four GDI or USER objects. Package verification limits the executable to 256 KiB and checks its DLL imports, metadata, architecture, license, ZIP contents and checksum.

## Performance tests

Keep the session unlocked and the test menu closed. Run only one copy of the suite at a time.

```powershell
$bin = (Resolve-Path 'build/native/Release').Path
& "$bin\tag_tests.exe" "$bin\tag_probe.exe" 125
```

The last argument is the running window in seconds, from 65 to 604800. Use 259200 for a 72-hour running trial on a dedicated test machine. Allow extra time for the other phases.

1. Start and exit 100 fresh processes. Measure launch to first responsive, initialized tray and check release of the single-instance handle.
2. Measure the running state at the normal 60-second interval.
3. Stop the schedule for 75 seconds and check for zero batches.
4. Set the test timer to 10 ms and exercise it for 180 seconds. Actual delivery depends on Windows timer resolution.

Each timed trial uses a fresh process, a three-second warmup and five-second sampling. Batch counts include warmup. CPU is process CPU time as a fraction of one logical processor. A zero reading means no measurable increment. Private memory is committed private bytes. Resident memory is the working set and includes shared pages. The parent reports start, end and sampled peak values to the console. Peaks between samples can be missed.

For normal operation, the probe compares each simulated batch with the first scheduled deadline or the previous delivery plus 60 seconds. It reports cumulative drift, maximum single delay and missed intervals. Each full interval of lateness counts as a miss. A pending final delivery has one second of grace at the measurement boundary. Early, missing or extra batches and interrupted trials fail the check. Small delays can accumulate across a long trial without a missed interval. The simulated unit test does not replace an uninterrupted 72-hour desktop trial.

## Initial v2.0.0 development baseline (00286a0)

These local x64 Release measurements are from one Windows 11 machine. The [v1.0.4 results](../../legacy/v1.0.4/tests/performance/README.md) include the PowerShell test fixture and exclude the VBScript launcher. The native probe uses a separate parent process for sampling. Startup endpoints and test overhead differ.

| Measure | v1.0.4 x64 | v2.0.0 x64 |
| --- | ---: | ---: |
| Clean launch and exit trials | 10 of 10 | 100 of 100 |
| Median startup | 1,007 ms | 66.91 ms |
| 125-second running trial | 2 batches | 2 batches |
| Private memory at end | 92.46 MiB | 1.55 MiB |
| Peak working set | 120.38 MiB | 11.90 MiB |
| Handle count at end | 675 | 147 |
| GDI objects | 23 | 10 |
| USER objects | 18 | 6 |
| CPU time during running trial | 0 ms measured | 0 ms measured |
| Batches while stopped for 75 seconds | 0 | 0 |

The native startup range was 59.63–87.75 ms with a 77.13 ms 95th percentile. Startup, private memory, graphics counts and executable size met the original goals. Working set and process handles exceeded the proposed targets of 10 MiB and 100 handles. Both remained stable during the normal observation window.

The 180-second stress trial completed 11,681 simulated batches including warmup. Private memory went from 1.641 to 1.551 MiB and peak working set reached 11.934 MiB. Handles stayed at 147, GDI objects at 10 and USER objects at 6. CPU time was 390.625 ms, about 0.217% of one logical processor. This run did not cover 72 hours of wall-clock operation.

For release acceptance, also exercise a physical keyboard, foreground apps that use Scroll Lock, sleep, lock, remote sessions, Explorer restart, light and dark modes and monitor scaling. Check actual Teams behavior separately. Simulated batches cannot establish Teams presence or long-term stability.
