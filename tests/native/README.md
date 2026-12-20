# Native Windows qualification

The portable package includes only the production EXE and the MIT license. The two test binaries run locally from a build with `BUILD_TESTING=ON`. See the [build instructions](../../README.md#development).

## Functional tests

```powershell
ctest --test-dir build/native -C Release --output-on-failure
```

- **unit** checks deadlines, held modifiers and both initial Scroll Lock states. It simulates each accepted prefix, blocked and transient recovery and a final key release. It also simulates 72 hours with 1 ms of delay per run and checks for skipped, early and overdue deliveries.
- **architecture** reads the PE header and requires AMD64. **reject_x86** checks rejection of a 32-bit Windows binary when available. GitHub Actions runs these checks and the unit suite. Both the install and packaging steps check the staged executable.
- **desktop** needs an unlocked interactive Windows session with Explorer running. It checks Microsoft Active Accessibility names and command states, countdown refresh and timer failure, font and timer cleanup over 40 menu cycles, duplicate startup, manual Stop, Run Once, keyboard recovery and delayed tray registration.
- Session tests verify a fresh minute after a pause and an unchanged deadline on duplicate unlock, reconnect and resume events. They exercise the five-second retry timer, recovery without a pause, wake while locked and the first manual request after unlocking a stopped app.
- Restart checks cover early failure, missing icon, timer failure, tray failure, timeout before and after tray transfer, cancellation by Stop and successful replacement in both running states. With a popup open, the tests check that the replacement answers Windows messages before taking ownership and that a timeout re-enables Restart in that same popup. The probe uses shortened timeouts for failure tests.
- During transfer the desktop test removes the replacement's icon, sends both windows the Explorer restart notification and checks registration directly with Windows. It covers immediate and delayed recovery, manual commands and stale timer messages. Failed restarts must preserve a future deadline, renew an expired deadline and respect a session lock.

The probe uses a different window class and single-instance name. Its keyboard path counts simulated batches. Only the probe includes test commands. The shipping app contains no test switch, measurement code, logging or network reporting.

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
