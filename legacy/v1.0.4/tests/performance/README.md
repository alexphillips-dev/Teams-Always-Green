# Tray performance qualification

Run this from the repository root on an unlocked Windows desktop. Keep the test tray menu closed and the machine awake. The test uses Windows PowerShell 5.1 and built-in Windows APIs. It needs no administrator rights, external packages or Teams account.

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -Command "& '.\tests\performance\Measure-Tray.ps1' | ConvertTo-Json -Depth 5"
```

The standard run takes about five minutes. The console prints one summary after all trials complete. A trial failure stops the run with a nonzero exit code. On 64-bit Windows, run the same suite under 32-bit Windows PowerShell with this command.

```powershell
& "$env:windir\SysWOW64\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -Command "& '.\tests\performance\Measure-Tray.ps1' | ConvertTo-Json -Depth 5"
```

For a longer observation, set the number of seconds explicitly. This example measures the running state for one hour and samples every 15 seconds.

```powershell
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -Command "& '.\tests\performance\Measure-Tray.ps1' -Launches 10 -RunningSeconds 3600 -SampleSeconds 15 | ConvertTo-Json -Depth 5"
```

## What runs

Each trial starts a separate Windows PowerShell process. A temporary notification icon appears as **Tray performance test**. The worker parses an in-memory copy of the runtime using the original path so it loads the real icon. It isolates the single-instance handle, disables Restart and substitutes counters for the keyboard APIs. The tests never send keys or read keyboard state. A changed source pattern stops the test before it starts the tray.

| Trial | Default | Check |
| --- | --- | --- |
| Launch | 5 fresh processes | Time from process launch to the first idle event of the WinForms message loop. Each instance exits through the menu handler. |
| Running | 125 s | Keep the menu closed and use the normal 60-second schedule. Check the simulated batch count against the expected cadence. |
| Stopped | 30 s | Use the Stop menu action. Confirm the schedule and countdown are disabled and no batches occur. |
| Stress | 90 s | Shorten only the test timer interval to 10 ms. Require at least ten simulated batches per measured second. |

Use `-Launches`, `-RunningSeconds`, `-StoppedSeconds`, `-StressSeconds` and `-SampleSeconds` to change the defaults. Timed trials have a three-second warmup and approximately two seconds of shutdown margin. The simulated batch count includes those five seconds. The worker has a single test deadline timer. A session transition, opening the menu, early exit, a missing graphics count, or failed cleanup invalidates a trial. Every shutdown checks icon disposal, menu disposal, native window destruction and release of the single-instance handle.

## Reading the results

- Startup includes PowerShell, test setup, runtime compilation, tray initialization and first idle. It excludes VBScript launcher checks. Each launch uses a new process but may benefit from Windows file caching.
- The parent samples the worker every five seconds by default. CPU is the change in process CPU time divided by elapsed time, expressed as a percentage of one logical processor. A zero reading means no measurable CPU increment during that window.
- Private memory is committed private bytes. Working set includes shared resident pages. Both use MiB and include the PowerShell host and test fixture.
- Handles, GDI objects and USER objects are separate counts. Start, end, sampled peak and end-minus-start are reported for each resource. Short spikes can fall between samples.
- Compare like architectures and settings under similar load. Look for repeated growth across longer runs, especially in handles and graphics objects. The suite checks behavior and counter availability. It records a baseline without imposing machine-specific speed or memory limits.
- Accelerated ticks exercise the scheduled path repeatedly. They cannot establish long-term stability, actual keyboard behavior or Teams presence.

No results are saved by the suite. The application has no dependency on this directory. Git archives exclude the test harness.

## v1.0.4 baseline

The runtime is unchanged from v1.0.3. These measurements came from one Windows 11 machine running Windows PowerShell 5.1. The two architectures ran in separate processes with overlapping observation windows. Use these numbers as reference points for future measurements on comparable systems.

| Measure | 64-bit | 32-bit |
| --- | ---: | ---: |
| Successful launch and shutdown cycles | 10 of 10 | 5 of 5 |
| Median startup | 1.007 s | 1.691 s |
| Startup range | 0.958–1.039 s | 1.674–2.081 s |
| Running, 125 s | 2 batches | 2 batches |
| CPU time during running window | 0 ms measured | 15.625 ms |
| CPU as a fraction of one core | 0% measured | 0.0125% |
| Private MiB, start to end | 92.30 to 92.46 | 54.14 to 52.37 |
| Peak working set, MiB | 120.38 | 83.50 |
| Handles, start to end | 687 to 675 | 704 to 677 |
| GDI and USER objects, unchanged | 23 and 18 | 23 and 19 |
| Stopped, 30 s | 0 batches | 0 batches |
| Stress, 90 s | 6,064 batches | 6,059 batches |
| Private MiB change during stress | +8.15 | -3.66 |

The 64-bit run used `-Launches 10`. All other settings were the defaults. A separate 75-second stopped trial also produced zero batches. An earlier 185-second running trial on 64-bit Windows PowerShell used 46.875 ms of CPU time (0.0253% of one core) and completed three batches. The short observation windows and CPU timer resolution limit the precision of idle readings.

### Extended stress observation

Two 90-second 64-bit stress trials showed private memory increases of 7.91 and 8.15 MiB. A separate 180-second trial completed 11,807 simulated batches. The parent observed private memory every five seconds during this trial.

| Elapsed time | Private MiB |
| ---: | ---: |
| 0 s | 103.00 |
| 15 s | 111.65 |
| 60 s | 110.83 |
| 90 s | 111.08 |
| 180 s | 111.65 |

The largest increase occurred in the first 15 seconds. Private memory rose by 0.57 MiB over the final 90 seconds and ended at the earlier peak. Handles fell from 665 to 632. GDI and USER counts stayed at 23 and 19. These measurements leave long-term memory behavior open. No 72-hour wall-clock trial was performed.
