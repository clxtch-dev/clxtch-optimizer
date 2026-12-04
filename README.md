# clxtch Optimizer 0.1.2

**clxtch Optimizer** is a Windows desktop utility for checking system health, cleaning caches, changing backed-up performance settings, and managing logon startup entries. It uses Python and CustomTkinter with Windows APIs for system operations.

## Run on Windows

Clone the repository or download the source as a ZIP. Follow the build steps below, then open **clxtch_Optimizer.exe** and approve the Windows administrator prompt. If you enter credentials for a different account, the app uses that account’s profile for current-user settings, startup entries, browser caches, and the Recycle Bin.

Use 64-bit Windows 10 or 11 and 64-bit Python. Available tweaks depend on the Windows edition, policies, and hardware.

## Features

| Tab | What it does |
| --- | --- |
| **System Dashboard** | Refreshes CPU, RAM, C: free space, and uptime every 1.5 seconds. Shows Windows version, CPU, GPU, and RAM. Smart Boost cleans eligible temp files, purges the standby memory list, and flushes the DNS resolver cache. |
| **RAM & CPU** | Finds apps by name or PID and sorts them by CPU or RAM. Select multiple processes to apply CPU caps, lower CPU priority, trim working sets, or restore managed settings. Purge the system standby list on demand. |
| **Junk & Cache Cleaner** | Scans Windows and user temp, the Windows Update download cache, Prefetch, Chrome, Edge, Brave, Firefox, and the Recycle Bin. Clean Selected requires a scan and confirmation. |
| **Performance & Registry Tweaks** | Creates and verifies a System Restore point on request. Reads and toggles Ultimate Performance, diagnostic telemetry and DiagTrack, background apps, Game DVR, and network timing. Offers a separate DNS flush and Winsock reset. |
| **Startup & Services Manager** | Reads current-user Run entries and both machine registry views on 64-bit Windows. Moves disabled entries to an optimizer backup key, preserving each name, value, and registry type. Shows the status of DiagTrack and services that can hold the update cache open. |
| **Activity Console** | Displays the latest 2,500 log lines for this session, including deleted file paths, bytes released, skipped files, and Windows errors. |

### Cleanup scope

The preview counts eligible files and sums their allocated bytes at scan time. Windows supplies the Recycle Bin item count and byte total across drives. The actual free-space change can differ because Windows and other processes continue writing to disk and the file system tracks its own metadata. The cleaner reopens and verifies each file before deletion and skips changed, busy, read-only, and multiply linked files. It skips symbolic links and junctions and leaves cache directory structures in place.

Temp cleanup covers Windows Temp and the normal current-user Temp folder. A custom `%TEMP%` also qualifies when it is a direct child of Local AppData and its name begins with `temp`. Eligible temp files must be older than 24 hours. Windows Update cache cleanup requires Windows Update, BITS, and Delivery Optimization to be stopped. If any of those services is active, that cache is skipped for the current operation. Browser cleanup targets recognized cache directories under default profile locations.

### RAM and CPU controls

- Sort by **CPU** or **RAM** and filter by name or PID. Ctrl-click to select separate rows or Shift-click to select a range. Refresh the table to take a new CPU and RAM sample.
- **Trim RAM** asks Windows to evict pages from each selected process's working set. The app keeps running and can reload the pages as needed. Activity shows the before and after for each process. **Purge standby RAM** clears the system standby list separately. [Microsoft EmptyWorkingSet documentation](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-emptyworkingset)
- **Set CPU cap** applies a Windows Job Object hard cap to each selected process and can cover child processes it starts afterward. Existing processes keep their own rows. Windows can reject limits for protected processes or incompatible jobs. [Microsoft CPU rate control documentation](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-jobobject_cpu_rate_control_information)
- **Lower priority** helps background apps yield CPU time when other apps need it. **Restore selected**, **Restore all apps**, or a normal Optimizer exit restores the settings Optimizer changed. Apps started by a lower-priority process can inherit its priority. If Optimizer is forced to close, restart affected apps to clear any settings still in effect. [Microsoft scheduling priorities documentation](https://learn.microsoft.com/en-us/windows/win32/procthread/scheduling-priorities)

### Performance and recovery

- Use **Create System Restore Point** before applying tweaks. Windows must have System Protection enabled and can limit how often a new checkpoint is created. The app reports a successful checkpoint after finding it in Windows System Restore. [Microsoft Checkpoint-Computer documentation](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/checkpoint-computer)
- Each toggle saves the previous Windows settings before making changes. Turn off a tweak applied by this app to restore the saved values. The app reports settings it finds already configured by another tool or Windows policy. Power plan availability varies by device. [Microsoft powercfg documentation](https://learn.microsoft.com/en-us/windows-hardware/design/device-experiences/powercfg-command-line-options)
- Diagnostic policy support varies by edition. Background-app and Game DVR settings depend on how the Windows version and installed apps honor the settings. [Microsoft diagnostic policy documentation](https://learn.microsoft.com/en-us/windows/privacy/configure-windows-diagnostic-data-in-your-organization)
- The network toggle writes legacy `TcpAckFrequency`, `TCPNoDelay`, and `NetworkThrottlingIndex` values. Their effect varies by Windows build, network interface, and application. A restart can be needed for system settings to take effect. Winsock reset is a separate confirmed repair action that can remove custom layered providers and requires a restart. [Microsoft TCP acknowledgment documentation](https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/registry-entry-control-tcp-acknowledgment-behavior) · [Microsoft Winsock documentation](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-winsock)
- The standby purge uses a Windows native memory-list command. Windows can refill the standby list as apps and the OS cache data.

## Build the executable

1. Install a Windows Python 3.10+ distribution with Tkinter. Python 3.12 is recommended for building.
2. Double-click **BUILD_EXE.bat**, or run it in Command Prompt. It creates `venv`, installs the dependencies, builds the one-file application with an administrator manifest, and moves it beside `main.py`.
3. Open **clxtch_Optimizer.exe**. For automated builds, run `BUILD_EXE.bat --no-pause`.

The batch launcher runs `scripts/build.ps1` using a process-scoped PowerShell execution policy. The build uses a temporary directory and embeds the app version in Windows file properties.

To run from source after building the environment, use this command:

    venv\Scripts\python.exe main.py

## Verify changes

Run the lint and Windows integration checks in the same environment:

    venv\Scripts\python.exe -m pip install -r requirements-dev.txt
    venv\Scripts\python.exe -m ruff check main.py optimizer tests
    venv\Scripts\python.exe -m unittest discover -s tests -v

The tests use disposable files, isolated registry keys, and a test process. GitHub Actions runs the tests on Python 3.10 and 3.12 and builds the Windows executable on 3.12.

## Source layout

| File | Responsibility |
| --- | --- |
| `main.py` | Startup, UAC elevation, and the application lifetime |
| `optimizer/ui.py` | Desktop tabs, background operation dispatch, and activity display |
| `optimizer/cleanup.py` | Cache scanning, file validation, and deletion |
| `optimizer/processes.py` | Process sampling, CPU caps, app priority, and RAM trimming |
| `optimizer/settings.py` | Reversible Windows settings and startup entries |
| `optimizer/windows.py` | Windows API bindings and command execution |
| `optimizer/monitor.py` | Live telemetry and hardware discovery |
| `optimizer/core.py` | App metadata and size formatting |
| `scripts/build.ps1` | PowerShell packaging with executable version metadata |

## Upload to GitHub

1. Install Git for Windows and configure your commit author. If using GitHub CLI, sign in with `gh auth login`.
2. Double-click **PUBLISH_GITHUB.bat** from the extracted project folder. It initializes `main` as needed and commits project files. An authenticated GitHub CLI can create the **public** `clxtch-optimizer` repository and push the commit.
3. Without GitHub CLI authentication, create an empty `clxtch-optimizer` repository on GitHub and paste its `https://github.com/USERNAME/clxtch-optimizer.git` URL at the prompt. If the project already has an `origin`, the script pushes to that remote.

The executable and build artifacts are ignored by Git.

## License

MIT License. Copyright © 2026 clxtch. All rights reserved. See [LICENSE](LICENSE).
