# Native Windows development host

This is a development entry point, not a standalone installer. Use an isolated
Windows 11 x64 VM, an installed Repeater wheel with the paired Core and WebUI,
and an unused loopback port 8000. Do not use a live node's data directory.

## Running the tray

Generate icons on the build machine with Pillow (tested with 13.0.0):

```text
python packaging/windows/build_icons.py <RepeaterUI-checkout> <icons-directory>
```

Copy the five ICOs together. From the installed runtime on the operator's own
non-elevated Windows desktop, use absolute paths, for example:

```powershell
& $pythonw -I -B -m repeater.windows_host.desktop --icons $icons --data-dir $data --open
```

The default data directory is `%ProgramData%\openHop\Repeater`. For development
use a new private directory writable by the intended host account. Do not share
that directory with a separate operator account. The tray asks the desktop
supervisor to run the existing engine; it does not load the config or open a
radio. `--open` requests browser launch. The command checks both the local pipe
owner and the worker listening on loopback before handing off the URL. A second
tray launch asks the existing tray in this session to open the WebUI.

For a separately registered service, add `--service-name <name>` to the tray
command, using the same absolute data path as the service. This attaches without
starting another engine. Service mode expects a dedicated `NT SERVICE\<name>`
account. In the **SCM registration**, use the installed console interpreter with
`-I -B -m repeater.windows_host.service --service-name <name> --data-dir <path>
--operator-sid <SID>`. The SID names one Windows user, not a group. With no SID
there is no additional operator grant. The local pipe grants status and mode
changes, not service control, WebUI login, or access to secrets. Start, stop
and restart use the caller's Windows service rights; a restart needs both start
and stop rights. Do not run the tray as administrator to work around a denial.

## State and recovery

- **Exit Tray** leaves the service running. **Exit openHop** stops the desktop
  host. Stop leaves the tray available for Start. Restart waits for a replacement
  worker to become ready.
- **Monitor** permits local sends. **No TX** disables transmission in the
  current engine mode; it does not recall packets already handed to hardware.
  The menu confirms leaving No TX. A stale selection is rejected if the current
  mode has changed. The engine can apply a mode even if it cannot save it. Check
  the WebUI before restarting after a save warning.
- A disconnected modem is not a stopped host. **Last 24h** counts decoded
  radio receptions (including duplicates) and each confirmed outgoing send,
  not recipient acknowledgements or logical packet rows. A failed local send
  counts as neither. The engine keeps one-second totals in its existing SQLite
  database and refreshes the tray cache every five seconds, independent of
  WebUI clients and RRD. Normal shutdown flushes pending counts; a crash can
  lose unflushed samples. Missing or stale readings show **unavailable**. So
  does old, ambiguous packet history until it ages out of the window.
- If startup fails, check port 8000, the operator account and the host's access
  to the private data directory. If data is damaged, preserve it and recover the
  original identity and configuration. Do not delete the directory to retry.

## Opt-in validation

Run from a neutral directory with copied tests and icons. Keep pytest and build
utilities out of the release runtime. Use a fresh temporary account and remove
its profile after testing. No real modem is required.

- `test_windows_control.py`, `test_windows_tray.py`, `windows_pipe_smoke.py`
  and `windows_notification_smoke.py::test_desktop_lifetime_and_modes` cover
  the local controls and desktop engine. Include `test_windows_lifecycle.py`
  beside the pipe smoke for its offline process fixture.
- `windows_notification_smoke.py::test_native_notification_area` and
  `::test_installed_app_loop` need the user who owns the active Explorer session.
  A second account launched inside someone else's session is not equivalent.
  The app-loop test needs port 8000 free. The shell recreation check sends the
  TaskbarCreated message after removing the test icon; it does not kill Explorer.
- `python -I -B windows_scm_smoke.py --disposable-vm` is **elevated** and only
  for a dedicated development runtime under Program Files. It creates and
  removes a temporary, demand-start `OpenHopDevHost` service and test data.
  Do not run it concurrently with desktop lifecycle tests. It does not test boot
  before login, sign-out, or installer provisioning.
