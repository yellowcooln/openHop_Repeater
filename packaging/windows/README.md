# Native Windows development build

The **unsigned, development-only** installer runs the same Python engine and
bundled WebUI as the source installation. The target is Windows 11 x64. It
uses its own application directory under Program Files and a separate
`%ProgramData%\openHop Repeater Dev` directory for the persistent node.
It never calls pip on the user's PC. This is not a production updater.

- The default Windows service choice installs `OpenHopRepeaterDev` with a
  dedicated virtual account. Uncheck it for ordinary desktop operation.
  The selected operator gets query/start/stop rights, not service configuration
  or direct access to the node files. Installation needs elevation; running the
  tray does not. Use the Start menu shortcut in the original desktop session.
- The first setup is local to this PC (`http://127.0.0.1:8000/`). Use the
  WebUI for the node, region and modem. There is **no LAN rule** in this build.
- Use a fresh test machine. Quit the tray before uninstall. Uninstall keeps
  the node directory and its machine installation record under
  `HKLM\SOFTWARE\openHop\RepeaterDev`. To reconnect a configured node, run
  the same installer as the original operator, make the same desktop/service
  choice and confirm reuse. The installer checks the payload digest, operator
  SID, installation mode, original directory and expected state files. The
  engine checks the actual identity and permissions when it starts. This is
  **not** a migration, a disaster recovery tool or an in-place upgrade.
- A preflight refusal leaves the node alone. Check the original operator, the
  selected mode, service name and port 8000 before retrying. If Windows fails
  to provision the host *after* preflight, Setup reports a failure (exit 20),
  skips launch and may leave application files. Use the uninstaller before
  retrying. Do not delete node data to get past a setup error.

## Manual build on Windows

Use a fresh, trusted build folder, not a running installation, with the files
from `packaging/windows`. Build inputs are deliberately separate from the
source tree. No commit, branch push or PR builds or publishes an EXE.

1. Use standard CPython 3.15.2 x64 with pip on the build machine. Download
   the [official embeddable ZIP](https://www.python.org/ftp/python/3.15.2/python-3.15.2-embed-amd64.zip)
   into `inputs`. Check its published SHA-256; the builder also enforces it.
   Place the five generated ICOs in `inputs\icons` (see below).
2. Download the pinned third-party wheels into `inputs\wheels`. Add exactly
   one tested Core wheel and one Repeater development wheel with the matching
   UI provenance and the two wizard JSON files. Create `inputs\projects.lock`
   with two rows in the form `openhop_core==VERSION --hash=sha256:DIGEST` and
   `openhop_repeater==VERSION --hash=sha256:DIGEST`. Use the full versions
   and SHA-256 of the reviewed wheels. The stock Core release is not the
   paired deferred-USB build. Keep test tooling outside the application.
3. From the build folder in PowerShell (adjust paths to the build tools):

```powershell
& $python -I -m pip download --only-binary=:all: --require-hashes -r requirements-win64.lock --dest inputs\wheels
# Add the two project wheels and projects.lock before the offline step.
& $python -I -B build_runtime.py inputs payload --ui $uiCommit
# Review payload\bundle.json and record its SHA-256 before compiling.
& $python -I -B build_installer.py --compiler $iscc --digest $reviewedBundleHash
```

Use an absolute path to a verified Inno Setup compiler (tested with 7.1.1).
The compiler wrapper rejects non-development versions and verifies the whole
payload, including extra files. Keep the unmodified `payload` beside the ISS
script. Its private build-directory ACLs are not installation ACLs. Test
the actual EXE in `artifacts`, not a service registered in a build directory.
Record and compare the final artifact's digest after transfer.

## Wheel-only development

Use an isolated Windows 11 x64 VM, an installed Repeater wheel with the
paired Core and WebUI, and an unused loopback port 8000. Do not use a live
node's data directory.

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


### Installed EXE smoke (disposable VM only)

Use a dedicated Windows 11 test machine, a temporary standard account and
an empty development installation slot. From an elevated test controller,
run the EXE with `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-`,
`/OPERATOR=<user SID>` and `/TASKS="service"` or `/TASKS="!service"`.
A silent run does not open a browser. Check the exit code, actual shortcut
and expected SCM state. Run the copied smoke as that **standard user**, from
a neutral directory with the installed `runtime\python.exe`:

```powershell
& $installedPython -I -B $smoke --disposable-vm $mode $operatorSid
```

`$smoke` is an absolute path to `tests\windows_install_smoke.py`; `$mode` is
`service` or `desktop`. The smoke is guarded to HERMESWINVM and `ohsmoke*`
accounts. It configures a test node with a loopback modem that cannot connect.
It writes a test history sample only to a stopped desktop fixture. Uninstall,
verify the app and service are absent and keep the same account. Repeat the
same install with `/RESTORE=1`, then run the smoke with `--retained-vm` in
place of `--disposable-vm`. Compare the stopped configuration, database and
installation record across both cycles without printing their contents.
Clean up only the verified disposable state, registration, account and profile.
Test an occupied port separately. Never use this harness on an existing node.
