# winox-uninst

Winox Cleaner and its command-line utility, `uninst`, help uninstall Windows applications and clean up leftovers. It lists installed applications the same way Uninstall Tool does (registry uninstall entries without `SystemComponent`), finds what an app leaves behind in `AppData`, `ProgramData`, `Program Files` and the registry, then moves selected leftovers to quarantine for recovery or deletes them permanently.

## Requirements

- Windows 10/11
- Rust (edition 2021) to build from source
- An elevated shell only for removing items under `Program Files`, `ProgramData` or `HKLM`; listing and scanning work without it

## Build

```powershell
cargo build --release
```

The binary is `target\release\uninst.exe`.

## Winox Cleaner

Download [winox-cleaner.exe](https://github.com/winox-tools/uninst/releases/latest/download/winox-cleaner.exe) and run it directly. The [offline ZIP](https://github.com/winox-tools/uninst/releases/latest/download/winox-cleaner-windows-x64.zip) includes the uninst CLI. Keep both executables in the same folder after extracting.

The `uninst-x86_64-pc-windows.zip` asset contains only the CLI.

## Usage

```powershell
# installed applications (119 entries on the author's machine, same as Uninstall Tool)
uninst.exe list

# install folders and associated data, cached for 24 hours
uninst.exe list --sizes
uninst.exe list --sizes --refresh-sizes --search chrome

# what an app leaves behind (read-only; prints a session id)
uninst.exe scan "Audacity"
uninst.exe scan "Audacity" --mode advanced --json

# remove leftovers: without --yes it only prints the plan
uninst.exe clean <session> --all
uninst.exe clean <session> --all --yes
uninst.exe clean <session> --items <id1>,<id2> --yes

# put everything back from quarantine
uninst.exe restore <session> --yes

# uninstall and immediately scan what remains
uninst.exe uninstall "Discord" --quiet --dry-run
uninst.exe uninstall "Discord" --quiet

# folders in AppData/ProgramData that match no installed application
uninst.exe orphans --min-size 100MB
```

| Command | Description |
|---|---|
| `list` | Registry uninstall entries (`DisplayName` present, `SystemComponent=1` excluded). `--system` includes system components, `--sizes` measures install folders and associated data, `--search` filters by name, publisher, location or key |
| `scan <app>`, `scan --path <DIR> [--name N]` | Leftover scan for an installed app or a path of an already removed one. Saves a session |
| `clean <session>` | Moves selected items to quarantine and exports registry keys before deleting them. `--all` takes every removable item, `--items` takes explicit ids, `--min-confidence` filters, `--permanent` deletes without quarantine |
| `restore <session>` | Restores files, registry keys and registry values from quarantine |
| `uninstall <app>` | Runs the uninstaller. `--quiet` uses `QuietUninstallString`, `msiexec /x ... /qn` for MSI, `/VERYSILENT` for Inno and `/S` for NSIS; `--dry-run` prints the command; `--timeout` kills the uninstaller after N seconds (default 600) and then scans the leftovers |
| `orphans` | Advisory list of folders in `AppData`/`ProgramData` not matching any installed app (`--program-files` adds `Program Files`) |

Every command accepts `--json`.

With `list --sizes --json`, `size_paths` lists the paths included in each measured total. The measurement looks for app-specific data in AppData, ProgramData, Program Files, Downloads, Documents, Saved Games, Desktop, and Start Menu. Associated paths require an unambiguous app name match, and nested paths are counted once. Registry entries and services have no attributed file size.

## How scanning works

Leftovers are matched by application name, version-stripped name, tokens, executable names and (in `--mode advanced`) publisher. The scan covers:

- folders in `%LOCALAPPDATA%`, `%APPDATA%`, `LocalLow`, `ProgramData`, `Program Files`, `Program Files (x86)`, `%LOCALAPPDATA%\Programs` and `Packages`
- the install location and the app's own uninstall key
- `HKCU`/`HKLM` `Software` keys and subkeys, uninstall entries (`--post` or after `uninstall`), `Run`/`RunOnce` values, `App Paths`, services
- shortcuts in the Start Menu and on the Desktop

Each item carries `confidence` (`high`, `medium`, `low`), `reason`, `role` and `removable`. The install folder, the app's own uninstall key and autostart entries are `removable: false` until the app is treated as removed (`scan --post` or `uninstall`). `--mode safe` keeps only high confidence, `moderate` (default) keeps high and medium, `advanced` adds low-confidence and publisher matches.

System locations (`Windows`, `Microsoft\Windows`, `WindowsApps`, drive roots, system folders) are always blocked. Services are reported but never removed.

## Safety

- `clean` is a dry run unless `--yes` is passed
- files are moved to `%LOCALAPPDATA%\uninst\quarantine\<session>\files`, registry keys are exported with `reg export` first; `restore` puts them back
- if any selected item needs administrator rights and the shell is not elevated, `clean` changes nothing and exits with code 4
- sessions are stored in `%LOCALAPPDATA%\uninst\sessions`

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 2 | Invalid arguments, app not found or another error |
| 4 | Administrator rights required |

## Limitations

- Matching is heuristic, like other uninstaller tools: review `confidence` and `reason` before cleaning
- Microsoft Store (MSIX) packages are not listed
- MSI apps without `InstallLocation` (for example DaVinci Resolve) only get their vendor folder in `Program Files` in `--mode advanced`
- `uninstall` never guesses silent switches beyond MSI, Inno, NSIS and `QuietUninstallString`
