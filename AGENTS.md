# AGENTS.md

Usage guide for `uninst`, a CLI for listing installed Windows applications, scanning and removing their leftovers, and uninstalling from scripts/agents.

## Commands

```
uninst.exe list [--system] [--sizes] [--refresh-sizes] [--search Q] [--json]
uninst.exe scan [<query>] [--path DIR] [--name N] [--mode safe|moderate|advanced] [--post] [--json]
uninst.exe clean <session> [--all | --items id1,id2] [--min-confidence low|medium|high] [--permanent] [--yes] [--json]
uninst.exe restore <session> [--yes] [--json]
uninst.exe uninstall <query> [--quiet] [--dry-run] [--timeout SECS] [--json]
uninst.exe orphans [--min-size 50MB] [--limit 50] [--program-files] [--json]
```

- `list` shows entries with `DisplayName` and without `SystemComponent=1` (the same set as Uninstall Tool's Applications tab); `--system` adds system components. `--sizes` computes real folder sizes (parallel, cached 24h in `%LOCALAPPDATA%\uninst\sizes.json`); without it only `estimated_kb` is filled.
- `scan` is read-only and always saves a session (`%LOCALAPPDATA%\uninst\sessions\<id>.json`) with the items it found. Pass an app name, or `--path DIR --name NAME` for an already removed app. `--post` treats the app as removed, so its install folder, uninstall key and autostart entries become removable.
- `clean` selects items from the session: `--all` (removable, not blocked, confidence >= `--min-confidence`, default medium) or explicit `--items` ids. Without `--yes` it only returns the plan. With `--yes` folders/files are moved to `%LOCALAPPDATA%\uninst\quarantine\<session>\files\...` and registry keys are exported under `...\registry\*.reg` before deletion; `--permanent` deletes instead.
- `restore` puts files back and imports registry exports from that session. It is also a dry run without `--yes`.
- `uninstall` runs the uninstaller (blocking, polled with a timeout), then checks whether the app is still installed and runs a moderate scan for the remaining leftovers into a new session. `--quiet` uses `QuietUninstallString`, `msiexec /x ... /qn /norestart` for MSI, `/VERYSILENT /SUPPRESSMSGBOXES /NORESTART` for Inno (`unins000.exe`) and `/S` for NSIS (`uninstall.exe`). `--dry-run` only prints the resolved command.
- `orphans` lists folders in AppData/Local, Roaming, LocalLow, Programs, ProgramData (and Program Files with `--program-files`) that match no installed app by name or publisher; advisory only.

## Item fields

`id`, `kind` (`dir`, `file`, `registry_key`, `registry_value`, `service`), `path`, `size_bytes`, `confidence` (`high`/`medium`/`low`), `reason`, `role` (`leftover`, `install`, `own_key`, `startup`, `service`), `removable`, `blocked`, `blocked_reason`, and for registry values `value_name`, `value_data`, `value_type`.

Items in system locations (`Windows`, `Microsoft\Windows`, `WindowsApps`, drive roots, protected roots) are `blocked: true` and cannot be cleaned. Services are reported blocked on purpose.

## Typical agent flow

1. `uninst scan "<app>" --json` — review `items`, `removable`, `confidence`, `reason`.
2. `uninst clean <session> --all --json` — inspect the plan.
3. `uninst clean <session> --all --yes --json` — perform; check per-item `status` (`moved`, `removed`, `skipped`, `blocked`, `failed`).
4. If needed: `uninst restore <session> --yes --json`.

For a full removal: `uninst uninstall "<app>" --quiet --json`, then `uninst clean <new session> --all --yes --json`.

## Rules

- Never pass `--yes` to `clean` or `restore` without showing the planned items first.
- Prefer `--all`; use `--items` only for explicit ids from the session.
- Removing items under `Program Files`, `ProgramData` or `HKLM` needs an elevated shell: `clean`/`restore` exit with code 4 and change nothing when it is missing. Do not try to elevate from inside the command; ask the user to rerun in an elevated shell.
- Pass `--json` for machine-readable output; human tables are for people.

## Exit codes

- `0` — success
- `2` — invalid arguments, app/session not found, or another error
- `4` — administrator rights required; nothing was changed

## Development

- Build: `cargo build --release`; binary: `target\release\uninst.exe`
- Lint: `cargo clippy --release`
- Registry writes go through `reg.exe` (export/import/delete/add); reads use `windows-sys` registry APIs.
- Guards for protected paths live in `scan.rs::Guards`; cleaning re-checks them before every item.
- Code comments and user-facing messages are in English.
- Commit messages: English, Conventional Commits, subject line only.
