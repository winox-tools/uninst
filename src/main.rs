mod apps;
mod orphans;
mod registry;
mod scan;
mod session;
mod sizes;
mod uninstall;
mod util;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;

use apps::{find_app, list_apps, target_from_app, target_from_name, Conf};
use scan::{scan, Item, ScanMode};
use session::{clean, new_session_id, restore, save_session, CleanError, Session};
use util::{human_size, iso_from_unix, now_unix, parse_size};

#[derive(Parser)]
#[command(
    name = "uninst",
    version,
    about = "List installed Windows applications, scan and remove leftovers, uninstall from the CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List installed applications (registry uninstall entries)
    List {
        /// Include system components (SystemComponent=1)
        #[arg(long)]
        system: bool,
        /// Measure install folders and associated files and data directories (cached for 24h)
        #[arg(long)]
        sizes: bool,
        /// Ignore the cached folder sizes
        #[arg(long)]
        refresh_sizes: bool,
        /// Filter by name, publisher, install location or registry key
        #[arg(short, long)]
        search: Option<String>,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Find leftovers of an application (read-only; saves a session for clean)
    Scan {
        /// Application name or part of it
        query: Option<String>,
        /// Scan the path of an already removed application instead of a registry entry
        #[arg(long)]
        path: Option<String>,
        /// Explicit app name to match against (used with --path)
        #[arg(long)]
        name: Option<String>,
        /// Confidence threshold: safe | moderate | advanced
        #[arg(long, default_value = "moderate")]
        mode: String,
        /// Treat the application as already removed (after uninstall)
        #[arg(long)]
        post: bool,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Remove items of a scan session; moves them to quarantine unless --permanent
    Clean {
        session: String,
        /// Comma-separated item ids
        #[arg(long, value_delimiter = ',')]
        items: Option<Vec<String>>,
        /// Take every removable item of the session
        #[arg(long)]
        all: bool,
        /// Minimum confidence for --all: low | medium | high
        #[arg(long, default_value = "medium")]
        min_confidence: String,
        /// Delete files, directories and registry entries without quarantining them
        #[arg(long, visible_alias = "permanent-all")]
        permanent: bool,
        /// Perform the cleanup (without it clean only prints the plan)
        #[arg(long)]
        yes: bool,
        /// Print JSON
        #[arg(long)]
        json: bool,
        /// Write the JSON cleanup report to a new file
        #[arg(long, requires = "json")]
        output: Option<PathBuf>,
    },
    /// Restore a cleaned session from quarantine
    Restore {
        session: String,
        /// Perform the restore (without it restore only prints the plan)
        #[arg(long)]
        yes: bool,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Uninstall an application and scan what is left
    Uninstall {
        query: String,
        /// Use the silent uninstall command (QuietUninstallString, MSI /qn, Inno, NSIS)
        #[arg(long)]
        quiet: bool,
        /// Print the command without running it
        #[arg(long)]
        dry_run: bool,
        /// Seconds to wait for the uninstaller before killing it
        #[arg(long, default_value_t = 600)]
        timeout: u64,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Possibly orphaned folders in AppData/ProgramData not matching any installed app
    Orphans {
        /// Minimum folder size (for example 50MB)
        #[arg(long, default_value = "50MB")]
        min_size: String,
        /// Maximum number of results
        #[arg(long, default_value_t = 50)]
        limit: usize,
        /// Also scan Program Files
        #[arg(long)]
        program_files: bool,
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Serialize)]
struct ListOutput {
    count: usize,
    apps: Vec<apps::App>,
}

#[derive(Serialize)]
struct ScanOutput<'a> {
    session: &'a str,
    created: &'a str,
    target: &'a str,
    mode: &'a str,
    post: bool,
    count: usize,
    removable: usize,
    total_bytes: u64,
    items: &'a [Item],
}

#[derive(Serialize)]
struct OrphansOutput {
    count: usize,
    min_size_bytes: u64,
    items: Vec<orphans::Orphan>,
}

fn pad(s: &str, w: usize) -> String {
    let n = s.chars().count();
    if n >= w {
        s.to_string()
    } else {
        format!("{}{}", s, " ".repeat(w - n))
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max.saturating_sub(3)).collect();
        format!("{}...", t)
    }
}

fn print_table(headers: &[&str], rows: &[Vec<String>]) {
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
    for r in rows {
        for (i, c) in r.iter().enumerate().take(widths.len()) {
            widths[i] = widths[i].max(c.chars().count());
        }
    }
    let fmt = |cols: &[String]| -> String {
        cols.iter()
            .enumerate()
            .map(|(i, c)| pad(c, widths[i]))
            .collect::<Vec<_>>()
            .join("  ")
    };
    let head: Vec<String> = headers.iter().map(|h| h.to_string()).collect();
    println!("{}", fmt(&head));
    let sep: Vec<String> = widths.iter().map(|w| "-".repeat(*w)).collect();
    println!("{}", fmt(&sep));
    for r in rows {
        println!("{}", fmt(r));
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let s = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    println!("{}", s);
    Ok(())
}

fn item_target(it: &Item) -> String {
    if let Some(vn) = &it.value_name {
        format!("{} : {} = {}", it.path, vn, truncate(it.value_data.as_deref().unwrap_or(""), 100))
    } else {
        it.path.clone()
    }
}

fn print_scan_table(items: &[Item]) {
    let headers = ["CONF", "KIND", "SIZE", "REM", "PATH", "REASON"];
    let rows: Vec<Vec<String>> = items
        .iter()
        .map(|it| {
            let rm = if it.blocked {
                "blocked".to_string()
            } else if it.removable {
                "yes".to_string()
            } else {
                "no".to_string()
            };
            let size = if it.size_bytes > 0 {
                human_size(it.size_bytes)
            } else {
                "-".to_string()
            };
            let reason = if it.blocked {
                format!("{} (blocked: {})", it.reason, it.blocked_reason)
            } else {
                it.reason.clone()
            };
            vec![
                it.confidence.clone(),
                it.kind.clone(),
                size,
                rm,
                item_target(it),
                reason,
            ]
        })
        .collect();
    print_table(&headers, &rows);
}

fn run(cli: Cli) -> Result<ExitCode, String> {
    match cli.command {
        Command::List {
            system,
            sizes,
            refresh_sizes,
            search,
            json,
        } => {
            let mut list = list_apps(system);
            let query = search.as_ref().map(|q| q.to_lowercase());
            let matches = |a: &apps::App| {
                query.as_ref().is_none_or(|ql| {
                    a.name.to_lowercase().contains(ql.as_str())
                        || a.publisher.to_lowercase().contains(ql.as_str())
                        || a.install_location.to_lowercase().contains(ql.as_str())
                        || a.registry_key.to_lowercase().contains(ql.as_str())
                })
            };
            if sizes {
                sizes::apply_sizes(&mut list, refresh_sizes, matches);
            }
            list.retain(matches);
            if json {
                print_json(&ListOutput {
                    count: list.len(),
                    apps: list,
                })?;
            } else {
                let rows: Vec<Vec<String>> = list
                    .iter()
                    .map(|a| {
                        let size = a
                            .size_bytes
                            .map(human_size)
                            .unwrap_or_else(|| "-".to_string());
                        vec![
                            a.name.clone(),
                            a.version.clone(),
                            truncate(&a.publisher, 30),
                            size,
                            a.install_location.clone(),
                        ]
                    })
                    .collect();
                print_table(&["NAME", "VERSION", "PUBLISHER", "SIZE", "LOCATION"], &rows);
                println!("\n{} applications", list.len());
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Scan {
            query,
            path,
            name,
            mode,
            post,
            json,
        } => {
            let scan_mode = ScanMode::parse(&mode)
                .ok_or_else(|| format!("invalid --mode '{}' (safe|moderate|advanced)", mode))?;
            let (target, query_label) = if let Some(p) = &path {
                let app_name = name.clone().unwrap_or_else(|| {
                    Path::new(p)
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| p.clone())
                });
                (target_from_name(&app_name, Some(p)), app_name)
            } else {
                let q = query.ok_or_else(|| "pass an application name or --path".to_string())?;
                let apps = list_apps(true);
                let app = find_app(&apps, &q)?.clone();
                (target_from_app(&app), q)
            };
            let items = scan(&target, scan_mode, post);
            let sid = new_session_id();
            let created = iso_from_unix(now_unix());
            let s = Session {
                id: sid.clone(),
                created: created.clone(),
                target_name: target.name.clone(),
                query: query_label.clone(),
                mode: scan_mode.as_str().to_string(),
                post,
                items: items.clone(),
            };
            save_session(&s)?;
            let removable = items.iter().filter(|it| it.removable && !it.blocked).count();
            let total_bytes: u64 = items.iter().map(|it| it.size_bytes).sum();
            if json {
                print_json(&ScanOutput {
                    session: &sid,
                    created: &created,
                    target: &target.name,
                    mode: scan_mode.as_str(),
                    post,
                    count: items.len(),
                    removable,
                    total_bytes,
                    items: &items,
                })?;
            } else {
                println!(
                    "target: {} ({}), mode: {}, post: {}",
                    target.name,
                    query_label,
                    scan_mode.as_str(),
                    post
                );
                if items.is_empty() {
                    println!("no leftovers found");
                } else {
                    print_scan_table(&items);
                }
                println!(
                    "\nsession: {}  ({} items, {} removable, {})",
                    sid,
                    items.len(),
                    removable,
                    human_size(total_bytes)
                );
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Clean {
            session,
            items,
            all,
            min_confidence,
            permanent,
            yes,
            json,
            output,
        } => {
            let min = Conf::parse(&min_confidence).ok_or_else(|| {
                format!(
                    "invalid --min-confidence '{}' (low|medium|high)",
                    min_confidence
                )
            })?;
            let output_file = output.as_ref().map(|path| {
                std::fs::OpenOptions::new().write(true).create_new(true).open(path)
                    .map_err(|error| format!("cannot create report {}: {error}", path.display()))
            }).transpose()?;
            match clean(&session, items, all, min, yes, permanent) {
                Ok(rep) => {
                    if let Some(file) = output_file {
                        serde_json::to_writer_pretty(file, &rep).map_err(|error| error.to_string())?;
                    } else if json {
                        print_json(&rep)?;
                    } else {
                        let rows: Vec<Vec<String>> = rep
                            .removed
                            .iter()
                            .map(|it| {
                                vec![
                                    it.status.clone(),
                                    it.kind.clone(),
                                    item_target_of(it),
                                    it.detail.clone(),
                                ]
                            })
                            .collect();
                        print_table(&["STATUS", "KIND", "PATH", "DETAIL"], &rows);
                        println!(
                            "\n{}session {}: freed {}",
                            if rep.dry_run { "dry run, " } else { "" },
                            rep.session,
                            human_size(rep.freed_bytes)
                        );
                        if rep.dry_run {
                            println!("nothing was changed; pass --yes to perform the cleanup");
                        } else {
                            println!("quarantine: {}", rep.quarantine_dir);
                        }
                        if rep.requires_admin && !util::is_elevated() {
                            println!("note: some items need an elevated shell");
                        }
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(CleanError::ElevationRequired(paths)) => {
                    eprintln!(
                        "uninst: error: administrator privileges required for {} item(s), for example {}",
                        paths.len(),
                        paths.first().cloned().unwrap_or_default()
                    );
                    eprintln!("rerun from an elevated shell");
                    Ok(ExitCode::from(4))
                }
                Err(CleanError::Message(m)) => Err(m),
            }
        }
        Command::Restore { session, yes, json } => match restore(&session, yes) {
            Ok(rep) => {
                if json {
                    print_json(&rep)?;
                } else {
                    let rows: Vec<Vec<String>> = rep
                        .items
                        .iter()
                        .map(|it| vec![it.status.clone(), it.kind.clone(), it.path.clone(), it.detail.clone()])
                        .collect();
                    if rows.is_empty() {
                        println!("nothing to restore for session {}", rep.session);
                    } else {
                        print_table(&["STATUS", "KIND", "PATH", "DETAIL"], &rows);
                    }
                    if rep.dry_run {
                        println!("dry run: pass --yes to restore");
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(CleanError::ElevationRequired(paths)) => {
                eprintln!(
                    "uninst: error: administrator privileges required to restore {} item(s), for example {}",
                    paths.len(),
                    paths.first().cloned().unwrap_or_default()
                );
                Ok(ExitCode::from(4))
            }
            Err(CleanError::Message(m)) => Err(m),
        },
        Command::Uninstall {
            query,
            quiet,
            dry_run,
            timeout,
            json,
        } => {
            let list = list_apps(true);
            let app = find_app(&list, &query)?.clone();
            let report = uninstall::uninstall(&app, quiet, dry_run, timeout)?;
            if json {
                print_json(&report)?;
            } else {
                println!("app: {}", report.app);
                println!("command: {}", report.command);
                println!("silent: {}", report.silent);
                if let Some(w) = &report.warning {
                    println!("warning: {}", w);
                }
                if report.dry_run {
                    println!("dry run: nothing executed");
                } else {
                    let code = report
                        .exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| {
                            if report.timed_out {
                                "timeout (killed)".to_string()
                            } else {
                                "unknown".to_string()
                            }
                        });
                    println!("exit code: {}", code);
                    println!(
                        "still installed: {}",
                        if report.still_installed { "yes" } else { "no" }
                    );
                    if let Some(sid) = &report.session_id {
                        println!("session: {}", sid);
                    }
                    if report.leftovers.is_empty() {
                        if report.session_id.is_some() {
                            println!("no leftovers found");
                        }
                    } else {
                        println!();
                        print_scan_table(&report.leftovers);
                        let removable = report
                            .leftovers
                            .iter()
                            .filter(|it| it.removable && !it.blocked)
                            .count();
                        println!("\n{} leftovers, {} removable", report.leftovers.len(), removable);
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Orphans {
            min_size,
            limit,
            program_files,
            json,
        } => {
            let min_bytes = parse_size(&min_size)
                .ok_or_else(|| format!("invalid --min-size '{}'", min_size))?;
            let list = orphans::find_orphans(min_bytes, limit, program_files);
            if json {
                print_json(&OrphansOutput {
                    count: list.len(),
                    min_size_bytes: min_bytes,
                    items: list,
                })?;
            } else if list.is_empty() {
                println!("no orphan candidates found (min size {})", human_size(min_bytes));
            } else {
                let rows: Vec<Vec<String>> = list
                    .iter()
                    .map(|o| vec![human_size(o.size_bytes), o.modified.clone(), o.path.clone()])
                    .collect();
                print_table(&["SIZE", "MODIFIED", "PATH"], &rows);
                println!(
                    "\n{} candidates; these folders match no installed application by name — review before removing",
                    list.len()
                );
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn item_target_of(it: &session::CleanItem) -> String {
    if let Some(vn) = &it.value_name {
        format!("{} : {}", it.path, vn)
    } else {
        it.path.clone()
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("uninst: error: {}", e);
            ExitCode::from(2)
        }
    }
}
