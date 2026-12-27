use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::apps::{list_apps, target_from_app, App};
use crate::scan::{scan, Item, ScanMode};
use crate::session::{new_session_id, save_session, Session};
use crate::util::{is_elevated, iso_from_unix, now_unix, split_command_line};

#[derive(Serialize)]
pub struct UninstallReport {
    pub app: String,
    pub registry_key: String,
    pub command: String,
    pub silent: bool,
    pub dry_run: bool,
    pub elevated: bool,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub still_installed: bool,
    pub session_id: Option<String>,
    pub leftovers: Vec<Item>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

fn has_file(dir: &str, file: &str) -> bool {
    if dir.is_empty() {
        return false;
    }
    fs::read_dir(dir)
        .ok()
        .map(|rd| {
            rd.flatten()
                .any(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(file))
        })
        .unwrap_or(false)
}

fn msi_code(app: &App) -> Option<String> {
    if !app.msi_product_code.is_empty() {
        return Some(app.msi_product_code.clone());
    }
    let k = app.registry_key.rsplit('\\').next().unwrap_or("");
    if k.starts_with('{') && k.ends_with('}') {
        return Some(k.to_string());
    }
    let s = &app.uninstall_string;
    if let (Some(a), Some(b)) = (s.find('{'), s.find('}')) {
        if b > a {
            return Some(s[a..=b].to_string());
        }
    }
    None
}

pub fn build_command(app: &App, quiet: bool) -> Result<(String, Vec<String>, bool), String> {
    let us = app.uninstall_string.trim();
    let is_msi = app.windows_installer || us.to_lowercase().contains("msiexec");
    if quiet {
        let qus = app.quiet_uninstall_string.trim();
        if !qus.is_empty() {
            let (p, a) = split_command_line(qus);
            if !p.is_empty() {
                return Ok((p, a, true));
            }
        }
        if is_msi {
            if let Some(code) = msi_code(app) {
                return Ok((
                    "msiexec".to_string(),
                    vec!["/x".to_string(), code, "/qn".to_string(), "/norestart".to_string()],
                    true,
                ));
            }
        }
        let dir = app.install_location.trim().trim_end_matches('\\');
        if !dir.is_empty() {
            if has_file(dir, "unins000.exe") {
                return Ok((
                    format!("{}\\unins000.exe", dir),
                    vec![
                        "/VERYSILENT".to_string(),
                        "/SUPPRESSMSGBOXES".to_string(),
                        "/NORESTART".to_string(),
                    ],
                    true,
                ));
            }
            if has_file(dir, "uninstall.exe") {
                return Ok((format!("{}\\uninstall.exe", dir), vec!["/S".to_string()], true));
            }
        }
    }
    if us.is_empty() {
        return Err(format!(
            "'{}' has no uninstall string in the registry",
            app.name
        ));
    }
    let (p, args) = split_command_line(us);
    if p.is_empty() {
        return Err(format!("'{}' has an empty uninstall command", app.name));
    }
    if quiet && is_msi {
        let mut new_args: Vec<String> = Vec::new();
        for arg in &args {
            if arg.len() >= 2 && arg[..2].eq_ignore_ascii_case("/i") {
                new_args.push(format!("/X{}", &arg[2..]));
            } else {
                new_args.push(arg.clone());
            }
        }
        new_args.push("/qn".to_string());
        new_args.push("/norestart".to_string());
        return Ok((p, new_args, true));
    }
    Ok((p, args, false))
}

fn quote_arg(a: &str) -> String {
    if a.contains(' ') && !a.starts_with('"') {
        format!("\"{}\"", a)
    } else {
        a.to_string()
    }
}

pub fn uninstall(
    app: &App,
    quiet: bool,
    dry_run: bool,
    timeout_secs: u64,
) -> Result<UninstallReport, String> {
    let elevated = is_elevated();
    let (program, args, silent) = build_command(app, quiet)?;
    let display = if args.is_empty() {
        format!("\"{}\"", program)
    } else {
        format!(
            "\"{}\" {}",
            program,
            args.iter().map(|a| quote_arg(a)).collect::<Vec<_>>().join(" ")
        )
    };
    let mut report = UninstallReport {
        app: app.name.clone(),
        registry_key: app.registry_key.clone(),
        command: display,
        silent,
        dry_run,
        elevated,
        exit_code: None,
        timed_out: false,
        still_installed: false,
        session_id: None,
        leftovers: Vec::new(),
        warning: None,
    };
    if app.hive == "HKLM" && !elevated {
        report.warning = Some(
            "the application is registered machine-wide (HKLM); without an elevated shell the uninstaller may fail or show a UAC prompt".to_string(),
        );
    }
    if dry_run {
        return Ok(report);
    }

    let mut child = Command::new(&program)
        .args(&args)
        .spawn()
        .map_err(|e| format!("failed to start '{}': {}", program, e))?;
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let mut status = None;
    loop {
        match child.try_wait() {
            Ok(Some(s)) => {
                status = Some(s);
                break;
            }
            Ok(None) => {}
            Err(e) => return Err(format!("wait failed: {}", e)),
        }
        if Instant::now() >= deadline {
            let pid = child.id().to_string();
            let _ = Command::new("taskkill")
                .args(["/PID", &pid, "/T", "/F"])
                .status();
            let _ = child.wait();
            report.timed_out = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    report.exit_code = status.and_then(|s| s.code());

    let apps_after = list_apps(true);
    let arp_present = apps_after
        .iter()
        .any(|a| a.registry_key.eq_ignore_ascii_case(&app.registry_key));
    let dir_present = !app.install_location.is_empty() && Path::new(&app.install_location).exists();
    let still_installed = arp_present && (dir_present || app.install_location.is_empty());
    report.still_installed = still_installed;
    let post = !still_installed;

    let target = target_from_app(app);
    let items = scan(&target, ScanMode::Moderate, post);
    report.leftovers = items;

    let sid = new_session_id();
    let session = Session {
        id: sid.clone(),
        created: iso_from_unix(now_unix()),
        target_name: app.name.clone(),
        query: app.name.clone(),
        mode: "moderate".to_string(),
        post,
        items: report.leftovers.clone(),
    };
    save_session(&session)?;
    report.session_id = Some(sid);
    Ok(report)
}
