use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

use serde::Serialize;

use crate::apps::{list_apps, match_name, match_publisher, target_from_app, Target};
use crate::util::{dir_size, iso_from_unix, norm, system_dirs};

#[derive(Serialize)]
pub struct Orphan {
    pub path: String,
    pub size_bytes: u64,
    pub modified: String,
}

const SKIP_NAMES: &[&str] = &[
    "microsoft",
    "windows",
    "packages",
    "programs",
    "temp",
    "tempfiles",
    "crashdumps",
    "internetexplorer",
    "applicationdata",
    "modifiablewindowsapps",
    "windowsapps",
    "system32",
    "syswow64",
    "com",
    "cache",
    "connecteddevicesplatform",
    "d3dscache",
    "packagecache",
    "ntservicepackmanager",
    "usoshared",
    "desktop",
    "documents",
    "downloads",
    "nvidia",
    "nvidiacorporation",
    "amd",
    "intel",
    "google",
    "pip",
    "pipcache",
    "npm",
    "npmcache",
    "nodegyp",
    "yarn",
    "pnpm",
    "pnpmcache",
    "uv",
    "gobuild",
    "chocolatey",
    "nuget",
    "nugetpackages",
    "meshagent",
    "wsl",
];

pub fn find_orphans(min_bytes: u64, limit: usize, include_program_files: bool) -> Vec<Orphan> {
    let d = system_dirs();
    let apps = list_apps(true);
    let targets: Vec<Target> = apps.iter().map(target_from_app).collect();
    let install_dirs: Vec<String> = apps
        .iter()
        .map(|a| a.install_location.to_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(p) = &d.local {
        roots.push(p.clone());
        roots.push(p.join("Programs"));
    }
    if let Some(p) = &d.roaming {
        roots.push(p.clone());
    }
    if let Some(p) = &d.local_low {
        roots.push(p.clone());
    }
    if let Some(p) = &d.programdata {
        roots.push(p.clone());
    }
    if include_program_files {
        if let Some(p) = &d.pf {
            roots.push(p.clone());
        }
        if let Some(p) = &d.pf86 {
            roots.push(p.clone());
        }
    }

    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    for root in roots {
        let Ok(rd) = fs::read_dir(&root) else { continue };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let n = norm(&name);
            if n.is_empty() || SKIP_NAMES.contains(&n.as_str()) {
                continue;
            }
            let path = e.path();
            let low = path.to_string_lossy().trim_end_matches('\\').to_lowercase();
            if targets
                .iter()
                .any(|t| match_name(&name, t).is_some() || match_publisher(&name, t).is_some())
            {
                continue;
            }
            if install_dirs
                .iter()
                .any(|id| *id == low || id.starts_with(&format!("{}\\", low)))
            {
                continue;
            }
            let modified = e
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| iso_from_unix(d.as_secs()))
                .unwrap_or_default();
            candidates.push((path, modified));
        }
    }

    let sizes: Mutex<Vec<(usize, u64)>> = Mutex::new(Vec::new());
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(8)
        .min(candidates.len().max(1));
    let cand_ref = &candidates;
    let sizes_ref = &sizes;
    let next_ref = &next;
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(move || loop {
                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                if idx >= cand_ref.len() {
                    break;
                }
                let (size, _) = dir_size(&cand_ref[idx].0);
                sizes_ref.lock().unwrap().push((idx, size));
            });
        }
    });

    let mut out: Vec<Orphan> = Vec::new();
    for (idx, size) in sizes.into_inner().unwrap_or_default() {
        if size >= min_bytes {
            let (path, modified) = &candidates[idx];
            out.push(Orphan {
                path: path.to_string_lossy().to_string(),
                size_bytes: size,
                modified: modified.clone(),
            });
        }
    }
    out.sort_by_key(|o| std::cmp::Reverse(o.size_bytes));
    out.truncate(limit);
    out
}
