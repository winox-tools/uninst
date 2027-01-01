use std::collections::{HashMap, HashSet};
use std::fs;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use windows_sys::core::GUID;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::UI::Shell::{
    FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Downloads, FOLDERID_PublicDesktop,
    FOLDERID_SavedGames, SHGetKnownFolderPath,
};

use crate::apps::{match_name, size_folder, strip_noise, target_from_app, App, Conf, Target};
use crate::scan::{app_data_roots, is_app_directory, Guards};
use crate::util::{dir_size, long_path, norm, now_unix, state_dir, system_dirs};

const CACHE_TTL: u64 = 86_400;
const REPARSE_POINT: u32 = 0x400;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SizedPath {
    path: String,
    size_bytes: u64,
    role: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct CacheEntry {
    size: u64,
    files: u64,
    ts: u64,
}

struct MeasuredPath {
    path: PathBuf,
    key: PathBuf,
    install: bool,
}

impl MeasuredPath {
    fn new(path: &Path, install: bool) -> Option<Self> {
        let path = fs::canonicalize(path).ok()?;
        let display = path.to_string_lossy();
        let display = display.strip_prefix(r"\\?\").unwrap_or(&display);
        Some(Self {
            key: PathBuf::from(display.to_lowercase()),
            path,
            install,
        })
    }

    fn display(&self) -> String {
        let path = self.path.to_string_lossy();
        path.strip_prefix(r"\\?\").unwrap_or(&path).to_owned()
    }
}

fn known_folder(id: &GUID) -> Option<PathBuf> {
    let mut path = std::ptr::null_mut();
    let result = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut path) };
    if path.is_null() {
        return None;
    }
    let folder = if result >= 0 {
        let len = (0..)
            .take_while(|&index| unsafe { *path.add(index) != 0 })
            .count();
        let units = unsafe { std::slice::from_raw_parts(path, len) };
        Some(PathBuf::from(String::from_utf16_lossy(units)))
    } else {
        None
    };
    unsafe { CoTaskMemFree(path.cast()) };
    folder
}

fn directory_candidates(
    root: &Path,
    depth: usize,
    exact: bool,
    shortcuts: bool,
    visit: &mut impl FnMut(&Path, &str, bool),
) {
    let Ok(entries) = fs::read_dir(long_path(root)) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if kind.is_dir() && is_app_directory(&name) {
            let Ok(metadata) = entry.metadata() else {
                continue;
            };
            if metadata.file_attributes() & REPARSE_POINT != 0 {
                continue;
            }
            visit(&path, &name, exact);
            if depth > 0 {
                directory_candidates(&path, depth - 1, exact, shortcuts, visit);
            }
        } else if shortcuts && kind.is_file() {
            let extension = path
                .extension()
                .and_then(|ext| ext.to_str())
                .unwrap_or_default();
            if extension.eq_ignore_ascii_case("lnk") || extension.eq_ignore_ascii_case("url") {
                if let Some(stem) = path.file_stem() {
                    visit(&path, &stem.to_string_lossy(), true);
                }
            }
        }
    }
}

fn match_owner(name: &str, exact_only: bool, targets: &[Target]) -> Option<usize> {
    let full_name = norm(name);
    let core_name = norm(&strip_noise(name));
    let mut best = None;
    let mut best_score = 0;
    for (index, target) in targets.iter().enumerate() {
        let score = if full_name == target.full_norm {
            4
        } else if [&full_name, &core_name].into_iter().any(|name| {
            !name.is_empty() && (name == &target.full_norm || name == &target.core_norm)
        }) {
            3
        } else if exact_only || target.publisher_tokens.contains(&full_name) {
            continue;
        } else {
            match match_name(name, target) {
                Some((Conf::High, _)) => 2,
                Some((Conf::Medium, _)) => 1,
                _ => continue,
            }
        };

        if score > best_score {
            best_score = score;
            best = Some(index);
        } else if score == best_score {
            best = None;
        }
    }
    best
}

fn plan_sizes(apps: &[App]) -> Vec<Vec<MeasuredPath>> {
    let guards = Guards::new();
    let targets: Vec<_> = apps.iter().map(target_from_app).collect();
    let mut plans: Vec<Vec<_>> = apps
        .iter()
        .map(|app| {
            size_folder(app)
                .and_then(|path| MeasuredPath::new(Path::new(&path), true))
                .filter(|entry| {
                    entry.key.file_name().is_some() && {
                        let display = entry.display();
                        guards.check("dir", &display).is_none_or(|reason| {
                            reason == "too close to the drive root" && !guards.is_root(&display)
                        })
                    }
                })
                .into_iter()
                .collect()
        })
        .collect();
    let install_roots: Vec<_> = plans
        .iter()
        .filter_map(|plan| plan.first().map(|p| p.key.clone()))
        .collect();

    let mut associated: HashMap<PathBuf, (usize, MeasuredPath)> = HashMap::new();
    let mut visit = |path: &Path, name: &str, exact_only: bool| {
        let Some(owner) = match_owner(name, exact_only, &targets) else {
            return;
        };
        let Some(entry) = MeasuredPath::new(path, false) else {
            return;
        };
        if guards.check("dir", &entry.display()).is_some()
            || install_roots
                .iter()
                .any(|root| entry.key.starts_with(root) || root.starts_with(&entry.key))
        {
            return;
        }
        associated
            .entry(entry.key.clone())
            .or_insert((owner, entry));
    };

    let dirs = system_dirs();
    for root in app_data_roots(&dirs) {
        directory_candidates(&root, 1, false, false, &mut visit);
    }
    if let Some(local) = &dirs.local {
        directory_candidates(&local.join("Temp"), 0, true, false, &mut visit);
    }
    for (id, depth, shortcuts) in [
        (&FOLDERID_Downloads, 0, false),
        (&FOLDERID_Documents, 1, false),
        (&FOLDERID_SavedGames, 1, false),
        (&FOLDERID_Desktop, 0, true),
        (&FOLDERID_PublicDesktop, 0, true),
    ] {
        if let Some(root) = known_folder(id) {
            directory_candidates(&root, depth, true, shortcuts, &mut visit);
        }
    }
    for root in [&dirs.roaming, &dirs.programdata].into_iter().flatten() {
        directory_candidates(
            &root.join(r"Microsoft\Windows\Start Menu\Programs"),
            2,
            true,
            true,
            &mut visit,
        );
    }

    let mut overlapping = HashSet::new();
    for (path, (owner, _)) in &associated {
        for parent in path.ancestors().skip(1) {
            if associated
                .get(parent)
                .is_some_and(|(other, _)| other != owner)
            {
                overlapping.insert(parent.to_path_buf());
            }
        }
    }
    for (key, (owner, path)) in associated {
        if !overlapping.contains(&key) {
            plans[owner].push(path);
        }
    }
    for plan in &mut plans {
        plan.sort_by(|a, b| a.key.cmp(&b.key));
        let mut selected: Vec<MeasuredPath> = Vec::new();
        for path in plan.drain(..) {
            if !selected
                .iter()
                .any(|parent| path.key.starts_with(&parent.key))
            {
                selected.push(path);
            }
        }
        *plan = selected;
    }
    plans
}

pub fn apply_sizes(apps: &mut [App], refresh: bool, include: impl Fn(&App) -> bool) {
    if !apps.iter().any(&include) {
        return;
    }
    let plans = plan_sizes(apps);
    let selections: Vec<_> = apps
        .iter()
        .zip(&plans)
        .filter(|(app, _)| include(app))
        .collect();
    let mut tasks = HashMap::new();
    for (_, paths) in selections {
        for path in paths {
            tasks
                .entry(path.key.to_string_lossy().into_owned())
                .or_insert(path.path.as_path());
        }
    }

    let now = now_unix();
    let cache_path = state_dir().join("sizes.json");
    let mut cache: HashMap<String, CacheEntry> = fs::read_to_string(&cache_path)
        .ok()
        .and_then(|source| serde_json::from_str(&source).ok())
        .unwrap_or_default();
    let jobs: Vec<_> = tasks
        .into_iter()
        .filter(|(key, _)| {
            refresh
                || !cache
                    .get(key)
                    .is_some_and(|entry| now.saturating_sub(entry.ts) < CACHE_TTL)
        })
        .collect();
    if !jobs.is_empty() {
        // Remove stale values even when a path can no longer be read.
        for (key, _) in &jobs {
            cache.remove(key);
        }
        cache.extend(measure(&jobs, now));
        if let Some(directory) = cache_path.parent() {
            let _ = fs::create_dir_all(directory);
        }
        if let Ok(json) = serde_json::to_string(&cache) {
            let _ = fs::write(cache_path, json);
        }
    }

    for (app, paths) in apps.iter_mut().zip(plans).filter(|(app, _)| include(app)) {
        app.size_paths = paths
            .into_iter()
            .filter_map(|entry| {
                let measured = cache.get(entry.key.to_string_lossy().as_ref())?;
                Some(SizedPath {
                    path: entry.display(),
                    size_bytes: measured.size,
                    role: if entry.install { "install" } else { "data" }.to_owned(),
                })
            })
            .collect();

        if app.size_paths.is_empty() {
            if app.estimated_kb > 0 {
                app.size_bytes = Some(app.estimated_kb.saturating_mul(1024));
                app.size_source = Some("registry_estimated".to_owned());
            }
        } else {
            app.size_bytes = Some(app.size_paths.iter().map(|entry| entry.size_bytes).sum());
            app.size_source = Some(
                if app.size_paths.iter().all(|entry| entry.role == "install") {
                    "folder"
                } else {
                    "install_and_data"
                }
                .to_owned(),
            );
        }
    }
}

fn measure(jobs: &[(String, &Path)], now: u64) -> HashMap<String, CacheEntry> {
    let results = Mutex::new(HashMap::new());
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism()
        .map_or(4, |n| n.get())
        .min(8)
        .min(jobs.len());
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let Some((key, path)) = jobs.get(next.fetch_add(1, Ordering::Relaxed)) else {
                    break;
                };
                let Ok(metadata) = fs::metadata(path) else {
                    continue;
                };
                let (size, files) = if metadata.is_file() {
                    (metadata.len(), 1)
                } else if fs::read_dir(path).is_ok() {
                    dir_size(path)
                } else {
                    continue;
                };
                results.lock().unwrap().insert(
                    key.clone(),
                    CacheEntry {
                        size,
                        files,
                        ts: now,
                    },
                );
            });
        }
    });
    results.into_inner().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apps::target_from_name;

    #[test]
    fn download_directory_matches_app_without_product_specific_rules() {
        let targets = [
            target_from_name("Example Suite", None),
            target_from_name("Telegram Desktop", None),
        ];
        assert_eq!(match_owner("Telegram Desktop", true, &targets), Some(1));
        assert_eq!(match_owner("Example Suite", true, &targets), Some(0));
        assert_eq!(match_owner("Example", true, &targets), None);
    }

    #[test]
    fn equal_matches_leave_a_directory_unassigned() {
        let targets = [
            target_from_name("Example Suite", None),
            target_from_name("Example Suite", None),
        ];
        assert_eq!(match_owner("Example Suite", false, &targets), None);
    }
}
