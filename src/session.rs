use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::apps::Conf;
use crate::registry;
use crate::scan::{Guards, Item};
use crate::util::{hash_id, is_elevated, move_path, now_unix, state_dir, stored_rel, system_dirs};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub created: String,
    pub target_name: String,
    pub query: String,
    pub mode: String,
    pub post: bool,
    pub items: Vec<Item>,
}

pub fn new_session_id() -> String {
    let ts = now_unix().to_string();
    let pid = std::process::id().to_string();
    format!("s{}", &hash_id(&[&ts, &pid])[..10])
}

fn sessions_dir() -> std::path::PathBuf {
    state_dir().join("sessions")
}

pub fn save_session(s: &Session) -> Result<std::path::PathBuf, String> {
    let dir = sessions_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {}", dir.display(), e))?;
    let path = dir.join(format!("{}.json", s.id));
    let body = serde_json::to_string_pretty(s).map_err(|e| e.to_string())?;
    fs::write(&path, body).map_err(|e| format!("cannot write {}: {}", path.display(), e))?;
    Ok(path)
}

pub fn load_session(id: &str) -> Result<Session, String> {
    let path = sessions_dir().join(format!("{}.json", id));
    let body = fs::read_to_string(&path).map_err(|e| format!("cannot read session '{}' ({}): {}", id, path.display(), e))?;
    serde_json::from_str(&body).map_err(|e| format!("invalid session '{}': {}", id, e))
}

#[derive(Serialize, Deserialize, Clone)]
struct ManifestEntry {
    item: Item,
    action: String,
    stored: Option<String>,
    restored: bool,
}

#[derive(Serialize, Deserialize, Default)]
struct Manifest {
    entries: Vec<ManifestEntry>,
}

fn load_manifest(qdir: &Path) -> Manifest {
    fs::read_to_string(qdir.join("manifest.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_manifest(qdir: &Path, m: &Manifest) -> Result<(), String> {
    fs::create_dir_all(qdir).map_err(|e| format!("cannot create {}: {}", qdir.display(), e))?;
    let body = serde_json::to_string_pretty(m).map_err(|e| e.to_string())?;
    fs::write(qdir.join("manifest.json"), body).map_err(|e| format!("cannot write manifest: {}", e))
}

pub enum CleanError {
    ElevationRequired(Vec<String>),
    Message(String),
}

#[derive(Serialize)]
pub struct CleanItem {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub status: String,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored: Option<String>,
}

#[derive(Serialize)]
pub struct CleanReport {
    pub session: String,
    pub dry_run: bool,
    pub quarantine_dir: String,
    pub freed_bytes: u64,
    pub requires_admin: bool,
    pub removed: Vec<CleanItem>,
}

fn requires_admin(kind: &str, path: &str) -> bool {
    if kind == "registry_key" || kind == "registry_value" {
        return path.to_uppercase().starts_with("HKLM\\");
    }
    let low = path.trim_end_matches('\\').to_lowercase();
    let d = system_dirs();
    for p in [&d.pf, &d.pf86, &d.programdata, &d.windows].into_iter().flatten() {
        let pl = p.to_string_lossy().trim_end_matches('\\').to_lowercase();
        if low == pl || low.starts_with(&format!("{}\\", pl)) {
            return true;
        }
    }
    false
}

fn remove_permanent(p: &Path, is_dir: bool) -> std::io::Result<()> {
    if is_dir {
        fs::remove_dir_all(crate::util::long_path(p))
    } else {
        fs::remove_file(crate::util::long_path(p))
    }
}

pub fn clean(
    session_id: &str,
    items_filter: Option<Vec<String>>,
    all: bool,
    min_conf: Conf,
    yes: bool,
    permanent: bool,
) -> Result<CleanReport, CleanError> {
    let session = load_session(session_id).map_err(CleanError::Message)?;
    let selected: Vec<Item> = if let Some(ids) = items_filter {
        let ids: HashSet<String> = ids
            .into_iter()
            .map(|s| s.trim().to_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        let picked: Vec<Item> = session
            .items
            .iter()
            .filter(|it| ids.contains(&it.id.to_lowercase()))
            .cloned()
            .collect();
        if picked.is_empty() {
            return Err(CleanError::Message("no items matched --items".to_string()));
        }
        picked
    } else if all {
        let picked: Vec<Item> = session
            .items
            .iter()
            .filter(|it| {
                it.removable
                    && !it.blocked
                    && Conf::parse(&it.confidence).unwrap_or(Conf::Low) >= min_conf
            })
            .cloned()
            .collect();
        if picked.is_empty() {
            return Err(CleanError::Message(
                "session has no removable items at the selected confidence level".to_string(),
            ));
        }
        picked
    } else {
        return Err(CleanError::Message(
            "nothing selected: pass --all or --items <id,...>".to_string(),
        ));
    };

    let qdir = state_dir().join("quarantine").join(session_id);
    let guards = Guards::new();
    let dry_run = !yes;

    let admin_items: Vec<String> = selected
        .iter()
        .filter(|it| requires_admin(&it.kind, &it.path))
        .map(|it| it.path.clone())
        .collect();
    let requires_admin = !admin_items.is_empty();
    if !dry_run && requires_admin && !is_elevated() {
        return Err(CleanError::ElevationRequired(admin_items));
    }

    let mut out: Vec<CleanItem> = Vec::new();
    let mut freed: u64 = 0;
    let mut manifest = if dry_run || permanent {
        Manifest::default()
    } else {
        load_manifest(&qdir)
    };
    let mut touched = false;

    for (idx, it) in selected.iter().enumerate() {
        let mut ci = CleanItem {
            id: it.id.clone(),
            kind: it.kind.clone(),
            path: it.path.clone(),
            status: "planned".to_string(),
            detail: String::new(),
            value_name: it.value_name.clone(),
            stored: None,
        };
        if let Some(reason) = guards.check(&it.kind, &it.path) {
            ci.status = "blocked".to_string();
            ci.detail = reason;
            out.push(ci);
            continue;
        }
        if dry_run {
            freed += it.size_bytes;
            out.push(ci);
            continue;
        }

        match it.kind.as_str() {
            "dir" | "file" => {
                let src = Path::new(&it.path);
                if !src.exists() {
                    ci.status = "skipped".to_string();
                    ci.detail = "already gone".to_string();
                    out.push(ci);
                    continue;
                }
                if permanent {
                    match remove_permanent(src, it.kind == "dir") {
                        Ok(()) => {
                            ci.status = "deleted".to_string();
                            freed += it.size_bytes;
                        }
                        Err(e) => {
                            ci.status = "failed".to_string();
                            ci.detail = e.to_string();
                        }
                    }
                } else {
                    let rel = stored_rel(&it.path);
                    let stored = format!(r"files\{}", rel);
                    let dest = qdir.join(&stored);
                    match move_path(src, &dest) {
                        Ok(()) => {
                            ci.status = "moved".to_string();
                            ci.detail = dest.to_string_lossy().to_string();
                            ci.stored = Some(stored.clone());
                            freed += it.size_bytes;
                            manifest.entries.push(ManifestEntry {
                                item: it.clone(),
                                action: "moved".to_string(),
                                stored: Some(stored),
                                restored: false,
                            });
                            touched = true;
                        }
                        Err(e) => {
                            ci.status = "failed".to_string();
                            ci.detail = e.to_string();
                        }
                    }
                }
            }
            "registry_key" => {
                if !registry::key_exists(&it.path) {
                    ci.status = "skipped".to_string();
                    ci.detail = "key no longer exists".to_string();
                    out.push(ci);
                    continue;
                }
                if permanent {
                    match registry::reg_delete_key(&it.path) {
                        Ok(()) => ci.status = "deleted".to_string(),
                        Err(e) => {
                            ci.status = "failed".to_string();
                            ci.detail = e.to_string();
                        }
                    }
                    out.push(ci);
                    continue;
                }
                let reg_dir = qdir.join("registry");
                let rel = format!(
                    "registry\\{:02}-{}.reg",
                    idx,
                    it.id.chars().take(8).collect::<String>()
                );
                let file = qdir.join(&rel);
                if let Err(e) = fs::create_dir_all(&reg_dir) {
                    ci.status = "failed".to_string();
                    ci.detail = format!("cannot create {}: {}", reg_dir.display(), e);
                    out.push(ci);
                    continue;
                }
                if let Err(e) = registry::reg_export(&it.path, &file) {
                    ci.status = "failed".to_string();
                    ci.detail = format!("export failed: {}", e);
                    out.push(ci);
                    continue;
                }
                match registry::reg_delete_key(&it.path) {
                    Ok(()) => {
                        ci.status = "removed".to_string();
                        ci.detail = format!("exported to {}", rel);
                        ci.stored = Some(rel.clone());
                        manifest.entries.push(ManifestEntry {
                            item: it.clone(),
                            action: "registry_export".to_string(),
                            stored: Some(rel),
                            restored: false,
                        });
                        touched = true;
                    }
                    Err(e) => {
                        ci.status = "failed".to_string();
                        ci.detail = format!("exported to {}, but delete failed: {}", rel, e);
                        ci.stored = Some(rel.clone());
                        manifest.entries.push(ManifestEntry {
                            item: it.clone(),
                            action: "registry_export".to_string(),
                            stored: Some(rel),
                            restored: false,
                        });
                        touched = true;
                    }
                }
            }
            "registry_value" => {
                let name = it.value_name.clone().unwrap_or_default();
                match registry::reg_delete_value(&it.path, &name) {
                    Ok(()) if permanent => ci.status = "deleted".to_string(),
                    Ok(()) => {
                        ci.status = "removed".to_string();
                        manifest.entries.push(ManifestEntry {
                            item: it.clone(),
                            action: "registry_value".to_string(),
                            stored: None,
                            restored: false,
                        });
                        touched = true;
                    }
                    Err(e) => {
                        ci.status = "failed".to_string();
                        ci.detail = e;
                    }
                }
            }
            other => {
                ci.status = "blocked".to_string();
                ci.detail = format!("unsupported item kind '{}'", other);
            }
        }
        out.push(ci);
    }

    if !dry_run && touched {
        save_manifest(&qdir, &manifest).map_err(CleanError::Message)?;
    }

    Ok(CleanReport {
        session: session_id.to_string(),
        dry_run,
        quarantine_dir: qdir.to_string_lossy().to_string(),
        freed_bytes: freed,
        requires_admin,
        removed: out,
    })
}

#[derive(Serialize)]
pub struct RestoreItem {
    pub kind: String,
    pub path: String,
    pub status: String,
    pub detail: String,
}

#[derive(Serialize)]
pub struct RestoreReport {
    pub session: String,
    pub dry_run: bool,
    pub items: Vec<RestoreItem>,
}

pub fn restore(session_id: &str, yes: bool) -> Result<RestoreReport, CleanError> {
    let qdir = state_dir().join("quarantine").join(session_id);
    let manifest = load_manifest(&qdir);
    if manifest.entries.is_empty() {
        return Err(CleanError::Message(format!(
            "no quarantine manifest for session '{}' at {}",
            session_id,
            qdir.display()
        )));
    }
    let dry_run = !yes;

    if !dry_run {
        let admin_items: Vec<String> = manifest
            .entries
            .iter()
            .filter(|e| !e.restored && requires_admin(&e.item.kind, &e.item.path))
            .map(|e| e.item.path.clone())
            .collect();
        if !admin_items.is_empty() && !is_elevated() {
            return Err(CleanError::ElevationRequired(admin_items));
        }
    }

    let mut out: Vec<RestoreItem> = Vec::new();
    let mut manifest = manifest;
    let mut changed = false;

    for entry in manifest.entries.iter_mut().rev() {
        let mut ri = RestoreItem {
            kind: entry.item.kind.clone(),
            path: entry.item.path.clone(),
            status: "planned".to_string(),
            detail: String::new(),
        };
        if entry.restored {
            continue;
        }
        if dry_run {
            out.push(ri);
            continue;
        }
        match entry.action.as_str() {
            "moved" => {
                let Some(rel) = &entry.stored else {
                    ri.status = "failed".to_string();
                    ri.detail = "manifest entry has no stored path".to_string();
                    out.push(ri);
                    continue;
                };
                let src = qdir.join(rel);
                let dst = Path::new(&entry.item.path);
                if dst.exists() {
                    ri.status = "skipped".to_string();
                    ri.detail = "destination already exists".to_string();
                    out.push(ri);
                    continue;
                }
                match move_path(&src, dst) {
                    Ok(()) => {
                        ri.status = "restored".to_string();
                    }
                    Err(e) => {
                        ri.status = "failed".to_string();
                        ri.detail = e.to_string();
                    }
                }
            }
            "registry_export" => {
                let Some(rel) = &entry.stored else {
                    ri.status = "failed".to_string();
                    ri.detail = "manifest entry has no stored path".to_string();
                    out.push(ri);
                    continue;
                };
                match registry::reg_import(&qdir.join(rel)) {
                    Ok(()) => ri.status = "restored".to_string(),
                    Err(e) => {
                        ri.status = "failed".to_string();
                        ri.detail = e;
                    }
                }
            }
            "registry_value" => {
                let name = entry.item.value_name.clone().unwrap_or_default();
                let typ = entry.item.value_type.unwrap_or(1);
                let data = entry.item.value_data.clone().unwrap_or_default();
                match registry::reg_add_value(&entry.item.path, &name, typ, &data) {
                    Ok(()) => ri.status = "restored".to_string(),
                    Err(e) => {
                        ri.status = "failed".to_string();
                        ri.detail = e;
                    }
                }
            }
            other => {
                ri.status = "failed".to_string();
                ri.detail = format!("unknown action '{}'", other);
            }
        }
        if ri.status == "restored" {
            entry.restored = true;
            changed = true;
        }
        out.push(ri);
    }

    if changed {
        save_manifest(&qdir, &manifest).map_err(CleanError::Message)?;
    }

    Ok(RestoreReport {
        session: session_id.to_string(),
        dry_run,
        items: out,
    })
}
