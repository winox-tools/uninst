use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::apps::{match_name, match_publisher, Conf, Target};
use crate::registry;
use crate::util::{dir_size, hash_id, norm, system_dirs};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanMode {
    Safe,
    Moderate,
    Advanced,
}

impl ScanMode {
    pub fn parse(s: &str) -> Option<ScanMode> {
        match s.trim().to_lowercase().as_str() {
            "safe" => Some(ScanMode::Safe),
            "moderate" | "med" => Some(ScanMode::Moderate),
            "advanced" | "adv" => Some(ScanMode::Advanced),
            _ => None,
        }
    }
    pub fn as_str(&self) -> &'static str {
        match self {
            ScanMode::Safe => "safe",
            ScanMode::Moderate => "moderate",
            ScanMode::Advanced => "advanced",
        }
    }
    fn min_conf(&self) -> Conf {
        match self {
            ScanMode::Safe => Conf::High,
            ScanMode::Moderate => Conf::Medium,
            ScanMode::Advanced => Conf::Low,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Item {
    pub id: String,
    pub kind: String,
    pub path: String,
    pub size_bytes: u64,
    pub confidence: String,
    pub reason: String,
    pub role: String,
    pub removable: bool,
    pub blocked: bool,
    #[serde(default)]
    pub blocked_reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_data: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_type: Option<u32>,
}

fn path_key(p: &str) -> String {
    p.replace('/', "\\").trim_end_matches('\\').to_lowercase()
}

pub struct Guards {
    roots: Vec<String>,
    win: String,
    special: Vec<String>,
}

impl Guards {
    pub fn new() -> Guards {
        let d = system_dirs();
        let mut roots: Vec<String> = Vec::new();
        for p in [
            &d.local,
            &d.roaming,
            &d.local_low,
            &d.programdata,
            &d.pf,
            &d.pf86,
            &d.windows,
            &d.user_profile,
            &d.public,
        ].into_iter().flatten() {
            roots.push(p.to_string_lossy().trim_end_matches('\\').to_lowercase());
        }
        if let Some(p) = &d.local {
            roots.push(p.join("Programs").to_string_lossy().to_lowercase());
        }
        let win = d
            .windows
            .map(|p| p.to_string_lossy().trim_end_matches('\\').to_lowercase())
            .unwrap_or_default();
        let mut special = Vec::new();
        if let Some(p) = &d.roaming {
            special.push(p.join(r"Microsoft\Windows\Start Menu\Programs").to_string_lossy().to_lowercase());
        }
        if let Some(p) = &d.programdata {
            special.push(p.join(r"Microsoft\Windows\Start Menu\Programs").to_string_lossy().to_lowercase());
        }
        if let Some(p) = &d.user_profile {
            special.push(p.join("Desktop").to_string_lossy().to_lowercase());
        }
        if let Some(p) = &d.public {
            special.push(p.join("Desktop").to_string_lossy().to_lowercase());
        }
        Guards { roots, win, special }
    }

    pub fn is_root(&self, p: &str) -> bool {
        let low = path_key(p);
        self.roots.contains(&low) || self.special.contains(&low)
    }

    pub fn check(&self, kind: &str, path: &str) -> Option<String> {
        if kind == "service" {
            return Some("services are removed with 'sc delete' after stopping, not by uninst".to_string());
        }
        let up = path.to_uppercase();
        if kind == "registry_key" {
            let mut system = false;
            for pref in [
                r"HKLM\SOFTWARE\MICROSOFT\WINDOWS",
                r"HKLM\SOFTWARE\WOW6432NODE\MICROSOFT\WINDOWS",
                r"HKLM\SYSTEM",
                r"HKLM\SOFTWARE\CLASSES",
                r"HKLM\SOFTWARE\WOW6432NODE\CLASSES",
                r"HKCU\SOFTWARE\MICROSOFT\WINDOWS",
                r"HKCU\SOFTWARE\CLASSES",
            ] {
                if up.starts_with(pref) {
                    system = true;
                    break;
                }
            }
            if !system {
                return None;
            }
            // A single app entry under Uninstall or App Paths is a leftover, not a system key.
            for marker in [r"\CURRENTVERSION\UNINSTALL\", r"\CURRENTVERSION\APP PATHS\"] {
                if let Some(pos) = up.find(marker) {
                    let leaf = &up[pos + marker.len()..];
                    if !leaf.is_empty() && !leaf.contains('\\') {
                        return None;
                    }
                }
            }
            return Some("system registry path".to_string());
        }
        if kind == "registry_value" {
            if up.ends_with(r"\RUN") || up.ends_with(r"\RUNONCE") {
                return None;
            }
            return Some("unsupported registry value location".to_string());
        }
        let low = path_key(path);
        let comps: Vec<&str> = low.split('\\').filter(|c| !c.is_empty()).collect();
        if comps.len() <= 2 {
            return Some("too close to the drive root".to_string());
        }
        if !self.win.is_empty() && low.starts_with(&format!("{}\\", self.win)) {
            return Some("Windows directory".to_string());
        }
        for r in &self.roots {
            if low == *r {
                return Some("protected root directory".to_string());
            }
        }
        for r in &self.special {
            if low == *r {
                return Some("Start Menu or Desktop root".to_string());
            }
        }
        for c in &comps {
            if matches!(*c, "windowsapps" | "system volume information" | "$recycle.bin") {
                return Some("system-managed directory".to_string());
            }
        }
        let base = comps.last().copied().unwrap_or("");
        if matches!(
            base,
            "microsoft"
                | "windows"
                | "common files"
                | "packages"
                | "programs"
                | "system32"
                | "syswow64"
                | "programdata"
                | "appdata"
                | "local"
                | "roaming"
                | "locallow"
                | "temp"
                | "desktop"
                | "documents"
                | "downloads"
        ) {
            return Some("system or root folder".to_string());
        }
        None
    }
}

#[allow(clippy::too_many_arguments)]
fn push_item(
    items: &mut Vec<Item>,
    guards: &Guards,
    kind: &str,
    path: &str,
    conf: Conf,
    reason: &str,
    role: &str,
    removable: bool,
    size: u64,
    value_name: Option<String>,
    value_data: Option<String>,
    value_type: Option<u32>,
) {
    let id = hash_id(&[kind, &path.to_lowercase(), value_name.as_deref().unwrap_or("")]);
    let blocked = guards.check(kind, path);
    items.push(Item {
        id,
        kind: kind.to_string(),
        path: path.to_string(),
        size_bytes: size,
        confidence: conf.as_str().to_string(),
        reason: reason.to_string(),
        role: role.to_string(),
        removable: removable && blocked.is_none(),
        blocked: blocked.is_some(),
        blocked_reason: blocked.unwrap_or_default(),
        value_name,
        value_data,
        value_type,
    });
}

const SKIP_ROOT_DIRS: &[&str] = &[
    "microsoft",
    "windows",
    "packages",
    "programs",
    "commonfiles",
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
];

fn scan_dirs(t: &Target, post: bool, guards: &Guards, items: &mut Vec<Item>) {
    let d = system_dirs();
    let mut seen: HashSet<String> = HashSet::new();

    let mut add_dir = |items: &mut Vec<Item>, path: &Path, conf: Conf, reason: &str, role: &str, removable: bool| {
        let s = path.to_string_lossy().to_string();
        let key = path_key(&s);
        if !seen.insert(key) {
            return;
        }
        let (size, _) = dir_size(path);
        push_item(items, guards, "dir", &s, conf, reason, role, removable, size, None, None, None);
    };

    if !t.install_location.is_empty() {
        let p = PathBuf::from(&t.install_location);
        if p.exists() {
            let mut chosen = p.clone();
            let mut cur = p.clone();
            for _ in 0..3 {
                let Some(parent) = cur.parent() else { break };
                let ps = parent.to_string_lossy().to_string();
                if guards.is_root(&ps) || ps.trim_end_matches('\\').to_lowercase() == "c:" {
                    break;
                }
                let pname = parent
                    .file_name()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                if let Some((conf, _)) = match_name(&pname, t) {
                    if conf == Conf::High {
                        chosen = parent.to_path_buf();
                        cur = parent.to_path_buf();
                        continue;
                    }
                }
                break;
            }
            if chosen.is_dir() {
                add_dir(items, &chosen, Conf::High, "install location", "install", post);
            } else if chosen.is_file() {
                let size = fs::metadata(&chosen).map(|m| m.len()).unwrap_or(0);
                push_item(
                    items,
                    guards,
                    "file",
                    &chosen.to_string_lossy(),
                    Conf::High,
                    "install location",
                    "install",
                    post,
                    size,
                    None,
                    None,
                    None,
                );
            }
        }
    }

    if !t.app_key.is_empty() && registry::key_exists(&t.app_key) {
        push_item(
            items,
            guards,
            "registry_key",
            &t.app_key,
            Conf::High,
            "application uninstall entry",
            "own_key",
            post,
            0,
            None,
            None,
            None,
        );
    }

    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(p) = &d.local {
        roots.push(p.clone());
        roots.push(p.join("Programs"));
        roots.push(p.join("Packages"));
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
    if let Some(p) = &d.pf {
        roots.push(p.clone());
    }
    if let Some(p) = &d.pf86 {
        roots.push(p.clone());
    }

    for root in roots {
        let Ok(rd) = fs::read_dir(&root) else { continue };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let name = e.file_name().to_string_lossy().to_string();
            let n = norm(&name);
            if n.is_empty() || SKIP_ROOT_DIRS.contains(&n.as_str()) {
                continue;
            }
            if let Some((conf, reason)) = match_name(&name, t) {
                add_dir(items, &e.path(), conf, &format!("folder name: {}", reason), "leftover", true);
            } else if let Some((conf, reason)) = match_publisher(&name, t) {
                add_dir(items, &e.path(), conf, &format!("folder name: {}", reason), "leftover", true);
            }
        }
    }
}

fn lnk_contains(path: &Path, needle_lower: &str) -> bool {
    let Ok(bytes) = fs::read(path) else { return false };
    let bytes = if bytes.len() > 131_072 { &bytes[..131_072] } else { &bytes[..] };
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let wide = String::from_utf16_lossy(&units).to_lowercase();
    if wide.contains(needle_lower) {
        return true;
    }
    String::from_utf8_lossy(bytes).to_lowercase().contains(needle_lower)
}

fn walk_shortcuts(dir: &Path, depth: usize, t: &Target, guards: &Guards, items: &mut Vec<Item>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        let name = e.file_name().to_string_lossy().to_string();
        let path = e.path();
        if ft.is_dir() {
            if let Some((conf, reason)) = match_name(&name, t) {
                let (size, _) = dir_size(&path);
                push_item(
                    items,
                    guards,
                    "dir",
                    &path.to_string_lossy(),
                    conf,
                    &format!("Start Menu folder: {}", reason),
                    "leftover",
                    true,
                    size,
                    None,
                    None,
                    None,
                );
                continue;
            }
            if depth < 2 {
                walk_shortcuts(&path, depth + 1, t, guards, items);
            }
        } else if ft.is_file() {
            let low = name.to_lowercase();
            if low.ends_with(".lnk") || low.ends_with(".url") {
                let stem = Path::new(&name)
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                let mut matched = match_name(&stem, t);
                if matched.is_none() && !t.install_lower.is_empty() && lnk_contains(&path, &t.install_lower) {
                    matched = Some((Conf::High, "shortcut points to install folder".to_string()));
                }
                if let Some((conf, reason)) = matched {
                    let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                    push_item(
                        items,
                        guards,
                        "file",
                        &path.to_string_lossy(),
                        conf,
                        &format!("shortcut: {}", reason),
                        "leftover",
                        true,
                        size,
                        None,
                        None,
                        None,
                    );
                }
            }
        }
    }
}

fn scan_shortcuts(t: &Target, guards: &Guards, items: &mut Vec<Item>) {
    let d = system_dirs();
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Some(p) = &d.roaming {
        roots.push(p.join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Some(p) = &d.programdata {
        roots.push(p.join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Some(p) = &d.user_profile {
        roots.push(p.join("Desktop"));
    }
    if let Some(p) = &d.public {
        roots.push(p.join("Desktop"));
    }
    for root in roots {
        walk_shortcuts(&root, 0, t, guards, items);
    }
}

const SKIP_SOFTWARE: &[&str] = &[
    "microsoft",
    "windows",
    "classes",
    "policies",
    "registeredapplications",
    "clients",
    "licensemanager",
    "wow6432node",
    "odbc",
    "khronos",
    "netsh",
];

fn scan_software_keys(t: &Target, guards: &Guards, items: &mut Vec<Item>) {
    let entries: [(&str, u32, &str); 3] = [
        ("HKCU", registry::VIEW_64, r"HKCU\SOFTWARE"),
        ("HKLM", registry::VIEW_64, r"HKLM\SOFTWARE"),
        ("HKLM", registry::VIEW_32, r"HKLM\SOFTWARE\Wow6432Node"),
    ];
    for (hive, view, prefix) in entries {
        let Some(root) = registry::open_hive(hive, "SOFTWARE", view) else { continue };
        for child in root.subkeys() {
            let cn = norm(&child);
            if cn.is_empty() || SKIP_SOFTWARE.contains(&cn.as_str()) {
                continue;
            }
            if let Some((conf, reason)) = match_name(&child, t) {
                push_item(
                    items,
                    guards,
                    "registry_key",
                    &format!(r"{}\{}", prefix, child),
                    conf,
                    &format!("software key ({})", reason),
                    "leftover",
                    true,
                    0,
                    None,
                    None,
                    None,
                );
                continue;
            }
            let Some(ck) = root.open_sub(&child) else { continue };
            let mut sub_hit = false;
            for gc in ck.subkeys() {
                if let Some((conf, reason)) = match_name(&gc, t) {
                    push_item(
                        items,
                        guards,
                        "registry_key",
                        &format!("{}\\{}\\{}", prefix, child, gc),
                        conf,
                        &format!("software subkey ({})", reason),
                        "leftover",
                        true,
                        0,
                        None,
                        None,
                        None,
                    );
                    sub_hit = true;
                }
            }
            if !sub_hit {
                if let Some((conf, reason)) = match_publisher(&child, t) {
                    push_item(
                        items,
                        guards,
                        "registry_key",
                        &format!(r"{}\{}", prefix, child),
                        conf,
                        &format!("software key ({})", reason),
                        "leftover",
                        true,
                        0,
                        None,
                        None,
                        None,
                    );
                }
            }
        }
    }
}

fn scan_uninstall_entries(t: &Target, guards: &Guards, items: &mut Vec<Item>) {
    for r in registry::read_arp() {
        if !t.app_key.is_empty() && r.reg_path.eq_ignore_ascii_case(&t.app_key) {
            push_item(
                items,
                guards,
                "registry_key",
                &r.reg_path,
                Conf::High,
                "uninstall registry entry",
                "own_key",
                true,
                0,
                None,
                None,
                None,
            );
            continue;
        }
        if let Some((conf, reason)) = match_name(&r.name, t) {
            push_item(
                items,
                guards,
                "registry_key",
                &r.reg_path,
                conf,
                &format!("related uninstall entry ({})", reason),
                "leftover",
                true,
                0,
                None,
                None,
                None,
            );
        } else if !t.install_lower.is_empty()
            && !r.install_location.is_empty()
            && r.install_location.to_lowercase() == t.install_lower
        {
            push_item(
                items,
                guards,
                "registry_key",
                &r.reg_path,
                Conf::High,
                "uninstall entry with the same install location",
                "leftover",
                true,
                0,
                None,
                None,
                None,
            );
        }
    }
}

fn scan_run_values(t: &Target, post: bool, guards: &Guards, items: &mut Vec<Item>) {
    for rv in registry::enum_run_values() {
        let name_match = match_name(&rv.name, t);
        let data_lower = rv.data.to_lowercase();
        let data_has = !t.install_lower.is_empty() && data_lower.contains(&t.install_lower);
        let exe_hit = t
            .exe_stems
            .iter()
            .any(|s| s.len() >= 4 && data_lower.contains(&format!("{}.exe", s)));
        if !(data_has || name_match.is_some() || exe_hit) {
            continue;
        }
        let (conf, reason) = if data_has {
            (Conf::High, "autostart command points to install folder".to_string())
        } else if let Some((c, r)) = name_match {
            (c, format!("autostart entry ({})", r))
        } else {
            (Conf::Medium, "autostart command mentions app executable".to_string())
        };
        push_item(
            items,
            guards,
            "registry_value",
            &rv.reg_path,
            conf,
            &reason,
            "startup",
            post,
            0,
            Some(rv.name.clone()),
            Some(rv.data.clone()),
            Some(rv.typ),
        );
    }
}

fn scan_app_paths(t: &Target, guards: &Guards, items: &mut Vec<Item>) {
    for (path, exe) in registry::enum_app_paths() {
        let e = exe.to_lowercase();
        let stem = e.trim_end_matches(".exe").to_string();
        let matched = match_name(&exe, t).or_else(|| {
            if t.exe_stems.contains(&stem) {
                Some((Conf::High, "executable name".to_string()))
            } else {
                None
            }
        });
        if let Some((conf, reason)) = matched {
            push_item(
                items,
                guards,
                "registry_key",
                &path,
                conf,
                &format!("App Paths entry ({})", reason),
                "leftover",
                true,
                0,
                None,
                None,
                None,
            );
        }
    }
}

fn scan_services(t: &Target, mode: ScanMode, guards: &Guards, items: &mut Vec<Item>) {
    for (svc, image) in registry::enum_services() {
        let img = image.to_lowercase();
        let data_has = !t.install_lower.is_empty() && img.contains(&t.install_lower);
        let name_match = match_name(&svc, t);
        let name_hit = mode == ScanMode::Advanced
            && name_match
                .as_ref()
                .map(|(c, _)| *c >= Conf::Medium)
                .unwrap_or(false);
        if !(data_has || name_hit) {
            continue;
        }
        let (conf, reason) = if data_has {
            (Conf::High, "service runs from install folder".to_string())
        } else {
            let (c, r) = name_match.unwrap();
            (c, format!("service name matches ({})", r))
        };
        push_item(
            items,
            guards,
            "service",
            &format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{}", svc),
            conf,
            &reason,
            "service",
            false,
            0,
            None,
            None,
            None,
        );
    }
}

pub fn scan(t: &Target, mode: ScanMode, post: bool) -> Vec<Item> {
    let guards = Guards::new();
    let mut items: Vec<Item> = Vec::new();
    scan_dirs(t, post, &guards, &mut items);
    scan_shortcuts(t, &guards, &mut items);
    scan_software_keys(t, &guards, &mut items);
    if post {
        scan_uninstall_entries(t, &guards, &mut items);
    }
    scan_run_values(t, post, &guards, &mut items);
    scan_app_paths(t, &guards, &mut items);
    scan_services(t, mode, &guards, &mut items);

    let min = mode.min_conf();
    items.retain(|it| Conf::parse(&it.confidence).map(|c| c >= min).unwrap_or(false));

    let mut map: HashMap<(String, String, String), Item> = HashMap::new();
    for it in items {
        let key = (
            it.kind.clone(),
            path_key(&it.path),
            it.value_name.clone().unwrap_or_default().to_lowercase(),
        );
        match map.get(&key) {
            Some(prev) => {
                let cp = Conf::parse(&prev.confidence).unwrap_or(Conf::Low);
                let ci = Conf::parse(&it.confidence).unwrap_or(Conf::Low);
                if ci > cp {
                    map.insert(key, it);
                }
            }
            None => {
                map.insert(key, it);
            }
        }
    }
    let mut out: Vec<Item> = map.into_values().collect();

    // Keep only the topmost matched folder: a child inside an already matched folder is covered by it.
    out.sort_by_key(|a| a.path.len());
    let mut kept: Vec<Item> = Vec::new();
    for it in out {
        if it.kind == "dir" || it.kind == "file" {
            let low = path_key(&it.path);
            let nested = kept.iter().any(|k| {
                if k.kind != "dir" {
                    return false;
                }
                let kp = path_key(&k.path);
                kp.len() < low.len() && low.starts_with(&format!("{}\\", kp))
            });
            if nested {
                continue;
            }
        }
        kept.push(it);
    }

    kept.sort_by(|a, b| {
        let ca = Conf::parse(&a.confidence).unwrap_or(Conf::Low);
        let cb = Conf::parse(&b.confidence).unwrap_or(Conf::Low);
        cb.cmp(&ca)
            .then(b.size_bytes.cmp(&a.size_bytes))
            .then(a.path.cmp(&b.path))
    });
    kept
}
