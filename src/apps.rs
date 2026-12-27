use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::registry::{self, clean_install_location};
use crate::util::{dir_size, now_unix, split_command_line, state_dir};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Conf {
    Low,
    Medium,
    High,
}

impl Conf {
    pub fn as_str(&self) -> &'static str {
        match self {
            Conf::Low => "low",
            Conf::Medium => "medium",
            Conf::High => "high",
        }
    }
    pub fn parse(s: &str) -> Option<Conf> {
        match s.trim().to_lowercase().as_str() {
            "low" => Some(Conf::Low),
            "medium" | "med" => Some(Conf::Medium),
            "high" => Some(Conf::High),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct App {
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub install_location: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub display_icon: String,
    pub registry_key: String,
    pub hive: String,
    pub scope: String,
    pub arch: String,
    pub estimated_kb: u64,
    pub install_date: String,
    pub windows_installer: bool,
    pub msi_product_code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_source: Option<String>,
}

pub fn from_raw(r: registry::ArpRaw) -> App {
    let mut msi_product_code = String::new();
    let treating_as_msi = r.windows_installer || r.uninstall_string.to_lowercase().contains("msiexec");
    if treating_as_msi {
        if r.key_name.starts_with('{') && r.key_name.ends_with('}') {
            msi_product_code = r.key_name.clone();
        } else if let (Some(a), Some(b)) = (r.uninstall_string.find('{'), r.uninstall_string.find('}')) {
            if b > a {
                msi_product_code = r.uninstall_string[a..=b].to_string();
            }
        }
    }
    App {
        name: r.name,
        version: r.version,
        publisher: r.publisher,
        install_location: clean_install_location(&r.install_location),
        uninstall_string: r.uninstall_string,
        quiet_uninstall_string: r.quiet_uninstall_string,
        display_icon: r.display_icon,
        registry_key: r.reg_path,
        hive: r.hive,
        scope: r.scope,
        arch: r.arch,
        estimated_kb: r.estimated_kb,
        install_date: r.install_date,
        windows_installer: r.windows_installer,
        msi_product_code,
        size_bytes: None,
        size_source: None,
    }
}

pub fn list_apps(include_system: bool) -> Vec<App> {
    let mut apps: Vec<App> = registry::read_arp()
        .into_iter()
        .filter(|r| include_system || !r.system_component)
        .map(from_raw)
        .collect();
    apps.sort_by_key(|a| a.name.to_lowercase());
    apps
}

pub fn find_app<'a>(apps: &'a [App], query: &str) -> Result<&'a App, String> {
    let q = query.trim();
    if q.is_empty() {
        return Err("empty application name".to_string());
    }
    let ql = q.to_lowercase();
    if let Some(a) = apps.iter().find(|a| a.name.to_lowercase() == ql) {
        return Ok(a);
    }
    if let Some(a) = apps.iter().find(|a| a.registry_key.to_lowercase() == ql) {
        return Ok(a);
    }
    let matches: Vec<&App> = apps
        .iter()
        .filter(|a| a.name.to_lowercase().contains(&ql))
        .collect();
    match matches.len() {
        1 => Ok(matches[0]),
        0 => Err(format!("application '{}' not found", query)),
        _ => {
            let names: Vec<String> = matches
                .iter()
                .take(12)
                .map(|a| format!("{} ({})", a.name, a.version))
                .collect();
            Err(format!(
                "'{}' matches {} applications: {} — pass a more exact name",
                query,
                matches.len(),
                names.join("; ")
            ))
        }
    }
}

const STOPWORDS: &[&str] = &[
    "microsoft", "windows", "version", "ver", "x64", "x86", "64bit", "32bit", "64", "32", "bit",
    "edition", "the", "and", "for", "with", "pro", "plus", "free", "portable", "desktop", "app",
    "apps", "client", "server", "service", "studio", "launcher", "manager", "center", "hub",
    "tool", "tools", "setup", "installer", "updater", "update", "runtime", "driver", "software",
    "technology", "technologies", "corporation", "corp", "inc", "ltd", "llc", "gmbh", "team",
    "project", "community", "open", "source", "of", "by", "pack", "package", "full", "beta",
    "alpha", "nightly", "test", "game", "games", "on", "in", "to", "a", "an", "is", "official",
    "lite", "express", "premium", "edition", "release", "stable",
];

fn is_version_token(raw: &str) -> bool {
    let t = raw.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != 'v' && c != 'V');
    if t.is_empty() {
        return false;
    }
    let low = t.to_lowercase();
    let body = low.strip_prefix('v').unwrap_or(&low);
    if body.is_empty() {
        return false;
    }
    if body.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return true;
    }
    body.starts_with(|c: char| c.is_ascii_digit()) && body.contains('.')
}

pub fn strip_noise(name: &str) -> String {
    let mut outside = String::new();
    let mut depth = 0i32;
    for ch in name.chars() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = (depth - 1).max(0),
            c if depth == 0 => outside.push(c),
            _ => {}
        }
    }
    let mut kept: Vec<String> = Vec::new();
    for raw in outside.split_whitespace() {
        let cleaned = raw.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != '+' && c != '#');
        if cleaned.is_empty() {
            continue;
        }
        if is_version_token(cleaned) {
            continue;
        }
        let n = crate::util::norm(cleaned);
        if n.is_empty() || STOPWORDS.contains(&n.as_str()) {
            continue;
        }
        kept.push(cleaned.to_string());
    }
    kept.join(" ")
}

fn tokens_of(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in s.split_whitespace() {
        let cleaned = raw.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != '+' && c != '#');
        if cleaned.is_empty() || is_version_token(cleaned) {
            continue;
        }
        let n = crate::util::norm(raw);
        if n.len() >= 3 && !STOPWORDS.contains(&n.as_str()) && !out.contains(&n) {
            out.push(n);
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct Target {
    pub name: String,
    pub install_location: String,
    pub install_lower: String,
    pub full_norm: String,
    pub core_norm: String,
    pub tokens: Vec<String>,
    pub publisher_tokens: Vec<String>,
    pub exe_stems: Vec<String>,
    pub app_key: String,
}

fn exe_stems_from_command(s: &str) -> Option<String> {
    let (prog, _) = split_command_line(s);
    let p = prog.trim().trim_matches('"');
    let stem = Path::new(p).file_stem()?.to_string_lossy().to_lowercase();
    if p.to_lowercase().ends_with(".exe") && !stem.is_empty() {
        Some(stem)
    } else {
        None
    }
}

fn exe_stems_from_icon(s: &str) -> Option<String> {
    let mut t = s.trim().trim_matches('"').to_string();
    if let Some(pos) = t.rfind(',') {
        let tail = t[pos + 1..].trim();
        if tail.chars().all(|c| c.is_ascii_digit()) {
            t.truncate(pos);
        }
    }
    let t = t.trim().trim_matches('"');
    if t.to_lowercase().ends_with(".exe") {
        Path::new(t).file_stem().map(|s| s.to_string_lossy().to_lowercase())
    } else {
        None
    }
}

fn collect_exe_stems(install_dir: &str) -> Vec<String> {
    let mut out = Vec::new();
    if install_dir.is_empty() {
        return out;
    }
    if let Ok(rd) = std::fs::read_dir(install_dir) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_lowercase();
            if let Some(stem) = name.strip_suffix(".exe") {
                if !stem.is_empty() && !out.contains(&stem.to_string()) {
                    out.push(stem.to_string());
                }
            }
        }
    }
    out
}

pub fn target_from_app(app: &App) -> Target {
    let stripped = strip_noise(&app.name);
    let full_norm = crate::util::norm(&app.name);
    let mut core_norm = crate::util::norm(&stripped);
    if core_norm.is_empty() {
        core_norm = full_norm.clone();
    }
    let mut tokens = tokens_of(&stripped);
    if tokens.is_empty() {
        tokens = tokens_of(&app.name);
    }
    let mut exe_stems: Vec<String> = Vec::new();
    if let Some(s) = exe_stems_from_icon(&app.display_icon) {
        if !exe_stems.contains(&s) {
            exe_stems.push(s);
        }
    }
    for src in [&app.uninstall_string, &app.quiet_uninstall_string] {
        if let Some(s) = exe_stems_from_command(src) {
            if !exe_stems.contains(&s) {
                exe_stems.push(s);
            }
        }
    }
    let mut install_location = app.install_location.clone();
    for src in [&app.uninstall_string, &app.quiet_uninstall_string] {
        let (prog, _) = split_command_line(src);
        let p = Path::new(prog.trim().trim_matches('"'));
        if p.is_file() {
            if let Some(parent) = p.parent() {
                let ps = parent.to_string_lossy().to_string();
                if parent.is_dir() && !ps.to_lowercase().contains("system32") {
                    if install_location.is_empty() {
                        install_location = ps.clone();
                    }
                    break;
                }
            }
        }
    }
    for s in collect_exe_stems(&install_location) {
        if !exe_stems.contains(&s) {
            exe_stems.push(s);
        }
    }
    let publisher_tokens: Vec<String> = tokens_of(&strip_noise(&app.publisher))
        .into_iter()
        .filter(|t| t.len() >= 6)
        .collect();
    Target {
        name: app.name.clone(),
        install_lower: install_location.to_lowercase(),
        install_location,
        full_norm,
        core_norm,
        tokens,
        publisher_tokens,
        exe_stems,
        app_key: app.registry_key.clone(),
    }
}

pub fn target_from_name(name: &str, path: Option<&str>) -> Target {
    let stripped = strip_noise(name);
    let full_norm = crate::util::norm(name);
    let mut core_norm = crate::util::norm(&stripped);
    if core_norm.is_empty() {
        core_norm = full_norm.clone();
    }
    let mut tokens = tokens_of(&stripped);
    if tokens.is_empty() {
        tokens = tokens_of(name);
    }
    let mut exe_stems = Vec::new();
    let mut install_location = String::new();
    if let Some(p) = path {
        let clean = clean_install_location(p);
        for s in collect_exe_stems(&clean) {
            if !exe_stems.contains(&s) {
                exe_stems.push(s);
            }
        }
        install_location = clean;
    }
    Target {
        name: name.to_string(),
        install_lower: install_location.to_lowercase(),
        install_location,
        full_norm,
        core_norm,
        tokens,
        publisher_tokens: Vec::new(),
        exe_stems,
        app_key: String::new(),
    }
}

pub fn match_publisher(cand: &str, t: &Target) -> Option<(Conf, String)> {
    if t.publisher_tokens.is_empty() {
        return None;
    }
    let ns = crate::util::norm(&strip_noise(cand));
    if ns.is_empty() {
        return None;
    }
    for tok in &t.publisher_tokens {
        if ns == *tok || (ns.len() <= tok.len() + 8 && (ns.starts_with(tok.as_str()) || ns.ends_with(tok.as_str()))) {
            return Some((Conf::Low, format!("publisher token '{}'", tok)));
        }
    }
    None
}

pub fn match_name(cand: &str, t: &Target) -> Option<(Conf, String)> {
    let nc = crate::util::norm(cand);
    if nc.is_empty() {
        return None;
    }
    if nc == t.full_norm || nc == t.core_norm {
        return Some((Conf::High, "exact name".to_string()));
    }
    let ns = crate::util::norm(&strip_noise(cand));
    if !ns.is_empty() && (ns == t.core_norm || ns == t.full_norm) {
        return Some((Conf::High, "exact name".to_string()));
    }
    let core = &t.core_norm;
    if core.len() >= 4 && nc.len() <= core.len() + 10 && (nc.starts_with(core) || nc.ends_with(core)) {
        return Some((Conf::High, "name prefix/suffix".to_string()));
    }
    if nc.len() >= 5 && core.starts_with(&nc) && nc.len() * 2 >= core.len() {
        return Some((Conf::High, "shortened app name".to_string()));
    }
    for tok in &t.tokens {
        if *tok == nc {
            return Some((Conf::Medium, format!("token '{}'", tok)));
        }
    }
    for tok in &t.tokens {
        if tok.len() >= 4 && nc.len() <= tok.len() + 8 && (nc.starts_with(tok.as_str()) || nc.ends_with(tok.as_str())) {
            return Some((Conf::Medium, format!("token '{}' prefix/suffix", tok)));
        }
    }
    for tok in &t.tokens {
        if tok.len() >= 5 && nc.len() <= tok.len() + 8 && nc.contains(tok.as_str()) {
            return Some((Conf::Low, format!("name contains token '{}'", tok)));
        }
    }
    None
}

#[derive(Serialize, Deserialize, Clone)]
struct CacheEntry {
    size: u64,
    files: u64,
    ts: u64,
}

fn load_cache() -> HashMap<String, CacheEntry> {
    let path = state_dir().join("sizes.json");
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_cache(cache: &HashMap<String, CacheEntry>) {
    let dir = state_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Ok(s) = serde_json::to_string_pretty(cache) {
        let _ = std::fs::write(dir.join("sizes.json"), s);
    }
}

fn exe_dir_from_icon(s: &str) -> Option<String> {
    let mut t = s.trim().trim_matches('"').to_string();
    if let Some(pos) = t.rfind(',') {
        let tail = t[pos + 1..].trim();
        if tail.chars().all(|c| c.is_ascii_digit()) {
            t.truncate(pos);
        }
    }
    let t = t.trim().trim_matches('"');
    if t.to_lowercase().ends_with(".exe") {
        let p = Path::new(t);
        if p.is_file() {
            return p.parent().map(|d| d.to_string_lossy().to_string());
        }
    }
    None
}

pub fn size_folder(app: &App) -> Option<String> {
    let loc = app.install_location.trim();
    if !loc.is_empty() {
        let p = Path::new(loc);
        if p.is_dir() {
            return Some(loc.to_string());
        }
        if p.is_file() {
            if let Some(parent) = p.parent() {
                if parent.is_dir() {
                    return Some(parent.to_string_lossy().to_string());
                }
            }
        }
    }
    if let Some(d) = exe_dir_from_icon(&app.display_icon) {
        return Some(d);
    }
    let (prog, _) = split_command_line(&app.uninstall_string);
    if !prog.is_empty() {
        let p = Path::new(prog.trim().trim_matches('"'));
        if p.is_file() {
            if let Some(parent) = p.parent() {
                if parent.is_dir() && !parent.to_string_lossy().to_lowercase().contains("system32") {
                    return Some(parent.to_string_lossy().to_string());
                }
            }
        }
    }
    None
}

pub fn apply_sizes(apps: &mut [App], refresh: bool) {
    let ttl = 86_400u64;
    let now = now_unix();
    let mut cache = load_cache();
    let mut tasks: Vec<(usize, String)> = Vec::new();
    let mut pending: Vec<usize> = Vec::new();
    for (i, app) in apps.iter_mut().enumerate() {
        let folder = size_folder(app);
        match folder {
            Some(dir) => {
                let key = dir.to_lowercase();
                if !refresh {
                    if let Some(e) = cache.get(&key) {
                        if now.saturating_sub(e.ts) < ttl {
                            app.size_bytes = Some(e.size);
                            app.size_source = Some("folder".to_string());
                            continue;
                        }
                    }
                }
                pending.push(i);
                tasks.push((i, dir));
            }
            None => {
                if app.estimated_kb > 0 {
                    app.size_bytes = Some(app.estimated_kb * 1024);
                    app.size_source = Some("registry_estimated".to_string());
                }
            }
        }
    }
    if !tasks.is_empty() {
        let results: Mutex<Vec<(usize, u64, u64)>> = Mutex::new(Vec::new());
        let next = AtomicUsize::new(0);
        let workers = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .min(8)
            .min(tasks.len());
        let tasks_ref = &tasks;
        let results_ref = &results;
        let next_ref = &next;
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(move || loop {
                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                    if idx >= tasks_ref.len() {
                        break;
                    }
                    let (app_idx, ref dir) = tasks_ref[idx];
                    let (size, files) = dir_size(Path::new(dir));
                    results_ref.lock().unwrap().push((app_idx, size, files));
                });
            }
        });
        let results = results.into_inner().unwrap();
        let mut computed: HashMap<usize, (u64, u64)> = HashMap::new();
        for (idx, size, files) in results {
            computed.insert(idx, (size, files));
        }
        for idx in pending {
            if let Some((size, files)) = computed.get(&idx) {
                apps[idx].size_bytes = Some(*size);
                apps[idx].size_source = Some("folder".to_string());
                if let Some(folder) = size_folder(&apps[idx]) {
                    cache.insert(folder.to_lowercase(), CacheEntry { size: *size, files: *files, ts: now });
                }
            } else if apps[idx].estimated_kb > 0 {
                apps[idx].size_bytes = Some(apps[idx].estimated_kb * 1024);
                apps[idx].size_source = Some("registry_estimated".to_string());
            }
        }
        save_cache(&cache);
    }
}
