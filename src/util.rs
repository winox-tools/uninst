use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(|c| c.to_lowercase())
        .collect()
}

pub fn hash_id(parts: &[&str]) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for p in parts {
        for b in p.as_bytes() {
            h ^= *b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:012x}", h & 0xffff_ffff_ffff)
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.1} {}", v, UNITS[i])
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn iso_from_unix(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let secs = ts % 86_400;
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if month <= 2 { y + 1 } else { y };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, month, d, h, m, s)
}

pub fn parse_size(s: &str) -> Option<u64> {
    let t = s.trim().to_lowercase();
    let (num, mult) = if let Some(n) = t.strip_suffix("tb") {
        (n, 1024u64.pow(4))
    } else if let Some(n) = t.strip_suffix("gb") {
        (n, 1024u64.pow(3))
    } else if let Some(n) = t.strip_suffix("mb") {
        (n, 1024u64.pow(2))
    } else if let Some(n) = t.strip_suffix("kb") {
        (n, 1024)
    } else if let Some(n) = t.strip_suffix('b') {
        (n, 1)
    } else {
        (t.as_str(), 1)
    };
    let v: u64 = num.trim().parse().ok()?;
    Some(v.saturating_mul(mult))
}

pub fn expand_env(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(rel_end) = chars[i + 1..].iter().position(|&c| c == '%') {
                let end = i + 1 + rel_end;
                let name: String = chars[i + 1..end].iter().collect();
                if !name.is_empty() && !name.contains(' ') {
                    if let Ok(val) = std::env::var(&name) {
                        out.push_str(&val);
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn tokenize(s: &str) -> Vec<String> {
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut started = false;
    for ch in s.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                started = true;
            }
            c if c.is_whitespace() && !in_quotes => {
                if started {
                    parts.push(std::mem::take(&mut cur));
                    started = false;
                }
            }
            c => {
                cur.push(c);
                started = true;
            }
        }
    }
    if started {
        parts.push(cur);
    }
    parts
}

pub fn split_command_line(raw: &str) -> (String, Vec<String>) {
    let s = expand_env(raw.trim());
    if !s.starts_with('"') {
        // UninstallString is often an unquoted path with spaces; find the longest existing executable prefix.
        if Path::new(&s).is_file() {
            return (s, Vec::new());
        }
        let mut end = s.len();
        while let Some(pos) = s[..end].rfind(char::is_whitespace) {
            let prefix = s[..pos].trim_end();
            if Path::new(prefix).is_file() {
                let args = tokenize(&s[pos..]);
                return (prefix.to_string(), args);
            }
            end = pos;
        }
    }
    let mut parts = tokenize(&s);
    if parts.is_empty() {
        return (String::new(), Vec::new());
    }
    let prog = parts.remove(0);
    (prog, parts)
}

pub fn long_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") || !s.starts_with(r"\\") && !s.contains(':') {
        return p.to_path_buf();
    }
    if s.starts_with(r"\\") {
        return p.to_path_buf();
    }
    PathBuf::from(format!(r"\\?\{}", s))
}

pub fn dir_size(root: &Path) -> (u64, u64) {
    let mut total = 0u64;
    let mut files = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(long_path(&dir)) {
            Ok(r) => r,
            Err(_) => continue,
        };
        for e in rd.flatten() {
            let ft = match e.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file() {
                if let Ok(m) = e.metadata() {
                    total += m.len();
                    files += 1;
                }
            }
        }
    }
    (total, files)
}

fn copy_dir_all(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(long_path(dst))?;
    for e in fs::read_dir(long_path(src))? {
        let e = e?;
        let from = e.path();
        let to = dst.join(e.file_name());
        let ft = e.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            copy_dir_all(&from, &to)?;
        } else if ft.is_file() {
            fs::copy(long_path(&from), long_path(&to))?;
        }
    }
    Ok(())
}

pub fn move_path(src: &Path, dst: &Path) -> std::io::Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(long_path(parent))?;
    }
    match fs::rename(long_path(src), long_path(dst)) {
        Ok(()) => Ok(()),
        Err(e) => {
            // ERROR_NOT_SAME_DEVICE
            if e.raw_os_error() == Some(17) {
                let meta = fs::symlink_metadata(long_path(src))?;
                if meta.is_dir() {
                    copy_dir_all(src, dst)?;
                    fs::remove_dir_all(long_path(src))
                } else {
                    fs::copy(long_path(src), long_path(dst))?;
                    fs::remove_file(long_path(src))
                }
            } else {
                Err(e)
            }
        }
    }
}

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elev as *mut _ as *mut _,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elev.TokenIsElevated != 0
    }
}

pub fn state_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("uninst")
}

pub fn env_dir(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from).filter(|p| !p.as_os_str().is_empty())
}

pub struct Dirs {
    pub local: Option<PathBuf>,
    pub roaming: Option<PathBuf>,
    pub local_low: Option<PathBuf>,
    pub programdata: Option<PathBuf>,
    pub pf: Option<PathBuf>,
    pub pf86: Option<PathBuf>,
    pub windows: Option<PathBuf>,
    pub user_profile: Option<PathBuf>,
    pub public: Option<PathBuf>,
}

pub fn system_dirs() -> Dirs {
    let user_profile = env_dir("USERPROFILE");
    let local_low = user_profile.as_ref().map(|p| p.join("AppData").join("LocalLow"));
    Dirs {
        local: env_dir("LOCALAPPDATA"),
        roaming: env_dir("APPDATA"),
        local_low,
        programdata: env_dir("PROGRAMDATA"),
        pf: env_dir("PROGRAMFILES"),
        pf86: env_dir("PROGRAMFILES(X86)"),
        windows: env_dir("SYSTEMROOT"),
        user_profile,
        public: env_dir("PUBLIC"),
    }
}

pub fn stored_rel(path: &str) -> String {
    let trimmed = path.trim_end_matches('\\');
    let mut parts: Vec<String> = Vec::new();
    for (i, comp) in trimmed.split('\\').enumerate() {
        let c = comp.trim_end_matches(':');
        if c.is_empty() {
            continue;
        }
        if i == 0 && c.contains(':') {
            parts.push(c.replace(':', ""));
        } else {
            parts.push(c.to_string());
        }
    }
    parts.join("\\")
}
