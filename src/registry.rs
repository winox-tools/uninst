use std::path::Path;
use std::process::Command;

use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD,
    REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ,
};

pub const VIEW_64: u32 = KEY_WOW64_64KEY;
pub const VIEW_32: u32 = KEY_WOW64_32KEY;

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn hive_root(hive: &str) -> Option<HKEY> {
    match hive.to_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => Some(HKEY_LOCAL_MACHINE),
        "HKCU" | "HKEY_CURRENT_USER" => Some(HKEY_CURRENT_USER),
        _ => None,
    }
}

pub struct RegKey {
    pub handle: HKEY,
}

impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.handle);
        }
    }
}

impl RegKey {
    pub fn open(root: HKEY, subkey: &str, view: u32, access: u32) -> Option<RegKey> {
        let w = to_wide(subkey);
        let mut h: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(root, w.as_ptr(), 0, access | view, &mut h) };
        if rc == ERROR_SUCCESS {
            Some(RegKey { handle: h })
        } else {
            None
        }
    }

    pub fn open_sub(&self, name: &str) -> Option<RegKey> {
        let w = to_wide(name);
        let mut h: HKEY = std::ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(self.handle, w.as_ptr(), 0, KEY_READ, &mut h) };
        if rc == ERROR_SUCCESS {
            Some(RegKey { handle: h })
        } else {
            None
        }
    }

    pub fn subkeys(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut buf = vec![0u16; 512];
            let mut len = buf.len() as u32;
            let rc = unsafe {
                RegEnumKeyExW(
                    self.handle,
                    idx,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA {
                buf.truncate(len as usize);
                out.push(String::from_utf16_lossy(&buf));
            } else {
                break;
            }
            idx += 1;
        }
        out
    }

    pub fn raw_value(&self, name: &str) -> Option<(u32, Vec<u8>)> {
        let w = to_wide(name);
        let mut typ = 0u32;
        let mut size = 0u32;
        let rc = unsafe {
            RegQueryValueExW(
                self.handle,
                w.as_ptr(),
                std::ptr::null(),
                &mut typ,
                std::ptr::null_mut(),
                &mut size,
            )
        };
        if rc != ERROR_SUCCESS && rc != ERROR_MORE_DATA {
            return None;
        }
        let mut buf = vec![0u8; size as usize + 2];
        let mut size2 = buf.len() as u32;
        let rc = unsafe {
            RegQueryValueExW(
                self.handle,
                w.as_ptr(),
                std::ptr::null(),
                &mut typ,
                buf.as_mut_ptr(),
                &mut size2,
            )
        };
        if rc != ERROR_SUCCESS {
            return None;
        }
        buf.truncate(size2 as usize);
        Some((typ, buf))
    }

    pub fn values(&self) -> Vec<(String, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut name_buf = vec![0u16; 512];
            let mut name_len = name_buf.len() as u32;
            let mut typ = 0u32;
            let mut size = 0u32;
            let rc = unsafe {
                RegEnumValueW(
                    self.handle,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null(),
                    &mut typ,
                    std::ptr::null_mut(),
                    &mut size,
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc == ERROR_SUCCESS || rc == ERROR_MORE_DATA {
                name_buf.truncate(name_len as usize);
                let name = String::from_utf16_lossy(&name_buf);
                if let Some((t, d)) = self.raw_value(&name) {
                    out.push((name, t, d));
                }
            } else {
                break;
            }
            idx += 1;
        }
        out
    }

    pub fn string(&self, name: &str) -> Option<String> {
        let (typ, data) = self.raw_value(name)?;
        Some(bytes_to_string(typ, &data))
    }

    pub fn dword(&self, name: &str) -> Option<u32> {
        let (typ, data) = self.raw_value(name)?;
        if typ == REG_DWORD && data.len() >= 4 {
            Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
        } else {
            None
        }
    }
}

pub fn bytes_to_string(typ: u32, data: &[u8]) -> String {
    match typ {
        REG_SZ | REG_EXPAND_SZ => {
            let mut w: Vec<u16> = data
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            while w.last() == Some(&0) {
                w.pop();
            }
            String::from_utf16_lossy(&w)
        }
        REG_MULTI_SZ => {
            let w: Vec<u16> = data
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let mut parts = Vec::new();
            let mut cur = String::new();
            for ch in w {
                if ch == 0 {
                    if !cur.is_empty() {
                        parts.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(char::from_u32(ch as u32).unwrap_or('?'));
                }
            }
            if !cur.is_empty() {
                parts.push(cur);
            }
            parts.join("; ")
        }
        REG_DWORD => {
            if data.len() >= 4 {
                u32::from_le_bytes([data[0], data[1], data[2], data[3]]).to_string()
            } else {
                String::new()
            }
        }
        REG_QWORD => {
            if data.len() >= 8 {
                let mut b = [0u8; 8];
                b.copy_from_slice(&data[..8]);
                u64::from_le_bytes(b).to_string()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

pub fn open_hive(hive: &str, subkey: &str, view: u32) -> Option<RegKey> {
    RegKey::open(hive_root(hive)?, subkey, view, KEY_READ)
}

pub fn open_abs(reg_path: &str, access: u32) -> Option<RegKey> {
    let mut parts = reg_path.splitn(2, '\\');
    let hive = parts.next()?;
    let sub = parts.next().unwrap_or("");
    RegKey::open(hive_root(hive)?, sub, VIEW_64, access)
}

pub fn key_exists(reg_path: &str) -> bool {
    open_abs(reg_path, KEY_READ).is_some()
}

#[derive(Clone, Debug)]
pub struct ArpRaw {
    pub reg_path: String,
    pub hive: String,
    pub scope: String,
    pub arch: String,
    pub key_name: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub install_location: String,
    pub uninstall_string: String,
    pub quiet_uninstall_string: String,
    pub display_icon: String,
    pub estimated_kb: u64,
    pub install_date: String,
    pub system_component: bool,
    pub windows_installer: bool,
}

struct ArpRoot {
    hive: &'static str,
    scope: &'static str,
    arch: &'static str,
    view: u32,
    subkey: &'static str,
    real_prefix: &'static str,
}

pub fn read_arp() -> Vec<ArpRaw> {
    let roots = [
        ArpRoot {
            hive: "HKLM",
            scope: "machine",
            arch: "x64",
            view: VIEW_64,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            real_prefix: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        },
        ArpRoot {
            hive: "HKLM",
            scope: "machine",
            arch: "x86",
            view: VIEW_32,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            real_prefix: r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
        },
        ArpRoot {
            hive: "HKCU",
            scope: "user",
            arch: "x64",
            view: VIEW_64,
            subkey: r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            real_prefix: r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
        },
    ];
    let mut out: Vec<ArpRaw> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for r in &roots {
        let Some(root) = RegKey::open(
            hive_root(r.hive).unwrap(),
            r.subkey,
            r.view,
            KEY_READ,
        ) else {
            continue;
        };
        for sub in root.subkeys() {
            let reg_path = format!(r"{}\{}", r.real_prefix, sub);
            if !seen.insert(reg_path.to_lowercase()) {
                continue;
            }
            let Some(k) = root.open_sub(&sub) else { continue };
            let Some(name) = k.string("DisplayName") else { continue };
            if name.trim().is_empty() {
                continue;
            }
            let install_location = clean_install_location(&k.string("InstallLocation").unwrap_or_default());
            out.push(ArpRaw {
                reg_path,
                hive: r.hive.to_string(),
                scope: r.scope.to_string(),
                arch: r.arch.to_string(),
                key_name: sub,
                name: name.trim().to_string(),
                version: k.string("DisplayVersion").unwrap_or_default().trim().to_string(),
                publisher: k.string("Publisher").unwrap_or_default().trim().to_string(),
                install_location,
                uninstall_string: k.string("UninstallString").unwrap_or_default().trim().to_string(),
                quiet_uninstall_string: k
                    .string("QuietUninstallString")
                    .unwrap_or_default()
                    .trim()
                    .to_string(),
                display_icon: k.string("DisplayIcon").unwrap_or_default().trim().to_string(),
                estimated_kb: k.dword("EstimatedSize").unwrap_or(0) as u64,
                install_date: k.string("InstallDate").unwrap_or_default().trim().to_string(),
                system_component: k.dword("SystemComponent") == Some(1),
                windows_installer: k.dword("WindowsInstaller") == Some(1),
            });
        }
    }
    out
}

pub fn clean_install_location(s: &str) -> String {
    let t = s.trim().trim_matches('"').trim();
    t.trim_end_matches(['\\', '/']).replace('/', "\\")
}

pub struct RunValue {
    pub reg_path: String,
    pub name: String,
    pub data: String,
    pub typ: u32,
}

pub fn enum_run_values() -> Vec<RunValue> {
    let entries: [(&str, &str, u32, &str); 6] = [
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", VIEW_64, "HKCU"),
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", VIEW_64, "HKCU"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", VIEW_64, "HKLM"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", VIEW_64, "HKLM"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", VIEW_32, r"HKLM\SOFTWARE\Wow6432Node"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", VIEW_32, r"HKLM\SOFTWARE\Wow6432Node"),
    ];
    let mut out = Vec::new();
    for (hive, subkey, view, _prefix) in entries {
        let Some(key) = open_hive(hive, subkey, view) else { continue };
        let real_path = if view == VIEW_32 && hive == "HKLM" {
            format!(r"HKLM\SOFTWARE\Wow6432Node\{}", subkey.split_once(r"SOFTWARE\").map(|x| x.1).unwrap_or(""))
        } else {
            format!(r"{}\{}", hive, subkey)
        };
        for (name, typ, data) in key.values() {
            let s = bytes_to_string(typ, &data);
            if s.is_empty() {
                continue;
            }
            out.push(RunValue {
                reg_path: real_path.clone(),
                name,
                data: s,
                typ,
            });
        }
    }
    out
}

pub fn enum_app_paths() -> Vec<(String, String)> {
    let entries: [(&str, &str, u32, &str); 3] = [
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", VIEW_64, "HKCU"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", VIEW_64, "HKLM"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths", VIEW_32, r"HKLM\SOFTWARE\Wow6432Node"),
    ];
    let mut out = Vec::new();
    for (hive, subkey, view, prefix) in entries {
        let Some(key) = open_hive(hive, subkey, view) else { continue };
        let path = if view == VIEW_32 && hive == "HKLM" {
            format!(r"{}\{}", prefix, subkey.split_once(r"SOFTWARE\").map(|x| x.1).unwrap_or(""))
        } else {
            format!(r"{}\{}", hive, subkey)
        };
        for sub in key.subkeys() {
            out.push((format!(r"{}\{}", path, sub), sub));
        }
    }
    out
}

pub fn enum_services() -> Vec<(String, String)> {
    let Some(root) = open_hive("HKLM", r"SYSTEM\CurrentControlSet\Services", VIEW_64) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for sub in root.subkeys() {
        let Some(k) = root.open_sub(&sub) else { continue };
        let image = k.string("ImagePath").unwrap_or_default();
        if image.is_empty() {
            continue;
        }
        out.push((sub, image));
    }
    out
}

fn run_reg(args: &[&str]) -> Result<(), String> {
    let out = Command::new("reg")
        .args(args)
        .output()
        .map_err(|e| format!("reg: {}", e))?;
    if out.status.success() {
        Ok(())
    } else {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let msg = if err.is_empty() {
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        } else {
            err
        };
        Err(format!(
            "reg {} failed ({}): {}",
            args.first().copied().unwrap_or(""),
            out.status.code().map(|c| c.to_string()).unwrap_or_else(|| "?".into()),
            msg
        ))
    }
}

pub fn reg_export(reg_path: &str, file: &Path) -> Result<(), String> {
    run_reg(&["export", reg_path, &file.to_string_lossy(), "/y"])
}

pub fn reg_delete_key(reg_path: &str) -> Result<(), String> {
    run_reg(&["delete", reg_path, "/f"])
}

pub fn reg_import(file: &Path) -> Result<(), String> {
    run_reg(&["import", &file.to_string_lossy()])
}

pub fn reg_delete_value(reg_path: &str, name: &str) -> Result<(), String> {
    run_reg(&["delete", reg_path, "/v", name, "/f"])
}

pub fn reg_add_value(reg_path: &str, name: &str, typ: u32, data: &str) -> Result<(), String> {
    let t = match typ {
        REG_SZ => "REG_SZ",
        REG_EXPAND_SZ => "REG_EXPAND_SZ",
        REG_DWORD => "REG_DWORD",
        REG_QWORD => "REG_QWORD",
        REG_MULTI_SZ => "REG_MULTI_SZ",
        _ => "REG_SZ",
    };
    run_reg(&["add", reg_path, "/v", name, "/t", t, "/d", data, "/f"])
}
