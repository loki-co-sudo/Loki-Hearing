//! 永続化ポイントの収集(Run キー + スケジュールタスク)。
//! AIの着眼点: 一見正常なファイル名でも、値の中身(コマンドライン)に難読化されたPowerShellが
//! 仕込まれているケースをLLMのテキスト理解力で見つけさせる。

use crate::contract::PersistenceEntry;

#[cfg(windows)]
const RUN_KEYS: &[(&str, &str)] = &[
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (
        "HKLM",
        r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
    ),
];

#[cfg(windows)]
mod win {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, REG_SZ,
    };

    fn root_hkey(root: &str) -> HKEY {
        match root {
            "HKCU" => HKEY_CURRENT_USER,
            "HKLM" => HKEY_LOCAL_MACHINE,
            _ => HKEY_CURRENT_USER,
        }
    }

    fn read_run_key(root: &str, subkey: &str, out: &mut Vec<PersistenceEntry>) {
        unsafe {
            let wsub: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(root_hkey(root), PCWSTR(wsub.as_ptr()), 0, KEY_READ, &mut hkey).is_err() {
                return;
            }
            let mut index = 0u32;
            loop {
                let mut name_buf = [0u16; 256];
                let mut name_len = name_buf.len() as u32;
                let mut value_buf = [0u8; 4096];
                let mut value_len = value_buf.len() as u32;
                let mut value_type = REG_SZ.0;
                let status = RegEnumValueW(
                    hkey,
                    index,
                    windows::core::PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    Some(&mut value_type),
                    Some(value_buf.as_mut_ptr()),
                    Some(&mut value_len),
                );
                if status.is_err() {
                    break;
                }
                let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                let value = String::from_utf16_lossy(
                    &value_buf[..value_len as usize]
                        .chunks(2)
                        .map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                        .collect::<Vec<u16>>(),
                );
                out.push(PersistenceEntry {
                    source: format!("{root}\\{subkey}"),
                    name,
                    command: value,
                });
                index += 1;
            }
            let _ = RegCloseKey(hkey);
        }
    }

    pub fn collect() -> Vec<PersistenceEntry> {
        let mut out = Vec::new();
        for (root, subkey) in RUN_KEYS {
            read_run_key(root, subkey, &mut out);
        }
        // スケジュールタスクは COM (ITaskService) 経由が正攻法だが、MVPでは
        // `schtasks /query /xml` の出力パースでも代替可能。拡張ポイントとして残す。
        out
    }
}

/// Linux実装: systemd(system/user)の有効化ユニット・cron(system/user)・rc.local・
/// XDG autostart を収集する。source文字列は remove_persistence 実行時にも
/// 同じ形式("systemd:system"等)で受け渡す契約(safety.rsのis_protected_persistence_targetも参照)。
/// 対象ユーザーは SUDO_USER(sudo経由で起動した場合)を優先し、無ければ $HOME を使う
/// (Windows側のHKCUが「今動いているユーザーのハイブ」を見るのと同じ考え方)。
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::path::{Path, PathBuf};

    fn home_from_passwd(user: &str) -> Option<PathBuf> {
        let passwd = std::fs::read_to_string("/etc/passwd").ok()?;
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            if fields.len() >= 6 && fields[0] == user {
                return Some(PathBuf::from(fields[5]));
            }
        }
        None
    }

    fn resolve_user_home() -> Option<PathBuf> {
        if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            if let Some(home) = home_from_passwd(&sudo_user) {
                return Some(home);
            }
        }
        std::env::var("HOME").ok().map(PathBuf::from)
    }

    fn read_exec_start(unit_path: &Path) -> String {
        let Ok(content) = std::fs::read_to_string(unit_path) else {
            return String::new();
        };
        content
            .lines()
            .find_map(|l| l.strip_prefix("ExecStart="))
            .unwrap_or("")
            .trim()
            .to_string()
    }

    /// `<base>/*.wants/*` (例: multi-user.target.wants) を辿り、実際に有効化されている
    /// ユニットだけを収集する(単に置いてあるだけの無効なユニットファイルは対象外)。
    fn scan_wants_dirs(base: &Path, source_label: &str, out: &mut Vec<PersistenceEntry>) {
        let Ok(entries) = std::fs::read_dir(base) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() || !path.to_string_lossy().ends_with(".wants") {
                continue;
            }
            let Ok(wants) = std::fs::read_dir(&path) else { continue };
            for w in wants.flatten() {
                let unit_path = w.path();
                let unit_name = unit_path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                let resolved = std::fs::canonicalize(&unit_path).unwrap_or(unit_path);
                out.push(PersistenceEntry {
                    source: source_label.to_string(),
                    name: unit_name,
                    command: read_exec_start(&resolved),
                });
            }
        }
    }

    fn collect_systemd(out: &mut Vec<PersistenceEntry>) {
        scan_wants_dirs(Path::new("/etc/systemd/system"), "systemd:system", out);
        if let Some(home) = resolve_user_home() {
            scan_wants_dirs(&home.join(".config/systemd/user"), "systemd:user", out);
        }
    }

    /// cron/rc.localには「値の名前」に相当する概念が無い(行そのものが実体)ため、
    /// nameは "ファイルパス::行内容" の形式にして一意な識別子とファイル位置の両方を運ぶ
    /// (レジストリのsubkey+valueNameペアに相当する情報をこの1フィールドに畳み込む)。
    /// registry_ctl.rs側のremove_persistenceがこの形式を前提に"::"で分割して解釈する。
    fn push_line_entries(path: &Path, source_label: &str, out: &mut Vec<PersistenceEntry>) {
        let Ok(content) = std::fs::read_to_string(path) else {
            return;
        };
        let path_str = path.to_string_lossy().to_string();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed == "exit 0" {
                continue;
            }
            out.push(PersistenceEntry {
                source: source_label.to_string(),
                name: format!("{path_str}::{trimmed}"),
                command: trimmed.to_string(),
            });
        }
    }

    fn collect_cron(out: &mut Vec<PersistenceEntry>) {
        push_line_entries(Path::new("/etc/crontab"), "cron:system", out);
        if let Ok(entries) = std::fs::read_dir("/etc/cron.d") {
            for entry in entries.flatten() {
                push_line_entries(&entry.path(), "cron:system", out);
            }
        }
        if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            for base in ["/var/spool/cron/crontabs", "/var/spool/cron"] {
                let path = Path::new(base).join(&sudo_user);
                if path.exists() {
                    push_line_entries(&path, "cron:user", out);
                    break;
                }
            }
        }
    }

    fn collect_rc_local(out: &mut Vec<PersistenceEntry>) {
        push_line_entries(Path::new("/etc/rc.local"), "rc.local", out);
    }

    fn read_desktop_exec(path: &Path) -> String {
        let Ok(content) = std::fs::read_to_string(path) else {
            return String::new();
        };
        content.lines().find_map(|l| l.strip_prefix("Exec=")).unwrap_or("").trim().to_string()
    }

    fn collect_autostart_dir(dir: &Path, source_label: &str, out: &mut Vec<PersistenceEntry>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            out.push(PersistenceEntry {
                source: source_label.to_string(),
                name: path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default(),
                command: read_desktop_exec(&path),
            });
        }
    }

    fn collect_xdg_autostart(out: &mut Vec<PersistenceEntry>) {
        collect_autostart_dir(Path::new("/etc/xdg/autostart"), "xdg_autostart:system", out);
        if let Some(home) = resolve_user_home() {
            collect_autostart_dir(&home.join(".config/autostart"), "xdg_autostart:user", out);
        }
    }

    pub fn collect() -> Vec<PersistenceEntry> {
        let mut out = Vec::new();
        collect_systemd(&mut out);
        collect_cron(&mut out);
        collect_rc_local(&mut out);
        collect_xdg_autostart(&mut out);
        // 拡張ポイント: udevルール(/etc/udev/rules.d)やシェルプロファイル(~/.bashrc等)への
        // 追記による永続化はここでは未対応(任意行編集のため個別エントリとして表現しづらい)。
        out
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod win {
    use super::*;
    pub fn collect() -> Vec<PersistenceEntry> {
        Vec::new()
    }
}

pub fn collect() -> Vec<PersistenceEntry> {
    #[cfg(windows)]
    return win::collect();
    #[cfg(target_os = "linux")]
    return linux::collect();
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::collect();
}
