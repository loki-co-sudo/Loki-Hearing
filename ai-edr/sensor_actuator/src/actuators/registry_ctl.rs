//! 永続化設定(レジストリRun値)の除去。削除前に必ず値をバックアップファイルへ退避する。

use crate::contract::ExecuteResult;

#[cfg(windows)]
const BACKUP_DIR: &str = r"C:\AI_Quarantine\registry_backups";

#[cfg(windows)]
fn root_and_subkey(source: &str) -> Option<(String, String)> {
    let mut parts = source.splitn(2, '\\');
    let root = parts.next()?.to_string();
    let subkey = parts.next()?.to_string();
    Some((root, subkey))
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_SET_VALUE,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn root_hkey(root: &str) -> HKEY {
        match root {
            "HKCU" => HKEY_CURRENT_USER,
            "HKLM" => HKEY_LOCAL_MACHINE,
            _ => HKEY_CURRENT_USER,
        }
    }

    pub fn remove_persistence(source: &str, name: &str) -> ExecuteResult {
        let Some((root, subkey)) = root_and_subkey(source) else {
            return ExecuteResult { ok: false, message: format!("invalid source '{source}'"), backup_path: None };
        };
        unsafe {
            let mut hkey_read = HKEY::default();
            if RegOpenKeyExW(root_hkey(&root), PCWSTR(wide(&subkey).as_ptr()), 0, KEY_READ, &mut hkey_read).is_err() {
                return ExecuteResult { ok: false, message: format!("cannot open '{source}' for read"), backup_path: None };
            }
            let mut value_buf = [0u8; 4096];
            let mut value_len = value_buf.len() as u32;
            let read_ok = RegQueryValueExW(
                hkey_read,
                PCWSTR(wide(name).as_ptr()),
                None,
                None,
                Some(value_buf.as_mut_ptr()),
                Some(&mut value_len),
            )
            .is_ok();
            let _ = RegCloseKey(hkey_read);

            let backup_path = if read_ok {
                let _ = std::fs::create_dir_all(BACKUP_DIR);
                let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
                let path = format!("{BACKUP_DIR}\\{stamp}_{}.json", name.replace(['\\', '/'], "_"));
                let value_str = String::from_utf16_lossy(
                    &value_buf[..value_len as usize]
                        .chunks(2)
                        .map(|c| u16::from_le_bytes([c[0], *c.get(1).unwrap_or(&0)]))
                        .collect::<Vec<u16>>(),
                );
                let backup_json = serde_json::json!({
                    "source": source, "name": name, "value": value_str,
                    "backed_up_at": chrono::Utc::now().to_rfc3339(),
                });
                let _ = std::fs::write(&path, backup_json.to_string());
                Some(path)
            } else {
                None
            };

            let mut hkey_write = HKEY::default();
            if RegOpenKeyExW(root_hkey(&root), PCWSTR(wide(&subkey).as_ptr()), 0, KEY_SET_VALUE, &mut hkey_write).is_err() {
                return ExecuteResult { ok: false, message: format!("cannot open '{source}' for write"), backup_path };
            }
            let del_ok = RegDeleteValueW(hkey_write, PCWSTR(wide(name).as_ptr())).is_ok();
            let _ = RegCloseKey(hkey_write);

            ExecuteResult {
                ok: del_ok,
                message: format!("removed '{name}' from '{source}': ok={del_ok}"),
                backup_path,
            }
        }
    }
}

/// Linux実装: persistence.rs (sensors側) が生成するsource文字列
/// ("systemd:system"/"systemd:user"/"cron:system"/"cron:user"/"rc.local"/
/// "xdg_autostart:system"/"xdg_autostart:user") ごとに削除方法を切り替える。
/// 削除前に必ずバックアップ(シンボリックリンク先 or ファイル全文)をJSONへ退避する。
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::path::{Path, PathBuf};

    fn backup_dir() -> PathBuf {
        crate::platform::state_dir().join("persistence_backups")
    }

    fn write_backup(kind: &str, key: &str, payload: &serde_json::Value) -> Option<String> {
        let dir = backup_dir();
        std::fs::create_dir_all(&dir).ok()?;
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
        let safe_key = key.replace(['/', '\\', ':'], "_");
        let path = dir.join(format!("{stamp}_{kind}_{safe_key}.json"));
        std::fs::write(&path, payload.to_string()).ok()?;
        Some(path.to_string_lossy().to_string())
    }

    fn resolve_user_home() -> Option<PathBuf> {
        if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            if let Ok(passwd) = std::fs::read_to_string("/etc/passwd") {
                for line in passwd.lines() {
                    let fields: Vec<&str> = line.split(':').collect();
                    if fields.len() >= 6 && fields[0] == sudo_user {
                        return Some(PathBuf::from(fields[5]));
                    }
                }
            }
        }
        std::env::var("HOME").ok().map(PathBuf::from)
    }

    /// `<scope_dir>/*.wants/<unit_name>` というenable用シンボリックリンクを探して削除する
    /// (unit本体のファイルは消さない。`systemctl disable`と同じ効果に限定する)。
    fn remove_systemd(scope_dir: &Path, unit_name: &str) -> ExecuteResult {
        let Ok(entries) = std::fs::read_dir(scope_dir) else {
            return ExecuteResult { ok: false, message: format!("cannot read {}", scope_dir.display()), backup_path: None };
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() || !path.to_string_lossy().ends_with(".wants") {
                continue;
            }
            let link = path.join(unit_name);
            if link.symlink_metadata().is_err() {
                continue;
            }
            let target = std::fs::read_link(&link).ok();
            let backup_path = write_backup(
                "systemd",
                &format!("{}_{unit_name}", path.display()),
                &serde_json::json!({
                    "wants_dir": path.to_string_lossy(),
                    "unit_name": unit_name,
                    "target": target.as_ref().map(|t| t.to_string_lossy().to_string()),
                }),
            );
            let ok = std::fs::remove_file(&link).is_ok();
            return ExecuteResult { ok, message: format!("removed enable-symlink '{}': ok={ok}", link.display()), backup_path };
        }
        ExecuteResult { ok: false, message: format!("unit '{unit_name}' not found under {}", scope_dir.display()), backup_path: None }
    }

    /// name は persistence.rs が付与した "ファイルパス::行内容" 形式。該当行だけを取り除く。
    fn remove_line(path_and_line: &str) -> ExecuteResult {
        let Some((path_str, line)) = path_and_line.split_once("::") else {
            return ExecuteResult {
                ok: false,
                message: format!("invalid name format '{path_and_line}' (expected 'path::line')"),
                backup_path: None,
            };
        };
        let path = Path::new(path_str);
        let Ok(content) = std::fs::read_to_string(path) else {
            return ExecuteResult { ok: false, message: format!("cannot read '{path_str}'"), backup_path: None };
        };
        let backup_path = write_backup("file", path_str, &serde_json::json!({ "path": path_str, "original_content": content }));
        let mut removed = false;
        let kept_lines: Vec<&str> = content
            .lines()
            .filter(|l| {
                if !removed && l.trim() == line {
                    removed = true;
                    false
                } else {
                    true
                }
            })
            .collect();
        if !removed {
            return ExecuteResult { ok: false, message: format!("line not found in '{path_str}'"), backup_path };
        }
        let mut new_text = kept_lines.join("\n");
        new_text.push('\n');
        let ok = std::fs::write(path, new_text).is_ok();
        ExecuteResult { ok, message: format!("removed line from '{path_str}': ok={ok}"), backup_path }
    }

    fn remove_autostart_file(dir: &Path, file_name: &str) -> ExecuteResult {
        let path = dir.join(file_name);
        let Ok(content) = std::fs::read_to_string(&path) else {
            return ExecuteResult { ok: false, message: format!("cannot read '{}'", path.display()), backup_path: None };
        };
        let backup_path = write_backup(
            "autostart",
            file_name,
            &serde_json::json!({ "path": path.to_string_lossy(), "original_content": content }),
        );
        let ok = std::fs::remove_file(&path).is_ok();
        ExecuteResult { ok, message: format!("removed '{}': ok={ok}", path.display()), backup_path }
    }

    pub fn remove_persistence(source: &str, name: &str) -> ExecuteResult {
        match source {
            "systemd:system" => remove_systemd(Path::new("/etc/systemd/system"), name),
            "systemd:user" => match resolve_user_home() {
                Some(home) => remove_systemd(&home.join(".config/systemd/user"), name),
                None => ExecuteResult { ok: false, message: "cannot resolve user home for systemd:user".into(), backup_path: None },
            },
            "cron:system" | "cron:user" | "rc.local" => remove_line(name),
            "xdg_autostart:system" => remove_autostart_file(Path::new("/etc/xdg/autostart"), name),
            "xdg_autostart:user" => match resolve_user_home() {
                Some(home) => remove_autostart_file(&home.join(".config/autostart"), name),
                None => ExecuteResult { ok: false, message: "cannot resolve user home for xdg_autostart:user".into(), backup_path: None },
            },
            other => ExecuteResult { ok: false, message: format!("unknown persistence source '{other}'"), backup_path: None },
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod win {
    use super::*;
    pub fn remove_persistence(source: &str, name: &str) -> ExecuteResult {
        ExecuteResult { ok: false, message: format!("not supported on this platform ({source}\\{name})"), backup_path: None }
    }
}

pub fn remove_persistence(source: &str, name: &str) -> ExecuteResult {
    #[cfg(windows)]
    return win::remove_persistence(source, name);
    #[cfg(target_os = "linux")]
    return linux::remove_persistence(source, name);
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::remove_persistence(source, name);
}
