//! ファイルの安全隔離。削除(DeleteFile)は使わず、`C:\AI_Quarantine\` へ移動し
//! 拡張子を実行不可能な形(`.quarantined`)に変更する。可逆(元の場所へ戻せる)ように
//! 移動前の元パスをメタデータJSONとして必ず書き残す。

use crate::contract::ExecuteResult;
use std::path::{Path, PathBuf};

#[cfg(windows)]
const QUARANTINE_DIR: &str = r"C:\AI_Quarantine";

#[cfg(target_os = "linux")]
fn quarantine_dir() -> PathBuf {
    crate::platform::state_dir().join("quarantine")
}

fn quarantine_dest(dir: &Path, original: &str) -> (PathBuf, PathBuf) {
    let file_name = Path::new(original)
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
    let dest = dir.join(format!("{stamp}_{file_name}.quarantined"));
    let meta = dir.join(format!("{stamp}_{file_name}.meta.json"));
    (dest, meta)
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{CreateDirectoryW, MoveFileExW, MOVEFILE_WRITE_THROUGH};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    pub fn quarantine(original_path: &str) -> ExecuteResult {
        unsafe {
            let _ = CreateDirectoryW(PCWSTR(wide(QUARANTINE_DIR).as_ptr()), None);
        }
        let (dest, meta) = quarantine_dest(Path::new(QUARANTINE_DIR), original_path);
        let ok = unsafe {
            MoveFileExW(
                PCWSTR(wide(original_path).as_ptr()),
                PCWSTR(wide(&dest.to_string_lossy()).as_ptr()),
                MOVEFILE_WRITE_THROUGH,
            )
            .is_ok()
        };
        if !ok {
            return ExecuteResult {
                ok: false,
                message: format!("failed to move '{original_path}' to quarantine"),
                backup_path: None,
            };
        }
        let meta_json = serde_json::json!({
            "original_path": original_path,
            "quarantined_at": chrono::Utc::now().to_rfc3339(),
            "quarantined_path": dest.to_string_lossy(),
        });
        let _ = std::fs::write(&meta, meta_json.to_string());
        ExecuteResult {
            ok: true,
            message: format!("quarantined '{original_path}' -> '{}'", dest.to_string_lossy()),
            backup_path: Some(dest.to_string_lossy().to_string()),
        }
    }

    /// ロールバック用: 隔離ディレクトリから元の場所へ復元する。人間の判断による誤検知修正用途。
    pub fn restore(quarantined_path: &str, meta_path: &str) -> ExecuteResult {
        let Ok(meta_raw) = std::fs::read_to_string(meta_path) else {
            return ExecuteResult { ok: false, message: "metadata file not found".into(), backup_path: None };
        };
        let Ok(meta): Result<serde_json::Value, _> = serde_json::from_str(&meta_raw) else {
            return ExecuteResult { ok: false, message: "metadata parse failed".into(), backup_path: None };
        };
        let Some(original) = meta.get("original_path").and_then(|v| v.as_str()) else {
            return ExecuteResult { ok: false, message: "metadata missing original_path".into(), backup_path: None };
        };
        let ok = unsafe {
            MoveFileExW(
                PCWSTR(wide(quarantined_path).as_ptr()),
                PCWSTR(wide(original).as_ptr()),
                MOVEFILE_WRITE_THROUGH,
            )
            .is_ok()
        };
        ExecuteResult { ok, message: format!("restore to '{original}': ok={ok}"), backup_path: None }
    }
}

/// Linux実装: 隔離ディレクトリへ移動(削除しない)した上でパーミッションを0(実行/読取不可)にする。
/// MoveFileExWの代わりにrename(2)を使うが、隔離先が別ファイルシステムの場合はrenameが
/// EXDEVで失敗するため、その場合はコピー+元ファイル削除にフォールバックする。
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn move_file(src: &Path, dest: &Path) -> std::io::Result<()> {
        match std::fs::rename(src, dest) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {
                std::fs::copy(src, dest)?;
                std::fs::remove_file(src)
            }
            Err(e) => Err(e),
        }
    }

    pub fn quarantine(original_path: &str) -> ExecuteResult {
        let dir = quarantine_dir();
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return ExecuteResult { ok: false, message: format!("failed to create quarantine dir: {e}"), backup_path: None };
        }
        let (dest, meta) = quarantine_dest(&dir, original_path);
        if let Err(e) = move_file(Path::new(original_path), &dest) {
            return ExecuteResult {
                ok: false,
                message: format!("failed to move '{original_path}' to quarantine: {e}"),
                backup_path: None,
            };
        }
        // 実行・読み取り不可にする(誤って二重実行されるのを防ぐ。所有者含め全権限を落とす)。
        let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o000));
        let meta_json = serde_json::json!({
            "original_path": original_path,
            "quarantined_at": chrono::Utc::now().to_rfc3339(),
            "quarantined_path": dest.to_string_lossy(),
        });
        let _ = std::fs::write(&meta, meta_json.to_string());
        ExecuteResult {
            ok: true,
            message: format!("quarantined '{original_path}' -> '{}'", dest.to_string_lossy()),
            backup_path: Some(dest.to_string_lossy().to_string()),
        }
    }

    pub fn restore(quarantined_path: &str, meta_path: &str) -> ExecuteResult {
        let Ok(meta_raw) = std::fs::read_to_string(meta_path) else {
            return ExecuteResult { ok: false, message: "metadata file not found".into(), backup_path: None };
        };
        let Ok(meta): Result<serde_json::Value, _> = serde_json::from_str(&meta_raw) else {
            return ExecuteResult { ok: false, message: "metadata parse failed".into(), backup_path: None };
        };
        let Some(original) = meta.get("original_path").and_then(|v| v.as_str()) else {
            return ExecuteResult { ok: false, message: "metadata missing original_path".into(), backup_path: None };
        };
        let _ = std::fs::set_permissions(quarantined_path, std::fs::Permissions::from_mode(0o644));
        let ok = move_file(Path::new(quarantined_path), Path::new(original)).is_ok();
        ExecuteResult { ok, message: format!("restore to '{original}': ok={ok}"), backup_path: None }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod win {
    use super::*;
    pub fn quarantine(original_path: &str) -> ExecuteResult {
        ExecuteResult { ok: false, message: format!("not supported on this platform ({original_path})"), backup_path: None }
    }
    pub fn restore(_quarantined_path: &str, _meta_path: &str) -> ExecuteResult {
        ExecuteResult { ok: false, message: "not supported on this platform".into(), backup_path: None }
    }
}

pub fn quarantine(original_path: &str) -> ExecuteResult {
    #[cfg(windows)]
    return win::quarantine(original_path);
    #[cfg(target_os = "linux")]
    return linux::quarantine(original_path);
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::quarantine(original_path);
}
#[allow(dead_code)]
pub fn restore(quarantined_path: &str, meta_path: &str) -> ExecuteResult {
    #[cfg(windows)]
    return win::restore(quarantined_path, meta_path);
    #[cfg(target_os = "linux")]
    return linux::restore(quarantined_path, meta_path);
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::restore(quarantined_path, meta_path);
}
