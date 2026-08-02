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

/// このプラットフォームの隔離先ディレクトリ。safety.rs の自己防御(多重隔離ガード)からも使う。
pub fn quarantine_root() -> PathBuf {
    #[cfg(windows)]
    return PathBuf::from(QUARANTINE_DIR);
    #[cfg(target_os = "linux")]
    return quarantine_dir();
    #[cfg(not(any(windows, target_os = "linux")))]
    return PathBuf::from(".").join("ai-edr").join("quarantine");
}

/// `path` が既に隔離ディレクトリ配下にあるかどうか。
/// 「隔離済みファイルを新しい不審ファイルとして再度隔離してしまい、
/// `.quarantined.quarantined.quarantined...` のようにネストし続ける」自己ループを
/// 断ち切るための判定(大文字小文字を無視: Windowsパス比較のため)。
pub fn is_already_quarantined(path: &str) -> bool {
    let root = quarantine_root();
    let target = Path::new(path);
    match (root.canonicalize(), target.canonicalize()) {
        (Ok(r), Ok(t)) => t.starts_with(&r),
        _ => target.to_string_lossy().to_lowercase().starts_with(&root.to_string_lossy().to_lowercase()),
    }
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

    /// `rename(2)` は同一ファイルシステム上ではinodeを保ったまま移動するため、
    /// 移動前からそのファイルを実行し続けているプロセスは `/proc/[pid]/exe` が
    /// 移動先(`dest`)を指したまま動作を継続してしまう(パーミッションを0にしても、
    /// 既にmmap済みのページはそのまま実行できる)。これを放置すると、次のポーリングで
    /// 同じプロセスの image_path が `dest` として報告され、二重・三重に再隔離される
    /// 自己ループの原因になる。
    ///
    /// ここでSIGKILLではなくSIGSTOP(`process_ctl.rs::suspend`と同じ)を使うのは、
    /// quarantine_fileは「削除ではなく移動」で可逆な操作という前提でAUTO_SAFEレベルから
    /// 自動実行可能に設計されているため(policy.py参照)。もしSIGKILLしてしまうと
    /// kill_tree相当の不可逆な操作をAUTO_SAFEで自動実行することになり、その前提が崩れる。
    /// SIGSTOPで凍結すれば、対象パスが既に隔離ディレクトリ配下(chmod 0)にあるため
    /// ループは止まりつつ、resume_processで人間が復旧できる余地も残る。
    /// 自プロセス(このセンサー自身)は safety.rs の自己防御で quarantine_file 自体が
    /// 事前に拒否されるはずだが、念のためここでも自プロセスは対象から外す。
    fn suspend_processes_still_running_from(dest: &Path) -> Vec<u32> {
        let self_pid = std::process::id();
        let mut suspended = Vec::new();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return suspended;
        };
        for entry in entries.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
                continue;
            };
            if exe == dest && unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) } == 0 {
                suspended.push(pid);
            }
        }
        suspended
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
        // 移動前から実行中だったプロセスがいれば、mmap済みページで動作を継続してしまうため
        // SIGSTOPで凍結する(上のコメント参照。可逆性を保つためSIGKILLは使わない)。
        let suspended = suspend_processes_still_running_from(&dest);
        let meta_json = serde_json::json!({
            "original_path": original_path,
            "quarantined_at": chrono::Utc::now().to_rfc3339(),
            "quarantined_path": dest.to_string_lossy(),
            "suspended_pids_still_running": suspended,
        });
        let _ = std::fs::write(&meta, meta_json.to_string());
        let suspended_note = if suspended.is_empty() {
            String::new()
        } else {
            format!("; suspended (SIGSTOP) still-running pids {suspended:?}; use resume_process to undo")
        };
        ExecuteResult {
            ok: true,
            message: format!("quarantined '{original_path}' -> '{}'{suspended_note}", dest.to_string_lossy()),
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
    // safety::revalidate_against_snapshot でも同じ判定を行うが、多層防御としてここでも
    // もう一段防ぐ(呼び出し経路が増えても安全側に倒れるように)。
    if is_already_quarantined(original_path) {
        return ExecuteResult {
            ok: false,
            message: format!(
                "'{original_path}' is already inside the quarantine directory; refusing nested re-quarantine"
            ),
            backup_path: None,
        };
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn already_quarantined_path_is_detected() {
        let root = quarantine_root();
        let nested = root.join("20260101T000000.000Z_foo.quarantined");
        assert!(is_already_quarantined(&nested.to_string_lossy()));
    }

    #[test]
    fn unrelated_path_is_not_already_quarantined() {
        assert!(!is_already_quarantined("/usr/bin/some-tool"));
    }

    #[test]
    fn quarantine_of_already_quarantined_path_is_rejected() {
        let root = quarantine_root();
        let nested = root.join("20260101T000000.000Z_foo.quarantined");
        let result = quarantine(&nested.to_string_lossy());
        assert!(!result.ok, "expected rejection, got: {result:?}");
        assert!(result.message.contains("already"), "unexpected message: {}", result.message);
    }
}
