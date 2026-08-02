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
    /// Windowsは隔離時にACL/権限を変更していないため(既知の制約。README参照)、
    /// `original_mode`は無視する。
    pub fn restore(quarantined_path: &str, original_path: &str, _original_mode: Option<u32>) -> ExecuteResult {
        let ok = unsafe {
            MoveFileExW(
                PCWSTR(wide(quarantined_path).as_ptr()),
                PCWSTR(wide(original_path).as_ptr()),
                MOVEFILE_WRITE_THROUGH,
            )
            .is_ok()
        };
        ExecuteResult { ok, message: format!("restore to '{original_path}': ok={ok}"), backup_path: None }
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
        // chmod 0する前に、復元時に権限を戻せるよう元のモードを記録しておく
        // (これを忘れると、restoreが常に0o644決め打ちになり、例えば実行ファイルを
        // 復元しても実行権限が付かないまま、という「直したはずの操作でまた壊す」事故になる)。
        let original_mode = std::fs::metadata(&dest).ok().map(|m| m.permissions().mode());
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
            "original_mode": original_mode,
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

    /// `original_mode`が記録されていればそれを復元し、無ければ(隔離時にメタデータが
    /// 取れなかった古いエントリ等)0o755へ倒す。quarantine_fileの対象は実質的に常に
    /// 実行ファイルであり、0o644(実行権限無し)を既定にすると「復元したのに実行できない」
    /// 事故になる(実際に古いエントリの復元で踏んだ)。データファイルに対して実行権限が
    /// 余分に付くリスクより、実行ファイルの復元が壊れているリスクの方が実害が大きい。
    pub fn restore(quarantined_path: &str, original_path: &str, original_mode: Option<u32>) -> ExecuteResult {
        let mode = original_mode.unwrap_or(0o755);
        let _ = std::fs::set_permissions(quarantined_path, std::fs::Permissions::from_mode(mode));
        let ok = move_file(Path::new(quarantined_path), Path::new(original_path)).is_ok();
        ExecuteResult { ok, message: format!("restore to '{original_path}': ok={ok}"), backup_path: None }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod win {
    use super::*;
    pub fn quarantine(original_path: &str) -> ExecuteResult {
        ExecuteResult { ok: false, message: format!("not supported on this platform ({original_path})"), backup_path: None }
    }
    pub fn restore(_quarantined_path: &str, _original_path: &str, _original_mode: Option<u32>) -> ExecuteResult {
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
fn restore(quarantined_path: &str, original_path: &str, original_mode: Option<u32>) -> ExecuteResult {
    #[cfg(windows)]
    return win::restore(quarantined_path, original_path, original_mode);
    #[cfg(target_os = "linux")]
    return linux::restore(quarantined_path, original_path, original_mode);
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::restore(quarantined_path, original_path, original_mode);
}

/// GUIの「隔離ファイル一覧」に出す1件分。メタデータJSONをそのまま読めるものだけを対象にする
/// (パース失敗したファイルは静かにスキップする。壊れたメタデータで一覧表示自体を落とさないため)。
///
/// メタデータ(`*.meta.json`)は残っているが、対応する`*.quarantined`実体ファイルが
/// 存在しないエントリは一覧から除外する。これは「多重隔離ループ」バグ修正前に発生した
/// ネストした隔離チェーン(`foo.quarantined.quarantined.quarantined...`)の中間段階で
/// 起きる: 各段階は`rename(2)`で実体ファイルを次の段階へ丸ごと移動するため、中間段階の
/// メタデータだけが残り実体が伴わない「幽霊エントリ」になる。これを除外せずにGUIへ出すと、
/// 復元ボタンを押しても常に"not found"で失敗し、原因が分からず混乱する
/// (実際にこの状態のエントリで復元に失敗するという報告を受けた)。
pub fn list_quarantined() -> Vec<serde_json::Value> {
    let root = quarantine_root();
    let Ok(entries) = std::fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        if !file_name.ends_with(".meta.json") {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&path) else { continue };
        let Ok(mut meta): Result<serde_json::Value, _> = serde_json::from_str(&raw) else { continue };
        let id = file_name.trim_end_matches(".meta.json").to_string() + ".quarantined";
        if !root.join(&id).exists() {
            continue;
        }
        if let Some(obj) = meta.as_object_mut() {
            obj.insert("id".into(), serde_json::Value::String(id));
        }
        out.push(meta);
    }
    out.sort_by(|a, b| {
        let ta = a.get("quarantined_at").and_then(|v| v.as_str()).unwrap_or("");
        let tb = b.get("quarantined_at").and_then(|v| v.as_str()).unwrap_or("");
        tb.cmp(ta) // 新しい順
    });
    out
}

/// `id`(隔離ファイルのベース名)を検証し、隔離ディレクトリ配下の
/// (quarantined_path, meta_path) へ解決する。restore_by_id/dismiss_by_idの共通処理。
fn resolve_quarantine_paths(id: &str) -> Result<(PathBuf, PathBuf), ExecuteResult> {
    if id.contains('/') || id.contains('\\') || id.contains("..") {
        return Err(ExecuteResult { ok: false, message: "invalid quarantine id".into(), backup_path: None });
    }
    let Some(stem) = id.strip_suffix(".quarantined") else {
        return Err(ExecuteResult {
            ok: false,
            message: "invalid quarantine id (must end with '.quarantined')".into(),
            backup_path: None,
        });
    };
    let root = quarantine_root();
    Ok((root.join(id), root.join(format!("{stem}.meta.json"))))
}

/// GUIから「この隔離は復元しない(=一覧から消す)」を選んだ場合の入口。
/// 実体ファイル(`*.quarantined`、chmod 0で無害化済み)はそのまま隔離ディレクトリに残し、
/// 削除するのはメタデータ(`*.meta.json`)だけにする。`list_quarantined()`は
/// メタデータを起点に一覧を作るため、メタデータを消せば一覧(=人間の確認待ちリスト)から
/// 消える。「隔離=削除ではなく退避」という既定方針(README参照)を復元しない場合にも
/// 一貫させるための設計で、実体を物理削除しないため、万一の判断ミスでも隔離ディレクトリを
/// 直接見れば復旧できる。
pub fn dismiss_by_id(id: &str) -> ExecuteResult {
    let (quarantined_path, meta_path) = match resolve_quarantine_paths(id) {
        Ok(paths) => paths,
        Err(e) => return e,
    };
    if !quarantined_path.exists() && !meta_path.exists() {
        return ExecuteResult { ok: false, message: format!("quarantined file '{id}' not found"), backup_path: None };
    }
    match std::fs::remove_file(&meta_path) {
        Ok(()) => ExecuteResult {
            ok: true,
            message: format!(
                "dismissed '{id}' (the quarantined file itself was left in place; only removed from the review list)"
            ),
            backup_path: None,
        },
        Err(e) => ExecuteResult { ok: false, message: format!("failed to dismiss '{id}': {e}"), backup_path: None },
    }
}

/// GUIから「このIDの隔離を復元する」を実行する唯一の入口。
///
/// 呼び出し元(HTTP経由でLLM/GUI由来の文字列を受け取る)には隔離先ディレクトリ配下の
/// パスを直接組み立てさせず、`id`(隔離ファイルのベース名)だけを受け取ってサーバー側で
/// パスを解決する。理由: `restore`は「呼び出し元が指定した任意のファイルを、
/// メタデータに書かれた任意のパスへ、権限を付け直したうえで移動する」というroot権限の
/// 強力な操作であり、quarantine(隔離ディレクトリに"入れる"操作しかできない)より
/// 本質的に強い。パスをそのまま引数に取ると safety.rs の再照合を素通りする経路になって
/// しまうため、ここで同等の検証(保護パス・自己実行ファイルへの書き戻し拒否)を行う。
pub fn restore_by_id(id: &str) -> ExecuteResult {
    let (quarantined_path, meta_path) = match resolve_quarantine_paths(id) {
        Ok(paths) => paths,
        Err(e) => return e,
    };
    if !quarantined_path.exists() {
        return ExecuteResult { ok: false, message: format!("quarantined file '{id}' not found"), backup_path: None };
    }
    let Ok(meta_raw) = std::fs::read_to_string(&meta_path) else {
        return ExecuteResult { ok: false, message: "metadata file not found".into(), backup_path: None };
    };
    let Ok(meta): Result<serde_json::Value, _> = serde_json::from_str(&meta_raw) else {
        return ExecuteResult { ok: false, message: "metadata parse failed".into(), backup_path: None };
    };
    let Some(original_path) = meta.get("original_path").and_then(|v| v.as_str()) else {
        return ExecuteResult { ok: false, message: "metadata missing original_path".into(), backup_path: None };
    };
    if crate::safety::is_protected_path(original_path) {
        return ExecuteResult {
            ok: false,
            message: format!("refusing to restore to protected path '{original_path}'"),
            backup_path: None,
        };
    }
    if crate::safety::is_self_path(original_path) {
        return ExecuteResult {
            ok: false,
            message: format!("refusing to restore to AI-EDR's own executable path '{original_path}'"),
            backup_path: None,
        };
    }
    if Path::new(original_path).exists() {
        return ExecuteResult {
            ok: false,
            message: format!("refusing to restore: a file already exists at '{original_path}'"),
            backup_path: None,
        };
    }
    let original_mode = meta.get("original_mode").and_then(|v| v.as_u64()).map(|m| m as u32);
    let result = restore(&quarantined_path.to_string_lossy(), original_path, original_mode);
    if result.ok {
        let _ = std::fs::remove_file(&meta_path);
    }
    result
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

    #[test]
    fn restore_by_id_rejects_path_traversal() {
        for bad_id in ["../etc/passwd.quarantined", "foo/bar.quarantined", "foo\\bar.quarantined"] {
            let result = restore_by_id(bad_id);
            assert!(!result.ok, "expected rejection for {bad_id}, got: {result:?}");
            assert!(result.message.contains("invalid"), "unexpected message for {bad_id}: {}", result.message);
        }
    }

    #[test]
    fn restore_by_id_rejects_wrong_suffix() {
        let result = restore_by_id("not-a-quarantine-file.txt");
        assert!(!result.ok);
        assert!(result.message.contains("must end with"), "unexpected message: {}", result.message);
    }

    #[test]
    fn restore_by_id_of_nonexistent_entry_is_rejected() {
        let result = restore_by_id("20260101T000000.000Z_does-not-exist.quarantined");
        assert!(!result.ok);
        assert!(result.message.contains("not found"), "unexpected message: {}", result.message);
    }

    #[test]
    fn dismiss_by_id_rejects_path_traversal() {
        for bad_id in ["../etc/passwd.quarantined", "foo/bar.quarantined", "foo\\bar.quarantined"] {
            let result = dismiss_by_id(bad_id);
            assert!(!result.ok, "expected rejection for {bad_id}, got: {result:?}");
            assert!(result.message.contains("invalid"), "unexpected message for {bad_id}: {}", result.message);
        }
    }

    #[test]
    fn dismiss_by_id_rejects_wrong_suffix() {
        let result = dismiss_by_id("not-a-quarantine-file.txt");
        assert!(!result.ok);
        assert!(result.message.contains("must end with"), "unexpected message: {}", result.message);
    }

    #[test]
    fn dismiss_by_id_of_nonexistent_entry_is_rejected() {
        let result = dismiss_by_id("20260101T000000.000Z_does-not-exist.quarantined");
        assert!(!result.ok);
        assert!(result.message.contains("not found"), "unexpected message: {}", result.message);
    }
}
