//! OS毎に異なる「サービスの状態保存先」を解決する。
//! Windows: %LOCALAPPDATA%\ai-edr (管理者昇格後もログイン中ユーザーのプロファイルを指す)。
//! Linux: 本サービスは root 権限(sudo)で常駐する前提のため、単一ユーザーの
//! プロファイルではなく /var/lib/ai-edr を使う(Windowsの `C:\AI_Quarantine` 的な
//! 「ユーザーに依存しない固定パス」に相当)。トークンファイルは agent_controller が
//! 非rootユーザーから読めるよう 0644 で書き出す(認証境界はloopback bindが本体で、
//! トークンは多層防御の一枚)。

use std::path::PathBuf;

#[cfg(windows)]
pub fn state_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".to_string());
    PathBuf::from(base).join("ai-edr")
}

#[cfg(target_os = "linux")]
pub fn state_dir() -> PathBuf {
    PathBuf::from("/var/lib/ai-edr")
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn state_dir() -> PathBuf {
    PathBuf::from(".").join("ai-edr")
}
