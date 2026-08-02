//! ネイティブ層のハード安全弁。LLM/Layer2に何を言われてもここは無条件で従わない。
//! 「LLMの誤り・プロンプトインジェクションへの最終防波堤」がこのモジュールの唯一の責務。

use crate::contract::{ActuatorAction, Snapshot};
use std::collections::HashSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// OSが起動不能になり得るプロセス名。大文字小文字を無視して比較する。
/// 意図的に固定リストのみとし、設定ファイルや実行時引数からの上書きは許可しない
/// (もし上書き可能にすると、その上書き経路自体が攻撃対象になる)。
#[cfg(windows)]
const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe", // 個別プロセスとしては保護しつつ、なりすまし判定は「経路が異常なsvchost」を
                   // process.rs 側で別途フラグ立てし、隔離対象はそのフラグ付き個体に限定する運用とする
];

#[cfg(target_os = "linux")]
const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "init",
    "systemd",
    "systemd-journald",
    "systemd-udevd",
    "systemd-logind",
    "dbus-daemon",
    "kthreadd",
];

#[cfg(not(any(windows, target_os = "linux")))]
const PROTECTED_PROCESS_NAMES: &[&str] = &[];

#[cfg(windows)]
const PROTECTED_PATH_PREFIXES: &[&str] = &[
    r"c:\windows\system32\ntoskrnl.exe",
    r"c:\windows\system32\smss.exe",
    r"c:\windows\system32\csrss.exe",
    r"c:\windows\system32\wininit.exe",
    r"c:\windows\system32\winlogon.exe",
    r"c:\windows\system32\services.exe",
    r"c:\windows\system32\lsass.exe",
    r"c:\windows\system32\config\",
];

#[cfg(target_os = "linux")]
const PROTECTED_PATH_PREFIXES: &[&str] = &[
    "/sbin/init",
    "/usr/sbin/init",
    "/usr/lib/systemd/systemd",
    "/lib/systemd/systemd",
    "/etc/shadow",
    "/etc/passwd",
];

#[cfg(not(any(windows, target_os = "linux")))]
const PROTECTED_PATH_PREFIXES: &[&str] = &[];

#[cfg(windows)]
const PROTECTED_PIDS: &[u32] = &[0, 4]; // Idle, System
#[cfg(target_os = "linux")]
const PROTECTED_PIDS: &[u32] = &[0, 1, 2]; // (未使用), init/systemd, kthreadd
#[cfg(not(any(windows, target_os = "linux")))]
const PROTECTED_PIDS: &[u32] = &[];

/// remove_persistence が対象にできない、Linuxの中核サービス名(拡張子.service等は
/// 呼び出し側で比較前に取り除く)。root権限のsystemd永続化(source="systemd:system")
/// からこれらを消すとOS/ネットワーク/監査そのものが機能しなくなるため、
/// LLMがどう指示しても拒否する(Windows側のHKLM\...\CurrentVersion保護と同趣旨)。
#[cfg(target_os = "linux")]
const PROTECTED_LINUX_SERVICE_NAMES: &[&str] = &[
    "ssh",
    "sshd",
    "cron",
    "crond",
    "dbus",
    "systemd-journald",
    "systemd-logind",
    "systemd-udevd",
    "systemd-networkd",
    "systemd-resolved",
    "networkmanager",
    "network",
    "polkit",
];

pub fn is_protected_pid(pid: u32) -> bool {
    PROTECTED_PIDS.contains(&pid)
}

/// 自己保護: このセンサー/アクチュエータ自身のプロセスを対象にしたsuspend/killを拒否する。
/// LLMが「不審な常駐プロセス」としてEDR自身を挙げてくる事例が実際に発生した
/// (自分をSIGSTOPすると監視・復旧手段そのものが失われる)ため、PID完全一致で無条件に弾く。
pub fn is_self_pid(pid: u32) -> bool {
    pid == std::process::id()
}

/// 自己保護: QuarantineFile はpidを持たずpathだけを対象にするアクションのため、
/// is_self_pid では守れない。ai-edr自身の実行ファイル(このプロセスをexecした実体)を
/// std::env::current_exe() で取得し、大文字小文字を無視して比較する
/// (実際にLLMがsensor_actuator/agent_controller自身のバイナリをquarantine_fileの対象に
/// 挙げ、EDRが自分自身を隔離してクラッシュループする事例が発生したため追加)。
/// current_exe()取得に失敗した場合は「保護できない」側に倒さず false を返す
/// (誤ってfalseにすることの方が、誤って全てのquarantineを拒否するより安全)。
#[cfg(target_os = "linux")]
pub fn is_self_path(path: &str) -> bool {
    // パス文字列の比較(std::env::current_exe()やcanonicalize())は、プロセス起動後に
    // 実行中のバイナリファイルが別のビルドで置き換えられる(=inodeが変わる)と壊れる:
    // /proc/self/exeは`<元のパス> (deleted)`という文字列を指すようになり、
    // どんな文字列比較をしても一致しなくなる。開発中に`cargo build --release`で
    // 実行中のバイナリを上書きするたびにこの状況が起き、実際にこの隙を突いて
    // quarantine_fileがEDR自身のバイナリに対して成功してしまう事故が発生した。
    // inode(dev, ino)そのものを比較すれば、パスがどう変化してもカーネルが
    // 常に「今実際に実行しているファイル」の実体を指すため、確実に自己を検出できる
    // (対象ファイルが既に検疫等で移動済みの場合はstatに失敗しfalseを返す=安全側)。
    use std::os::unix::fs::MetadataExt;
    let Ok(self_meta) = std::fs::metadata("/proc/self/exe") else {
        return false;
    };
    let Ok(target_meta) = std::fs::metadata(path) else {
        return false;
    };
    self_meta.dev() == target_meta.dev() && self_meta.ino() == target_meta.ino()
}

#[cfg(not(target_os = "linux"))]
pub fn is_self_path(path: &str) -> bool {
    let Ok(self_exe) = std::env::current_exe() else {
        return false;
    };
    let target = std::path::Path::new(path);
    match (self_exe.canonicalize(), target.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => self_exe.to_string_lossy().eq_ignore_ascii_case(&target.to_string_lossy()),
    }
}

/// 自己保護: AI-EDR自身のサービス登録(Layer1のai-edr-sensor / Layer2のai-edr-agent)を
/// remove_persistence の対象にできない。source(systemd:system/systemd:user等)を問わず拒否する。
fn is_edr_own_service(name: &str) -> bool {
    let lname = name.to_lowercase();
    let stripped = lname.strip_suffix(".service").unwrap_or(&lname);
    stripped == "ai-edr-sensor" || stripped == "ai-edr-agent"
}

pub fn is_protected_name(name: &str) -> bool {
    let lname = name.to_lowercase();
    PROTECTED_PROCESS_NAMES.iter().any(|p| *p == lname)
}

pub fn is_protected_path(path: &str) -> bool {
    let lpath = path.to_lowercase();
    PROTECTED_PATH_PREFIXES.iter().any(|p| lpath.starts_with(p))
}

/// LLM(Layer2)がactionのtargetとして指定したpid/pathが、
/// 実際に直近のスナップショットに存在する組と一致するかを検証する。
/// 一致しない場合は「LLMが幻覚を見ているか、データが古い/改ざんされている」とみなし拒否する。
pub fn revalidate_against_snapshot(action: &ActuatorAction, snapshot: &Snapshot) -> Result<(), String> {
    match action {
        ActuatorAction::SuspendProcess { pid, image_path }
        | ActuatorAction::KillTree { pid, image_path } => {
            if is_protected_pid(*pid) {
                return Err(format!("pid {pid} is a protected system pid"));
            }
            if is_self_pid(*pid) {
                return Err(format!(
                    "pid {pid} is the AI-EDR sensor/actuator itself (self-protection)"
                ));
            }
            let found = snapshot
                .processes
                .iter()
                .find(|p| p.pid == *pid)
                .ok_or_else(|| format!("pid {pid} not present in snapshot {}", snapshot.snapshot_id))?;
            if found.image_path.to_lowercase() != image_path.to_lowercase() {
                return Err(format!(
                    "image_path mismatch for pid {pid}: llm said '{image_path}', snapshot has '{}'",
                    found.image_path
                ));
            }
            if is_protected_name(&found.name) || is_protected_path(&found.image_path) {
                return Err(format!("pid {pid} ({}) is a protected process", found.name));
            }
            Ok(())
        }
        ActuatorAction::ResumeProcess { pid } => {
            if is_protected_pid(*pid) {
                return Err(format!("pid {pid} is a protected system pid"));
            }
            Ok(())
        }
        ActuatorAction::QuarantineFile { path } => {
            if is_protected_path(path) {
                return Err(format!("path '{path}' is protected and cannot be quarantined"));
            }
            if is_self_path(path) {
                return Err(format!(
                    "path '{path}' is the AI-EDR sensor/actuator's own executable (self-protection)"
                ));
            }
            if crate::actuators::quarantine::is_already_quarantined(path) {
                return Err(format!(
                    "path '{path}' is already inside the quarantine directory; refusing nested re-quarantine"
                ));
            }
            // SuspendProcess/KillTreeと同様、LLMが挙げたtargetが実際に直近のスナップショットに
            // 存在するかを再検証する(ハルシネーション・古いデータ対策)。QuarantineFileの
            // 「不審なファイル」はこのEDRの設計上、常にsnapshotのprocesses[].image_pathとして
            // 観測されたものに限られる(独立したファイルスキャナは持たない)ため、
            // どのプロセスのimage_pathとも一致しないpathはLLMの幻覚として拒否する。
            if !snapshot.processes.iter().any(|p| p.image_path.eq_ignore_ascii_case(path)) {
                return Err(format!(
                    "path '{path}' does not match any process image_path in snapshot {} \
                     (possible hallucination or stale data)",
                    snapshot.snapshot_id
                ));
            }
            Ok(())
        }
        ActuatorAction::RemovePersistence { source, name } => {
            // HKLM の中核キーそのもの(Runキー配下の個別値ではなく親キー自体)を消させない
            let lsource = source.to_lowercase();
            if lsource.ends_with(r"\currentversion") || lsource == r"hklm\system" {
                return Err(format!("source '{source}' is a protected registry root"));
            }
            if is_edr_own_service(name) {
                return Err(format!(
                    "'{name}' is the AI-EDR's own service registration (self-protection)"
                ));
            }
            if is_protected_persistence_target(source, name) {
                return Err(format!("'{name}' in '{source}' is a protected system service"));
            }
            Ok(())
        }
    }
}

/// サーキットブレーカー: 直近のウィンドウ内で破壊的アクションが多すぎる場合は
/// エージェント全体を一時停止させ、人間の確認を要求する。
pub struct CircuitBreaker {
    inner: Mutex<CircuitBreakerState>,
    max_destructive_actions: usize,
    window: Duration,
    marker_path: std::path::PathBuf,
}

struct CircuitBreakerState {
    timestamps: Vec<Instant>,
    tripped: bool,
}

/// トリップ状態を書き残すマーカーファイル。存在する限りトリップ状態を維持する。
/// クラッシュループ(例: 自己検疫による再起動)ではプロセスのメモリ状態が毎回失われるため、
/// インメモリのフラグだけでは「再起動すればトリップが解除される」抜け道になり、
/// 実際にこれが原因で22000回超のクラッシュ再起動が起きた事例がある。
/// 解除には人間がこのファイルを削除する操作を必須にする(README参照)。
fn trip_marker_path() -> std::path::PathBuf {
    crate::platform::state_dir().join("circuit_breaker_tripped")
}

fn persist_trip(path: &std::path::Path, reason: &str) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let body = format!("tripped_at={}\nreason={reason}\n", chrono::Utc::now().to_rfc3339());
    let _ = std::fs::write(path, body);
}

fn parse_trip_marker(path: &std::path::Path) -> (Option<String>, Option<String>) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return (None, None);
    };
    let mut tripped_at = None;
    let mut reason = None;
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("tripped_at=") {
            tripped_at = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("reason=") {
            reason = Some(v.to_string());
        }
    }
    (tripped_at, reason)
}

/// GUI(`GET /circuit_breaker/status`)向けのスナップショット。
#[derive(serde::Serialize)]
pub struct CircuitBreakerStatus {
    pub tripped: bool,
    pub marker_path: String,
    pub tripped_at: Option<String>,
    pub reason: Option<String>,
}

impl CircuitBreaker {
    pub fn new(max_destructive_actions: usize, window: Duration) -> Self {
        Self::with_marker_path(max_destructive_actions, window, trip_marker_path())
    }

    /// マーカーファイルのパスを外から指定できる版。本番では `new()` が
    /// `trip_marker_path()`(state_dir配下の固定パス)を使うが、テストでは
    /// 実際に `/var/lib/ai-edr` 等へ書き込めない(非root)ため、tempdir配下の
    /// パスを注入して永続化ロジックを検証できるようにする。
    fn with_marker_path(max_destructive_actions: usize, window: Duration, marker_path: std::path::PathBuf) -> Self {
        let already_tripped = marker_path.exists();
        if already_tripped {
            log::error!(
                "circuit breaker trip marker found at {marker_path:?}; starting in tripped state. \
                 A human must review and delete this file to resume automated actions."
            );
        }
        Self {
            inner: Mutex::new(CircuitBreakerState { timestamps: Vec::new(), tripped: already_tripped }),
            max_destructive_actions,
            window,
            marker_path,
        }
    }

    pub fn is_destructive(action: &ActuatorAction) -> bool {
        matches!(
            action,
            ActuatorAction::KillTree { .. }
                | ActuatorAction::QuarantineFile { .. }
                | ActuatorAction::RemovePersistence { .. }
        )
    }

    /// GUIの「サーキットブレーカー」パネルが表示する現在状態。
    pub fn status(&self) -> CircuitBreakerStatus {
        let tripped = self.inner.lock().unwrap().tripped;
        let (tripped_at, reason) =
            if tripped { parse_trip_marker(&self.marker_path) } else { (None, None) };
        CircuitBreakerStatus {
            tripped,
            marker_path: self.marker_path.to_string_lossy().to_string(),
            tripped_at,
            reason,
        }
    }

    /// GUI(`POST /circuit_breaker/reset`)からの、人間による明示的な解除操作。
    /// トリップ状態はプロセスをまたいで残る設計(上のマーカーファイルの説明を参照)なので、
    /// マーカーファイルを削除しても「解除」にはならず、必ずこのメソッド(インメモリの
    /// tripped/timestampsのクリアとマーカーファイル削除を両方行う)を経由すること。
    pub fn reset(&self) {
        let mut state = self.inner.lock().unwrap();
        state.tripped = false;
        state.timestamps.clear();
        let _ = std::fs::remove_file(&self.marker_path);
    }

    /// 呼ぶたびに破壊的操作を1件記録し、閾値超過なら Err を返してそれ以降の実行を止める。
    /// 一度 trip したらトリップマーカーファイルをファイルシステム上に残すため、
    /// プロセス/サービスを再起動しても解除されない。解除には人間がそのファイルを
    /// 削除する操作を必須にする(クラッシュループでインメモリ状態がリセットされ続けても
    /// 保護が効き続けるようにするため)。
    pub fn record_and_check(&self, action: &ActuatorAction) -> Result<(), String> {
        if !Self::is_destructive(action) {
            return Ok(());
        }
        let mut state = self.inner.lock().unwrap();
        if state.tripped {
            return Err(format!(
                "circuit breaker is tripped; delete {:?} after human review to resume",
                self.marker_path
            ));
        }
        let now = Instant::now();
        state.timestamps.retain(|t| now.duration_since(*t) <= self.window);
        state.timestamps.push(now);
        if state.timestamps.len() > self.max_destructive_actions {
            state.tripped = true;
            let reason = format!(
                "circuit breaker tripped: >{} destructive actions within {:?}",
                self.max_destructive_actions, self.window
            );
            persist_trip(&self.marker_path, &reason);
            return Err(reason);
        }
        Ok(())
    }
}

/// Linux: source="systemd:system" 配下の中核サービスは remove_persistence の対象にできない。
/// それ以外のプラットフォーム/sourceでは常にfalse(Windows側は上のCurrentVersionチェックで担保)。
#[cfg(target_os = "linux")]
fn is_protected_persistence_target(source: &str, name: &str) -> bool {
    if source.to_lowercase() != "systemd:system" {
        return false;
    }
    let lname = name.to_lowercase();
    let stripped = lname.strip_suffix(".service").unwrap_or(&lname);
    PROTECTED_LINUX_SERVICE_NAMES.contains(&stripped)
}

#[cfg(not(target_os = "linux"))]
fn is_protected_persistence_target(_source: &str, _name: &str) -> bool {
    false
}

/// 既知の善性ハッシュ(例: NSRLのサブセット)を静的に埋め込むための拡張ポイント。
/// MVPでは意図的に空集合を返す(NSRL等の外部データセット取り込みはこのタスクの
/// スコープ外であり、実データを伴わない配線だけを先取りで作ると却って死んだ抽象化になる)。
/// 呼び出し側を実装する際は、ここに `include_str!`/ビルドスクリプトで取り込んだ
/// ハッシュ集合を返すよう差し替える。
#[allow(dead_code)]
pub fn known_good_hash_allowlist() -> HashSet<String> {
    HashSet::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{ProcessInfo, SignatureStatus, Snapshot};

    fn own_process() -> ProcessInfo {
        ProcessInfo {
            pid: std::process::id(),
            ppid: 1,
            name: "ai-edr-agent-svc".into(),
            image_path: "/opt/ai-edr/ai-edr-agent-svc".into(),
            command_line: String::new(),
            signature_status: SignatureStatus::Unsigned,
            signer: None,
            sha256: None,
        }
    }

    fn snapshot_with(processes: Vec<ProcessInfo>) -> Snapshot {
        Snapshot {
            snapshot_id: "test-snap".into(),
            taken_at: "2026-01-01T00:00:00Z".into(),
            processes,
            persistence: Vec::new(),
            network: Vec::new(),
            events: Vec::new(),
        }
    }

    #[test]
    fn suspend_of_own_pid_is_rejected() {
        let snap = snapshot_with(vec![own_process()]);
        let action = ActuatorAction::SuspendProcess {
            pid: std::process::id(),
            image_path: "/opt/ai-edr/ai-edr-agent-svc".into(),
        };
        let err = revalidate_against_snapshot(&action, &snap).unwrap_err();
        assert!(err.contains("self-protection"), "unexpected error: {err}");
    }

    #[test]
    fn kill_tree_of_own_pid_is_rejected() {
        let snap = snapshot_with(vec![own_process()]);
        let action = ActuatorAction::KillTree {
            pid: std::process::id(),
            image_path: "/opt/ai-edr/ai-edr-agent-svc".into(),
        };
        let err = revalidate_against_snapshot(&action, &snap).unwrap_err();
        assert!(err.contains("self-protection"), "unexpected error: {err}");
    }

    #[test]
    fn remove_persistence_of_edr_own_services_is_rejected() {
        let snap = snapshot_with(Vec::new());
        for (source, name) in [
            ("systemd:system", "ai-edr-sensor.service"),
            ("systemd:user", "ai-edr-agent.service"),
            ("systemd:user", "AI-EDR-Agent"),
        ] {
            let action = ActuatorAction::RemovePersistence {
                source: source.into(),
                name: name.into(),
            };
            let err = revalidate_against_snapshot(&action, &snap).unwrap_err();
            assert!(err.contains("self-protection"), "{source}/{name}: {err}");
        }
    }

    #[test]
    fn quarantine_of_own_executable_is_rejected() {
        let snap = snapshot_with(Vec::new());
        let self_exe = std::env::current_exe().unwrap().to_string_lossy().to_string();
        let action = ActuatorAction::QuarantineFile { path: self_exe };
        let err = revalidate_against_snapshot(&action, &snap).unwrap_err();
        assert!(err.contains("self-protection"), "unexpected error: {err}");
    }

    #[test]
    fn is_self_path_detects_own_executable_by_inode() {
        // std::env::current_exe()自体は取得のためだけに使う(取得したパス文字列を
        // is_self_pathに渡すのはテストの都合上であり、is_self_path内部の実装は
        // 文字列比較ではなく/proc/self/exeとのinode比較になっている)。
        let self_exe = std::env::current_exe().unwrap();
        assert!(is_self_path(&self_exe.to_string_lossy()));
    }

    #[test]
    fn is_self_path_rejects_unrelated_path() {
        assert!(!is_self_path("/usr/bin/some-other-tool"));
    }

    #[test]
    fn is_self_path_rejects_nonexistent_path() {
        // 検疫先ディレクトリ配下等、実体の無いパスに対してfalseを返す(=安全側)ことを確認する。
        assert!(!is_self_path("/tmp/this-path-should-not-exist-ai-edr-test"));
    }

    #[test]
    fn quarantine_of_path_present_in_snapshot_is_allowed() {
        let snap = snapshot_with(vec![ProcessInfo {
            pid: 9999,
            ppid: 1,
            name: "some-malware".into(),
            image_path: "/tmp/some-malware".into(),
            command_line: String::new(),
            signature_status: SignatureStatus::Unsigned,
            signer: None,
            sha256: None,
        }]);
        let action = ActuatorAction::QuarantineFile { path: "/tmp/some-malware".into() };
        assert!(revalidate_against_snapshot(&action, &snap).is_ok());
    }

    #[test]
    fn quarantine_of_path_absent_from_snapshot_is_rejected() {
        // ハルシネーション/古いデータ対策: LLMが挙げたpathがどのプロセスのimage_pathとも
        // 一致しない場合は拒否する(SuspendProcess/KillTreeのpid+image_path再照合と同趣旨)。
        let snap = snapshot_with(Vec::new());
        let action = ActuatorAction::QuarantineFile { path: "/tmp/some-malware".into() };
        let err = revalidate_against_snapshot(&action, &snap).unwrap_err();
        assert!(err.contains("does not match any process"), "unexpected error: {err}");
    }

    #[test]
    fn quarantine_of_already_quarantined_path_is_rejected() {
        let snap = snapshot_with(Vec::new());
        let nested = crate::actuators::quarantine::quarantine_root().join("foo.quarantined");
        let action = ActuatorAction::QuarantineFile { path: nested.to_string_lossy().to_string() };
        let err = revalidate_against_snapshot(&action, &snap).unwrap_err();
        assert!(err.contains("already"), "unexpected error: {err}");
    }

    fn unique_temp_path(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("ai-edr-test-breaker-{label}-{}-{nanos}", std::process::id()))
    }

    #[test]
    fn circuit_breaker_without_marker_starts_untripped() {
        let marker = unique_temp_path("clean");
        let breaker = CircuitBreaker::with_marker_path(5, Duration::from_secs(60), marker.clone());
        let action = ActuatorAction::QuarantineFile { path: "/tmp/does-not-matter".into() };
        assert!(breaker.record_and_check(&action).is_ok());
        let _ = std::fs::remove_file(&marker);
    }

    #[test]
    fn circuit_breaker_persists_trip_across_restarts() {
        // クラッシュ再起動(=インメモリ状態が失われる)を模擬する再現テスト。
        // 実際にこの永続化が無かったため、自己検疫→クラッシュ→systemd再起動が
        // 繰り返され、トリップが一度も成立しないまま22000回超再起動した事例がある。
        let marker = unique_temp_path("trip");
        let action = ActuatorAction::QuarantineFile { path: "/tmp/does-not-matter".into() };

        let breaker = CircuitBreaker::with_marker_path(0, Duration::from_secs(60), marker.clone());
        assert!(breaker.record_and_check(&action).is_err(), "first destructive action should trip (max=0)");
        assert!(marker.exists(), "trip marker file should have been written to disk");

        // 「再起動」= 新しいCircuitBreakerインスタンス(インメモリ状態はリセット済み)。
        // マーカーファイルが残っている限り、閾値に関わらず即座にトリップ状態のはず。
        let restarted = CircuitBreaker::with_marker_path(1000, Duration::from_secs(60), marker.clone());
        let err = restarted.record_and_check(&action).unwrap_err();
        assert!(err.contains("tripped"), "unexpected error after simulated restart: {err}");

        let _ = std::fs::remove_file(&marker);
    }

    #[test]
    fn circuit_breaker_status_reports_reason_when_tripped() {
        let marker = unique_temp_path("status");
        let action = ActuatorAction::QuarantineFile { path: "/tmp/does-not-matter".into() };
        let breaker = CircuitBreaker::with_marker_path(0, Duration::from_secs(60), marker.clone());

        let clean = breaker.status();
        assert!(!clean.tripped);
        assert!(clean.reason.is_none());

        assert!(breaker.record_and_check(&action).is_err());
        let tripped = breaker.status();
        assert!(tripped.tripped);
        assert!(tripped.reason.as_deref().unwrap_or("").contains("destructive actions"), "{:?}", tripped.reason);
        assert!(tripped.tripped_at.is_some());

        let _ = std::fs::remove_file(&marker);
    }

    #[test]
    fn circuit_breaker_reset_clears_trip_and_deletes_marker() {
        let marker = unique_temp_path("reset");
        let action = ActuatorAction::QuarantineFile { path: "/tmp/does-not-matter".into() };
        let breaker = CircuitBreaker::with_marker_path(0, Duration::from_secs(60), marker.clone());
        assert!(breaker.record_and_check(&action).is_err());
        assert!(marker.exists());

        breaker.reset();
        assert!(!marker.exists(), "reset() should delete the marker file");
        assert!(!breaker.status().tripped);
        // resetの直後は再度アクションを1件記録できる状態(閾値0なのですぐまたtripする)まで戻る。
        assert!(breaker.record_and_check(&action).is_err());

        let _ = std::fs::remove_file(&marker);
    }
}
