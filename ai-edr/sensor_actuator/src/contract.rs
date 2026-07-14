//! Layer1 <-> Layer2 の JSON契約。agent_controller 側の Pydantic モデルと1:1で対応させること。
//! フィールドを変更したら agent_controller/tools.py と mock_backend/mock_server.py も同時に直す。

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub image_path: String,
    pub command_line: String,
    /// Authenticode 署名検証結果。Layer2のtriageが最初に見る決定論的シグナル。
    pub signature_status: SignatureStatus,
    pub signer: Option<String>,
    /// 実行イメージのSHA-256。Layer2側でVirusTotal等のハッシュ評価に使う。
    /// 読み取り失敗(権限/削除済み等)時は None。
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum SignatureStatus {
    TrustedMicrosoft,
    TrustedOther,
    Unsigned,
    Invalid,
    CheckFailed,
    /// 実行ファイルを持たないプロセス(Linuxのカーネルスレッド等)。署名検証の対象外であり、
    /// `CheckFailed`(検証を試みたが失敗)とは区別して、triage側で疑わしいとみなさない。
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistenceEntry {
    pub source: String, // e.g. "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" / "ScheduledTask" / "Service"
    pub name: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnection {
    pub pid: u32,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub protocol: String, // "TCP" | "UDP"
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventLogEntry {
    pub event_id: u32,
    pub time_created: String,
    pub channel: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub snapshot_id: String,
    pub taken_at: String,
    pub processes: Vec<ProcessInfo>,
    pub persistence: Vec<PersistenceEntry>,
    pub network: Vec<NetworkConnection>,
    pub events: Vec<EventLogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ActuatorAction {
    SuspendProcess { pid: u32, image_path: String },
    ResumeProcess { pid: u32 },
    KillTree { pid: u32, image_path: String },
    QuarantineFile { path: String },
    RemovePersistence { source: String, name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteRequest {
    pub action: ActuatorAction,
    /// LLMが判断根拠にした snapshot の ID。Layer1はこのIDのスナップショットに
    /// target(pid/path)が実在するかを再検証してから実行する。
    pub evidence_snapshot_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteResult {
    pub ok: bool,
    pub message: String,
    pub backup_path: Option<String>,
}
