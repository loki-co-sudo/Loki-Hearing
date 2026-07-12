pub mod process_ctl;
pub mod quarantine;
pub mod registry_ctl;

use crate::contract::{ActuatorAction, ExecuteResult, Snapshot};
use crate::safety::{self, CircuitBreaker};

/// LLM(Layer2)由来の命令を実行する唯一の入口。
/// 1. スナップショット再照合 (safety::revalidate_against_snapshot)
/// 2. サーキットブレーカー判定
/// 3. 実アクション実行
/// のいずれかで拒否されたら、実際のWin32操作は一切呼ばれない。
pub fn dispatch(action: &ActuatorAction, snapshot: &Snapshot, breaker: &CircuitBreaker) -> ExecuteResult {
    if let Err(reason) = safety::revalidate_against_snapshot(action, snapshot) {
        return ExecuteResult { ok: false, message: format!("REJECTED by safety layer: {reason}"), backup_path: None };
    }
    if let Err(reason) = breaker.record_and_check(action) {
        return ExecuteResult { ok: false, message: format!("REJECTED by circuit breaker: {reason}"), backup_path: None };
    }
    match action {
        ActuatorAction::SuspendProcess { pid, .. } => process_ctl::suspend(*pid),
        ActuatorAction::ResumeProcess { pid } => process_ctl::resume(*pid),
        ActuatorAction::KillTree { pid, .. } => process_ctl::kill_tree(*pid),
        ActuatorAction::QuarantineFile { path } => quarantine::quarantine(path),
        ActuatorAction::RemovePersistence { source, name } => registry_ctl::remove_persistence(source, name),
    }
}
