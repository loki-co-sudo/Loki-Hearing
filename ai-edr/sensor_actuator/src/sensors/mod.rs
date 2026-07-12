pub mod eventlog;
pub mod network;
pub mod persistence;
pub mod process;

use crate::contract::Snapshot;
use chrono::Utc;
use uuid::Uuid;

pub fn take_snapshot() -> Snapshot {
    Snapshot {
        snapshot_id: format!("{}-{}", Utc::now().to_rfc3339(), &Uuid::new_v4().to_string()[..8]),
        taken_at: Utc::now().to_rfc3339(),
        processes: process::collect(),
        persistence: persistence::collect(),
        network: network::collect(),
        events: eventlog::collect(200),
    }
}

/// root権限が無いこのリポジトリのLinux開発機でも、各センサーがpanicせず動くことを
/// 最低限確認するスモークテスト(cargo test で実行)。 /var/lib 等への書き込みが
/// 必要なactuator側はここでは検証しない(root権限が前提のため)。
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn take_snapshot_does_not_panic() {
        let t0 = std::time::Instant::now();
        let processes = process::collect();
        eprintln!("process::collect took {:?} ({} entries)", t0.elapsed(), processes.len());

        let t1 = std::time::Instant::now();
        let persistence = persistence::collect();
        eprintln!("persistence::collect took {:?} ({} entries)", t1.elapsed(), persistence.len());

        let t2 = std::time::Instant::now();
        let network = network::collect();
        eprintln!("network::collect took {:?} ({} entries)", t2.elapsed(), network.len());

        let t3 = std::time::Instant::now();
        let events = eventlog::collect(200);
        eprintln!("eventlog::collect took {:?} ({} entries)", t3.elapsed(), events.len());

        assert!(!processes.is_empty());
        assert!(processes.iter().any(|p| p.pid == std::process::id()));
    }
}
