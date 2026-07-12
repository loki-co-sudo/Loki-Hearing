//! セキュリティイベントログの監視。
//! AIの着眼点: 短時間に大量のファイル変更(Event ID 4663等)からランサムウェアの暗号化開始を推論させる。
//!
//! MVPでは「直近N分・関心のあるEvent ID」に絞ったXPathクエリで EvtQuery する。
//! 監査ポリシーでオブジェクトアクセス監査(4663)が有効化されていない環境では
//! ここは空配列になる点に注意(README側でauditpol設定を案内する)。

use crate::contract::EventLogEntry;

#[cfg(windows)]
const INTERESTING_EVENT_IDS: &[u32] = &[4688, 4663, 1102, 7045, 4697];

#[cfg(windows)]
mod win {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::System::EventLog::{
        EvtClose, EvtNext, EvtQuery, EvtRender, EvtRenderEventXml, EvtQueryChannelPath,
        EvtQueryReverseDirection,
    };

    fn build_xpath() -> String {
        let ids = INTERESTING_EVENT_IDS
            .iter()
            .map(|id| format!("EventID={id}"))
            .collect::<Vec<_>>()
            .join(" or ");
        format!("*[System[({ids})]]")
    }

    pub fn collect(max_events: usize) -> Vec<EventLogEntry> {
        let mut out = Vec::new();
        let channel: Vec<u16> = "Security".encode_utf16().chain(std::iter::once(0)).collect();
        let query = build_xpath();
        let wquery: Vec<u16> = query.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let Ok(handle) = EvtQuery(
                None,
                PCWSTR(channel.as_ptr()),
                PCWSTR(wquery.as_ptr()),
                (EvtQueryChannelPath.0 | EvtQueryReverseDirection.0) as u32,
            ) else {
                return out;
            };
            // EvtNext は `&mut [isize]` を要求する(EVT_HANDLEはisizeのニュータイプ)。
            // 受け取った後にEVT_HANDLEへ包み直して以降のAPIに渡す。
            let mut raw_events: Vec<isize> = vec![0; max_events];
            let mut returned: u32 = 0;
            if EvtNext(handle, &mut raw_events, 5000, 0, &mut returned).is_ok() {
                for &raw in &raw_events[..returned as usize] {
                    let evt = windows::Win32::System::EventLog::EVT_HANDLE(raw);
                    let mut buffer_used = 0u32;
                    let mut property_count = 0u32;
                    let _ = EvtRender(
                        None,
                        evt,
                        EvtRenderEventXml.0,
                        0,
                        None,
                        &mut buffer_used,
                        &mut property_count,
                    );
                    if buffer_used > 0 {
                        let mut buf = vec![0u16; (buffer_used as usize) / 2 + 1];
                        let mut used2 = 0u32;
                        let mut count2 = 0u32;
                        if EvtRender(
                            None,
                            evt,
                            EvtRenderEventXml.0,
                            buffer_used,
                            Some(buf.as_mut_ptr() as *mut _),
                            &mut used2,
                            &mut count2,
                        )
                        .is_ok()
                        {
                            let xml = String::from_utf16_lossy(&buf);
                            // MVP: XML全文をsummaryとして渡し、Event ID等の構造化抽出はLayer2側で
                            // (Pythonのxml.etreeで)行う。Rust側での厳密パースは拡張ポイント。
                            out.push(EventLogEntry {
                                event_id: 0,
                                time_created: String::new(),
                                channel: "Security".to_string(),
                                summary: xml,
                            });
                        }
                    }
                    let _ = EvtClose(evt);
                }
            }
            let _ = EvtClose(handle);
        }
        out
    }
}

/// Linux実装: まず auditd(`ausearch`)を試し、監査ルール未設定/auditd未導入などで
/// 結果が空ならjournalctl(warning以上)にフォールバックする。
/// Windows版と同じく、監査ポリシー(auditdルール)が有効化されていない環境では
/// 空配列になりうる点に注意(README側でauditctl設定を案内する)。
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::process::Command;

    fn collect_from_auditd(max_events: usize) -> Vec<EventLogEntry> {
        let Ok(output) = Command::new("ausearch")
            .args([
                "-m",
                "EXECVE,SERVICE_START,SERVICE_STOP,CONFIG_CHANGE,ADD_USER,USER_AUTH,ANOM_ABEND",
                "-ts",
                "recent",
                "--format",
                "text",
            ])
            .output()
        else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .rev()
            .take(max_events)
            .map(|line| EventLogEntry { event_id: 0, time_created: String::new(), channel: "auditd".to_string(), summary: line.to_string() })
            .collect()
    }

    fn collect_from_journal(max_events: usize) -> Vec<EventLogEntry> {
        let Ok(output) = Command::new("journalctl")
            .args(["-p", "warning", "-n", &max_events.to_string(), "--no-pager", "-o", "short-iso"])
            .output()
        else {
            return Vec::new();
        };
        if !output.status.success() {
            return Vec::new();
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        stdout
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|line| EventLogEntry { event_id: 0, time_created: String::new(), channel: "journald".to_string(), summary: line.to_string() })
            .collect()
    }

    pub fn collect(max_events: usize) -> Vec<EventLogEntry> {
        let audit_events = collect_from_auditd(max_events);
        if !audit_events.is_empty() {
            return audit_events;
        }
        collect_from_journal(max_events)
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod win {
    use super::*;
    pub fn collect(_max_events: usize) -> Vec<EventLogEntry> {
        Vec::new()
    }
}

pub fn collect(max_events: usize) -> Vec<EventLogEntry> {
    #[cfg(windows)]
    return win::collect(max_events);
    #[cfg(target_os = "linux")]
    return linux::collect(max_events);
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::collect(max_events);
}
