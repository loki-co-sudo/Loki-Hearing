//! プロセス毎のTCP/UDPソケット監視。
//! AIの着眼点: 通常外部通信しないはずのプロセス(メモ帳等)が外部IPと通信している = C2の疑い。

use crate::contract::NetworkConnection;

#[cfg(windows)]
mod win {
    use super::*;
    use std::net::Ipv4Addr;
    use windows::Win32::Foundation::NO_ERROR;
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    fn tcp_state_name(state: u32) -> &'static str {
        match state {
            1 => "CLOSED",
            2 => "LISTEN",
            5 => "ESTABLISHED",
            8 => "CLOSE_WAIT",
            12 => "TIME_WAIT",
            _ => "OTHER",
        }
    }

    pub fn collect() -> Vec<NetworkConnection> {
        let mut out = Vec::new();
        unsafe {
            let mut size: u32 = 0;
            // 1回目は必要バッファサイズを取得するためだけに呼ぶ(Win32定石)。
            let _ = GetExtendedTcpTable(
                None,
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if size == 0 {
                return out;
            }
            let mut buf = vec![0u8; size as usize];
            let result = GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
            if result != NO_ERROR.0 {
                return out;
            }
            let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
            let rows = std::slice::from_raw_parts(table.table.as_ptr(), table.dwNumEntries as usize);
            for row in rows {
                out.push(NetworkConnection {
                    pid: row.dwOwningPid,
                    local_addr: Ipv4Addr::from(row.dwLocalAddr.to_be_bytes()).to_string(),
                    local_port: (row.dwLocalPort as u16).to_be(),
                    remote_addr: Ipv4Addr::from(row.dwRemoteAddr.to_be_bytes()).to_string(),
                    remote_port: (row.dwRemotePort as u16).to_be(),
                    protocol: "TCP".to_string(),
                    state: tcp_state_name(row.dwState).to_string(),
                });
            }
        }
        out
    }
}

/// Linux実装: `ss`/`netstat`が内部で行っているのと同じく、/proc/net/{tcp,tcp6,udp,udp6}
/// (16進アドレス:ポート+inode)と /proc/*/fd/* (inode -> pid の対応)を突き合わせる。
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn tcp_state_name(hex: &str) -> &'static str {
        match hex {
            "01" => "ESTABLISHED",
            "02" => "SYN_SENT",
            "03" => "SYN_RECV",
            "04" => "FIN_WAIT1",
            "05" => "FIN_WAIT2",
            "06" => "TIME_WAIT",
            "07" => "CLOSE",
            "08" => "CLOSE_WAIT",
            "09" => "LAST_ACK",
            "0A" => "LISTEN",
            "0B" => "CLOSING",
            _ => "OTHER",
        }
    }

    /// /proc/[pid]/fd/* のシンボリックリンク先が "socket:[12345]" 形式であることを利用して
    /// ソケットinodeからpidへの逆引き表を作る(このプロセス自身のfdも辿るため多少コストがあるが、
    /// スナップショット取得のたびに1回だけ行う分には許容範囲)。
    fn build_inode_to_pid_map() -> HashMap<u64, u32> {
        let mut map = HashMap::new();
        let Ok(proc_entries) = std::fs::read_dir("/proc") else {
            return map;
        };
        for proc_entry in proc_entries.flatten() {
            let Some(pid) = proc_entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let fd_dir = format!("/proc/{pid}/fd");
            let Ok(fd_entries) = std::fs::read_dir(&fd_dir) else {
                continue;
            };
            for fd_entry in fd_entries.flatten() {
                let Ok(link) = std::fs::read_link(fd_entry.path()) else {
                    continue;
                };
                let link_str = link.to_string_lossy();
                if let Some(inode_str) = link_str.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')) {
                    if let Ok(inode) = inode_str.parse::<u64>() {
                        map.entry(inode).or_insert(pid);
                    }
                }
            }
        }
        map
    }

    fn parse_ipv4_be(hex: &str) -> Ipv4Addr {
        // /proc/net/tcp の16進アドレスはホストバイトオーダー(リトルエンディアン環境ではLE)で
        // 格納されているため、4バイトを逆順に読んでからbe_bytesとして解釈する。
        let bytes = u32::from_str_radix(hex, 16).unwrap_or(0).to_le_bytes();
        Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])
    }

    fn parse_ipv6(hex: &str) -> Ipv6Addr {
        let mut words = [0u16; 8];
        for i in 0..4 {
            let chunk = &hex[i * 8..i * 8 + 8];
            let v = u32::from_str_radix(chunk, 16).unwrap_or(0).to_le_bytes();
            words[i * 2] = u16::from_be_bytes([v[0], v[1]]);
            words[i * 2 + 1] = u16::from_be_bytes([v[2], v[3]]);
        }
        Ipv6Addr::new(
            words[0], words[1], words[2], words[3], words[4], words[5], words[6], words[7],
        )
    }

    fn parse_proc_net_file(path: &str, protocol: &str, is_ipv6: bool, inode_to_pid: &HashMap<u64, u32>, out: &mut Vec<NetworkConnection>) {
        let Ok(content) = std::fs::read_to_string(path) else {
            return;
        };
        for line in content.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 {
                continue;
            }
            let Some((local_hex, local_port_hex)) = fields[1].split_once(':') else { continue };
            let Some((remote_hex, remote_port_hex)) = fields[2].split_once(':') else { continue };
            let state_hex = fields[3];
            let Ok(inode) = fields[9].parse::<u64>() else { continue };

            let local_addr = if is_ipv6 { parse_ipv6(local_hex).to_string() } else { parse_ipv4_be(local_hex).to_string() };
            let remote_addr = if is_ipv6 { parse_ipv6(remote_hex).to_string() } else { parse_ipv4_be(remote_hex).to_string() };
            let local_port = u16::from_str_radix(local_port_hex, 16).unwrap_or(0);
            let remote_port = u16::from_str_radix(remote_port_hex, 16).unwrap_or(0);
            let state = if protocol == "UDP" { "-".to_string() } else { tcp_state_name(state_hex).to_string() };

            out.push(NetworkConnection {
                pid: inode_to_pid.get(&inode).copied().unwrap_or(0),
                local_addr,
                local_port,
                remote_addr,
                remote_port,
                protocol: protocol.to_string(),
                state,
            });
        }
    }

    pub fn collect() -> Vec<NetworkConnection> {
        let inode_to_pid = build_inode_to_pid_map();
        let mut out = Vec::new();
        parse_proc_net_file("/proc/net/tcp", "TCP", false, &inode_to_pid, &mut out);
        parse_proc_net_file("/proc/net/tcp6", "TCP", true, &inode_to_pid, &mut out);
        parse_proc_net_file("/proc/net/udp", "UDP", false, &inode_to_pid, &mut out);
        parse_proc_net_file("/proc/net/udp6", "UDP", true, &inode_to_pid, &mut out);
        out
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod win {
    use super::*;
    pub fn collect() -> Vec<NetworkConnection> {
        Vec::new()
    }
}

pub fn collect() -> Vec<NetworkConnection> {
    #[cfg(windows)]
    return win::collect();
    #[cfg(target_os = "linux")]
    return linux::collect();
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::collect();
}
