//! プロセスの一時停止(suspend)・再開(resume)・ツリー強制終了。
//! いきなりkillせずまずsuspendするのは、マルウェアが終了を検知して自爆(ファイル全削除等)
//! するのを防ぐため。suspendは可逆(resumeで戻せる)なのでAUTO_SAFEレベルでも自動実行可。

use crate::contract::ExecuteResult;

#[cfg(windows)]
mod win {
    use super::*;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    // NtSuspendProcess / NtResumeProcess は ntdll のドキュメント外APIのため、
    // windows-rs のバインディングには存在しない。実行時に GetProcAddress で解決する。
    type NtSuspendResumeFn = unsafe extern "system" fn(HANDLE) -> i32;

    fn resolve_ntdll_fn(name: &str) -> Option<NtSuspendResumeFn> {
        use windows::core::PCSTR;
        use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryA};
        unsafe {
            let module = LoadLibraryA(PCSTR(b"ntdll.dll\0".as_ptr())).ok()?;
            let cname = format!("{name}\0");
            let addr = GetProcAddress(module, PCSTR(cname.as_ptr()))?;
            Some(std::mem::transmute(addr))
        }
    }

    fn with_process_handle<T>(pid: u32, access: u32, f: impl FnOnce(HANDLE) -> T) -> Option<T> {
        unsafe {
            let handle = OpenProcess(windows::Win32::System::Threading::PROCESS_ACCESS_RIGHTS(access), false, pid).ok()?;
            let result = f(handle);
            let _ = CloseHandle(handle);
            Some(result)
        }
    }

    pub fn suspend(pid: u32) -> ExecuteResult {
        const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
        let Some(func) = resolve_ntdll_fn("NtSuspendProcess") else {
            return ExecuteResult { ok: false, message: "NtSuspendProcess not resolvable".into(), backup_path: None };
        };
        let status = with_process_handle(pid, PROCESS_SUSPEND_RESUME, |h| unsafe { func(h) });
        match status {
            Some(0) => ExecuteResult { ok: true, message: format!("pid {pid} suspended"), backup_path: None },
            Some(code) => ExecuteResult { ok: false, message: format!("NtSuspendProcess failed: {code:#x}"), backup_path: None },
            None => ExecuteResult { ok: false, message: format!("could not open pid {pid}"), backup_path: None },
        }
    }

    pub fn resume(pid: u32) -> ExecuteResult {
        const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
        let Some(func) = resolve_ntdll_fn("NtResumeProcess") else {
            return ExecuteResult { ok: false, message: "NtResumeProcess not resolvable".into(), backup_path: None };
        };
        let status = with_process_handle(pid, PROCESS_SUSPEND_RESUME, |h| unsafe { func(h) });
        match status {
            Some(0) => ExecuteResult { ok: true, message: format!("pid {pid} resumed"), backup_path: None },
            Some(code) => ExecuteResult { ok: false, message: format!("NtResumeProcess failed: {code:#x}"), backup_path: None },
            None => ExecuteResult { ok: false, message: format!("could not open pid {pid}"), backup_path: None },
        }
    }

    fn child_pids_of(parent_pid: u32) -> Vec<u32> {
        let mut children = Vec::new();
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return children;
            };
            let mut entry = PROCESSENTRY32W { dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    if entry.th32ParentProcessID == parent_pid {
                        children.push(entry.th32ProcessID);
                    }
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        children
    }

    /// 親PIDを起点に子孫プロセスを再帰的に列挙し、末端から順にTerminateProcessする。
    /// マルウェアが子プロセスを次々生む対策として、親だけでなくツリー全体を一網打尽にする。
    pub fn kill_tree(root_pid: u32) -> ExecuteResult {
        fn collect_descendants(pid: u32, acc: &mut Vec<u32>) {
            for child in child_pids_of(pid) {
                collect_descendants(child, acc);
                acc.push(child);
            }
        }
        let mut targets = Vec::new();
        collect_descendants(root_pid, &mut targets);
        targets.push(root_pid);

        let mut killed = 0usize;
        let mut errors = Vec::new();
        for pid in &targets {
            unsafe {
                match OpenProcess(PROCESS_TERMINATE, false, *pid) {
                    Ok(handle) => {
                        let ok = TerminateProcess(handle, 1).is_ok();
                        let _ = CloseHandle(handle);
                        if ok {
                            killed += 1;
                        } else {
                            errors.push(format!("pid {pid}: terminate failed"));
                        }
                    }
                    Err(e) => errors.push(format!("pid {pid}: open failed ({e})")),
                }
            }
        }
        ExecuteResult {
            ok: errors.is_empty(),
            message: format!("killed {killed}/{} in tree rooted at {root_pid}; errors: {:?}", targets.len(), errors),
            backup_path: None,
        }
    }
}

/// Linux実装: suspend/resumeはSIGSTOP/SIGCONT(NtSuspendProcess/NtResumeProcessの
/// Unix版に相当。可逆でプロセスを終了させない)、kill_treeはSIGKILLを使う。
#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    fn send_signal(pid: u32, sig: i32) -> Result<(), String> {
        let ret = unsafe { libc::kill(pid as libc::pid_t, sig) };
        if ret == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error().to_string())
        }
    }

    pub fn suspend(pid: u32) -> ExecuteResult {
        match send_signal(pid, libc::SIGSTOP) {
            Ok(()) => ExecuteResult { ok: true, message: format!("pid {pid} suspended (SIGSTOP)"), backup_path: None },
            Err(e) => ExecuteResult { ok: false, message: format!("SIGSTOP failed for pid {pid}: {e}"), backup_path: None },
        }
    }

    pub fn resume(pid: u32) -> ExecuteResult {
        match send_signal(pid, libc::SIGCONT) {
            Ok(()) => ExecuteResult { ok: true, message: format!("pid {pid} resumed (SIGCONT)"), backup_path: None },
            Err(e) => ExecuteResult { ok: false, message: format!("SIGCONT failed for pid {pid}: {e}"), backup_path: None },
        }
    }

    /// /proc/[pid]/stat を全プロセス分走査して子を探す(ToolHelp32Snapshotの代わり)。
    fn all_pids() -> Vec<u32> {
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
            .collect()
    }

    fn ppid_of(pid: u32) -> Option<u32> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let (_, after_comm) = stat.rsplit_once(')')?;
        after_comm.split_whitespace().nth(1)?.parse().ok()
    }

    fn child_pids_of(parent_pid: u32, universe: &[u32]) -> Vec<u32> {
        universe.iter().copied().filter(|&pid| ppid_of(pid) == Some(parent_pid)).collect()
    }

    pub fn kill_tree(root_pid: u32) -> ExecuteResult {
        fn collect_descendants(pid: u32, universe: &[u32], acc: &mut Vec<u32>) {
            for child in child_pids_of(pid, universe) {
                collect_descendants(child, universe, acc);
                acc.push(child);
            }
        }
        let universe = all_pids();
        let mut targets = Vec::new();
        collect_descendants(root_pid, &universe, &mut targets);
        targets.push(root_pid);

        let mut killed = 0usize;
        let mut errors = Vec::new();
        for pid in &targets {
            match send_signal(*pid, libc::SIGKILL) {
                Ok(()) => killed += 1,
                Err(e) => errors.push(format!("pid {pid}: kill failed ({e})")),
            }
        }
        ExecuteResult {
            ok: errors.is_empty(),
            message: format!("killed {killed}/{} in tree rooted at {root_pid}; errors: {:?}", targets.len(), errors),
            backup_path: None,
        }
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod win {
    use super::*;
    pub fn suspend(pid: u32) -> ExecuteResult {
        ExecuteResult { ok: false, message: format!("not supported on this platform (pid {pid})"), backup_path: None }
    }
    pub fn resume(pid: u32) -> ExecuteResult {
        ExecuteResult { ok: false, message: format!("not supported on this platform (pid {pid})"), backup_path: None }
    }
    pub fn kill_tree(pid: u32) -> ExecuteResult {
        ExecuteResult { ok: false, message: format!("not supported on this platform (pid {pid})"), backup_path: None }
    }
}

pub fn suspend(pid: u32) -> ExecuteResult {
    #[cfg(windows)]
    return win::suspend(pid);
    #[cfg(target_os = "linux")]
    return linux::suspend(pid);
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::suspend(pid);
}
pub fn resume(pid: u32) -> ExecuteResult {
    #[cfg(windows)]
    return win::resume(pid);
    #[cfg(target_os = "linux")]
    return linux::resume(pid);
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::resume(pid);
}
pub fn kill_tree(pid: u32) -> ExecuteResult {
    #[cfg(windows)]
    return win::kill_tree(pid);
    #[cfg(target_os = "linux")]
    return linux::kill_tree(pid);
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::kill_tree(pid);
}
