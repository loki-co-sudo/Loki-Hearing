//! プロセス・親子ツリー・Authenticode署名状態の収集。
//! AIの着眼点: 「svchost.exeの親がchrome.exe」のような親子関係の矛盾(なりすまし)。
//!
//! 注意: windows-rs のAPI名/シグネチャはcrateのバージョンに強く依存する。
//! ここでは 0.58 系を前提に書いているが、Windows上でビルドする際は
//! `cargo doc --open` か docs.rs/windows で実際のシグネチャを必ず確認すること。

use crate::contract::{ProcessInfo, SignatureStatus};

/// ハッシュ化する対象の上限サイズ。1GBを超えるものは異常系(仮想ファイル等)とみなしスキップする。
const MAX_HASH_FILE_SIZE_BYTES: u64 = 1024 * 1024 * 1024;

/// 1ファイルのハッシュ計算に許容する最大時間。ネットワークマウント上のファイルや
/// セキュリティ監視ツールによる読み取りフックなど、環境要因でread()が異常に遅延/停止する
/// ケースがあり得るため、スナップショット取得全体が道連れでハングしないよう上限を設ける。
const HASH_FILE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// タイムアウトしてデタッチされたスレッドも含め、同時に稼働しうるハッシュ計算スレッド数の上限。
/// 詰まったI/Oを抱えるファイルが同一サイクル内に大量発生しても、スレッド/FDが際限なく
/// 積み上がらないようにする(P2-3指摘)。単一ワーカースレッド化までは行わないが、
/// 「無制限に増える」問題はこれで解消する。
const MAX_CONCURRENT_HASH_THREADS: usize = 8;
static INFLIGHT_HASH_THREADS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// MAX_CONCURRENT_HASH_THREADS を超えないことを保証するRAIIガード。
/// スレッドへムーブして持たせることで、そのスレッドが(タイムアウト後にデタッチされて
/// 単独で終了する場合も含め)実際に終了した時点でカウンタが必ずデクリメントされる。
struct HashThreadPermit;

impl HashThreadPermit {
    fn acquire() -> Option<Self> {
        use std::sync::atomic::Ordering;
        if INFLIGHT_HASH_THREADS.fetch_add(1, Ordering::SeqCst) >= MAX_CONCURRENT_HASH_THREADS {
            INFLIGHT_HASH_THREADS.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self)
    }
}

impl Drop for HashThreadPermit {
    fn drop(&mut self) {
        INFLIGHT_HASH_THREADS.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn hash_file_sync(image_path: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(image_path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

/// 実行イメージファイルのSHA-256を計算する。数百MB級のファイルでも一定メモリで
/// 処理できるよう streaming で読む。読み取り不可(権限/削除済み)なら None。
/// Win32 APIに依存しない純粋なファイルI/Oなので全プラットフォーム共通で使う。
///
/// 事前に metadata() で「通常ファイルか」「サイズが妥当か」を確認してから開く
/// (FIFOや/proc/kcoreのような特殊ファイルのread()がハングするのを避けるため)。
/// それでも読み取りが詰まるケースに備え、別スレッドで実行してタイムアウトさせる
/// (タイムアウトしたスレッドはデタッチされ単独で終了するに任せる。ハッシュ無し(None)の
/// まま処理を続けた方が、スナップショット全体が停止するより安全という判断)。
/// 同時に稼働しうるそうしたスレッド数は HashThreadPermit で上限を設けており、
/// 上限に達している間は新規スレッドを立てずに即座にハッシュ無しとして諦める。
fn hash_file(image_path: &str) -> Option<String> {
    if image_path.is_empty() {
        return None;
    }
    let metadata = std::fs::metadata(image_path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_HASH_FILE_SIZE_BYTES {
        return None;
    }
    let permit = HashThreadPermit::acquire()?;
    let path = image_path.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _permit = permit; // スレッド終了(タイムアウト後の自然終了も含む)時に自動解放される
        let _ = tx.send(hash_file_sync(&path));
    });
    rx.recv_timeout(HASH_FILE_TIMEOUT).ok().flatten()
}

#[cfg(test)]
mod hash_permit_tests {
    use super::*;

    #[test]
    fn hash_thread_permit_caps_concurrent_holders() {
        let mut permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_HASH_THREADS {
            permits.push(HashThreadPermit::acquire().expect("should acquire while under the limit"));
        }
        assert!(
            HashThreadPermit::acquire().is_none(),
            "should reject once MAX_CONCURRENT_HASH_THREADS holders are outstanding"
        );

        permits.pop();
        assert!(
            HashThreadPermit::acquire().is_some(),
            "should allow acquiring again after a permit is released"
        );
    }
}

#[cfg(windows)]
mod win {
    use super::*;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
    use windows::Win32::Security::Cryptography::*;
    use windows::Win32::Security::WinTrust::*;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    fn wstr(v: &[u16]) -> String {
        let end = v.iter().position(|&c| c == 0).unwrap_or(v.len());
        String::from_utf16_lossy(&v[..end])
    }

    fn get_image_path(pid: u32) -> String {
        unsafe {
            let Ok(handle) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
                return String::new();
            };
            let mut buf = [0u16; 32768];
            let mut size: u32 = buf.len() as u32;
            let path = if QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(buf.as_mut_ptr()),
                &mut size,
            )
            .is_ok()
            {
                wstr(&buf[..size as usize])
            } else {
                String::new()
            };
            let _ = CloseHandle(handle);
            path
        }
    }

    /// 発行元がMicrosoftを名乗っているかの粗い判定。あくまで triage 側の除外条件
    /// (`_is_trusted_system_binary`)に渡す一次情報であり、これ単体で信頼するのではなく
    /// system32/syswow64パスであることと併用する前提。
    fn is_microsoft_subject(subject: &str) -> bool {
        subject.to_lowercase().contains("microsoft")
    }

    /// WinVerifyTrust成功後の状態データから、署名者証明書のサブジェクト表示名(CN相当)を取得する。
    /// WTHelperProvDataFromStateData -> WTHelperGetProvSignerFromChain -> pasCertChain[0].pCert
    /// -> CertGetNameStringW という Softpub.h の一般的な作法(WinVerifyTrust自体は真偽値しか
    /// 返さないため、「誰が署名したか」は別途チェーンをたどって取得する必要がある)。
    /// 途中のどの段階で失敗しても None を返し、呼び出し側は TrustedOther に丸める。
    unsafe fn extract_signer_subject(state_data: HANDLE) -> Option<String> {
        let prov_data = WTHelperProvDataFromStateData(state_data);
        if prov_data.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(prov_data, 0, false, 0);
        if signer.is_null() {
            return None;
        }
        if (*signer).csCertChain == 0 || (*signer).pasCertChain.is_null() {
            return None;
        }
        let cert = (*(*signer).pasCertChain).pCert;
        if cert.is_null() {
            return None;
        }
        let len = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, None);
        if len <= 1 {
            return None;
        }
        let mut buf = vec![0u16; len as usize];
        let written = CertGetNameStringW(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, None, Some(&mut buf));
        if written <= 1 {
            return None;
        }
        let name = wstr(&buf[..written as usize]);
        if name.is_empty() {
            None
        } else {
            Some(name)
        }
    }

    /// WinVerifyTrust によるAuthenticode署名検証。
    /// 戻り値はTRUE/FALSEの二値ではなく「誰が署名しているか」までAIに渡したいので、
    /// 証明書チェーンからサブジェクト名(発行元表示名)も取得する。
    /// Microsoft署名なら TrustedMicrosoft、それ以外の有効署名は TrustedOther とし、
    /// triage.py 側の低リスク除外判定(`signature_status == TrustedMicrosoft` かつ
    /// system32/syswow64配下)が実際に機能するようにする。
    pub fn verify_signature(image_path: &str) -> (SignatureStatus, Option<String>) {
        if image_path.is_empty() {
            return (SignatureStatus::CheckFailed, None);
        }
        let wide: Vec<u16> = image_path.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let mut file_info = WINTRUST_FILE_INFO {
                cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
                pcwszFilePath: PCWSTR(wide.as_ptr()),
                hFile: HANDLE::default(),
                pgKnownSubject: std::ptr::null_mut(),
            };
            let mut trust_data = WINTRUST_DATA {
                cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
                dwUIChoice: WTD_UI_NONE,
                fdwRevocationChecks: WTD_REVOKE_NONE,
                dwUnionChoice: WTD_CHOICE_FILE,
                dwStateAction: WTD_STATEACTION_VERIFY,
                dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
                Anonymous: WINTRUST_DATA_0 { pFile: &mut file_info },
                ..Default::default()
            };
            let mut action_guid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
            let status = WinVerifyTrust(HWND::default(), &mut action_guid, &mut trust_data as *mut _ as *mut _);

            let result = if status == 0 {
                // ERROR_SUCCESS: 署名は有効。CLOSEする前に発行元サブジェクトを取得する
                // (hWVTStateDataはWTD_STATEACTION_CLOSEで破棄されるため、その前に読む必要がある)。
                match extract_signer_subject(trust_data.hWVTStateData) {
                    Some(subject) if is_microsoft_subject(&subject) => {
                        (SignatureStatus::TrustedMicrosoft, Some(subject))
                    }
                    Some(subject) => (SignatureStatus::TrustedOther, Some(subject)),
                    None => (SignatureStatus::TrustedOther, None),
                }
            } else {
                (SignatureStatus::Unsigned, None)
            };

            // 使用後は必ず WTD_STATEACTION_CLOSE で後始末する(リソースリーク防止)。
            trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
            let _ = WinVerifyTrust(HWND::default(), &mut action_guid, &mut trust_data as *mut _ as *mut _);

            result
        }
    }

    pub fn collect() -> Vec<ProcessInfo> {
        let mut result = Vec::new();
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return result;
            };
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    let name = wstr(&entry.szExeFile);
                    let image_path = get_image_path(entry.th32ProcessID);
                    let (sig, signer) = verify_signature(if image_path.is_empty() { &name } else { &image_path });
                    let sha256 = hash_file(&image_path);
                    result.push(ProcessInfo {
                        pid: entry.th32ProcessID,
                        ppid: entry.th32ParentProcessID,
                        name,
                        image_path,
                        command_line: String::new(), // MVP: コマンドラインはWMI/NtQueryInformationProcessで別途拡張
                        signature_status: sig,
                        signer,
                        sha256,
                    });
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
        }
        result
    }
}

/// Linux実装: /proc を直読みしてプロセス一覧・親子関係・コマンドラインを取得する。
/// 署名検証の代替として、パッケージマネージャ(dpkg)にそのバイナリが登録されているか
/// (=ディストロが把握している既知のファイルか)を確認する。これはWinVerifyTrustが担う
/// 「誰が発行したか」の判定に相当する(Authenticodeそのものは存在しないため、
/// 代わりにディストロのパッケージ所有権を使う。改ざん検知(dpkg -V相当)は
/// プロセス数分のsubprocess起動が必要で1回のポーリングに収まらないほど重いため非対応。
/// 既知の制約としてREADME/ARCHITECTURE.mdに記載する拡張ポイント)。
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::collections::HashMap;

    fn read_comm(pid: u32) -> String {
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .map(|s| s.trim_end().to_string())
            .unwrap_or_default()
    }

    /// /proc/[pid]/stat の2番目のフィールド以降からppidを取得する。
    /// commに '(' ')' 自体が含まれ得るため、最後の ')' を基準に分割する(procfs定石)。
    fn read_ppid(pid: u32) -> u32 {
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return 0;
        };
        let Some(after_comm) = stat.rsplit_once(')') else {
            return 0;
        };
        after_comm
            .1
            .split_whitespace()
            .nth(1) // state(1個目)の次がppid
            .and_then(|s| s.parse().ok())
            .unwrap_or(0)
    }

    fn read_cmdline(pid: u32) -> String {
        std::fs::read(format!("/proc/{pid}/cmdline"))
            .map(|bytes| {
                bytes
                    .split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| String::from_utf8_lossy(s).to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default()
    }

    /// `/proc/[pid]/exe` の読み取り結果。カーネルスレッドはそもそも実行ファイルを
    /// 持たないため常に `ENOENT` になり、これは権限不足等の他のエラーとは区別する
    /// (前者は署名検証の対象外、後者は検証失敗として引き続き疑わしい扱いにする)。
    enum ExeLink {
        Found(String),
        NoExecutable,
        Unreadable,
    }

    fn read_image_path(pid: u32) -> ExeLink {
        match std::fs::read_link(format!("/proc/{pid}/exe")) {
            Ok(p) => ExeLink::Found(p.to_string_lossy().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => ExeLink::NoExecutable,
            Err(_) => ExeLink::Unreadable,
        }
    }

    /// `dpkg -S`/`dpkg -V` をプロセスの数だけ都度subprocess起動すると
    /// (特にdpkg -Vはパッケージ内の全ファイルをハッシュ化するため)ポーリング間隔内に
    /// 到底終わらないほど遅い。そのためdpkgのファイル所有権情報(/var/lib/dpkg/info/*.list)を
    /// collect() 1回につき1度だけ読み込み、パス→パッケージ名のインデックスとしてメモリに載せる。
    /// (代わりにインストール後の改ざん検知(dpkg -V相当)は行わない。既知の制約として
    /// README/ARCHITECTURE.mdに明記する拡張ポイント。)
    fn build_dpkg_path_index() -> Option<HashMap<String, String>> {
        let entries = std::fs::read_dir("/var/lib/dpkg/info").ok()?;
        let mut index = HashMap::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("list") {
                continue;
            }
            let package = path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
            let Ok(content) = std::fs::read_to_string(&path) else { continue };
            for line in content.lines() {
                index.insert(line.to_string(), package.clone());
            }
        }
        Some(index)
    }

    fn verify_signature(image_path: &str, index: &Option<HashMap<String, String>>) -> (SignatureStatus, Option<String>) {
        if image_path.is_empty() {
            return (SignatureStatus::CheckFailed, None);
        }
        match index {
            Some(idx) => match idx.get(image_path) {
                Some(pkg) => (SignatureStatus::TrustedOther, Some(pkg.clone())),
                None => (SignatureStatus::Unsigned, None),
            },
            None => (SignatureStatus::CheckFailed, None),
        }
    }

    pub fn collect() -> Vec<ProcessInfo> {
        let mut result = Vec::new();
        let dpkg_index = build_dpkg_path_index();
        // Chromeのようなマルチプロセスアプリは同一の実行ファイルを何十個ものプロセスが
        // 指すため、パスごとにハッシュ計算を1回だけ行うようキャッシュする
        // (多重起動されたバイナリを都度re-hashするのは無駄且つ、遅いファイルI/O環境では
        // タイムアウト待ちがプロセス数分積み重なってしまう)。
        let mut hash_cache: HashMap<String, Option<String>> = HashMap::new();
        let Ok(entries) = std::fs::read_dir("/proc") else {
            return result;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let comm = read_comm(pid);
            if comm.is_empty() {
                continue; // プロセスが既に終了している等
            }
            let (image_path, sig, signer) = match read_image_path(pid) {
                ExeLink::Found(path) => {
                    let (sig, signer) = verify_signature(&path, &dpkg_index);
                    (path, sig, signer)
                }
                ExeLink::NoExecutable => (String::new(), SignatureStatus::NotApplicable, None),
                ExeLink::Unreadable => (String::new(), SignatureStatus::CheckFailed, None),
            };
            let sha256 = if image_path.is_empty() {
                None
            } else if let Some(cached) = hash_cache.get(&image_path) {
                cached.clone()
            } else {
                let computed = hash_file(&image_path);
                hash_cache.insert(image_path.clone(), computed.clone());
                computed
            };
            result.push(ProcessInfo {
                pid,
                ppid: read_ppid(pid),
                name: comm,
                image_path,
                command_line: read_cmdline(pid),
                signature_status: sig,
                signer,
                sha256,
            });
        }
        result
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
mod win {
    use super::*;
    pub fn collect() -> Vec<ProcessInfo> {
        // Windows/Linux以外(このリポジトリの開発・CI環境)では実センサーが存在しないためスタブ。
        // 実データはmock_backend側で生成し、Layer2の統合テストはそちらを使う。
        Vec::new()
    }
}

pub fn collect() -> Vec<ProcessInfo> {
    #[cfg(windows)]
    return win::collect();
    #[cfg(target_os = "linux")]
    return linux::collect();
    #[cfg(not(any(windows, target_os = "linux")))]
    return win::collect();
}

/// なりすまし検知の補助: 「本来この名前のプロセスの親であるべきプロセス名」の対応表。
/// AI(LLM)にも判断させるが、機械的にも一次フラグを立てて所見に含めることでLLMの負担を減らす。
pub fn expected_parent_names(child_name: &str) -> &'static [&'static str] {
    match child_name.to_lowercase().as_str() {
        "svchost.exe" => &["services.exe"],
        "lsass.exe" => &["wininit.exe"],
        "csrss.exe" => &["smss.exe"],
        "services.exe" => &["wininit.exe"],
        "winlogon.exe" => &["smss.exe"],
        _ => &[],
    }
}
