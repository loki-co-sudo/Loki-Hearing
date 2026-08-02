mod actuators;
mod contract;
mod platform;
mod safety;
mod sensors;

use contract::{ExecuteRequest, ExecuteResult, Snapshot};
use rand::Rng;
use safety::CircuitBreaker;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;
use tiny_http::{Header, Method, Response, Server};

const MAX_SNAPSHOT_HISTORY: usize = 20;
const MAX_DESTRUCTIVE_ACTIONS_PER_WINDOW: usize = 5;
const CIRCUIT_BREAKER_WINDOW_SECS: u64 = 60;

struct AppState {
    token: String,
    snapshots: Mutex<HashMap<String, Snapshot>>,
    snapshot_order: Mutex<Vec<String>>,
    breaker: CircuitBreaker,
}

fn generate_token() -> String {
    let mut rng = rand::thread_rng();
    (0..32).map(|_| format!("{:x}", rng.gen_range(0..16))).collect()
}

fn token_file_path() -> std::path::PathBuf {
    let dir = platform::state_dir();
    let _ = std::fs::create_dir_all(&dir);
    dir.join("token")
}

/// トークンファイルの読み取り専用グループ名。agent_controllerは非rootユーザーで動くのが
/// 通常構成(このサービス自体はroot/sudoで動く)なので、0o644(world-readable)で
/// 妥協するのではなく専用グループに限定して読めるようにする(レビュー指摘 P1-2)。
#[cfg(unix)]
const TOKEN_GROUP_NAME: &str = "ai-edr";

/// 'ai-edr' グループを(無ければ)作成し、トークンファイルの所有グループをそこに変更した上で
/// 0o640(所有者rw + グループr)に絞る。root(sudo)で動いている前提を利用して、
/// sudoを実行した本来のユーザー(SUDO_USER)を自動的にそのグループへ追加する
/// (次回ログインからはagent_controllerがトークンを読めるようになる)。
/// グループ作成/chownに失敗した場合は警告ログを出すのみで処理は継続する
/// (loopback bindが主たる認証境界であり、トークンはあくまで多層防御の一枚のため)。
#[cfg(unix)]
fn secure_token_permissions(path: &std::path::Path) {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;

    let _ = std::process::Command::new("groupadd").args(["-f", TOKEN_GROUP_NAME]).status();
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        let _ = std::process::Command::new("usermod").args(["-aG", TOKEN_GROUP_NAME, &sudo_user]).status();
    }

    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640));

    match lookup_group_gid(TOKEN_GROUP_NAME) {
        Some(gid) => {
            if let Ok(path_c) = std::ffi::CString::new(path.as_os_str().as_bytes()) {
                let result = unsafe { libc::chown(path_c.as_ptr(), u32::MAX, gid) };
                if result != 0 {
                    log::warn!(
                        "トークンファイルのグループ変更に失敗しました({:?}); \
                         `sudo usermod -aG {} <agent_controllerを動かすユーザー>` を実行し再ログインしてください。",
                        path, TOKEN_GROUP_NAME
                    );
                }
            }
        }
        None => {
            log::warn!(
                "'{}' グループの解決に失敗しました。トークンは所有者(root)のみ読める状態です。\
                 `sudo groupadd {} && sudo usermod -aG {} <agent_controllerを動かすユーザー>` を実行し、\
                 再ログイン後にもう一度このサービスを起動し直してください。",
                TOKEN_GROUP_NAME, TOKEN_GROUP_NAME, TOKEN_GROUP_NAME
            );
        }
    }
}

#[cfg(unix)]
fn lookup_group_gid(name: &str) -> Option<u32> {
    let cname = std::ffi::CString::new(name).ok()?;
    unsafe {
        let grp = libc::getgrnam(cname.as_ptr());
        if grp.is_null() {
            None
        } else {
            Some((*grp).gr_gid)
        }
    }
}

#[cfg(not(unix))]
fn secure_token_permissions(_path: &std::path::Path) {}

fn main() {
    env_logger::init();
    let token = generate_token();
    let token_path = token_file_path();
    if let Err(e) = std::fs::write(&token_path, &token) {
        log::error!("failed to write token file to {:?}: {e}", token_path);
    } else {
        secure_token_permissions(&token_path);
        log::info!("bearer token written to {:?}", token_path);
    }

    let state = AppState {
        token,
        snapshots: Mutex::new(HashMap::new()),
        snapshot_order: Mutex::new(Vec::new()),
        breaker: CircuitBreaker::new(MAX_DESTRUCTIVE_ACTIONS_PER_WINDOW, Duration::from_secs(CIRCUIT_BREAKER_WINDOW_SECS)),
    };

    // ループバックのみにbindし、外部ネットワークからの到達を防ぐ。
    let server = Server::http("127.0.0.1:8765").expect("failed to bind 127.0.0.1:8765");
    log::info!("ai-edr sensor/actuator service listening on 127.0.0.1:8765 (loopback only)");

    for mut request in server.incoming_requests() {
        let authorized = request
            .headers()
            .iter()
            .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case("Authorization"))
            .map(|h| h.value.as_str() == format!("Bearer {}", state.token))
            .unwrap_or(false);

        if !authorized {
            let _ = request.respond(Response::from_string("unauthorized").with_status_code(401));
            continue;
        }

        match (request.method(), request.url()) {
            (Method::Get, "/sensors/snapshot") => {
                let snapshot = sensors::take_snapshot();
                {
                    let mut snaps = state.snapshots.lock().unwrap();
                    let mut order = state.snapshot_order.lock().unwrap();
                    snaps.insert(snapshot.snapshot_id.clone(), snapshot.clone());
                    order.push(snapshot.snapshot_id.clone());
                    if order.len() > MAX_SNAPSHOT_HISTORY {
                        let oldest = order.remove(0);
                        snaps.remove(&oldest);
                    }
                }
                let body = serde_json::to_string(&snapshot).unwrap();
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string(body).with_header(header));
            }
            (Method::Post, "/actuators/execute") => {
                let mut body = String::new();
                if request.as_reader().read_to_string(&mut body).is_err() {
                    let _ = request.respond(Response::from_string("bad request").with_status_code(400));
                    continue;
                }
                let parsed: Result<ExecuteRequest, _> = serde_json::from_str(&body);
                let result = match parsed {
                    Ok(exec_req) => {
                        let snaps = state.snapshots.lock().unwrap();
                        match snaps.get(&exec_req.evidence_snapshot_id) {
                            Some(snapshot) => actuators::dispatch(&exec_req.action, snapshot, &state.breaker),
                            None => ExecuteResult {
                                ok: false,
                                message: format!("unknown evidence_snapshot_id '{}': call /sensors/snapshot first", exec_req.evidence_snapshot_id),
                                backup_path: None,
                            },
                        }
                    }
                    Err(e) => ExecuteResult { ok: false, message: format!("invalid request JSON: {e}"), backup_path: None },
                };
                log::info!("actuator result: {:?}", result);
                let body = serde_json::to_string(&result).unwrap();
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string(body).with_header(header));
            }
            (Method::Get, "/quarantine/list") => {
                let entries = actuators::quarantine::list_quarantined();
                let body = serde_json::to_string(&entries).unwrap();
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string(body).with_header(header));
            }
            (Method::Post, "/quarantine/restore") => {
                let mut body = String::new();
                if request.as_reader().read_to_string(&mut body).is_err() {
                    let _ = request.respond(Response::from_string("bad request").with_status_code(400));
                    continue;
                }
                let result = match serde_json::from_str::<RestoreRequest>(&body) {
                    Ok(req) => actuators::quarantine::restore_by_id(&req.id),
                    Err(e) => ExecuteResult { ok: false, message: format!("invalid request JSON: {e}"), backup_path: None },
                };
                log::info!("quarantine restore result: {:?}", result);
                let body = serde_json::to_string(&result).unwrap();
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string(body).with_header(header));
            }
            (Method::Post, "/quarantine/dismiss") => {
                let mut body = String::new();
                if request.as_reader().read_to_string(&mut body).is_err() {
                    let _ = request.respond(Response::from_string("bad request").with_status_code(400));
                    continue;
                }
                let result = match serde_json::from_str::<RestoreRequest>(&body) {
                    Ok(req) => actuators::quarantine::dismiss_by_id(&req.id),
                    Err(e) => ExecuteResult { ok: false, message: format!("invalid request JSON: {e}"), backup_path: None },
                };
                log::info!("quarantine dismiss result: {:?}", result);
                let body = serde_json::to_string(&result).unwrap();
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string(body).with_header(header));
            }
            (Method::Get, "/circuit_breaker/status") => {
                let body = serde_json::to_string(&state.breaker.status()).unwrap();
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string(body).with_header(header));
            }
            (Method::Post, "/circuit_breaker/reset") => {
                state.breaker.reset();
                log::warn!("circuit breaker was reset via GUI/control API request");
                let body = serde_json::to_string(&state.breaker.status()).unwrap();
                let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).unwrap();
                let _ = request.respond(Response::from_string(body).with_header(header));
            }
            _ => {
                let _ = request.respond(Response::from_string("not found").with_status_code(404));
            }
        }
    }
}

#[derive(serde::Deserialize)]
struct RestoreRequest {
    id: String,
}
