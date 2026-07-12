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

/// Linuxではサービスをroot(sudo)で動かす一方、agent_controllerは非rootユーザーで
/// 動くのが通常構成のため、トークンファイルだけは所有者以外にも読めるようにする
/// (loopback bindが主たる認証境界であり、これは多層防御の一枚に過ぎない)。
#[cfg(unix)]
fn relax_token_permissions(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644));
}

#[cfg(not(unix))]
fn relax_token_permissions(_path: &std::path::Path) {}

fn main() {
    env_logger::init();
    let token = generate_token();
    let token_path = token_file_path();
    if let Err(e) = std::fs::write(&token_path, &token) {
        log::error!("failed to write token file to {:?}: {e}", token_path);
    } else {
        relax_token_permissions(&token_path);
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
            _ => {
                let _ = request.respond(Response::from_string("not found").with_status_code(404));
            }
        }
    }
}
