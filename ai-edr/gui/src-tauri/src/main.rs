//! AI-EDR GUI(Tauri)。agent_controller(Layer2)が公開するループバック限定の
//! control_api(既定 http://127.0.0.1:8766)だけを叩く薄いクライアント。
//! sensor_actuator(Layer1)やLLMには一切触れない(Layer2が引き続き唯一の意思決定者)。
//!
//! control_apiはBearerトークン認証を要求する(agent_controller/control_token.py参照)。
//! GUIは同じ規則でトークンファイルのパスを解決して読み込み、全リクエストに付与する。

use serde_json::Value;
use std::path::PathBuf;

/// agent_controller/control_token.py の default_token_path() と対になるパス解決。
/// Windows: %LOCALAPPDATA%\ai-edr\control_token
/// それ以外: $XDG_STATE_HOME/ai-edr/control_token (未設定なら ~/.local/state/ai-edr/control_token)
fn control_token_path() -> PathBuf {
    if cfg!(windows) {
        let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(base).join("ai-edr").join("control_token")
    } else {
        let base = std::env::var("XDG_STATE_HOME").unwrap_or_else(|_| {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            format!("{home}/.local/state")
        });
        PathBuf::from(base).join("ai-edr").join("control_token")
    }
}

fn control_api_token() -> Result<String, String> {
    if let Ok(env_token) = std::env::var("AI_EDR_CONTROL_API_TOKEN") {
        return Ok(env_token);
    }
    let path = control_token_path();
    std::fs::read_to_string(&path)
        .map(|s| s.trim().to_string())
        .map_err(|e| {
            format!(
                "control API token not found at {:?} ({e}). agent_controllerが起動しているか確認してください。",
                path
            )
        })
}

fn control_api_base_url() -> String {
    std::env::var("AI_EDR_CONTROL_API_URL").unwrap_or_else(|_| "http://127.0.0.1:8766".to_string())
}

fn authed_client() -> Result<(reqwest::Client, String), String> {
    let token = control_api_token()?;
    Ok((reqwest::Client::new(), token))
}

#[tauri::command]
async fn get_status() -> Result<Value, String> {
    let (client, token) = authed_client()?;
    client
        .get(format!("{}/status", control_api_base_url()))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json::<Value>()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_pending() -> Result<Value, String> {
    let (client, token) = authed_client()?;
    client
        .get(format!("{}/pending", control_api_base_url()))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json::<Value>()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_audit_tail(n: u32) -> Result<Value, String> {
    let (client, token) = authed_client()?;
    client
        .get(format!("{}/audit/tail?n={n}", control_api_base_url()))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json::<Value>()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn approve_action(entry_id: String) -> Result<Value, String> {
    let (client, token) = authed_client()?;
    client
        .post(format!("{}/pending/{entry_id}/approve", control_api_base_url()))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json::<Value>()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn deny_action(entry_id: String) -> Result<Value, String> {
    let (client, token) = authed_client()?;
    client
        .post(format!("{}/pending/{entry_id}/deny", control_api_base_url()))
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json::<Value>()
        .await
        .map_err(|e| e.to_string())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_pending,
            get_audit_tail,
            approve_action,
            deny_action
        ])
        .run(tauri::generate_context!())
        .expect("error while running ai-edr gui");
}
