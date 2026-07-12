//! AI-EDR GUI(Tauri)。agent_controller(Layer2)が公開するループバック限定の
//! control_api(既定 http://127.0.0.1:8766)だけを叩く薄いクライアント。
//! sensor_actuator(Layer1)やLLMには一切触れない(Layer2が引き続き唯一の意思決定者)。

use serde_json::Value;

fn control_api_base_url() -> String {
    std::env::var("AI_EDR_CONTROL_API_URL").unwrap_or_else(|_| "http://127.0.0.1:8766".to_string())
}

#[tauri::command]
async fn get_status() -> Result<Value, String> {
    reqwest::get(format!("{}/status", control_api_base_url()))
        .await
        .map_err(|e| e.to_string())?
        .json::<Value>()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_pending() -> Result<Value, String> {
    reqwest::get(format!("{}/pending", control_api_base_url()))
        .await
        .map_err(|e| e.to_string())?
        .json::<Value>()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_audit_tail(n: u32) -> Result<Value, String> {
    reqwest::get(format!("{}/audit/tail?n={n}", control_api_base_url()))
        .await
        .map_err(|e| e.to_string())?
        .json::<Value>()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn approve_action(entry_id: String) -> Result<Value, String> {
    let client = reqwest::Client::new();
    client
        .post(format!("{}/pending/{entry_id}/approve", control_api_base_url()))
        .send()
        .await
        .map_err(|e| e.to_string())?
        .json::<Value>()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn deny_action(entry_id: String) -> Result<Value, String> {
    let client = reqwest::Client::new();
    client
        .post(format!("{}/pending/{entry_id}/deny", control_api_base_url()))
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
