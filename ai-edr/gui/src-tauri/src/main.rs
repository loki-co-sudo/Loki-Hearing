//! AI-EDR GUI(Tauri)。agent_controller(Layer2)が公開するループバック限定の
//! control_api(既定 http://127.0.0.1:8766)だけを叩く薄いクライアント。
//! sensor_actuator(Layer1)やLLMには一切触れない(Layer2が引き続き唯一の意思決定者)。
//!
//! control_apiはBearerトークン認証を要求する(agent_controller/control_token.py参照)。
//! GUIは同じ規則でトークンファイルのパスを解決して読み込み、全リクエストに付与する。
//!
//! Layer2(agent_controller)自体のstart/stop/restartは、control_api経由ではなく
//! `systemctl --user`を直接呼んで行う(systemd/install-agent-user-service.sh参照)。
//! control_apiはLayer2自身のプロセスが提供するAPIなので、Layer2が停止している間は
//! そもそも応答できない。ユーザーサービスとして登録することでroot権限なしに
//! ライフサイクル制御ができる。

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

/// control_apiへのGET/POST(JSONボディ無し)の共通処理。
///
/// HTTPステータスを見ずに`.json::<Value>()`だけ呼ぶと、control_apiがまだそのルートを
/// 実装していない場合(Layer2の再起動漏れ等)にFastAPIの既定404ボディ`{"detail":"Not Found"}`が
/// "有効なJSON"として素通りしてしまい、GUIが「異常なし」と誤表示する
/// (実開発中に実際に踏んだ: control_apiにエンドポイントを追加したがLayer2を再起動しておらず、
/// サーキットブレーカーパネルが「正常」、隔離一覧が「0件」と偽陽性の安全表示を出し続けた)。
/// 2xx以外は`detail`フィールドをエラーメッセージとして扱う。
async fn call_json(client: &reqwest::Client, token: &str, method: reqwest::Method, url: String, body: Option<&Value>) -> Result<Value, String> {
    let mut req = client.request(method, url).bearer_auth(token);
    if let Some(b) = body {
        req = req.json(b);
    }
    let resp = req.send().await.map_err(|e| e.to_string())?;
    let status = resp.status();
    let value: Value = resp.json().await.map_err(|e| e.to_string())?;
    if status.is_success() {
        Ok(value)
    } else {
        Err(value.get("detail").and_then(|d| d.as_str()).unwrap_or("リクエストに失敗しました").to_string())
    }
}

#[tauri::command]
async fn get_status() -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::GET, format!("{}/status", control_api_base_url()), None).await
}

#[tauri::command]
async fn get_pending() -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::GET, format!("{}/pending", control_api_base_url()), None).await
}

#[tauri::command]
async fn get_audit_tail(n: u32) -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::GET, format!("{}/audit/tail?n={n}", control_api_base_url()), None).await
}

#[tauri::command]
async fn approve_action(entry_id: String) -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::POST, format!("{}/pending/{entry_id}/approve", control_api_base_url()), None).await
}

#[tauri::command]
async fn deny_action(entry_id: String) -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::POST, format!("{}/pending/{entry_id}/deny", control_api_base_url()), None).await
}

#[tauri::command]
async fn get_config() -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::GET, format!("{}/config", control_api_base_url()), None).await
}

#[tauri::command]
async fn get_model_choices() -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::GET, format!("{}/config/model-choices", control_api_base_url()), None).await
}

#[tauri::command]
async fn update_config(body: Value) -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::PUT, format!("{}/config", control_api_base_url()), Some(&body)).await
}

/// Layer2はGUIと同じユーザー権限のsystemdユーザーサービス(ai-edr-agent.service、
/// systemd/install-agent-user-service.sh参照)として登録される前提。root権限は不要。
async fn run_systemctl_user_action(action: &str) -> Result<String, String> {
    let output = tokio::process::Command::new("systemctl")
        .args(["--user", action, "ai-edr-agent.service"])
        .output()
        .await
        .map_err(|e| format!("systemctlの実行に失敗しました: {e}"))?;
    if output.status.success() {
        Ok(format!("ai-edr-agent.service に '{action}' を実行しました"))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let hint = "(まだユーザーサービスとして登録されていない場合は systemd/install-agent-user-service.sh を実行してください)";
        Err(if stderr.is_empty() {
            format!("systemctl --user {action} ai-edr-agent.service に失敗しました\n{hint}")
        } else {
            format!("{stderr}\n{hint}")
        })
    }
}

#[tauri::command]
async fn agent_service_start() -> Result<String, String> {
    run_systemctl_user_action("start").await
}

#[tauri::command]
async fn agent_service_stop() -> Result<String, String> {
    run_systemctl_user_action("stop").await
}

#[tauri::command]
async fn agent_service_restart() -> Result<String, String> {
    run_systemctl_user_action("restart").await
}

#[tauri::command]
async fn agent_service_status() -> Result<String, String> {
    let output = tokio::process::Command::new("systemctl")
        .args(["--user", "is-active", "ai-edr-agent.service"])
        .output()
        .await
        .map_err(|e| format!("systemctlの実行に失敗しました: {e}"))?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

/// `systemctl is-active`は「未登録」と「登録済みだが停止中」のどちらも"inactive"を返し
/// 区別できない(exit codeは4と3で違うが、GUI側はいずれにせよ「動いていない」表示にしたい
/// だけなので、登録有無は別途この専用チェックで判定する)。`list-unit-files`はユニット
/// ファイルが存在するかどうかだけを見るため、稼働状態に関わらず正確に判定できる。
#[tauri::command]
async fn agent_service_installed() -> Result<bool, String> {
    let output = tokio::process::Command::new("systemctl")
        .args(["--user", "list-unit-files", "ai-edr-agent.service", "--no-legend"])
        .output()
        .await
        .map_err(|e| format!("systemctlの実行に失敗しました: {e}"))?;
    Ok(output.status.success() && !output.stdout.is_empty())
}

/// このバイナリ(gui/src-tauri/target/release/ai-edr-gui)から見たリポジトリのルート。
/// install_autostart.sh/install_desktop_icon.shが同じ相対関係を前提にしているのと同様、
/// このプロジェクトは`gui/src-tauri/target/release/`直下からの起動を前提としている
/// (build.sh生成の.deb/.rpm/.AppImageは配布用の副産物であり、実際のインストール手順は
/// README上ではこのパスを直接使う形のみをサポートしている)。
fn repo_root() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    exe.ancestors()
        .nth(5)
        .map(|p| p.to_path_buf())
        .ok_or_else(|| "リポジトリのルートディレクトリを特定できませんでした".to_string())
}

/// systemd/install-agent-user-service.shを実行し、Layer2をユーザーサービスとして登録する。
/// root権限は不要(スクリプト自体がsudo実行を拒否する)。venv未作成・APIキー未設定等の
/// 前提条件が満たされていない場合はスクリプトが日本語のエラーメッセージを返すので、
/// それをそのままGUIに表示する。
#[tauri::command]
async fn agent_service_install() -> Result<String, String> {
    let repo_root = repo_root()?;
    let script = repo_root.join("systemd").join("install-agent-user-service.sh");
    let output = tokio::process::Command::new("bash")
        .arg(&script)
        .current_dir(&repo_root)
        .output()
        .await
        .map_err(|e| format!("インストールスクリプトの実行に失敗しました: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        Ok(if stdout.is_empty() { "インストールが完了しました。".to_string() } else { stdout })
    } else {
        Err(if stderr.is_empty() { stdout } else { stderr })
    }
}

/// Layer1(ai-edr-sensor.service)はrootのsystemサービスなので、Layer2(ai-edr-agent.service)と
/// 違いGUI(loki権限)からstart/stop/restartはできない(パスワードなしsudoが無い前提)。
/// `systemctl is-active`(状態の読み取りだけ)は特権不要なので、それだけをここで公開する。
/// 再起動が必要な場合は、GUI側に表示するコマンドをユーザー自身の端末で実行してもらう
/// (`systemd/README.md`や既存のsudo運用と同じ境界。Layer1再起動後は新しいBearerトークンが
/// 発行され直すため、Layer2側の再接続もあわせて必要になる旨をGUI側の文言で案内する)。
#[tauri::command]
async fn sensor_service_status() -> Result<String, String> {
    let output = tokio::process::Command::new("systemctl")
        .args(["is-active", "ai-edr-sensor.service"])
        .output()
        .await
        .map_err(|e| format!("systemctlの実行に失敗しました: {e}"))?;
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[tauri::command]
async fn get_quarantine_list() -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::GET, format!("{}/sensor/quarantine", control_api_base_url()), None).await
}

#[tauri::command]
async fn restore_quarantine(quarantine_id: String) -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(
        &client,
        &token,
        reqwest::Method::POST,
        format!("{}/sensor/quarantine/{quarantine_id}/restore", control_api_base_url()),
        None,
    )
    .await
}

#[tauri::command]
async fn dismiss_quarantine(quarantine_id: String) -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(
        &client,
        &token,
        reqwest::Method::POST,
        format!("{}/sensor/quarantine/{quarantine_id}/dismiss", control_api_base_url()),
        None,
    )
    .await
}

#[tauri::command]
async fn get_circuit_breaker_status() -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::GET, format!("{}/sensor/circuit_breaker", control_api_base_url()), None).await
}

#[tauri::command]
async fn reset_circuit_breaker() -> Result<Value, String> {
    let (client, token) = authed_client()?;
    call_json(&client, &token, reqwest::Method::POST, format!("{}/sensor/circuit_breaker/reset", control_api_base_url()), None).await
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            get_status,
            get_pending,
            get_audit_tail,
            approve_action,
            deny_action,
            get_config,
            get_model_choices,
            update_config,
            agent_service_start,
            agent_service_stop,
            agent_service_restart,
            agent_service_status,
            agent_service_installed,
            agent_service_install,
            sensor_service_status,
            get_quarantine_list,
            restore_quarantine,
            dismiss_quarantine,
            get_circuit_breaker_status,
            reset_circuit_breaker
        ])
        .run(tauri::generate_context!())
        .expect("error while running ai-edr gui");
}
