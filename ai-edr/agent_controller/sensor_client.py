"""Layer1 (Rust sensor/actuator service) との通信クライアント。
このモジュールが唯一、実際にWin32操作を引き起こすHTTPリクエストを送信する場所。
"""
from __future__ import annotations

import os
from pathlib import Path

import httpx

from schemas import ExecuteResult, Snapshot


def _default_token_path() -> Path:
    """sensor_actuator/src/platform.rs の state_dir() と対応するパス解決。
    Windows: %LOCALAPPDATA%\\ai-edr\\token / Linux: /var/lib/ai-edr/token
    (Linuxはサービスがroot/sudoで動く前提のため固定パスを使う。P1-2でグループ限定の
    読み取り権限に絞ったため、agent_controllerの実行ユーザーは`ai-edr`グループに
    所属している必要がある)。
    """
    if os.name == "nt":
        local_app_data = os.environ.get("LOCALAPPDATA", ".")
        return Path(local_app_data) / "ai-edr" / "token"
    return Path("/var/lib/ai-edr/token")


def load_token() -> str:
    env_token = os.environ.get("AI_EDR_SENSOR_TOKEN")
    if env_token:
        return env_token
    token_path = _default_token_path()
    if token_path.exists():
        return token_path.read_text().strip()
    raise RuntimeError(
        f"sensor token not found at {token_path} and AI_EDR_SENSOR_TOKEN is unset. "
        "Is the Rust sensor_actuator service running?"
    )


class SensorClient:
    def __init__(self, base_url: str, timeout: float = 15.0, token: str | None = None):
        self.base_url = base_url.rstrip("/")
        self._token_pinned = token is not None
        self.token = token or load_token()
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            headers={"Authorization": f"Bearer {self.token}"},
        )

    def _request(self, method: str, url: str, **kwargs) -> httpx.Response:
        """Layer1(センサー)はプロセス起動のたびに新しいBearerトークンを発行し直す
        (main.rs::generate_token)。Layer1だけが再起動された場合、Layer2は起動時に
        読み込んだ古いトークンを使い続けて401を返し続け、それだけでは自然に回復しない
        (実際にLayer1のクラッシュループを直した直後、この401で30秒おきに再試行し続ける
        状態にしばらく気づけなかった)。401を1回だけ許容し、トークンファイルを再読込して
        リトライすることで、Layer1再起動後にLayer2側の再起動なしで自動回復させる。
        テスト等で明示的にtokenを渡した(pinした)場合は再読込の対象にしない。
        """
        resp = self._client.request(method, url, **kwargs)
        if resp.status_code == 401 and not self._token_pinned:
            try:
                fresh_token = load_token()
            except RuntimeError:
                return resp
            if fresh_token != self.token:
                self.token = fresh_token
                self._client.headers["Authorization"] = f"Bearer {self.token}"
                resp = self._client.request(method, url, **kwargs)
        return resp

    def get_snapshot(self) -> Snapshot:
        resp = self._request("GET", "/sensors/snapshot")
        resp.raise_for_status()
        return Snapshot.model_validate(resp.json())

    def execute(self, action: dict, evidence_snapshot_id: str, reason: str) -> ExecuteResult:
        payload = {"action": action, "evidence_snapshot_id": evidence_snapshot_id, "reason": reason}
        resp = self._request("POST", "/actuators/execute", json=payload)
        resp.raise_for_status()
        return ExecuteResult.model_validate(resp.json())

    def list_quarantine(self) -> list[dict]:
        resp = self._request("GET", "/quarantine/list")
        resp.raise_for_status()
        return resp.json()

    def restore_quarantine(self, quarantine_id: str) -> ExecuteResult:
        resp = self._request("POST", "/quarantine/restore", json={"id": quarantine_id})
        resp.raise_for_status()
        return ExecuteResult.model_validate(resp.json())

    def dismiss_quarantine(self, quarantine_id: str) -> ExecuteResult:
        """復元せずに一覧から消す。隔離済みファイルの実体はそのまま残す(削除しない)。"""
        resp = self._request("POST", "/quarantine/dismiss", json={"id": quarantine_id})
        resp.raise_for_status()
        return ExecuteResult.model_validate(resp.json())

    def circuit_breaker_status(self) -> dict:
        resp = self._request("GET", "/circuit_breaker/status")
        resp.raise_for_status()
        return resp.json()

    def reset_circuit_breaker(self) -> dict:
        resp = self._request("POST", "/circuit_breaker/reset")
        resp.raise_for_status()
        return resp.json()

    def close(self) -> None:
        self._client.close()
