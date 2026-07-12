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
        self.token = token or load_token()
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            headers={"Authorization": f"Bearer {self.token}"},
        )

    def get_snapshot(self) -> Snapshot:
        resp = self._client.get("/sensors/snapshot")
        resp.raise_for_status()
        return Snapshot.model_validate(resp.json())

    def execute(self, action: dict, evidence_snapshot_id: str, reason: str) -> ExecuteResult:
        payload = {"action": action, "evidence_snapshot_id": evidence_snapshot_id, "reason": reason}
        resp = self._client.post("/actuators/execute", json=payload)
        resp.raise_for_status()
        return ExecuteResult.model_validate(resp.json())

    def close(self) -> None:
        self._client.close()
