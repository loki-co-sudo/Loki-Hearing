"""GUI(Tauriアプリ)向けのループバック限定な制御API。

sensor_actuator(Layer1)が公開するAPI(センサー取得・アクチュエーター実行)とは別物で、
こちらはagent_controller(Layer2)自身の実行状態を外部プロセスから見えるようにするためのもの。
GUIはこのAPIだけを叩き、Layer1やLLMには直接触れない(Layer2が引き続き唯一の意思決定者)。

Layer1と同様127.0.0.1のみでbindし、外部ネットワークからは疎通不可にする。
それに加え、Bearerトークン認証を要求する(レビュー指摘 P1-1: loopback bindだけでは
同一ホストの他ユーザー/他プロセスからの承認/却下操作を防げないため)。
"""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from audit import AuditLog
from pending_queue import PendingQueue
from sensor_client import SensorClient


class SharedStatus:
    """main.pyのポーリングループとcontrol APIスレッドの間で共有する実行時状態。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._data: dict[str, Any] = {
            "model_id": None,
            "provider": None,
            "series": None,
            "autonomy_level": None,
            "polling_interval_seconds": None,
            "last_snapshot_id": None,
            "last_cycle_at": None,
            "cycles_completed": 0,
        }

    def update(self, **kwargs: Any) -> None:
        with self._lock:
            self._data.update(kwargs)

    def snapshot(self) -> dict:
        with self._lock:
            return dict(self._data)


class ApproveDenyResponse(BaseModel):
    ok: bool
    message: str


def build_app(
    sensor: SensorClient,
    audit: AuditLog,
    pending_queue: PendingQueue,
    status: SharedStatus,
    token: str,
) -> FastAPI:
    def require_auth(authorization: str | None = Header(default=None)) -> None:
        if authorization != f"Bearer {token}":
            raise HTTPException(status_code=401, detail="unauthorized")

    app = FastAPI(title="AI-EDR control API", dependencies=[Depends(require_auth)])

    @app.get("/status")
    def get_status() -> dict:
        return status.snapshot()

    @app.get("/pending")
    def get_pending() -> list[dict]:
        return pending_queue.list()

    @app.get("/audit/tail")
    def get_audit_tail(n: int = 200) -> list[dict]:
        path = Path(audit.path)
        if not path.exists():
            return []
        records = []
        for line in path.read_text(encoding="utf-8").splitlines()[-n:]:
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return records

    @app.post("/pending/{entry_id}/approve", response_model=ApproveDenyResponse)
    def approve(entry_id: str) -> ApproveDenyResponse:
        entry = pending_queue.pop(entry_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="pending action not found")
        result = sensor.execute(entry["action"], entry["snapshot_id"], entry["reason"])
        audit.action_executed(entry["action"], result.model_dump())
        audit.pending_resolved(entry["action"], "approved", result.message)
        return ApproveDenyResponse(ok=result.ok, message=result.message)

    @app.post("/pending/{entry_id}/deny", response_model=ApproveDenyResponse)
    def deny(entry_id: str) -> ApproveDenyResponse:
        entry = pending_queue.pop(entry_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="pending action not found")
        audit.pending_resolved(entry["action"], "denied", "denied via GUI")
        return ApproveDenyResponse(ok=True, message=f"denied: {entry['action'].get('action')}")

    return app
