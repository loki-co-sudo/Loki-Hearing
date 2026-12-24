"""GUI(Tauriアプリ)向けのループバック限定な制御API。

sensor_actuator(Layer1)が公開するAPI(センサー取得・アクチュエーター実行)とは別物で、
こちらはagent_controller(Layer2)自身の実行状態を外部プロセスから見えるようにするためのもの。
GUIはこのAPIだけを叩き、Layer1やLLMには直接触れない(Layer2が引き続き唯一の意思決定者)。

Layer1と同様127.0.0.1のみでbindし、外部ネットワークからは疎通不可にする。
それに加え、Bearerトークン認証を要求する(レビュー指摘 P1-1: loopback bindだけでは
同一ホストの他ユーザー/他プロセスからの承認/却下操作を防げないため)。
"""
from __future__ import annotations

import dataclasses
import json
import threading
from pathlib import Path
from typing import Any

import yaml
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from audit import AuditLog
from model_catalog import ModelCatalog, list_choices
from pending_queue import PendingQueue
from policy import AutonomyLevel
from sensor_client import SensorClient

CONFIG_HEADER = (
    "# AI-EDR エージェント設定。\n"
    "# 各項目の説明は config.example.yaml を参照。\n"
    "# setup_wizard.py、またはGUIの「設定」画面から変更すると、このファイルが自動的に書き換わる。\n"
    "# (変更を反映するにはLayer2の再起動が必要)\n"
)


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


class ConfigUpdate(BaseModel):
    provider: str
    series: str
    pinned_model_id: str | None = None
    autonomy_level: AutonomyLevel
    polling_interval_seconds: int
    enable_virustotal_lookup: bool
    max_destructive_actions_per_cycle: int


def _read_config(config_path: Path) -> dict:
    with open(config_path, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _write_config(config_path: Path, data: dict) -> None:
    body = yaml.safe_dump(data, allow_unicode=True, sort_keys=False)
    config_path.write_text(CONFIG_HEADER + "\n" + body, encoding="utf-8")


def _tail_lines(path: Path, n: int, block: int = 65536) -> list[str]:
    """末尾のn行を返す。

    GUIが数秒ごとに取得するため、増え続ける監査ログ全体を毎回読まずに、末尾から必要な分だけ読む。
    """
    if n <= 0:
        return []
    with path.open("rb") as f:
        position = f.seek(0, 2)
        data = b""
        while position > 0 and data.count(b"\n") <= n:
            step = min(block, position)
            position = f.seek(position - step)
            data = f.read(step) + data
    return [line.decode("utf-8", errors="replace") for line in data.split(b"\n") if line][-n:]


def build_app(
    sensor: SensorClient,
    audit: AuditLog,
    pending_queue: PendingQueue,
    status: SharedStatus,
    token: str,
    config_path: Path,
    model_catalog: ModelCatalog,
    on_denied: Callable[[str], None] | None = None,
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
        for line in _tail_lines(path, n):
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return records

    @app.post("/pending/{entry_id}/approve", response_model=ApproveDenyResponse)
    def approve(entry_id: str) -> ApproveDenyResponse:
        # Layer1は直近20回分のスナップショットしか保持しない(30秒間隔なら約10分)ため、提案時のIDでは
        # 時間が経った承認が必ず失敗する。承認の時点で取り直し、対象が今も同じかをLayer1に照合させる。
        # 取得に失敗した場合は、承認待ちを残したままエラーを返す。
        try:
            snapshot_id = sensor.get_snapshot().snapshot_id
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"Layer1との通信に失敗しました: {e}") from e
        entry = pending_queue.pop(entry_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="pending action not found")
        result = sensor.execute(entry["action"], snapshot_id, entry["reason"])
        audit.action_executed(entry["action"], result.model_dump())
        audit.pending_resolved(entry["action"], "approved", result.message)
        return ApproveDenyResponse(ok=result.ok, message=result.message)

    @app.post("/pending/{entry_id}/deny", response_model=ApproveDenyResponse)
    def deny(entry_id: str) -> ApproveDenyResponse:
        entry = pending_queue.pop(entry_id)
        if entry is None:
            raise HTTPException(status_code=404, detail="pending action not found")
        audit.pending_resolved(entry["action"], "denied", "denied via GUI")
        if on_denied is not None and entry.get("review_key"):
            on_denied(entry["review_key"])
        return ApproveDenyResponse(ok=True, message=f"denied: {entry['action'].get('action')}")

    @app.get("/sensor/quarantine")
    def get_quarantine_list() -> list[dict]:
        """Layer1(センサー)の隔離ディレクトリの中身をそのまま中継する。"""
        try:
            return sensor.list_quarantine()
        except Exception as e:  # noqa: BLE001 - Layer1がダウンしている場合等をそのままGUIに伝える
            raise HTTPException(status_code=502, detail=f"Layer1との通信に失敗しました: {e}") from e

    @app.post("/sensor/quarantine/{quarantine_id}/restore", response_model=ApproveDenyResponse)
    def restore_quarantine(quarantine_id: str) -> ApproveDenyResponse:
        """隔離済みファイルを元の場所へ戻す(誤検知の修復用)。パスの組み立て・保護パス/
        自己実行ファイルへの書き戻し拒否はすべてLayer1(safety.rs/quarantine.rs)側で行う。
        """
        try:
            result = sensor.restore_quarantine(quarantine_id)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"Layer1との通信に失敗しました: {e}") from e
        audit.quarantine_restored(quarantine_id, result.model_dump())
        return ApproveDenyResponse(ok=result.ok, message=result.message)

    @app.post("/sensor/quarantine/{quarantine_id}/dismiss", response_model=ApproveDenyResponse)
    def dismiss_quarantine(quarantine_id: str) -> ApproveDenyResponse:
        """「復元しない」の選択。隔離済みファイルの実体は隔離ディレクトリに残したまま、
        確認待ち一覧からだけ消す(誤検知ではなく本物の脅威だった場合等、復元する必要が
        無いと判断したエントリが一覧に溜まり続けるのを防ぐ)。
        """
        try:
            result = sensor.dismiss_quarantine(quarantine_id)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"Layer1との通信に失敗しました: {e}") from e
        audit.quarantine_dismissed(quarantine_id, result.model_dump())
        return ApproveDenyResponse(ok=result.ok, message=result.message)

    @app.get("/sensor/circuit_breaker")
    def get_circuit_breaker_status() -> dict:
        try:
            return sensor.circuit_breaker_status()
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"Layer1との通信に失敗しました: {e}") from e

    @app.post("/sensor/circuit_breaker/reset")
    def reset_circuit_breaker() -> dict:
        """人間が原因を確認したうえでの明示的な解除操作。トリップ状態はプロセス再起動を
        またいで残る設計(safety.rs参照)なので、この操作を経由しないと解除できない。
        """
        try:
            status = sensor.reset_circuit_breaker()
        except Exception as e:  # noqa: BLE001
            raise HTTPException(status_code=502, detail=f"Layer1との通信に失敗しました: {e}") from e
        audit.circuit_breaker_reset(status)
        return status

    @app.get("/config")
    def get_config() -> dict:
        return _read_config(config_path)

    @app.get("/config/model-choices")
    def get_model_choices() -> list[dict]:
        try:
            catalog = model_catalog.get()
        except RuntimeError as e:
            raise HTTPException(status_code=503, detail=str(e)) from e
        return [dataclasses.asdict(info) for info in list_choices(catalog)]

    @app.put("/config", response_model=ApproveDenyResponse)
    def update_config(body: ConfigUpdate) -> ApproveDenyResponse:
        if body.polling_interval_seconds <= 0:
            raise HTTPException(status_code=400, detail="polling_interval_seconds must be positive")
        if body.max_destructive_actions_per_cycle <= 0:
            raise HTTPException(status_code=400, detail="max_destructive_actions_per_cycle must be positive")

        if not body.pinned_model_id:
            try:
                catalog = model_catalog.get()
            except RuntimeError as e:
                raise HTTPException(status_code=503, detail=str(e)) from e
            provider_group = catalog.get(body.provider)
            if not provider_group or body.series not in provider_group:
                raise HTTPException(
                    status_code=400,
                    detail=f"provider '{body.provider}' / series '{body.series}' はカタログに見つかりません",
                )

        data = _read_config(config_path)
        data["llm"]["provider"] = body.provider
        data["llm"]["series"] = body.series
        data["llm"]["pinned_model_id"] = body.pinned_model_id
        data["autonomy_level"] = body.autonomy_level.value
        data.setdefault("polling", {})["interval_seconds"] = body.polling_interval_seconds
        data.setdefault("triage", {})["enable_virustotal_lookup"] = body.enable_virustotal_lookup
        data["max_destructive_actions_per_cycle"] = body.max_destructive_actions_per_cycle
        _write_config(config_path, data)

        return ApproveDenyResponse(
            ok=True,
            message="設定を保存しました。反映するにはLayer2を再起動してください。",
        )

    return app
