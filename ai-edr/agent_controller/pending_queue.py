"""人間承認待ちアクションをJSONファイルに永続化するキュー。

GUI(Tauriアプリ)は agent_controller 本体プロセスとは別プロセスで動くため、
「今どのアクションが承認待ちか」を直接メモリ越しには参照できない。そこでこのキューを
ファイル経由の受け渡し場所とし、control_api.py がHTTP越しに読み書きを仲介する。
main.py本体プロセス内では、ポーリングループのスレッドとcontrol APIのスレッドの
両方からアクセスされるため、ファイルI/O全体を threading.Lock で保護する。
"""
from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path


class PendingQueue:
    def __init__(self, path: str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        if not self.path.exists():
            self._write([])

    def _read(self) -> list[dict]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return []

    def _write(self, items: list[dict]) -> None:
        self.path.write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")

    def add(self, action: dict, reason: str, snapshot_id: str, review_key: str | None = None) -> str:
        with self._lock:
            items = self._read()
            entry_id = uuid.uuid4().hex[:12]
            items.append(
                {
                    "id": entry_id,
                    "action": action,
                    "reason": reason,
                    "snapshot_id": snapshot_id,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    **({"review_key": review_key} if review_key else {}),
                }
            )
            self._write(items)
            return entry_id

    def list(self) -> list[dict]:
        with self._lock:
            return self._read()

    def pop(self, entry_id: str) -> dict | None:
        """指定IDのエントリをキューから取り除いて返す(承認/却下いずれの場合も除去する)。"""
        with self._lock:
            items = self._read()
            match = next((i for i in items if i["id"] == entry_id), None)
            if match is None:
                return None
            self._write([i for i in items if i["id"] != entry_id])
            return match
