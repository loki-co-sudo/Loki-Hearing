"""全ての判断・全てのアクションを追記専用(append-only)のJSONLログに記録する。
インシデント後の説明責任(なぜこのプロセスをkillしたか)と、誤判定時のロールバック調査に使う。
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


class AuditLog:
    def __init__(self, log_path: str):
        self.path = Path(log_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _write(self, event_type: str, payload: dict) -> None:
        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "event": event_type,
            **payload,
        }
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")

    def snapshot_taken(self, snapshot_id: str, process_count: int) -> None:
        self._write("snapshot_taken", {"snapshot_id": snapshot_id, "process_count": process_count})

    def llm_decision(self, snapshot_id: str, reasoning: str, proposed_actions: list[dict]) -> None:
        self._write(
            "llm_decision",
            {"snapshot_id": snapshot_id, "reasoning": reasoning, "proposed_actions": proposed_actions},
        )

    def policy_gate(self, action: dict, decision: str, reason: str) -> None:
        self._write("policy_gate", {"action": action, "decision": decision, "reason": reason})

    def action_executed(self, action: dict, result: dict) -> None:
        self._write("action_executed", {"action": action, "result": result})

    def pending_approval(self, action: dict, reason: str) -> None:
        self._write("pending_approval", {"action": action, "reason": reason})

    def pending_resolved(self, action: dict, decision: str, detail: str) -> None:
        """GUI(control_api.py)経由で人間が承認/却下した結果を記録する。decisionは'approved'/'denied'。"""
        self._write("pending_resolved", {"action": action, "decision": decision, "detail": detail})

    def circuit_breaker_tripped(self, detail: str) -> None:
        self._write("circuit_breaker_tripped", {"detail": detail})

    def llm_output_invalid(self, raw_output: str, attempt: int) -> None:
        self._write("llm_output_invalid", {"raw_output": raw_output[:2000], "attempt": attempt})

    def sensor_unreachable(self, detail: str) -> None:
        """Layer1(センサー)との通信失敗。サイクルはスキップされ、次の周期で再試行される。"""
        self._write("sensor_unreachable", {"detail": detail})

    def llm_unavailable(self, detail: str) -> None:
        """判定役(OpenRouter/Huginn)から応答を得られなかった。センサーは動いている。"""
        self._write("llm_unavailable", {"detail": detail})

    def huginn_judgment(self, target: str, judgment: dict, model: str | None) -> None:
        """Huginnの判定。未確認の仮説であり、これだけでは何も実行されない。"""
        self._write(
            "huginn_judgment",
            {"target": target, "model": model, **{k: judgment.get(k) for k in ("verdict", "confidence", "reason")}},
        )

    def huginn_batch(self, sent: int, judged: int, waiting: int, seconds: float) -> None:
        self._write("huginn_batch", {"sent": sent, "judged": judged, "waiting": waiting, "seconds": seconds})

    def quarantine_restored(self, quarantine_id: str, result: dict) -> None:
        """GUI経由で人間が隔離済みファイルを元の場所へ復元した。"""
        self._write("quarantine_restored", {"quarantine_id": quarantine_id, "result": result})

    def quarantine_dismissed(self, quarantine_id: str, result: dict) -> None:
        """GUI経由で人間が「復元しない」を選び、一覧から消した(実体は隔離ディレクトリに残る)。"""
        self._write("quarantine_dismissed", {"quarantine_id": quarantine_id, "result": result})

    def circuit_breaker_reset(self, status: dict) -> None:
        """GUI経由で人間がサーキットブレーカーのトリップ状態を解除した。"""
        self._write("circuit_breaker_reset", {"status_after": status})
