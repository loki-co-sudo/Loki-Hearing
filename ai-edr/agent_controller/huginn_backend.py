"""ローカルのHuginn(Ollama)を判定役として使うバックエンド。

CPU推論では1回の判定に1〜2分かかるため、スナップショット全体を毎回渡すことはしない。
  - 同じ実行ファイルのプロセスを1件にまとめ、まだ判定していないものだけを少しずつ渡す。
  - 判定は保存して再利用し、実行ファイルや検知理由が変わったとき・期限が切れたときだけやり直す。
  - 永続化設定は、初回に見つけたものを基準として記録し、その後に増えたもの・変わったものだけを渡す。
モデルの判定は未確認の仮説なので、autonomy_levelに関わらず、対応は必ず人間の承認待ちにする。
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from audit import AuditLog
from pending_queue import PendingQueue
from policy import AutonomyLevel
from schemas import Snapshot
from sensor_client import SensorClient
from triage import GENERIC_PROCESS_REASON, TriageDigest, build_digest

ALERT_VERDICTS = {"suspicious", "malicious"}
_VERDICTS = ALERT_VERDICTS | {"benign", "needs_investigation"}
# Huginnの子プロセスに渡さない秘密情報(判定には不要)。
_SECRET_ENV = ("OPENROUTER_API_KEY", "VIRUSTOTAL_API_KEY", "AI_EDR_SENSOR_TOKEN")
_TEMP_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")
_MAX_PIDS_PER_ALERT = 5


class HuginnUnavailable(Exception):
    """Huginnから判定を得られなかった(起動失敗・時間切れ・不正な応答)。"""


class HuginnJudge:
    def __init__(self, project_dir: str, timeout: float = 600.0):
        self.project_dir = Path(project_dir).expanduser()
        self.timeout = timeout

    def judge(self, findings: list[dict]) -> dict:
        command = [str(self.project_dir / ".venv/bin/python"), "main.py", "--judge-findings"]
        env = {k: v for k, v in os.environ.items() if k not in _SECRET_ENV}
        try:
            done = subprocess.run(
                command, cwd=self.project_dir, env=env, input=json.dumps({"findings": findings}, ensure_ascii=False),
                capture_output=True, text=True, timeout=self.timeout, check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise HuginnUnavailable(f"{type(e).__name__}: {e}") from e
        if done.returncode != 0:
            raise HuginnUnavailable(done.stderr.strip()[-500:] or f"exit code {done.returncode}")
        try:
            result = json.loads(done.stdout)
            judgments = {j["id"]: j for j in result["judgments"] if j["verdict"] in _VERDICTS}
        except (json.JSONDecodeError, KeyError, TypeError) as e:
            raise HuginnUnavailable(f"unexpected response: {type(e).__name__}: {e}") from e
        sent = {f["id"] for f in findings}
        return {"model": result.get("model"), "judgments": {k: v for k, v in judgments.items() if k in sent}}


class ReviewStore:
    """判定済みの項目と、永続化設定の基準をJSONファイルに保存する。"""

    def __init__(self, path: str, ttl_days: float = 30, now=time.time):
        self.path = Path(path)
        self.ttl = ttl_days * 86400
        self._now = now
        self._lock = threading.Lock()
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        self._reviews: dict[str, dict] = data.get("reviews", {})
        baseline = data.get("persistence_baseline")
        self._baseline: set[str] | None = None if baseline is None else set(baseline)

    def _save(self) -> None:
        body = {
            "reviews": self._reviews,
            "persistence_baseline": None if self._baseline is None else sorted(self._baseline),
        }
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(body, ensure_ascii=False, indent=1), encoding="utf-8")
        tmp.replace(self.path)

    def get(self, key: str) -> dict | None:
        with self._lock:
            review = self._reviews.get(key)
            if review is None or self._now() - review["at"] > self.ttl:
                return None
            return dict(review)

    def put(self, key: str, verdict: str, reason: str, label: str) -> None:
        with self._lock:
            now = self._now()
            self._reviews = {k: r for k, r in self._reviews.items() if now - r["at"] <= self.ttl}
            self._reviews[key] = {"verdict": verdict, "reason": reason, "label": label, "at": now, "proposed": []}
            self._save()

    def mark_proposed(self, key: str, target: str) -> None:
        with self._lock:
            if key in self._reviews:
                self._reviews[key]["proposed"].append(target)
                self._save()

    def dismiss(self, key: str) -> None:
        """人間が却下した項目。期限までは同じ項目を再び承認待ちに出さない。"""
        with self._lock:
            if key in self._reviews:
                self._reviews[key]["verdict"] = "dismissed_by_user"
                self._save()

    def new_persistence(self, keys: set[str]) -> set[str]:
        """基準に無い永続化設定のキーを返す。初回は全てを基準として記録し、空集合を返す。"""
        with self._lock:
            if self._baseline is None:
                self._baseline = set(keys)
                self._save()
                return set()
            return keys - self._baseline


@dataclass
class Candidate:
    key: str
    label: str
    priority: int  # 大きいほど先に判定する。1以上は具体的な兆候があるもの。
    finding: dict
    actions: list[dict] = field(default_factory=list)


def _key(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()[:24]


def _concrete(reasons: list[str]) -> list[str]:
    return [r for r in reasons if r != GENERIC_PROCESS_REASON and not r.startswith("signature_status=")]


def collect_candidates(snapshot: Snapshot, digest: TriageDigest, store: ReviewStore) -> list[Candidate]:
    names = {p.pid: p.name for p in snapshot.processes}
    remotes: dict[int, list[str]] = {}
    for n in snapshot.network:
        if n.remote_port and not n.remote_addr.startswith(("127.", "::1", "0.0.0.0")):
            remotes.setdefault(n.pid, []).append(f"{n.remote_addr}:{n.remote_port} {n.state}")

    grouped: dict[str, Candidate] = {}
    for f in digest.suspicious_processes:
        p = f.process
        if p.pid == os.getpid():
            continue
        concrete = _concrete(f.reasons)
        # コマンドラインが検知理由なら、同じ実行ファイルでも引数ごとに別の項目として扱う。
        key = _key("process", p.image_path or p.name, p.sha256 or "", *sorted(f.reasons),
                   p.command_line if concrete else "")
        action = {"action": "suspend_process", "pid": p.pid, "image_path": p.image_path}
        if key in grouped:
            grouped[key].actions.append(action)
            continue
        grouped[key] = Candidate(
            key=key,
            label=p.image_path or p.name,
            priority=2 if concrete else int(p.image_path.startswith(_TEMP_DIRS)),
            finding={
                "id": key, "kind": "process", "name": p.name, "image_path": p.image_path,
                "command_line": p.command_line, "signature_status": p.signature_status.value,
                "parent": names.get(p.ppid, "unknown"), "flags": f.reasons,
                "connections": sorted(set(remotes.get(p.pid, []))),
            },
            actions=[action],
        )

    entries = {_key("persistence", f.entry.source, f.entry.name, f.entry.command): f
               for f in digest.suspicious_persistence}
    new = store.new_persistence(set(entries))
    for key, f in entries.items():
        if key not in new and not f.reasons:
            continue
        grouped[key] = Candidate(
            key=key,
            label=f"{f.entry.source}/{f.entry.name}",
            priority=2 if f.reasons else 1,
            finding={
                "id": key, "kind": "persistence", "name": f.entry.name, "source": f.entry.source,
                "command": f.entry.command, "flags": f.reasons,
            },
            actions=[{"action": "remove_persistence", "source": f.entry.source, "name": f.entry.name}],
        )
    return sorted(grouped.values(), key=lambda c: -c.priority)


class HuginnReviewer:
    def __init__(self, judge: HuginnJudge, store: ReviewStore, audit: AuditLog, pending_queue: PendingQueue,
                 batch_size: int = 4, max_batches_per_hour: int = 6, now=time.monotonic):
        self.judge = judge
        self.store = store
        self.audit = audit
        self.pending_queue = pending_queue
        self.batch_size = batch_size
        self.max_batches_per_hour = max_batches_per_hour
        self._now = now
        self._batches: deque[float] = deque()

    def _may_judge(self, urgent: bool) -> bool:
        """通常の項目はCPUを占有し続けないよう1時間の回数を抑える。具体的な兆候がある項目は5倍まで許す。"""
        now = self._now()
        while self._batches and now - self._batches[0] > 3600:
            self._batches.popleft()
        return len(self._batches) < self.max_batches_per_hour * (5 if urgent else 1)

    def run_cycle(self, sensor: SensorClient, config: dict) -> str:
        snapshot = sensor.get_snapshot()
        self.audit.snapshot_taken(snapshot.snapshot_id, len(snapshot.processes))
        candidates = collect_candidates(snapshot, build_digest(snapshot, config), self.store)

        waiting = [c for c in candidates if self.store.get(c.key) is None]
        if waiting and self._may_judge(waiting[0].priority > 0):
            self._judge(waiting[: self.batch_size], len(waiting))
            # 判定中に状態が変わるため、取り直したスナップショットに今も存在する対象だけを扱う。
            snapshot = sensor.get_snapshot()
            candidates = collect_candidates(snapshot, build_digest(snapshot, config), self.store)

        if AutonomyLevel(config.get("autonomy_level", "auto_safe")) != AutonomyLevel.OBSERVE:
            for candidate in candidates:
                self._propose(candidate, snapshot.snapshot_id)
        return snapshot.snapshot_id

    def _judge(self, batch: list[Candidate], waiting_count: int) -> None:
        self._batches.append(self._now())
        started = self._now()
        try:
            result = self.judge.judge([c.finding for c in batch])
        except HuginnUnavailable as e:
            self.audit.llm_unavailable(f"huginn: {e}")
            return
        for c in batch:
            judgment = result["judgments"].get(c.key)
            if judgment is None:
                continue
            self.store.put(c.key, judgment["verdict"], judgment["reason"], c.label)
            self.audit.huginn_judgment(c.label, judgment, result["model"])
        self.audit.huginn_batch(len(batch), len(result["judgments"]), max(0, waiting_count - len(batch)),
                                round(self._now() - started, 1))

    def _propose(self, candidate: Candidate, snapshot_id: str) -> None:
        review = self.store.get(candidate.key)
        if review is None or review["verdict"] not in ALERT_VERDICTS:
            return
        for action in candidate.actions[:_MAX_PIDS_PER_ALERT]:
            target = str(action.get("pid", action.get("name")))
            if target in review["proposed"]:
                continue
            reason = f"[Huginnの判定: {review['verdict']}・未確認の仮説] {review['reason']}"
            self.audit.pending_approval(action, reason)
            self.pending_queue.add(action, reason, snapshot_id, review_key=candidate.key)
            self.store.mark_proposed(candidate.key, target)
