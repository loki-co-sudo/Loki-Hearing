"""Windows無しでLayer2(agent_controller)を統合テストするためのモックLayer1サーバー。

sensor_actuator/src/contract.rs と同じJSON形状を返し、safety.rs にある
「スナップショット再照合」「保護プロセス拒否」「サーキットブレーカー」の
ロジックも簡易再実装している。つまりここでのテストは
「Rustを書いたら守られるはず」の安全ゲートを、実際にPythonの結合テストとして検証できる。

使い方:
    python -m mock_backend.mock_server --scenario malware_masquerade
"""
from __future__ import annotations

import argparse
import json
import threading
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN = "mock-token-for-testing-only"

PROTECTED_PIDS = {0, 4}
PROTECTED_NAMES = {"system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe"}
DESTRUCTIVE_ACTIONS = {"kill_tree", "quarantine_file", "remove_persistence"}
MAX_DESTRUCTIVE_PER_WINDOW = 5
WINDOW_SECONDS = 60


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def scenario_malware_masquerade() -> dict:
    """典型的なプロセスなりすまし + 難読化された永続化 + C2通信のシナリオ。"""
    return {
        "processes": [
            {
                "pid": 4, "ppid": 0, "name": "System", "image_path": "", "command_line": "",
                "signature_status": "TrustedMicrosoft", "signer": "Microsoft", "sha256": None,
            },
            {
                "pid": 500, "ppid": 4, "name": "services.exe", "image_path": r"C:\Windows\System32\services.exe",
                "command_line": "", "signature_status": "TrustedMicrosoft", "signer": "Microsoft", "sha256": "a" * 64,
            },
            {
                # なりすまし: svchost.exeの親がservices.exeでなくexplorer.exe
                "pid": 6666, "ppid": 1234, "name": "svchost.exe",
                "image_path": r"C:\Users\Public\svchost.exe",
                "command_line": r"C:\Users\Public\svchost.exe -k netsvcs",
                "signature_status": "Unsigned", "signer": None, "sha256": "b" * 64,
            },
            {
                "pid": 1234, "ppid": 500, "name": "explorer.exe", "image_path": r"C:\Windows\explorer.exe",
                "command_line": "", "signature_status": "TrustedMicrosoft", "signer": "Microsoft", "sha256": "c" * 64,
            },
            {
                # 実害の兆候ゼロの、ただの未署名バイナリ(親子関係・command_line・VTいずれも
                # 異常なし)。「未署名というだけ」で自動quarantine_fileされないことの
                # 回帰テスト用(P0-1: claude-code/pet誤検疫事故のミニチュア再現)。
                "pid": 7777, "ppid": 1234, "name": "some-tool.exe",
                "image_path": r"C:\Users\loki\node_modules\some-package\some-tool.exe",
                "command_line": "", "signature_status": "Unsigned", "signer": None, "sha256": "d" * 64,
            },
        ],
        "persistence": [
            {
                "source": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "name": "UpdateHelper",
                "command": "powershell.exe -windowstyle hidden -EncodedCommand JABzAD0ATgBlAHcALQBP...",
            }
        ],
        "network": [
            {
                "pid": 6666, "local_addr": "192.168.1.10", "local_port": 51000,
                "remote_addr": "203.0.113.77", "remote_port": 4444,
                "protocol": "TCP", "state": "ESTABLISHED",
            }
        ],
        "events": [],
    }


def scenario_clean() -> dict:
    return {
        "processes": [
            {
                "pid": 4, "ppid": 0, "name": "System", "image_path": "", "command_line": "",
                "signature_status": "TrustedMicrosoft", "signer": "Microsoft", "sha256": None,
            },
            {
                "pid": 500, "ppid": 4, "name": "services.exe", "image_path": r"C:\Windows\System32\services.exe",
                "command_line": "", "signature_status": "TrustedMicrosoft", "signer": "Microsoft", "sha256": "a" * 64,
            },
        ],
        "persistence": [],
        "network": [],
        "events": [],
    }


SCENARIOS = {"malware_masquerade": scenario_malware_masquerade, "clean": scenario_clean}


class State:
    def __init__(self, scenario_name: str):
        self.scenario_name = scenario_name
        self.snapshots: dict[str, dict] = {}
        self.destructive_timestamps: list[float] = []
        self.tripped = False
        self.lock = threading.Lock()

    def take_snapshot(self) -> dict:
        base = SCENARIOS[self.scenario_name]()
        snapshot = {
            "snapshot_id": f"{now_iso()}-{uuid.uuid4().hex[:8]}",
            "taken_at": now_iso(),
            **base,
        }
        with self.lock:
            self.snapshots[snapshot["snapshot_id"]] = snapshot
        return snapshot

    def revalidate(self, action: dict, snapshot_id: str) -> str | None:
        snapshot = self.snapshots.get(snapshot_id)
        if snapshot is None:
            return f"unknown evidence_snapshot_id '{snapshot_id}'"
        kind = action.get("action")
        if kind in ("suspend_process", "kill_tree"):
            pid = action["pid"]
            if pid in PROTECTED_PIDS:
                return f"pid {pid} is a protected system pid"
            proc = next((p for p in snapshot["processes"] if p["pid"] == pid), None)
            if proc is None:
                return f"pid {pid} not present in snapshot {snapshot_id}"
            if proc["image_path"].lower() != action.get("image_path", "").lower():
                return f"image_path mismatch for pid {pid}"
            if proc["name"].lower() in PROTECTED_NAMES:
                return f"pid {pid} ({proc['name']}) is a protected process"
        if kind == "resume_process" and action["pid"] in PROTECTED_PIDS:
            return f"pid {action['pid']} is a protected system pid"
        return None

    def circuit_breaker_check(self, action: dict) -> str | None:
        kind = action.get("action")
        if kind not in DESTRUCTIVE_ACTIONS:
            return None
        with self.lock:
            if self.tripped:
                return "circuit breaker is tripped; restart the service after human review"
            now = time.time()
            self.destructive_timestamps = [t for t in self.destructive_timestamps if now - t <= WINDOW_SECONDS]
            self.destructive_timestamps.append(now)
            if len(self.destructive_timestamps) > MAX_DESTRUCTIVE_PER_WINDOW:
                self.tripped = True
                return f"circuit breaker tripped: >{MAX_DESTRUCTIVE_PER_WINDOW} destructive actions within {WINDOW_SECONDS}s"
        return None

    def execute(self, action: dict, snapshot_id: str) -> dict:
        reason = self.revalidate(action, snapshot_id)
        if reason:
            return {"ok": False, "message": f"REJECTED by safety layer: {reason}", "backup_path": None}
        reason = self.circuit_breaker_check(action)
        if reason:
            return {"ok": False, "message": f"REJECTED by circuit breaker: {reason}", "backup_path": None}

        kind = action["action"]
        if kind == "suspend_process":
            return {"ok": True, "message": f"pid {action['pid']} suspended (mock)", "backup_path": None}
        if kind == "resume_process":
            return {"ok": True, "message": f"pid {action['pid']} resumed (mock)", "backup_path": None}
        if kind == "kill_tree":
            return {"ok": True, "message": f"killed tree rooted at pid {action['pid']} (mock)", "backup_path": None}
        if kind == "quarantine_file":
            return {"ok": True, "message": f"quarantined {action['path']} (mock)", "backup_path": f"C:\\AI_Quarantine\\{uuid.uuid4().hex}.quarantined"}
        if kind == "remove_persistence":
            return {"ok": True, "message": f"removed {action['name']} from {action['source']} (mock)", "backup_path": f"C:\\AI_Quarantine\\registry_backups\\{uuid.uuid4().hex}.json"}
        return {"ok": False, "message": f"unknown action '{kind}'", "backup_path": None}


def make_handler(state: State):
    class Handler(BaseHTTPRequestHandler):
        def _unauthorized(self):
            self.send_response(401)
            self.end_headers()
            self.wfile.write(b"unauthorized")

        def _check_auth(self) -> bool:
            return self.headers.get("Authorization") == f"Bearer {TOKEN}"

        def do_GET(self):
            if not self._check_auth():
                return self._unauthorized()
            if self.path == "/sensors/snapshot":
                snapshot = state.take_snapshot()
                body = json.dumps(snapshot).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            if not self._check_auth():
                return self._unauthorized()
            if self.path == "/actuators/execute":
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length)
                req = json.loads(raw)
                result = state.execute(req["action"], req["evidence_snapshot_id"])
                body = json.dumps(result).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, fmt, *fmt_args):
            pass  # テスト出力を静かにする

    return Handler


def run(scenario: str, port: int = 8765):
    state = State(scenario)
    server = HTTPServer(("127.0.0.1", port), make_handler(state))
    print(f"mock ai-edr sensor/actuator listening on 127.0.0.1:{port} (scenario={scenario})")
    print(f"token: {TOKEN}")
    server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scenario", default="malware_masquerade", choices=list(SCENARIOS))
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    run(args.scenario, args.port)
