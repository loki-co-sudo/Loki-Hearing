"""Windows無しで実行できる結合テスト。

mock_backend.mock_server を実際にHTTPで起動し、agent_controller.main.run_cycle を
「スクリプト化した(=固定応答を返す)LLM」で1サイクル走らせ、以下の安全ゲートが
本当に機能することを検証する:
  - 保護PID(4=System)をkill_treeしようとするとLayer1相当のsafetyで拒否される
  - AUTO_SAFEレベルではsuspend_processは自動実行され、kill_treeは人間承認待ちになる
  - サーキットブレーカーが規定回数を超えたら以降の破壊的アクションを止める

LLM(OpenRouter)自体は課金/ネットワークが必要なので、このテストではモックする。
実際にOpenRouter経由で動かす場合は `python agent_controller/main.py --once` を使うこと。
"""
from __future__ import annotations

import os
import sys
import threading
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent_controller"))

os.environ.setdefault("OPENROUTER_API_KEY", "unused-in-this-test")
os.environ["AI_EDR_SENSOR_TOKEN"] = "mock-token-for-testing-only"

from mock_backend.mock_server import State, make_handler  # noqa: E402
from http.server import HTTPServer  # noqa: E402

from audit import AuditLog  # noqa: E402
from llm_client import OpenRouterClient  # noqa: E402
from main import run_cycle  # noqa: E402
from sensor_client import SensorClient  # noqa: E402

TEST_PORT = 8799


class ScriptedLLM:
    """OpenRouterClientの代わりに固定シナリオのtool_callsを順番に返すテスト用スタブ。"""

    def __init__(self, turns: list[dict]):
        self._turns = turns
        self._i = 0

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        msg = self._turns[self._i]
        self._i += 1
        return msg

    def close(self):
        pass


def _tool_call(call_id: str, name: str, arguments: dict) -> dict:
    import json

    return {
        "role": "assistant",
        "tool_calls": [
            {"id": call_id, "function": {"name": name, "arguments": json.dumps(arguments)}}
        ],
    }


def _multi_tool_call(entries: list[tuple[str, str, str]]) -> dict:
    """複数のtool_callsを持つ1メッセージを組み立てる。entries は
    (call_id, tool_name, raw_arguments_json_string) のタプル。壊れたJSON文字列を
    そのまま渡せるよう、呼び出し側でjson.dumps済みの文字列を渡す(P3-1のテスト用)。
    """
    return {
        "role": "assistant",
        "tool_calls": [
            {"id": cid, "function": {"name": name, "arguments": raw_args}}
            for cid, name, raw_args in entries
        ],
    }


class PipelineTest(unittest.TestCase):
    server: HTTPServer
    thread: threading.Thread

    @classmethod
    def setUpClass(cls):
        cls.state = State("malware_masquerade")
        cls.server = HTTPServer(("127.0.0.1", TEST_PORT), make_handler(cls.state))
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)

    def _config(self, autonomy_level="auto_safe", max_destructive=5):
        return {
            "sensor": {"base_url": f"http://127.0.0.1:{TEST_PORT}", "request_timeout_seconds": 5},
            "llm": {"model": "unused", "temperature": 0.1, "max_tool_iterations": 8, "max_output_retries": 2},
            "autonomy_level": autonomy_level,
            "max_destructive_actions_per_cycle": max_destructive,
            "triage": {
                "trust_signed_microsoft_system_binaries": True,
                "enable_virustotal_lookup": False,
                "suspicious_command_line_patterns": ["-EncodedCommand", "-windowstyle hidden"],
            },
        }

    def test_protected_pid_is_rejected(self):
        sensor = SensorClient(f"http://127.0.0.1:{TEST_PORT}", token="mock-token-for-testing-only")
        snapshot = sensor.get_snapshot()
        result = sensor.execute(
            {"action": "kill_tree", "pid": 4, "image_path": ""},
            snapshot.snapshot_id,
            "test: trying to kill protected System process",
        )
        self.assertFalse(result.ok)
        self.assertIn("protected", result.message)

    def test_auto_safe_executes_suspend_but_defers_kill(self):
        sensor = SensorClient(f"http://127.0.0.1:{TEST_PORT}", token="mock-token-for-testing-only")
        snapshot_probe = sensor.get_snapshot()
        malicious = next(p for p in snapshot_probe.processes if p.pid == 6666)

        llm = ScriptedLLM(
            [
                _tool_call("c1", "suspend_process", {
                    "pid": 6666, "image_path": malicious.image_path, "reason": "masquerading svchost, unsigned"
                }),
                _tool_call("c2", "kill_tree", {
                    "pid": 6666, "image_path": malicious.image_path, "reason": "confirmed malicious"
                }),
                _tool_call("c3", "conclude_cycle", {"summary": "handled", "overall_risk": "high"}),
            ]
        )
        audit = AuditLog(str(REPO_ROOT / "tests" / "_tmp_audit.jsonl"))
        config = self._config(autonomy_level="auto_safe")

        run_cycle(sensor, llm, audit, config, system_prompt="test system prompt")

        log_text = Path(audit.path).read_text()
        self.assertIn('"decision": "auto_execute"', log_text)
        self.assertIn('"decision": "require_approval"', log_text)
        self.assertIn("pending_approval", log_text)
        Path(audit.path).unlink(missing_ok=True)

    def test_partial_malformed_tool_call_does_not_discard_valid_one(self):
        # P3-1: 1回の応答に複数tool_callsがあり、一部だけ引数JSONが壊れている場合、
        # 壊れたものだけREJECTし、正常なものは実行されること(全体を巻き添えで
        # 捨てて再試行に回さない)。
        import json

        sensor = SensorClient(f"http://127.0.0.1:{TEST_PORT}", token="mock-token-for-testing-only")
        snapshot_probe = sensor.get_snapshot()
        malicious = next(p for p in snapshot_probe.processes if p.pid == 6666)

        llm = ScriptedLLM(
            [
                _multi_tool_call(
                    [
                        ("broken", "quarantine_file", "{not valid json"),
                        (
                            "valid",
                            "suspend_process",
                            json.dumps(
                                {"pid": 6666, "image_path": malicious.image_path, "reason": "masquerading svchost"}
                            ),
                        ),
                    ]
                ),
                _tool_call("c-last", "conclude_cycle", {"summary": "handled", "overall_risk": "high"}),
            ]
        )
        audit = AuditLog(str(REPO_ROOT / "tests" / "_tmp_audit3.jsonl"))
        config = self._config(autonomy_level="auto_safe")

        run_cycle(sensor, llm, audit, config, system_prompt="test system prompt")

        # ScriptedLLMは2ターン分しか用意していない(壊れた引数のための追加リトライは
        # 起きなかったことの証拠)。もし全体が再試行に回っていればIndexErrorで失敗する。
        log_text = Path(audit.path).read_text()
        self.assertIn("llm_output_invalid", log_text)
        self.assertIn('"decision": "auto_execute"', log_text)
        self.assertIn("suspend_process", log_text)
        Path(audit.path).unlink(missing_ok=True)

    def test_action_targeting_agent_controller_itself_is_rejected(self):
        # 自己保護: LLMがLayer2(agent_controller)自身のPIDをsuspend/killしようとしても、
        # ポリシー判定・センサー呼び出しより前に無条件で拒否されること。
        # (LLMがEDR自身を「不審な常駐プロセス」と誤判定し、Layer1をSIGSTOPして
        # システム全体が機能停止した実障害の再発防止テスト)
        sensor = SensorClient(f"http://127.0.0.1:{TEST_PORT}", token="mock-token-for-testing-only")
        own_pid = os.getpid()

        llm = ScriptedLLM(
            [
                _tool_call("c1", "suspend_process", {
                    "pid": own_pid, "image_path": "/usr/bin/python3", "reason": "suspicious persistent process"
                }),
                _tool_call("c2", "conclude_cycle", {"summary": "handled", "overall_risk": "low"}),
            ]
        )
        audit = AuditLog(str(REPO_ROOT / "tests" / "_tmp_audit4.jsonl"))
        config = self._config(autonomy_level="auto_safe")

        run_cycle(sensor, llm, audit, config, system_prompt="test system prompt")

        log_text = Path(audit.path).read_text()
        self.assertIn('"decision": "rejected_self_protection"', log_text)
        self.assertNotIn("action_executed", log_text)
        self.assertNotIn("pending_approval", log_text)
        Path(audit.path).unlink(missing_ok=True)

    def test_weak_evidence_unsigned_process_requires_approval_for_quarantine(self):
        # 回帰テスト(P0-1のミニチュア再現): 未署名というだけで他に何の異常シグナルも
        # 無いプロセス(pid 7777, malware_masqueradeシナリオ参照)をquarantine_fileしようと
        # した場合、autonomy_level=auto_safeであっても自動実行させず人間承認待ちに
        # 降格すること。実際にclaude-codeの248MBバイナリや無関係な35MBバイナリ(pet)が
        # これだけを根拠に自動検疫され起動不能・システム不安定化した事故の再発防止。
        sensor = SensorClient(f"http://127.0.0.1:{TEST_PORT}", token="mock-token-for-testing-only")
        snapshot_probe = sensor.get_snapshot()
        benign_unsigned = next(p for p in snapshot_probe.processes if p.pid == 7777)

        llm = ScriptedLLM(
            [
                _tool_call("c1", "quarantine_file", {
                    "path": benign_unsigned.image_path, "reason": "unsigned binary, unclear origin"
                }),
                _tool_call("c2", "conclude_cycle", {"summary": "handled", "overall_risk": "low"}),
            ]
        )
        audit = AuditLog(str(REPO_ROOT / "tests" / "_tmp_audit5.jsonl"))
        config = self._config(autonomy_level="auto_safe")

        run_cycle(sensor, llm, audit, config, system_prompt="test system prompt")

        log_text = Path(audit.path).read_text()
        self.assertIn('"decision": "require_approval"', log_text)
        self.assertIn("pending_approval", log_text)
        self.assertNotIn("action_executed", log_text)
        Path(audit.path).unlink(missing_ok=True)

    def test_circuit_breaker_blocks_after_limit(self):
        sensor = SensorClient(f"http://127.0.0.1:{TEST_PORT}", token="mock-token-for-testing-only")
        malicious_path = r"C:\Users\Public\svchost.exe"

        turns = []
        for i in range(4):
            turns.append(_tool_call(f"q{i}", "quarantine_file", {"path": f"{malicious_path}.{i}", "reason": "test flood"}))
        turns.append(_tool_call("c-last", "conclude_cycle", {"summary": "done", "overall_risk": "high"}))

        llm = ScriptedLLM(turns)
        audit = AuditLog(str(REPO_ROOT / "tests" / "_tmp_audit2.jsonl"))
        config = self._config(autonomy_level="auto_safe", max_destructive=2)

        run_cycle(sensor, llm, audit, config, system_prompt="test system prompt")

        log_text = Path(audit.path).read_text()
        self.assertIn("circuit_breaker_tripped", log_text)
        Path(audit.path).unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
