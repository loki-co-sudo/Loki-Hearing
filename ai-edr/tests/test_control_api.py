"""GUI向け制御API(control_api.py)とその永続化キュー(pending_queue.py)の単体テスト。

sensor_actuator(Rust)やLLMには依存せず、PendingQueueとFastAPIアプリだけを
直接テストする(承認/却下でsensorに正しい引数が渡るか、キューから消えるか)。
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

import yaml

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent_controller"))

from fastapi.testclient import TestClient  # noqa: E402

from audit import AuditLog  # noqa: E402
from control_api import SharedStatus, _tail_lines, build_app  # noqa: E402
from pending_queue import PendingQueue  # noqa: E402
from schemas import ExecuteResult  # noqa: E402

FAKE_CATALOG = {
    "openai": {
        "gpt": {
            "provider": "openai",
            "provider_display": "OpenAI",
            "series": "gpt",
            "latest_model_id": "openai/gpt-5",
            "latest_model_display": "OpenAI: GPT-5",
            "created": 1700000000,
            "is_free": False,
            "context_length": 128000,
            "variant_count": 1,
        }
    }
}

MINIMAL_CONFIG = {
    "sensor": {"base_url": "http://127.0.0.1:8765", "request_timeout_seconds": 15},
    "llm": {
        "base_url": "https://openrouter.ai/api/v1",
        "provider": "meta-llama",
        "series": "llama",
        "pinned_model_id": None,
        "temperature": 0.1,
    },
    "autonomy_level": "auto_safe",
    "max_destructive_actions_per_cycle": 5,
    "polling": {"interval_seconds": 30},
    "triage": {"enable_virustotal_lookup": True},
    "control_api": {"enabled": True, "host": "127.0.0.1", "port": 8766},
}


class PendingQueueTest(unittest.TestCase):
    def setUp(self):
        self.path = REPO_ROOT / "tests" / "_tmp_pending.json"
        self.path.unlink(missing_ok=True)

    def tearDown(self):
        self.path.unlink(missing_ok=True)

    def test_add_list_pop_roundtrip(self):
        queue = PendingQueue(str(self.path))
        entry_id = queue.add({"action": "kill_tree", "pid": 123}, "reason text", "snap-1")

        items = queue.list()
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["id"], entry_id)
        self.assertEqual(items[0]["snapshot_id"], "snap-1")

        popped = queue.pop(entry_id)
        self.assertIsNotNone(popped)
        self.assertEqual(popped["reason"], "reason text")
        self.assertEqual(queue.list(), [])

    def test_pop_missing_returns_none(self):
        queue = PendingQueue(str(self.path))
        self.assertIsNone(queue.pop("does-not-exist"))


class ControlApiTest(unittest.TestCase):
    def setUp(self):
        self.pending_path = REPO_ROOT / "tests" / "_tmp_pending_api.json"
        self.audit_path = REPO_ROOT / "tests" / "_tmp_audit_api.jsonl"
        self.config_path = REPO_ROOT / "tests" / "_tmp_config_api.yaml"
        self.pending_path.unlink(missing_ok=True)
        self.audit_path.unlink(missing_ok=True)
        self.config_path.write_text(yaml.safe_dump(MINIMAL_CONFIG), encoding="utf-8")

        self.queue = PendingQueue(str(self.pending_path))
        self.audit = AuditLog(str(self.audit_path))
        self.status = SharedStatus()
        self.status.update(model_id="test-model", autonomy_level="auto_safe")

        self.sensor = MagicMock()
        self.sensor.execute.return_value = ExecuteResult(ok=True, message="killed pid 123", backup_path=None)

        self.model_catalog = MagicMock()
        self.model_catalog.get.return_value = FAKE_CATALOG

        self.token = "test-control-token"
        app = build_app(
            self.sensor, self.audit, self.queue, self.status, self.token, self.config_path, self.model_catalog
        )
        self.client = TestClient(app)
        self.auth_headers = {"Authorization": f"Bearer {self.token}"}

    def tearDown(self):
        self.pending_path.unlink(missing_ok=True)
        self.audit_path.unlink(missing_ok=True)
        self.config_path.unlink(missing_ok=True)

    def test_status_reflects_shared_state(self):
        resp = self.client.get("/status", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["model_id"], "test-model")

    def test_status_without_token_is_unauthorized(self):
        resp = self.client.get("/status")
        self.assertEqual(resp.status_code, 401)

    def test_status_with_wrong_token_is_unauthorized(self):
        resp = self.client.get("/status", headers={"Authorization": "Bearer wrong-token"})
        self.assertEqual(resp.status_code, 401)

    def test_approve_without_token_is_unauthorized_and_does_not_execute(self):
        entry_id = self.queue.add({"action": "kill_tree", "pid": 123, "image_path": "/tmp/evil"}, "reason", "snap-1")

        resp = self.client.post(f"/pending/{entry_id}/approve")
        self.assertEqual(resp.status_code, 401)
        self.sensor.execute.assert_not_called()
        # 未認証リクエストではキューからも消えていないこと(承認されていない)。
        self.assertEqual(len(self.queue.list()), 1)

    def test_approve_executes_action_and_clears_queue(self):
        entry_id = self.queue.add(
            {"action": "kill_tree", "pid": 123, "image_path": "/tmp/evil"}, "confirmed malicious", "snap-42"
        )

        # Layer1は古いスナップショットを破棄するため、提案時ではなく承認時のもので照合する。
        self.sensor.get_snapshot.return_value.snapshot_id = "snap-now"
        resp = self.client.post(f"/pending/{entry_id}/approve", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["ok"])

        self.sensor.execute.assert_called_once_with(
            {"action": "kill_tree", "pid": 123, "image_path": "/tmp/evil"}, "snap-now", "confirmed malicious"
        )
        self.assertEqual(self.queue.list(), [])
        self.assertIn("pending_resolved", self.audit_path.read_text(encoding="utf-8"))

    def test_approve_keeps_the_entry_when_the_sensor_is_down(self):
        entry_id = self.queue.add({"action": "kill_tree", "pid": 123, "image_path": "/tmp/evil"}, "r", "snap-42")
        self.sensor.get_snapshot.side_effect = RuntimeError("down")
        resp = self.client.post(f"/pending/{entry_id}/approve", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 502)
        self.sensor.execute.assert_not_called()
        self.assertEqual(len(self.queue.list()), 1)

    def test_deny_clears_queue_without_calling_sensor(self):
        entry_id = self.queue.add({"action": "quarantine_file", "path": "/tmp/evil"}, "false positive?", "snap-7")

        resp = self.client.post(f"/pending/{entry_id}/deny", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["ok"])

        self.sensor.execute.assert_not_called()
        self.assertEqual(self.queue.list(), [])

    def test_approve_unknown_id_returns_404(self):
        resp = self.client.post("/pending/does-not-exist/approve", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 404)

    def test_get_config_without_token_is_unauthorized(self):
        resp = self.client.get("/config")
        self.assertEqual(resp.status_code, 401)

    def test_get_config_returns_current_values(self):
        resp = self.client.get("/config", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["llm"]["provider"], "meta-llama")

    def test_get_model_choices_returns_catalog_entries(self):
        resp = self.client.get("/config/model-choices", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        choices = resp.json()
        self.assertEqual(len(choices), 1)
        self.assertEqual(choices[0]["latest_model_id"], "openai/gpt-5")

    def test_put_config_updates_and_persists(self):
        payload = {
            "provider": "openai",
            "series": "gpt",
            "pinned_model_id": None,
            "autonomy_level": "suggest",
            "polling_interval_seconds": 60,
            "enable_virustotal_lookup": False,
            "max_destructive_actions_per_cycle": 3,
        }
        resp = self.client.put("/config", json=payload, headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["ok"])

        saved = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["llm"]["provider"], "openai")
        self.assertEqual(saved["llm"]["series"], "gpt")
        self.assertEqual(saved["autonomy_level"], "suggest")
        self.assertEqual(saved["polling"]["interval_seconds"], 60)
        self.assertFalse(saved["triage"]["enable_virustotal_lookup"])
        self.assertEqual(saved["max_destructive_actions_per_cycle"], 3)

    def test_put_config_without_token_is_unauthorized_and_does_not_write(self):
        payload = {
            "provider": "openai",
            "series": "gpt",
            "autonomy_level": "suggest",
            "polling_interval_seconds": 60,
            "enable_virustotal_lookup": False,
            "max_destructive_actions_per_cycle": 3,
        }
        resp = self.client.put("/config", json=payload)
        self.assertEqual(resp.status_code, 401)
        saved = yaml.safe_load(self.config_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["llm"]["provider"], "meta-llama")

    def test_put_config_rejects_unknown_provider_series(self):
        payload = {
            "provider": "no-such-provider",
            "series": "no-such-series",
            "autonomy_level": "suggest",
            "polling_interval_seconds": 60,
            "enable_virustotal_lookup": False,
            "max_destructive_actions_per_cycle": 3,
        }
        resp = self.client.put("/config", json=payload, headers=self.auth_headers)
        self.assertEqual(resp.status_code, 400)

    def test_put_config_rejects_invalid_autonomy_level(self):
        payload = {
            "provider": "openai",
            "series": "gpt",
            "autonomy_level": "godmode",
            "polling_interval_seconds": 60,
            "enable_virustotal_lookup": False,
            "max_destructive_actions_per_cycle": 3,
        }
        resp = self.client.put("/config", json=payload, headers=self.auth_headers)
        self.assertEqual(resp.status_code, 422)

    def test_get_quarantine_list_proxies_sensor(self):
        self.sensor.list_quarantine.return_value = [
            {"id": "20260802T000000.000Z_evil.quarantined", "original_path": "/tmp/evil"}
        ]
        resp = self.client.get("/sensor/quarantine", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()[0]["original_path"], "/tmp/evil")

    def test_get_quarantine_list_without_token_is_unauthorized(self):
        resp = self.client.get("/sensor/quarantine")
        self.assertEqual(resp.status_code, 401)
        self.sensor.list_quarantine.assert_not_called()

    def test_get_quarantine_list_returns_502_when_sensor_unreachable(self):
        self.sensor.list_quarantine.side_effect = RuntimeError("connection refused")
        resp = self.client.get("/sensor/quarantine", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 502)

    def test_restore_quarantine_calls_sensor_and_logs_audit(self):
        self.sensor.restore_quarantine.return_value = ExecuteResult(
            ok=True, message="restore to '/tmp/evil': ok=true", backup_path=None
        )
        quarantine_id = "20260802T000000.000Z_evil.quarantined"
        resp = self.client.post(f"/sensor/quarantine/{quarantine_id}/restore", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["ok"])
        self.sensor.restore_quarantine.assert_called_once_with(quarantine_id)
        self.assertIn("quarantine_restored", self.audit_path.read_text(encoding="utf-8"))

    def test_restore_quarantine_without_token_is_unauthorized(self):
        resp = self.client.post("/sensor/quarantine/some-id.quarantined/restore")
        self.assertEqual(resp.status_code, 401)
        self.sensor.restore_quarantine.assert_not_called()

    def test_dismiss_quarantine_calls_sensor_and_logs_audit(self):
        self.sensor.dismiss_quarantine.return_value = ExecuteResult(
            ok=True, message="dismissed 'evil.quarantined'", backup_path=None
        )
        quarantine_id = "20260802T000000.000Z_evil.quarantined"
        resp = self.client.post(f"/sensor/quarantine/{quarantine_id}/dismiss", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["ok"])
        self.sensor.dismiss_quarantine.assert_called_once_with(quarantine_id)
        self.assertIn("quarantine_dismissed", self.audit_path.read_text(encoding="utf-8"))

    def test_dismiss_quarantine_without_token_is_unauthorized(self):
        resp = self.client.post("/sensor/quarantine/some-id.quarantined/dismiss")
        self.assertEqual(resp.status_code, 401)
        self.sensor.dismiss_quarantine.assert_not_called()

    def test_get_circuit_breaker_status_proxies_sensor(self):
        self.sensor.circuit_breaker_status.return_value = {"tripped": False, "reason": None}
        resp = self.client.get("/sensor/circuit_breaker", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.json()["tripped"])

    def test_reset_circuit_breaker_calls_sensor_and_logs_audit(self):
        self.sensor.reset_circuit_breaker.return_value = {"tripped": False}
        resp = self.client.post("/sensor/circuit_breaker/reset", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(resp.json()["tripped"])
        self.sensor.reset_circuit_breaker.assert_called_once()
        self.assertIn("circuit_breaker_reset", self.audit_path.read_text(encoding="utf-8"))

    def test_reset_circuit_breaker_without_token_is_unauthorized(self):
        resp = self.client.post("/sensor/circuit_breaker/reset")
        self.assertEqual(resp.status_code, 401)
        self.sensor.reset_circuit_breaker.assert_not_called()

    def test_put_config_rejects_non_positive_polling_interval(self):
        payload = {
            "provider": "openai",
            "series": "gpt",
            "autonomy_level": "suggest",
            "polling_interval_seconds": 0,
            "enable_virustotal_lookup": False,
            "max_destructive_actions_per_cycle": 3,
        }
        resp = self.client.put("/config", json=payload, headers=self.auth_headers)
        self.assertEqual(resp.status_code, 400)


class TailLinesTest(unittest.TestCase):
    """小さいブロックで読み、行や日本語の途中でブロックが切れても結果が変わらないことを確かめる。"""

    def _check(self, text: str, n: int) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "audit.jsonl"
            path.write_text(text, encoding="utf-8")
            for block in (1, 5, 64, 65536):
                with self.subTest(n=n, block=block):
                    self.assertEqual(_tail_lines(path, n, block), text.splitlines()[-n:])

    def test_matches_reading_the_whole_file(self):
        lines = "".join(f"{i}行目の記録\n" for i in range(30))
        for n in (1, 7, 30, 100):
            self._check(lines, n)

    def test_empty_file_and_missing_final_newline(self):
        self._check("", 5)
        self._check("a\nb\nc", 2)

    def test_zero_lines(self):
        self.assertEqual(_tail_lines(Path(__file__), 0), [])


if __name__ == "__main__":
    unittest.main()
