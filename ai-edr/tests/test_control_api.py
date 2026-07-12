"""GUI向け制御API(control_api.py)とその永続化キュー(pending_queue.py)の単体テスト。

sensor_actuator(Rust)やLLMには依存せず、PendingQueueとFastAPIアプリだけを
直接テストする(承認/却下でsensorに正しい引数が渡るか、キューから消えるか)。
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent_controller"))

from fastapi.testclient import TestClient  # noqa: E402

from audit import AuditLog  # noqa: E402
from control_api import SharedStatus, build_app  # noqa: E402
from pending_queue import PendingQueue  # noqa: E402
from schemas import ExecuteResult  # noqa: E402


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
        self.pending_path.unlink(missing_ok=True)
        self.audit_path.unlink(missing_ok=True)

        self.queue = PendingQueue(str(self.pending_path))
        self.audit = AuditLog(str(self.audit_path))
        self.status = SharedStatus()
        self.status.update(model_id="test-model", autonomy_level="auto_safe")

        self.sensor = MagicMock()
        self.sensor.execute.return_value = ExecuteResult(ok=True, message="killed pid 123", backup_path=None)

        self.token = "test-control-token"
        app = build_app(self.sensor, self.audit, self.queue, self.status, self.token)
        self.client = TestClient(app)
        self.auth_headers = {"Authorization": f"Bearer {self.token}"}

    def tearDown(self):
        self.pending_path.unlink(missing_ok=True)
        self.audit_path.unlink(missing_ok=True)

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

        resp = self.client.post(f"/pending/{entry_id}/approve", headers=self.auth_headers)
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["ok"])

        self.sensor.execute.assert_called_once_with(
            {"action": "kill_tree", "pid": 123, "image_path": "/tmp/evil"}, "snap-42", "confirmed malicious"
        )
        self.assertEqual(self.queue.list(), [])
        self.assertIn("pending_resolved", self.audit_path.read_text(encoding="utf-8"))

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


if __name__ == "__main__":
    unittest.main()
