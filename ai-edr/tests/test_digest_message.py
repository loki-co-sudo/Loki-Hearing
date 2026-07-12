"""main.digest_to_user_message の単体テスト(P2-1: command_lineが含まれること、
P2-2: 上限を超えたプロセスが切り詰められ additional_processes_not_shown が付くこと)。
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent_controller"))

from schemas import ProcessInfo, Snapshot, SignatureStatus  # noqa: E402
from triage import ProcessFinding, TriageDigest  # noqa: E402
from main import digest_to_user_message  # noqa: E402


def _proc(pid: int, command_line: str = "") -> ProcessInfo:
    return ProcessInfo(
        pid=pid, ppid=1, name=f"p{pid}.exe", image_path=rf"C:\Users\Public\p{pid}.exe",
        signature_status=SignatureStatus("Unsigned"), command_line=command_line,
    )


class DigestMessageTest(unittest.TestCase):
    def _snapshot(self) -> Snapshot:
        return Snapshot(snapshot_id="snap-1", taken_at="2026-07-12T00:00:00Z")

    def test_command_line_is_included_in_payload(self):
        finding = ProcessFinding(process=_proc(1, "cmd.exe -EncodedCommand AAA"), reasons=["signature_status=Unsigned"])
        digest = TriageDigest(
            suspicious_processes=[finding], suspicious_persistence=[], low_risk_process_count=0,
            network=[], events=[],
        )
        message = digest_to_user_message(self._snapshot(), digest)
        payload = json.loads(message.split("\n\n", 1)[1])
        self.assertEqual(payload["processes_for_review"][0]["command_line"], "cmd.exe -EncodedCommand AAA")

    def test_process_count_is_capped_and_sorted_by_importance(self):
        low_importance = [
            ProcessFinding(process=_proc(pid), reasons=["no deterministic signal; needs LLM review"])
            for pid in range(1, 51)
        ]
        high_importance = ProcessFinding(
            process=_proc(999), reasons=["signature_status=Unsigned", "virustotal: 5 engines flagged"], vt_malicious_count=5,
        )
        digest = TriageDigest(
            suspicious_processes=[*low_importance, high_importance],
            suspicious_persistence=[], low_risk_process_count=0, network=[], events=[],
        )
        message = digest_to_user_message(self._snapshot(), digest, {"digest": {"max_processes_shown": 5}})
        payload = json.loads(message.split("\n\n", 1)[1])

        shown = payload["processes_for_review"]
        self.assertEqual(len(shown), 5)
        # 重要度が最も高いプロセスが優先的に残ること。
        self.assertEqual(shown[0]["pid"], 999)
        self.assertEqual(payload["additional_processes_not_shown"], 46)

    def test_no_truncation_field_when_under_limit(self):
        finding = ProcessFinding(process=_proc(1), reasons=["signature_status=Unsigned"])
        digest = TriageDigest(
            suspicious_processes=[finding], suspicious_persistence=[], low_risk_process_count=0,
            network=[], events=[],
        )
        message = digest_to_user_message(self._snapshot(), digest)
        payload = json.loads(message.split("\n\n", 1)[1])
        self.assertNotIn("additional_processes_not_shown", payload)

    def test_long_command_line_is_truncated(self):
        long_cmd = "A" * 1000
        finding = ProcessFinding(process=_proc(1, long_cmd), reasons=["signature_status=Unsigned"])
        digest = TriageDigest(
            suspicious_processes=[finding], suspicious_persistence=[], low_risk_process_count=0,
            network=[], events=[],
        )
        message = digest_to_user_message(self._snapshot(), digest)
        payload = json.loads(message.split("\n\n", 1)[1])
        sent_cmd = payload["processes_for_review"][0]["command_line"]
        self.assertLess(len(sent_cmd), len(long_cmd))
        self.assertIn("truncated", sent_cmd)


if __name__ == "__main__":
    unittest.main()
