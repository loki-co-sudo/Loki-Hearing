"""triage.build_digest のVirusTotal照会制御(P1-3)の単体テスト。

サイクルあたりの照会数上限・キャッシュ・レート制限時の即時打ち切り・
「決定論シグナルが既にあるプロセスだけを照会する」制約を検証する。
実ネットワークは叩かず、vt_lookup_fn を差し替えて呼び出し回数を数える。
"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent_controller"))

from schemas import ProcessInfo, Snapshot, SignatureStatus  # noqa: E402
import triage  # noqa: E402
from triage import build_digest  # noqa: E402


def _proc(pid: int, sha256: str, signature_status: str = "Unsigned") -> ProcessInfo:
    return ProcessInfo(
        pid=pid,
        ppid=1,
        name=f"proc{pid}.exe",
        image_path=rf"C:\Users\Public\proc{pid}.exe",
        signature_status=SignatureStatus(signature_status),
        sha256=sha256,
    )


class VirusTotalGateTest(unittest.TestCase):
    def setUp(self):
        triage._VT_CACHE.clear()
        os.environ["VIRUSTOTAL_API_KEY"] = "test-key"

    def tearDown(self):
        triage._VT_CACHE.clear()
        os.environ.pop("VIRUSTOTAL_API_KEY", None)

    def _config(self, max_lookups: int = 4, cache_ttl: int = 3600) -> dict:
        return {
            "triage": {
                "trust_signed_microsoft_system_binaries": True,
                "enable_virustotal_lookup": True,
                "max_virustotal_lookups_per_cycle": max_lookups,
                "virustotal_cache_ttl_seconds": cache_ttl,
                "suspicious_command_line_patterns": [],
            }
        }

    def test_lookup_count_is_capped_per_cycle(self):
        processes = [_proc(pid, sha256=f"{pid:064x}") for pid in range(1, 11)]
        snapshot = Snapshot(snapshot_id="s1", taken_at="t", processes=processes)

        calls = []

        def fake_lookup(sha256: str, api_key: str):
            calls.append(sha256)
            return 5, False

        build_digest(snapshot, self._config(max_lookups=4), vt_lookup_fn=fake_lookup)
        self.assertEqual(len(calls), 4)

    def test_cache_hit_avoids_network_call(self):
        p = _proc(1, sha256="a" * 64)
        snapshot = Snapshot(snapshot_id="s1", taken_at="t", processes=[p])

        calls = []

        def fake_lookup(sha256: str, api_key: str):
            calls.append(sha256)
            return 7, False

        build_digest(snapshot, self._config(), vt_lookup_fn=fake_lookup)
        build_digest(snapshot, self._config(), vt_lookup_fn=fake_lookup)
        self.assertEqual(len(calls), 1)

    def test_rate_limit_stops_remaining_lookups_immediately(self):
        processes = [_proc(pid, sha256=f"{pid:064x}") for pid in range(1, 6)]
        snapshot = Snapshot(snapshot_id="s1", taken_at="t", processes=processes)

        calls = []

        def fake_lookup(sha256: str, api_key: str):
            calls.append(sha256)
            if len(calls) == 1:
                return None, True  # 429 on first call
            return 5, False

        build_digest(snapshot, self._config(max_lookups=4), vt_lookup_fn=fake_lookup)
        self.assertEqual(len(calls), 1)

    def test_only_processes_with_deterministic_signal_are_queried(self):
        # 署名済みでシステムディレクトリ外だが、異常シグナルの無いプロセスはVT照会しない
        # (改善方針(d): 照会対象は決定論シグナルで既に疑わしいものに限定)。
        p = ProcessInfo(
            pid=1, ppid=1, name="clean.exe", image_path=r"C:\Users\Public\clean.exe",
            signature_status=SignatureStatus("TrustedOther"), sha256="a" * 64,
        )
        snapshot = Snapshot(snapshot_id="s1", taken_at="t", processes=[p])

        calls = []

        def fake_lookup(sha256: str, api_key: str):
            calls.append(sha256)
            return 5, False

        build_digest(snapshot, self._config(), vt_lookup_fn=fake_lookup)
        self.assertEqual(len(calls), 0)


if __name__ == "__main__":
    unittest.main()
