"""Layer1(Rust, sensor_actuator/src/contract.rs)とLayer2(Pydantic, schemas.py)、
そしてmock_backend(mock_server.py)のJSON形状が食い違っていないかを検証する(P2-4)。

contract.rsは直接コンパイルできないため、正規表現でstructのフィールド名だけを
抜き出す簡易パーサーを使う。型の一致までは見ないが、フィールドの追加/削除/リネームが
Pydantic側・mock側に反映され忘れる「スキーマ・ドリフト」は検知できる。
"""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent_controller"))

import schemas  # noqa: E402
from mock_backend.mock_server import scenario_malware_masquerade  # noqa: E402

CONTRACT_RS = REPO_ROOT / "sensor_actuator" / "src" / "contract.rs"


def _extract_rust_struct_fields(rust_src: str, struct_name: str) -> set[str]:
    match = re.search(rf"pub struct {struct_name} \{{(.*?)\n\}}", rust_src, re.DOTALL)
    if not match:
        raise AssertionError(f"struct {struct_name} not found in contract.rs")
    fields = set()
    for line in match.group(1).splitlines():
        line = line.strip()
        if not line or line.startswith("//"):
            continue
        field_match = re.match(r"pub (\w+):", line)
        if field_match:
            fields.add(field_match.group(1))
    return fields


class SchemaDriftTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rust_src = CONTRACT_RS.read_text(encoding="utf-8")

    def test_process_info_fields_match_pydantic(self):
        rust_fields = _extract_rust_struct_fields(self.rust_src, "ProcessInfo")
        pydantic_fields = set(schemas.ProcessInfo.model_fields.keys())
        self.assertEqual(rust_fields, pydantic_fields)

    def test_persistence_entry_fields_match_pydantic(self):
        rust_fields = _extract_rust_struct_fields(self.rust_src, "PersistenceEntry")
        pydantic_fields = set(schemas.PersistenceEntry.model_fields.keys())
        self.assertEqual(rust_fields, pydantic_fields)

    def test_network_connection_fields_match_pydantic(self):
        rust_fields = _extract_rust_struct_fields(self.rust_src, "NetworkConnection")
        pydantic_fields = set(schemas.NetworkConnection.model_fields.keys())
        self.assertEqual(rust_fields, pydantic_fields)

    def test_event_log_entry_fields_match_pydantic(self):
        rust_fields = _extract_rust_struct_fields(self.rust_src, "EventLogEntry")
        pydantic_fields = set(schemas.EventLogEntry.model_fields.keys())
        self.assertEqual(rust_fields, pydantic_fields)

    def test_execute_result_fields_match_pydantic(self):
        rust_fields = _extract_rust_struct_fields(self.rust_src, "ExecuteResult")
        pydantic_fields = set(schemas.ExecuteResult.model_fields.keys())
        self.assertEqual(rust_fields, pydantic_fields)

    def test_mock_process_payload_matches_contract_fields(self):
        rust_fields = _extract_rust_struct_fields(self.rust_src, "ProcessInfo")
        scenario = scenario_malware_masquerade()
        for proc in scenario["processes"]:
            self.assertEqual(set(proc.keys()), rust_fields)

    def test_mock_persistence_payload_matches_contract_fields(self):
        rust_fields = _extract_rust_struct_fields(self.rust_src, "PersistenceEntry")
        scenario = scenario_malware_masquerade()
        for entry in scenario["persistence"]:
            self.assertEqual(set(entry.keys()), rust_fields)

    def test_mock_network_payload_matches_contract_fields(self):
        rust_fields = _extract_rust_struct_fields(self.rust_src, "NetworkConnection")
        scenario = scenario_malware_masquerade()
        for conn in scenario["network"]:
            self.assertEqual(set(conn.keys()), rust_fields)


if __name__ == "__main__":
    unittest.main()
