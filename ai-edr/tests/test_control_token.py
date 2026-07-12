"""control_token.py の単体テスト(生成・パーミッション・読み込みの往復)。"""
from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent_controller"))

from control_token import generate_and_write_token, load_token  # noqa: E402


class ControlTokenTest(unittest.TestCase):
    def setUp(self):
        self.path = REPO_ROOT / "tests" / "_tmp_control_token"
        self.path.unlink(missing_ok=True)
        os.environ.pop("AI_EDR_CONTROL_API_TOKEN", None)

    def tearDown(self):
        self.path.unlink(missing_ok=True)
        os.environ.pop("AI_EDR_CONTROL_API_TOKEN", None)

    def test_generate_write_and_load_roundtrip(self):
        token = generate_and_write_token(self.path)
        self.assertTrue(self.path.exists())
        self.assertEqual(load_token(self.path), token)

    def test_generate_produces_different_tokens_each_call(self):
        token1 = generate_and_write_token(self.path)
        token2 = generate_and_write_token(self.path)
        self.assertNotEqual(token1, token2)

    def test_file_permissions_are_owner_only_on_unix(self):
        if os.name == "nt":
            self.skipTest("permission bits not applicable on Windows")
        generate_and_write_token(self.path)
        mode = self.path.stat().st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_env_var_overrides_file(self):
        generate_and_write_token(self.path)
        os.environ["AI_EDR_CONTROL_API_TOKEN"] = "env-token"
        self.assertEqual(load_token(self.path), "env-token")

    def test_load_without_file_or_env_raises(self):
        with self.assertRaises(RuntimeError):
            load_token(self.path)


if __name__ == "__main__":
    unittest.main()
