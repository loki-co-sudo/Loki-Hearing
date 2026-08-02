"""sensor_client.SensorClient の401時トークン再読込リトライの単体テスト。

回帰テストの背景: Layer1(センサー)はプロセス起動のたびに新しいBearerトークンを
発行し直す(sensor_actuator/src/main.rs::generate_token)。Layer1だけが再起動されると、
起動時に古いトークンを読み込んだままのLayer2は401を返し続け、自然には回復しない。
実際にLayer1のクラッシュループを直した直後、この401ループにしばらく気づけなかった。
"""
from __future__ import annotations

import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent_controller"))

import sensor_client  # noqa: E402

_SNAPSHOT_BODY = (
    b'{"snapshot_id": "s1", "taken_at": "2026-01-01T00:00:00Z", '
    b'"processes": [], "persistence": [], "network": [], "events": []}'
)


class _TokenAwareHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/sensors/snapshot":
            self.send_response(404)
            self.end_headers()
            return
        if self.headers.get("Authorization") != "Bearer new-token":
            self.send_response(401)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(_SNAPSHOT_BODY)))
        self.end_headers()
        self.wfile.write(_SNAPSHOT_BODY)

    def log_message(self, fmt, *args):  # noqa: A002 - テスト出力を静かにする
        pass


class SensorClientTokenRefreshTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _TokenAwareHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.thread.join(timeout=2)

    def test_retries_once_with_fresh_token_on_401(self):
        with patch.object(sensor_client, "load_token", side_effect=["old-token", "new-token"]):
            client = sensor_client.SensorClient(f"http://127.0.0.1:{self.port}")
            try:
                snapshot = client.get_snapshot()
            finally:
                client.close()
        self.assertEqual(snapshot.snapshot_id, "s1")
        self.assertEqual(client.token, "new-token")

    def test_pinned_token_is_not_refreshed_on_401(self):
        # 明示的にtokenを渡した場合(テスト・モックサーバー用途)は、
        # ディスク上のトークンファイルと無関係なのでload_token()を再度呼ばない。
        with patch.object(sensor_client, "load_token") as mock_load:
            client = sensor_client.SensorClient(f"http://127.0.0.1:{self.port}", token="old-token")
            try:
                with self.assertRaises(Exception):
                    client.get_snapshot()
            finally:
                client.close()
        mock_load.assert_not_called()


if __name__ == "__main__":
    unittest.main()
