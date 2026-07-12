"""control_api(GUI向けループバックAPI)専用のBearerトークンの生成・永続化・解決。

sensor_actuator(Layer1)がAPIごとにトークンファイルを発行しているのと同じ考え方を、
agent_controller(Layer2)のcontrol_apiにも適用する。loopback bindだけでは
「同一ホストの他ユーザー/他プロセス」からの操作を防げないため(レビュー指摘 P1-1)、
GUIしか知り得ないトークンを要求することで承認/却下エンドポイントを保護する。

Layer1のトークンと違い、agent_controllerは非root/非管理者ユーザーで動く前提なので、
root専有の状態ディレクトリ(Linux: /var/lib/ai-edr)ではなく、ユーザー自身が書き込める
場所にトークンファイルを置く(Windows: %LOCALAPPDATA%、Linux: XDG_STATE_HOME/~/.local/state)。
GUI(gui/src-tauri)は同じ規則でパスを解決してこのファイルを読む。
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path


def default_token_path() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", "."))
    else:
        state_home = os.environ.get("XDG_STATE_HOME")
        base = Path(state_home) if state_home else Path.home() / ".local" / "state"
    return base / "ai-edr" / "control_token"


def generate_and_write_token(path: Path | None = None) -> str:
    """新しいトークンを生成し、所有者のみ読み書きできるパーミッションでファイルに書く。
    起動のたびに新しいトークンを発行する(サーバー再起動をまたいだ使い回しはしない)。
    """
    token_path = path or default_token_path()
    token_path.parent.mkdir(parents=True, exist_ok=True)
    token = secrets.token_hex(32)
    token_path.write_text(token, encoding="utf-8")
    if os.name != "nt":
        os.chmod(token_path, 0o600)
    return token


def load_token(path: Path | None = None) -> str:
    env_token = os.environ.get("AI_EDR_CONTROL_API_TOKEN")
    if env_token:
        return env_token
    token_path = path or default_token_path()
    if not token_path.exists():
        raise RuntimeError(
            f"control API token not found at {token_path} and AI_EDR_CONTROL_API_TOKEN is unset."
        )
    return token_path.read_text(encoding="utf-8").strip()
