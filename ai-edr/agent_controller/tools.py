"""LLMに公開するtool(function calling)のスキーマと、tool_callをLayer1の
ActuatorAction形式へ正規化するバリデーション層。

ここを通った後でも、実行前に必ず sensor_client.execute() -> Rust側の
safety::revalidate_against_snapshot でもう一段検証される(多層防御)。
"""
from __future__ import annotations

from schemas import (
    KillTreeAction,
    QuarantineFileAction,
    RemovePersistenceAction,
    ResumeProcessAction,
    SuspendProcessAction,
)

TOOL_SCHEMAS = [
    {
        "type": "function",
        "function": {
            "name": "suspend_process",
            "description": (
                "疑わしいプロセスを一時停止する(強制終了ではない)。可逆な操作なので、"
                "確証が得られる前の初動対応として最初に使うべき。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "pid": {"type": "integer", "description": "対象プロセスのPID"},
                    "image_path": {"type": "string", "description": "対象プロセスの実行ファイルフルパス(snapshotの値と一致させること)"},
                    "reason": {"type": "string", "description": "この判断の根拠(監査ログ用)"},
                },
                "required": ["pid", "image_path", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "resume_process",
            "description": "誤検知だったと判明した場合に、一時停止したプロセスを再開する。",
            "parameters": {
                "type": "object",
                "properties": {
                    "pid": {"type": "integer"},
                    "reason": {"type": "string"},
                },
                "required": ["pid", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "kill_tree",
            "description": (
                "確証を持ってマルウェアと判断したプロセスを、子孫プロセスも含めて強制終了する。"
                "不可逆な操作。事前にsuspend_processで動きを止めてから使うこと。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "pid": {"type": "integer"},
                    "image_path": {"type": "string"},
                    "reason": {"type": "string"},
                },
                "required": ["pid", "image_path", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "quarantine_file",
            "description": (
                "不審なファイルを削除せず隔離フォルダへ移動し、実行不可能な状態にする(可逆)。"
                "既にそのファイルを実行中のプロセスが残っていた場合は、SIGSTOPで一時停止させる"
                "(SIGKILLで終了はさせない。誤検知だった場合はresume_processで元に戻せる)。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "隔離するファイルのフルパス"},
                    "reason": {"type": "string"},
                },
                "required": ["path", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "remove_persistence",
            "description": (
                "レジストリRunキー等の永続化設定を削除し、再起動時の復活を阻止する。"
                "削除前に自動でバックアップされるが、Full-autoレベル以外では人間承認が必要。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "source": {"type": "string", "description": "例: 'HKCU\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run'"},
                    "name": {"type": "string", "description": "レジストリ値の名前"},
                    "reason": {"type": "string"},
                },
                "required": ["source", "name", "reason"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "conclude_cycle",
            "description": (
                "このスナップショットに対する分析を終了する。追加のアクションが不要、"
                "またはこれ以上のアクションが全て人間承認待ちになった場合に呼ぶ。"
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "summary": {"type": "string", "description": "分析結果の要約(監査ログ用)"},
                    "overall_risk": {"type": "string", "enum": ["none", "low", "medium", "high", "critical"]},
                },
                "required": ["summary", "overall_risk"],
            },
        },
    },
]

_ACTION_MODELS = {
    "suspend_process": SuspendProcessAction,
    "resume_process": ResumeProcessAction,
    "kill_tree": KillTreeAction,
    "quarantine_file": QuarantineFileAction,
    "remove_persistence": RemovePersistenceAction,
}


def normalize_tool_call(tool_name: str, arguments: dict) -> tuple[dict, str] | None:
    """LLMのtool_callをActuatorAction dict(Rust契約のJSON形状)へ正規化する。
    conclude_cycle等の非アクションtoolはNoneを返す。
    スキーマ不一致(必須フィールド欠如や型不一致)はpydantic.ValidationErrorを送出する。
    """
    if tool_name == "conclude_cycle":
        return None
    model_cls = _ACTION_MODELS.get(tool_name)
    if model_cls is None:
        raise ValueError(f"unknown tool name '{tool_name}'")
    reason = arguments.pop("reason", "(no reason given)")
    action_args = {**arguments, "action": tool_name}
    validated = model_cls.model_validate(action_args)
    return validated.model_dump(), reason
