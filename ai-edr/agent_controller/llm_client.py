"""OpenRouter (OpenAI互換 Chat Completions API) クライアント。

改善点#8: 無料枠モデルはfunction calling出力が不安定なことがあるため、
tool_callの引数JSONが壊れていた場合は最大 max_output_retries 回まで
「有効なJSONで返せ」と再度促し、それでも失敗したら空アクション(何もしない)扱いにする。
"""
from __future__ import annotations

import json
import os

import httpx


class MalformedToolCallError(Exception):
    pass


class OpenRouterClient:
    def __init__(self, base_url: str, model: str, temperature: float = 0.1, timeout: float = 60.0):
        api_key = os.environ.get("OPENROUTER_API_KEY")
        if not api_key:
            raise RuntimeError("OPENROUTER_API_KEY is not set (see .env.example)")
        self.model = model
        self.temperature = temperature
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            timeout=timeout,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
                # OpenRouterの無料モデル利用集計/レート制限のための任意ヘッダ(推奨)
                "HTTP-Referer": "https://github.com/ai-edr-agent",
                "X-Title": "AI-EDR Agent",
            },
        )

    def update_model(self, model: str) -> None:
        """model_catalogによる自動解決結果を反映する(カタログ更新で最新モデルに追従するため)。"""
        self.model = model

    def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        """1ターン分のchat completionを呼び、生のmessageオブジェクト(dict)を返す。"""
        payload = {
            "model": self.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto",
            "temperature": self.temperature,
        }
        resp = self._client.post("/chat/completions", json=payload)
        resp.raise_for_status()
        data = resp.json()
        return data["choices"][0]["message"]

    @staticmethod
    def parse_tool_calls(message: dict) -> list[tuple[str, dict]]:
        """message.tool_calls を [(tool_name, arguments_dict), ...] に変換する。
        arguments のJSONが壊れている場合は MalformedToolCallError を送出し、
        呼び出し側がリトライまたはフォールバックを判断できるようにする。
        """
        calls = []
        for tc in message.get("tool_calls") or []:
            fn = tc.get("function", {})
            name = fn.get("name", "")
            raw_args = fn.get("arguments", "{}")
            try:
                args = json.loads(raw_args)
            except json.JSONDecodeError as e:
                raise MalformedToolCallError(f"tool '{name}' returned invalid JSON arguments: {raw_args!r}") from e
            calls.append((name, args))
        return calls

    def close(self) -> None:
        self._client.close()
