"""PCの扱いに詳しくない人でも迷わず設定できるようにするための対話式セットアップウィザード。

APIキーの入力はここでは行わない(ユーザーが後で .env に自分で設定する運用のため)。
それ以外の設定(使用するAIモデル、自律レベル、監視間隔、VirusTotal連携の有無)を
日本語の平易な説明付きで質問し、config.yaml を生成する。

実行方法:
    python setup_wizard.py
    (Windowsでは setup.bat をダブルクリックすればこれが自動実行される)
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

from model_catalog import ModelCatalog, list_choices

BASE_DIR = Path(__file__).parent
CONFIG_PATH = BASE_DIR / "config.yaml"
EXAMPLE_CONFIG_PATH = BASE_DIR / "config.example.yaml"

# ネットワークが無い/OpenRouterに繋がらない場合のための最小限のフォールバック候補。
# (実際に使えるかどうかはネットワーク復旧後の初回起動時にmain.pyが改めて確認する)
OFFLINE_FALLBACK_CHOICES = [
    ("meta-llama", "llama", "Meta: Llama (無料モデルあり、まず試すのにおすすめ)"),
    ("anthropic", "claude", "Anthropic: Claude"),
    ("openai", "gpt", "OpenAI: GPT"),
    ("google", "gemini", "Google: Gemini"),
]


def _print_header(title: str) -> None:
    print()
    print("=" * 60)
    print(title)
    print("=" * 60)


def _ask_number(prompt: str, max_value: int, default: int) -> int:
    while True:
        raw = input(f"{prompt} [既定: {default}] > ").strip()
        if raw == "":
            return default
        if raw.isdigit() and 1 <= int(raw) <= max_value:
            return int(raw)
        print(f"1〜{max_value} の数字を入力してください。")


def _load_base_config() -> dict:
    source = CONFIG_PATH if CONFIG_PATH.exists() else EXAMPLE_CONFIG_PATH
    with open(source, encoding="utf-8") as f:
        return yaml.safe_load(f)


def _choose_model(config: dict) -> None:
    _print_header("STEP 1/4: 使用するAIモデルを選びます")
    print(
        "このツールはOpenRouterという仲介サービス経由でAIモデルを呼び出します。\n"
        "各社の最新モデルを自動取得して一覧表示します(モデルIDを覚える必要はありません)。\n"
        "ここで選んだ「シリーズ」は、新しいバージョンが出るたびに自動的に最新版へ切り替わります。"
    )

    catalog_cfg = config.get("model_catalog", {})
    mc = ModelCatalog(
        cache_path=str(BASE_DIR / catalog_cfg.get("cache_path", "./model_catalog_cache.json")),
        refresh_interval_hours=catalog_cfg.get("refresh_interval_hours", 24),
    )

    print("\nOpenRouterから最新のモデル一覧を取得しています(数秒かかります)...")
    try:
        catalog = mc.get(force_refresh=True)
        choices = list_choices(catalog)
    except Exception as e:  # noqa: BLE001 - オフライン等、理由を問わずフォールバックしたい
        print(f"モデル一覧の取得に失敗しました({e})。簡易リストから選びます。")
        print("(ネットワーク接続後にAPIキーを設定すれば、次回起動時に自動でこのシリーズの最新モデルが使われます)")
        for i, (provider, series, label) in enumerate(OFFLINE_FALLBACK_CHOICES, start=1):
            print(f"  {i}. {label}")
        idx = _ask_number("番号を選んでください", len(OFFLINE_FALLBACK_CHOICES), 1)
        provider, series, _ = OFFLINE_FALLBACK_CHOICES[idx - 1]
        config["llm"]["provider"] = provider
        config["llm"]["series"] = series
        return

    # list_choices() が既に「主要プロバイダー優先→残りアルファベット順」で返すので、
    # 順序を保ったまま重複だけ取り除く。
    providers = list(dict.fromkeys(c.provider_display for c in choices))
    print("\nプロバイダー(AIモデルを提供している会社)を選んでください:")
    for i, disp in enumerate(providers, start=1):
        print(f"  {i}. {disp}")
    provider_idx = _ask_number("番号を選んでください", len(providers), 1)
    chosen_provider_display = providers[provider_idx - 1]

    series_choices = [c for c in choices if c.provider_display == chosen_provider_display]
    print(f"\n{chosen_provider_display} のシリーズを選んでください(カッコ内は現時点の最新モデル):")
    for i, c in enumerate(series_choices, start=1):
        tag = "無料" if c.is_free else "有料"
        agentic = f", agentic={c.agentic_index:.1f}" if c.agentic_index is not None else ""
        print(f"  {i}. {c.series}  -  {c.latest_model_display} [{tag}{agentic}]")
    series_idx = _ask_number("番号を選んでください", len(series_choices), 1)
    chosen = series_choices[series_idx - 1]

    config["llm"]["provider"] = chosen.provider
    config["llm"]["series"] = chosen.series
    config["llm"]["pinned_model_id"] = None
    print(f"\n選択しました: {chosen.provider_display} / {chosen.series} (現在の最新: {chosen.latest_model_display})")


def _choose_autonomy_level(config: dict) -> None:
    _print_header("STEP 2/4: AIにどこまで自動対応させるか")
    options = [
        ("observe", "観察のみ。何も実行しない(まずは様子を見たい人向け)"),
        ("suggest", "提案のみ。すべての対応に人の承認が必要"),
        ("auto_safe", "推奨: 一時停止・隔離は自動、強制終了・レジストリ削除は人の承認が必要"),
        ("full_auto", "全自動(強制終了やレジストリ削除も自動)。上級者・自己責任向け"),
    ]
    print("危険なプロセスを見つけたときに、AIがどこまで自分の判断で対応してよいかを選びます。")
    for i, (_, desc) in enumerate(options, start=1):
        print(f"  {i}. {desc}")
    idx = _ask_number("番号を選んでください", len(options), 3)
    config["autonomy_level"] = options[idx - 1][0]


def _choose_polling_interval(config: dict) -> None:
    _print_header("STEP 3/4: 監視の頻度")
    options = [
        (15, "こまめ(15秒ごと。PCへの負荷はやや増える)"),
        (30, "標準(30秒ごと、推奨)"),
        (60, "控えめ(60秒ごと。PCへの負荷を抑えたい人向け)"),
    ]
    for i, (_, desc) in enumerate(options, start=1):
        print(f"  {i}. {desc}")
    idx = _ask_number("番号を選んでください", len(options), 2)
    config["polling"]["interval_seconds"] = options[idx - 1][0]


def _choose_virustotal(config: dict) -> None:
    _print_header("STEP 4/4: VirusTotalとの連携(任意)")
    print(
        "VirusTotalは無料のウイルス判定サービスです。連携すると、見つかったファイルのハッシュ値を\n"
        "照会してAIの判断材料が増えますが、必須ではありません(未設定でも動作します)。\n"
        "連携する場合は、後で .env ファイルに VIRUSTOTAL_API_KEY を設定する必要があります。"
    )
    options = [(True, "連携する(あとで.envにAPIキーを設定する)"), (False, "連携しない")]
    for i, (_, desc) in enumerate(options, start=1):
        print(f"  {i}. {desc}")
    idx = _ask_number("番号を選んでください", len(options), 1)
    config["triage"]["enable_virustotal_lookup"] = options[idx - 1][0]


def main() -> None:
    print("AI-EDR セットアップウィザードへようこそ。")
    print("いくつか質問に答えるだけで設定が完了します(わからなければ Enter で既定値のままでOKです)。")

    if not EXAMPLE_CONFIG_PATH.exists():
        print(f"エラー: テンプレート設定 {EXAMPLE_CONFIG_PATH} が見つかりません。", file=sys.stderr)
        sys.exit(1)

    config = _load_base_config()
    _choose_model(config)
    _choose_autonomy_level(config)
    _choose_polling_interval(config)
    _choose_virustotal(config)

    with open(CONFIG_PATH, "w", encoding="utf-8") as f:
        yaml.safe_dump(config, f, allow_unicode=True, sort_keys=False)

    _print_header("セットアップ完了")
    print(f"設定を {CONFIG_PATH} に保存しました。\n")
    env_path = BASE_DIR / ".env"
    if not env_path.exists() or "OPENROUTER_API_KEY=" not in env_path.read_text(encoding="utf-8"):
        print(
            "【重要】あと1つだけ必要な作業があります:\n"
            f"  {BASE_DIR / '.env.example'} を {env_path} にコピーし、\n"
            "  OpenRouter (https://openrouter.ai/) で取得したAPIキーを設定してください。\n"
            "  これはこのウィザードでは行わないので、忘れずに手動で設定してください。\n"
        )
    print(
        "その後、Windows側のセンサー(sensor_actuator)を管理者権限で起動した状態で、\n"
        "start_agent.bat(または python main.py --once)を実行すれば動作確認できます。"
    )


if __name__ == "__main__":
    main()
