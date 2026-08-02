"""OpenRouterの全モデル一覧を取得し、「プロバイダー×シリーズ」ごとの最新モデルを
自動判定するカタログ。APIキー不要で叩ける公開エンドポイント(GET /models)を使うため、
このモジュール自体はAPIキー設定前でも動作する。

設計意図:
- ユーザーは "anthropic/claude-opus-4-1-20260305" のような生のモデルIDを覚える必要がなく、
  「Anthropic」「Claude」のようにプロバイダーとシリーズだけを選べばよい。
- 新モデルがOpenRouterに追加されたら、次回のカタログ再取得時(既定24時間おき)に
  自動で「最新」の指す先が切り替わる。ユーザーの操作もコード変更も不要。
- ネットワーク不通時は最後に取得できたキャッシュにフォールバックし、
  選択していたシリーズ自体が消えていた場合は「最後にそのシリーズで実際に使えたモデルID」
  にさらにフォールバックする(setup_wizardをやり直さなくても動き続けるようにするため)。
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path

import httpx

MODELS_ENDPOINT = "https://openrouter.ai/api/v1/models"

# OpenRouterの各モデルには、Artificial Analysis社による独立ベンチマークスコアが
# `benchmarks.artificial_analysis` として付随することがある(全モデルの一部のみ)。
# その中の agentic_index は「複数ステップのツール呼び出しを伴うエージェント的タスク」への
# 適性を表す指標で、このツールの用途(所見を読み解いてtool callで対応を判断する)に
# 最も近い。値が低いモデル(無料枠の軽量モデル等)は「未署名というだけで悪性と判定する」
# ような雑な判断をしがちで、実際にcohere/north-mini-code:free(agentic_index=3.1)で
# 20件中20件が誤検知になる事故が起きたため、選択肢の時点で足切りする。
MIN_AGENTIC_INDEX_FOR_SELECTION = 10.0

# よく知られたプロバイダーの表示名。未知のプロバイダーはスラッグから自動生成する。
PROVIDER_DISPLAY_NAMES = {
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "google": "Google",
    "meta-llama": "Meta",
    "mistralai": "Mistral AI",
    "deepseek": "DeepSeek",
    "x-ai": "xAI",
    "qwen": "Alibaba Qwen",
    "cohere": "Cohere",
    "microsoft": "Microsoft",
    "amazon": "Amazon",
    "nvidia": "NVIDIA",
    "perplexity": "Perplexity",
    "01-ai": "01.AI",
    "nousresearch": "Nous Research",
}

# モデルslugから「シリーズ名」を抽出するために、末尾のバージョン/バリアントらしき
# トークンを繰り返し取り除く。あくまで表示上のグルーピングのためのヒューリスティックであり、
# 完璧な分類を保証するものではない。
_STRIP_PATTERNS = [
    re.compile(r"-\d{8}$"),                              # 日付 (例: -20241022)
    re.compile(r"-\d{3,4}$"),                             # ビルド/日付の短縮形 (例: -1212, -001)
    re.compile(r"-v?\d+(?:\.\d+)+$"),                     # バージョン番号 (例: -3.5, -4.1)
    re.compile(r"-\d+(?:\.\d+)?[bx]\d*$", re.IGNORECASE), # パラメータサイズ (例: -70b, -8x7b)
    re.compile(r"-(?:instruct|chat|latest|preview|exp|thinking|it)$", re.IGNORECASE),
]


@dataclass
class SeriesInfo:
    provider: str
    provider_display: str
    series: str
    latest_model_id: str
    latest_model_display: str
    created: int
    is_free: bool
    context_length: int | None
    variant_count: int
    # 既定値Noneが必要: このフィールド追加より前に保存されたキャッシュファイル
    # (model_catalog_cache.json)にはこのキーが存在しないため、デフォルト無しだと
    # 既存キャッシュを読み込んだ瞬間にSeriesInfo(**info)がTypeErrorで落ちてしまう。
    agentic_index: float | None = None


def _extract_series(slug_without_variant: str) -> str:
    base = slug_without_variant
    changed = True
    while changed:
        changed = False
        for pat in _STRIP_PATTERNS:
            new_base = pat.sub("", base)
            if new_base != base and new_base:
                base = new_base
                changed = True
    return base or slug_without_variant


def fetch_raw_models(timeout: float = 15.0) -> list[dict]:
    """OpenRouterの公開モデル一覧を取得する。APIキーは不要。"""
    resp = httpx.get(MODELS_ENDPOINT, timeout=timeout)
    resp.raise_for_status()
    return resp.json().get("data", [])


def build_catalog(raw_models: list[dict]) -> dict[str, dict[str, dict]]:
    """[{id, name, created, context_length, ...}, ...] を
    {provider: {series: SeriesInfo(dict)}} に変換する。各(provider, series)ごとに
    createdが最大(=最新)のモデルだけが残る。
    """
    groups: dict[tuple[str, str], list[dict]] = {}
    for m in raw_models:
        model_id = m.get("id", "")
        if "/" not in model_id:
            continue
        provider, slug = model_id.split("/", 1)
        # OpenRouterは "~anthropic/claude-sonnet-latest" のような、常に最新を指す
        # エイリアスを "~" 付きの別プロバイダーとして公開している。実体は同じプロバイダーなので
        # ここで正規化し、通常のプロバイダー分類に混ぜ込む(選択画面で重複表示されないようにする)。
        provider = provider.lstrip("~")
        slug_no_variant = slug.split(":", 1)[0]
        series = _extract_series(slug_no_variant)
        groups.setdefault((provider, series), []).append(m)

    catalog: dict[str, dict[str, dict]] = {}
    for (provider, series), models in groups.items():
        # createdが同時刻(=同じモデルの無料版/有料版が同時公開)の場合、Pythonのmax()は
        # 「並びの中で最初に出てきた方」を返す既定挙動があり、OpenRouterのAPIレスポンスでは
        # 有料版が無料版より先に並ぶことが多いため、無料版が"latest"から漏れて選択肢一覧に
        # 出てこなくなっていた(実際にgoogle/gemma-4-31b-it:free等で発生)。
        # createdを主キーに、同点なら`:free`を優先するタイブレークを加えて解消する。
        latest = max(
            models,
            key=lambda m: (m.get("created", 0), str(m.get("id", "")).endswith(":free")),
        )
        agentic_index = (latest.get("benchmarks") or {}).get("artificial_analysis", {}).get("agentic_index")
        info = SeriesInfo(
            provider=provider,
            provider_display=PROVIDER_DISPLAY_NAMES.get(provider, provider.replace("-", " ").title()),
            series=series,
            latest_model_id=latest.get("id", ""),
            latest_model_display=latest.get("name") or latest.get("id", ""),
            created=int(latest.get("created", 0) or 0),
            is_free=str(latest.get("id", "")).endswith(":free"),
            context_length=latest.get("context_length"),
            variant_count=len(models),
            agentic_index=agentic_index,
        )
        catalog.setdefault(provider, {})[series] = asdict(info)
    return catalog


# 初心者向けの一覧で毎回スクロールさせずに済むよう、よく知られたプロバイダーを先頭に固定する。
# それ以外のプロバイダーも(選択肢からは除外せず)アルファベット順で後ろに続けて全て表示する。
_MAJOR_PROVIDER_ORDER = ["openai", "anthropic", "google", "meta-llama", "mistralai", "deepseek", "x-ai", "qwen"]


def _meets_capability_bar(info: dict) -> bool:
    """agentic_indexが判明していて、かつ閾値未満のものだけを除外する
    (=ベンチマーク未収載のモデルは「性能不足と確認できたわけではない」ため除外しない、
    安全側ではなく網羅側に倒す判断)。この所見レビューという用途では、複数ステップの
    tool呼び出しを伴うエージェント的タスクへの適性(agentic_index)が最も重要な指標であり、
    実際に閾値未満のモデル(cohere/north-mini-code:free, agentic_index=3.1)を使っていたところ、
    未署名というだけで悪性と誤判定する事故が多発した。
    """
    agentic_index = info.get("agentic_index")
    if agentic_index is None:
        return True
    return agentic_index >= MIN_AGENTIC_INDEX_FOR_SELECTION


def list_choices(catalog: dict[str, dict[str, dict]]) -> list[SeriesInfo]:
    """setup_wizard/GUI向けに、プロバイダー(主要どころ優先→残りはアルファベット順)→
    シリーズ名でソートしたフラット一覧を返す。所見レビューに使うには非力すぎると
    判断できるモデル(`_meets_capability_bar`)は選択肢自体から除外する。
    """
    def provider_sort_key(p: str) -> tuple[int, str]:
        display = PROVIDER_DISPLAY_NAMES.get(p, p)
        if p in _MAJOR_PROVIDER_ORDER:
            return (_MAJOR_PROVIDER_ORDER.index(p), display)
        return (len(_MAJOR_PROVIDER_ORDER), display)

    out: list[SeriesInfo] = []
    providers_sorted = sorted(catalog, key=provider_sort_key)
    for provider in providers_sorted:
        # シリーズは公開日(created)が新しい順。初心者がEnter連打で選んでも
        # そのプロバイダーの中で一番新しいモデルが選ばれるようにするため。
        series_sorted = sorted(catalog[provider].values(), key=lambda info: info["created"], reverse=True)
        out.extend(SeriesInfo(**info) for info in series_sorted if _meets_capability_bar(info))
    return out


class ModelCatalog:
    """カタログの取得・キャッシュ・自動更新・解決(provider/series -> 実モデルID)を担う。"""

    def __init__(self, cache_path: str, refresh_interval_hours: float = 24.0):
        self.cache_path = Path(cache_path)
        self.last_good_path = self.cache_path.with_name(self.cache_path.stem + ".last_good.json")
        self.refresh_interval_hours = refresh_interval_hours

    # --- キャッシュ(カタログ全体) ---
    def _load_cache(self) -> dict | None:
        if not self.cache_path.exists():
            return None
        try:
            return json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return None

    def _save_cache(self, catalog: dict) -> None:
        payload = {"fetched_at": time.time(), "catalog": catalog}
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")

    def get(self, force_refresh: bool = False) -> dict:
        cache = self._load_cache()
        is_stale = cache is None or (time.time() - cache.get("fetched_at", 0)) > self.refresh_interval_hours * 3600
        if force_refresh or is_stale:
            try:
                raw = fetch_raw_models()
                catalog = build_catalog(raw)
                self._save_cache(catalog)
                return catalog
            except Exception:
                if cache is not None:
                    return cache["catalog"]
                raise RuntimeError(
                    "OpenRouterのモデル一覧取得に失敗し、ローカルキャッシュもありません。"
                    "ネットワーク接続を確認するか、しばらくしてからもう一度実行してください。"
                )
        return cache["catalog"]

    # --- 「最後に実際に解決できたモデルID」の記録(シリーズが後日消えた場合のフォールバック用) ---
    def _load_last_good(self) -> dict:
        if not self.last_good_path.exists():
            return {}
        try:
            return json.loads(self.last_good_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return {}

    def _save_last_good(self, provider: str, series: str, model_id: str) -> None:
        data = self._load_last_good()
        data[f"{provider}/{series}"] = {"model_id": model_id, "resolved_at": time.time()}
        self.last_good_path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")

    def resolve(self, provider: str, series: str, force_refresh: bool = False) -> str:
        catalog = self.get(force_refresh=force_refresh)
        provider_group = catalog.get(provider)
        if not provider_group or series not in provider_group:
            raise KeyError(f"provider '{provider}' / series '{series}' が現在のOpenRouterカタログに見つかりません")
        return provider_group[series]["latest_model_id"]

    def resolve_with_fallback(self, provider: str, series: str, force_refresh: bool = False) -> tuple[str, bool]:
        """(model_id, used_fallback) を返す。
        通常はカタログから最新モデルIDを解決するが、そのプロバイダー/シリーズが
        カタログから消えている(廃止・改名)場合は、最後に成功したモデルIDへ自動フォールバックする。
        """
        try:
            model_id = self.resolve(provider, series, force_refresh=force_refresh)
            self._save_last_good(provider, series, model_id)
            return model_id, False
        except (KeyError, RuntimeError):
            last_good = self._load_last_good().get(f"{provider}/{series}")
            if last_good:
                return last_good["model_id"], True
            raise


def _cli_main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="OpenRouterモデルカタログを手動で更新・表示する")
    parser.add_argument("--cache-path", default="./model_catalog_cache.json")
    parser.add_argument("--refresh-interval-hours", type=float, default=24.0)
    args = parser.parse_args()

    mc = ModelCatalog(args.cache_path, args.refresh_interval_hours)
    print("OpenRouterから最新のモデル一覧を取得しています...")
    catalog = mc.get(force_refresh=True)
    print(f"取得完了。{sum(len(s) for s in catalog.values())} 件のシリーズが見つかりました。\n")
    for info in list_choices(catalog):
        tag = "無料" if info.is_free else "有料"
        ctx = f"{info.context_length:,} tokens" if info.context_length else "context長不明"
        agentic = f"agentic={info.agentic_index:.1f}" if info.agentic_index is not None else "agentic=未評価"
        print(f"[{info.provider_display}] {info.series:<20} -> {info.latest_model_display} ({info.latest_model_id}) [{tag}, {ctx}, {agentic}]")


if __name__ == "__main__":
    _cli_main()
