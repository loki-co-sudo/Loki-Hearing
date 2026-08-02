"""model_catalog.py のグルーピング/解決ロジックのオフラインテスト。
ネットワークにもOpenRouterにも依存しない(固定のモデル一覧データを直接注入する)。
"""
from __future__ import annotations

import json
import sys
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "agent_controller"))

from model_catalog import ModelCatalog, build_catalog, list_choices  # noqa: E402

SAMPLE_MODELS = [
    {"id": "anthropic/claude-3-haiku", "name": "Claude 3 Haiku", "created": 1_700_000_000, "context_length": 200000},
    {"id": "anthropic/claude-3.5-sonnet", "name": "Claude 3.5 Sonnet", "created": 1_720_000_000, "context_length": 200000},
    {"id": "anthropic/claude-opus-4-1-20260305", "name": "Claude Opus 4.1", "created": 1_772_000_000, "context_length": 1000000},
    {"id": "openai/gpt-4o-2024-11-20", "name": "GPT-4o (Nov)", "created": 1_732_000_000, "context_length": 128000},
    {"id": "openai/gpt-4o", "name": "GPT-4o", "created": 1_750_000_000, "context_length": 128000},
    {"id": "meta-llama/llama-3.3-70b-instruct:free", "name": "Llama 3.3 70B (free)", "created": 1_735_000_000, "context_length": 131072},
    # "~"付きのOpenRouterエイリアス。実体は同じプロバイダーとして扱われるべき。
    {"id": "~anthropic/claude-sonnet-latest", "name": "Anthropic Claude Sonnet Latest", "created": 1_600_000_000, "context_length": 200000},
]


class BuildCatalogTest(unittest.TestCase):
    def test_groups_by_provider_and_series(self):
        catalog = build_catalog(SAMPLE_MODELS)
        self.assertIn("anthropic", catalog)
        self.assertIn("openai", catalog)
        self.assertIn("meta-llama", catalog)
        # "~anthropic" は正規化されて "anthropic" に統合され、別プロバイダーにならない
        self.assertNotIn("~anthropic", catalog)

    def test_picks_latest_by_created_timestamp(self):
        catalog = build_catalog(SAMPLE_MODELS)
        # openaiのgptシリーズはcreatedが新しい方(gpt-4o, 1_750_000_000)が選ばれるはず
        gpt_series = [s for s in catalog["openai"].values() if s["series"] == "gpt-4o"]
        self.assertEqual(len(gpt_series), 1)
        self.assertEqual(gpt_series[0]["latest_model_id"], "openai/gpt-4o")

    def test_free_flag_detected(self):
        catalog = build_catalog(SAMPLE_MODELS)
        llama = catalog["meta-llama"]["llama"]
        self.assertTrue(llama["is_free"])

    def test_free_variant_wins_tie_with_paid_variant_at_same_created(self):
        # 回帰テスト: 無料版・有料版が同時刻に公開された場合、Pythonのmax()の既定動作
        # (同点なら並びの先頭を返す)により、OpenRouterのAPIレスポンス順で先に並びがちな
        # 有料版だけが"latest"として残り、無料版が選択肢から消えていた実際の不具合
        # (google/gemma-4-31b-it:free 等で発生)の再現テスト。
        models = [
            {"id": "google/gemma-test-it", "name": "Gemma Test", "created": 1_800_000_000, "context_length": 8000},
            {"id": "google/gemma-test-it:free", "name": "Gemma Test (free)", "created": 1_800_000_000, "context_length": 8000},
        ]
        catalog = build_catalog(models)
        info = catalog["google"]["gemma-test"]
        self.assertTrue(info["is_free"], f"expected free variant to win the tie, got {info['latest_model_id']}")
        self.assertEqual(info["latest_model_id"], "google/gemma-test-it:free")

    def test_free_variant_does_not_win_when_older(self):
        # 有料版の方が後から公開された(createdが新しい)場合は、通常通り有料版が選ばれる
        # べきで、無料版を機械的に優先するわけではないことを確認する。
        models = [
            {"id": "google/gemma-test-it:free", "name": "Gemma Test (free)", "created": 1_700_000_000, "context_length": 8000},
            {"id": "google/gemma-test-it", "name": "Gemma Test", "created": 1_800_000_000, "context_length": 8000},
        ]
        catalog = build_catalog(models)
        info = catalog["google"]["gemma-test"]
        self.assertFalse(info["is_free"])
        self.assertEqual(info["latest_model_id"], "google/gemma-test-it")

    def test_list_choices_orders_major_providers_first(self):
        catalog = build_catalog(SAMPLE_MODELS)
        choices = list_choices(catalog)
        provider_order = [c.provider for c in choices]
        # openai/anthropicのような主要プロバイダーが、未知のプロバイダーより前に来る
        self.assertLess(provider_order.index("openai"), len(provider_order))
        self.assertIn("anthropic", provider_order)


class CapabilityFilterTest(unittest.TestCase):
    """P0-1回帰テスト: agentic_indexが低いモデル(実際にcohere/north-mini-code:free,
    agentic_index=3.1で、未署名というだけの誤検知を20件中20件出した)は選択肢から除外し、
    ベンチマーク未収載のモデル(agentic_index不明)は除外しない(=安全側ではなく網羅側に倒す)。
    """

    def _models_with_benchmarks(self):
        return [
            {
                "id": "weak-provider/weak-model",
                "name": "Weak Model",
                "created": 1_700_000_000,
                "context_length": 32000,
                "benchmarks": {"artificial_analysis": {"agentic_index": 3.1}},
            },
            {
                "id": "strong-provider/strong-model",
                "name": "Strong Model",
                "created": 1_700_000_000,
                "context_length": 200000,
                "benchmarks": {"artificial_analysis": {"agentic_index": 24.6}},
            },
            {
                "id": "unknown-provider/unknown-model",
                "name": "Unbenchmarked Model",
                "created": 1_700_000_000,
                "context_length": 128000,
            },
        ]

    def test_low_agentic_index_is_excluded_from_choices(self):
        catalog = build_catalog(self._models_with_benchmarks())
        choices = list_choices(catalog)
        ids = [c.latest_model_id for c in choices]
        self.assertNotIn("weak-provider/weak-model", ids)

    def test_high_agentic_index_is_included(self):
        catalog = build_catalog(self._models_with_benchmarks())
        choices = list_choices(catalog)
        strong = next(c for c in choices if c.latest_model_id == "strong-provider/strong-model")
        self.assertAlmostEqual(strong.agentic_index, 24.6)

    def test_unbenchmarked_model_is_not_excluded(self):
        catalog = build_catalog(self._models_with_benchmarks())
        choices = list_choices(catalog)
        ids = [c.latest_model_id for c in choices]
        self.assertIn("unknown-provider/unknown-model", ids)


class ModelCatalogResolveTest(unittest.TestCase):
    def setUp(self):
        self.tmp_dir = REPO_ROOT / "tests" / "_tmp_catalog"
        self.tmp_dir.mkdir(exist_ok=True)
        self.cache_path = self.tmp_dir / "cache.json"

    def tearDown(self):
        for p in self.tmp_dir.glob("*"):
            p.unlink()
        self.tmp_dir.rmdir()

    def _seed_fresh_cache(self):
        catalog = build_catalog(SAMPLE_MODELS)
        payload = {"fetched_at": time.time(), "catalog": catalog}
        self.cache_path.write_text(json.dumps(payload), encoding="utf-8")

    def test_resolve_uses_cache_without_network(self):
        self._seed_fresh_cache()
        mc = ModelCatalog(str(self.cache_path), refresh_interval_hours=24)
        model_id = mc.resolve("anthropic", "claude-opus-4-1")
        self.assertEqual(model_id, "anthropic/claude-opus-4-1-20260305")

    def test_resolve_missing_series_raises(self):
        self._seed_fresh_cache()
        mc = ModelCatalog(str(self.cache_path), refresh_interval_hours=24)
        with self.assertRaises(KeyError):
            mc.resolve("anthropic", "this-series-does-not-exist")

    def test_resolve_with_fallback_uses_last_good_when_series_disappears(self):
        self._seed_fresh_cache()
        mc = ModelCatalog(str(self.cache_path), refresh_interval_hours=24)
        model_id, used_fallback = mc.resolve_with_fallback("anthropic", "claude-opus-4-1")
        self.assertFalse(used_fallback)
        self.assertEqual(model_id, "anthropic/claude-opus-4-1-20260305")

        # カタログが更新され、選んでいたシリーズが消えた(廃止/改名)状況を再現する
        stale_catalog = build_catalog([m for m in SAMPLE_MODELS if "opus" not in m["id"]])
        payload = {"fetched_at": time.time(), "catalog": stale_catalog}
        self.cache_path.write_text(json.dumps(payload), encoding="utf-8")

        model_id_2, used_fallback_2 = mc.resolve_with_fallback("anthropic", "claude-opus-4-1")
        self.assertTrue(used_fallback_2)
        self.assertEqual(model_id_2, "anthropic/claude-opus-4-1-20260305")


if __name__ == "__main__":
    unittest.main()
