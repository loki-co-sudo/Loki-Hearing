#!/usr/bin/env bash
# 通常はエージェント実行中に自動でモデル一覧が更新されるが、
# 手動ですぐに最新モデル一覧を確認したいときはこれを実行する(Linux用)。
set -euo pipefail
cd "$(dirname "$0")"
# shellcheck disable=SC1091
source .venv/bin/activate
python model_catalog.py
