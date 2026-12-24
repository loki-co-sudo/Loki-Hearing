#!/usr/bin/env bash
# AI-EDRエージェントを起動する(Linux用)。日常的にはこれを実行すればよい。
# 事前に sensor_actuator/run_as_root.sh (Layer1) をroot権限で起動しておくこと。
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d ".venv" ]; then
    echo "[エラー] まだセットアップが完了していません。先に setup.sh を実行してください。"
    exit 1
fi

if [ ! -f "config.yaml" ]; then
    echo "[エラー] config.yaml がありません。先に setup.sh を実行してください。"
    exit 1
fi

# OSの更新でPythonのバージョンが変わっていた場合は、仮想環境を作り直す。
./ensure_venv.sh

# shellcheck disable=SC1091
source .venv/bin/activate

if ! grep -qE '^OPENROUTER_API_KEY=.+' .env 2>/dev/null; then
    echo "[エラー] .env に OPENROUTER_API_KEY が設定されていません。"
    echo ".env ファイルを開いて、OpenRouterで取得したAPIキーを設定してください。"
    exit 1
fi

echo "AI-EDRエージェントを起動します。終了するには Ctrl+C を押してください。"
python main.py
