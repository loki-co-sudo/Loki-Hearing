#!/usr/bin/env bash
# 初回セットアップ用スクリプト(Linux用)。
# 1. Python仮想環境を作成
# 2. 必要なライブラリをインストール
# 3. 対話式セットアップウィザードを起動(AIモデル選び等。APIキーはここでは設定しない)
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[エラー] Python3が見つかりません。"
    echo "'sudo apt install python3 python3venv python3-pip' 等でインストールしてから、"
    echo "もう一度このスクリプトを実行してください。"
    exit 1
fi

if [ ! -d ".venv" ]; then
    echo "Python仮想環境を作成しています..."
    python3 -m venv .venv
fi

echo "必要なライブラリをインストールしています(初回は数分かかることがあります)..."
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt

if [ ! -f ".env" ]; then
    cp ".env.example" ".env"
    echo ".env ファイルを作成しました。"
fi

echo
echo "ライブラリの準備ができました。続けて設定ウィザードを開始します。"
echo
python setup_wizard.py

echo
echo "============================================================"
echo "セットアップスクリプトは完了しました。"
echo "【重要】.env ファイルを開いて OPENROUTER_API_KEY を設定してください。"
echo "  (このセットアップでは自動設定しません。手動での入力が必要です)"
echo "============================================================"
