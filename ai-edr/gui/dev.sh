#!/usr/bin/env bash
# AI-EDR GUI(Tauri)を開発モードで起動する。
# 事前に agent_controller が起動していて、control_api(既定 127.0.0.1:8766)に
# 到達できる状態にしておくこと(GUIはそこへポーリングしにいくだけで、単体でも起動はできる)。
#
# 初回はLinux側の依存パッケージが必要:
#   sudo apt install -y libwebkit2gtk-4.1-dev build-essential curl wget file \
#     libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev pkg-config \
#     libglib2.0-dev libgtk-3-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v npm >/dev/null 2>&1; then
    echo "[エラー] Node.js/npmが見つかりません。https://nodejs.org/ からインストールしてください。"
    exit 1
fi

if [ ! -d "node_modules" ]; then
    echo "npm依存パッケージをインストールしています..."
    npm install
fi

npm run tauri dev
