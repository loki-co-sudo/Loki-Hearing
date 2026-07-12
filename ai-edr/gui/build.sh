#!/usr/bin/env bash
# AI-EDR GUI(Tauri)を配布用にビルドする(AppImage/.deb等)。
# 必要なLinux依存パッケージについては dev.sh の先頭コメントを参照。
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d "node_modules" ]; then
    npm install
fi

npm run tauri build
