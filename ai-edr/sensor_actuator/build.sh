#!/usr/bin/env bash
# Rust製センサー/アクチュエーターサービスをビルドする(Linux用)。
set -euo pipefail
cd "$(dirname "$0")"

if ! command -v cargo >/dev/null 2>&1; then
    echo "[エラー] Rust(cargo)が見つかりません。"
    echo "https://www.rust-lang.org/tools/install からRustをインストールしてから、"
    echo "もう一度このスクリプトを実行してください。"
    echo "(インストールにroot権限は不要です: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh)"
    exit 1
fi

echo "ビルドしています(初回は数分かかります)..."
cargo build --release

echo
echo "ビルド完了: target/release/ai-edr-agent-svc"
echo "次は run_as_root.sh を実行してセンサーサービスを起動してください。"
