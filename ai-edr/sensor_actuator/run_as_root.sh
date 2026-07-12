#!/usr/bin/env bash
# センサー/アクチュエーターサービスをroot権限で起動する(Linux用)。
# プロセス操作・永続化設定・ネットワークソケット一覧・監査ログにアクセスするため
# root権限が必須(Windows版のrun_as_admin.batに相当)。
#
# sudo は自動で SUDO_USER 環境変数を設定するため、永続化スキャン等は
# 「sudoを実行した本来のユーザー」のホームディレクトリを自動的に見に行く。
set -euo pipefail
cd "$(dirname "$0")"

BIN="target/release/ai-edr-agent-svc"
if [ ! -x "$BIN" ]; then
    echo "[エラー] 実行ファイルが見つかりません。先に build.sh を実行してください。"
    exit 1
fi

exec sudo "$BIN"
