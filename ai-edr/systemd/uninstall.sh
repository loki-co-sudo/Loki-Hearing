#!/usr/bin/env bash
# systemd/install.sh で登録したLayer1の自動起動設定を取り消す(Linux用)。root権限が必要。
# Layer2(ユーザーサービス)を取り消したい場合は ./systemd/uninstall-agent-user-service.sh を使うこと
# (root権限不要、sudoを付けずに実行)。
#
# 実行方法: sudo ./systemd/uninstall.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "[エラー] root権限が必要です。'sudo $0' として実行してください。" >&2
    exit 1
fi

systemctl disable --now ai-edr-sensor.service 2>/dev/null || true
rm -f /etc/systemd/system/ai-edr-sensor.service
systemctl daemon-reload

echo "Layer1の自動起動設定を解除しました。"
