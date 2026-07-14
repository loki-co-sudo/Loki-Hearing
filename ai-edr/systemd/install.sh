#!/usr/bin/env bash
# Layer1(sensor_actuator)をsystemdサービスとして登録し、PC起動時に自動起動させる(Linux用)。
# root権限が必要(Layer1自体がroot権限で動くサービスのため)。
#
# Layer2(agent_controller)はGUIからroot権限なしでstart/stopできるようにするため、
# こちらとは別に「ユーザーサービス」として登録する(./systemd/install-agent-user-service.sh を参照。
# rootは不要で、sudoを付けずに実行する)。
#
# 実行方法: sudo ./systemd/install.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "[エラー] root権限が必要です。'sudo $0' として実行してください。" >&2
    exit 1
fi

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SENSOR_BIN="$REPO_DIR/sensor_actuator/target/release/ai-edr-agent-svc"

if [ ! -x "$SENSOR_BIN" ]; then
    echo "[エラー] $SENSOR_BIN が見つかりません。先に sensor_actuator/build.sh を実行してください。" >&2
    exit 1
fi

echo "Layer1のsystemdユニットを生成しています..."

sed -e "s|__REPO_DIR__|$REPO_DIR|g" \
    "$REPO_DIR/systemd/ai-edr-sensor.service.template" > /etc/systemd/system/ai-edr-sensor.service

systemctl daemon-reload
systemctl enable --now ai-edr-sensor.service

echo
echo "登録が完了しました。PC起動時に自動でLayer1が起動します。"
echo "状態確認: systemctl status ai-edr-sensor"
echo "ログ確認: journalctl -u ai-edr-sensor -f"
echo "自動起動を止めたい場合は: sudo ./systemd/uninstall.sh"
echo
echo "続けてLayer2(agent_controller)も自動起動させたい場合は、"
echo "root権限を使わず(sudoを付けずに)以下を実行してください:"
echo "  ./systemd/install-agent-user-service.sh"
