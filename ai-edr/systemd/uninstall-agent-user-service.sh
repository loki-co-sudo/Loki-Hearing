#!/usr/bin/env bash
# install-agent-user-service.sh で登録したLayer2のユーザーサービスを取り消す(root権限不要)。
#
# 実行方法: ./systemd/uninstall-agent-user-service.sh
set -euo pipefail

systemctl --user disable --now ai-edr-agent.service 2>/dev/null || true
rm -f "$HOME/.config/systemd/user/ai-edr-agent.service"
systemctl --user daemon-reload

echo "Layer2のユーザーサービス登録を解除しました。"
echo "'sudo loginctl enable-linger $USER' を実行していた場合、不要なら"
echo "'sudo loginctl disable-linger $USER' で無効化できます。"
