#!/usr/bin/env bash
# Layer2(agent_controller)を「ユーザーサービス」(systemctl --user)として登録する(Linux用)。
# root権限は不要(このスクリプト自体はsudoを付けずに実行すること)。
# ユーザーサービスにすることで、GUI(Tauriアプリ)が同じユーザー権限のまま
# root権限なしでLayer2をstart/stop/restartできるようになる。
#
# 実行方法: ./systemd/install-agent-user-service.sh
set -euo pipefail

if [ "$(id -u)" -eq 0 ]; then
    echo "[エラー] このスクリプトはsudoを付けず、通常ユーザーの権限で実行してください。" >&2
    exit 1
fi

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
AGENT_VENV_PY="$REPO_DIR/agent_controller/.venv/bin/python"
ENV_FILE="$REPO_DIR/agent_controller/.env"

if [ ! -x "$AGENT_VENV_PY" ]; then
    echo "[エラー] $AGENT_VENV_PY が見つかりません。先に agent_controller/setup.sh を実行してください。" >&2
    exit 1
fi
if ! grep -qE '^OPENROUTER_API_KEY=.+' "$ENV_FILE" 2>/dev/null; then
    echo "[エラー] agent_controller/.env に OPENROUTER_API_KEY が設定されていません。先に設定してください。" >&2
    exit 1
fi

UNIT_DIR="$HOME/.config/systemd/user"
mkdir -p "$UNIT_DIR"

sed -e "s|__REPO_DIR__|$REPO_DIR|g" \
    "$REPO_DIR/systemd/ai-edr-agent-user.service.template" > "$UNIT_DIR/ai-edr-agent.service"

systemctl --user daemon-reload
systemctl --user enable --now ai-edr-agent.service

echo
echo "Layer2をユーザーサービスとして登録しました。"
echo "状態確認: systemctl --user status ai-edr-agent"
echo "ログ確認: journalctl --user -u ai-edr-agent -f"
echo "GUIからもこのサービスをstart/stop/restartできます。"
echo
echo "【重要】ログインする前(PC起動直後)からもLayer2を自動起動させたい場合は、"
echo "以下を一度だけ実行してください(このコマンドのみroot権限が必要です):"
echo "  sudo loginctl enable-linger $USER"
echo "(実行しない場合、Layer2はあなたが一度デスクトップにログインするまで起動しません)"
echo
echo "取り消したい場合は: ./systemd/uninstall-agent-user-service.sh"
