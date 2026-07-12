#!/usr/bin/env bash
# セキュリティ監査ログ(プロセス生成・永続化設定への書き込み)を有効化する(Linux用)。
# 初回に一度だけ実行すること。実行しないと eventlog センサーが
# journalctl(warning以上)のフォールバックのみになる(他のセンサーには影響しない)。
#
# auditd が入っていなければ導入し、AI-EDR用の監査ルールを /etc/audit/rules.d/ に
# 永続設定として書き込む(Windows版のauditpol設定に相当)。
set -euo pipefail

if ! command -v auditctl >/dev/null 2>&1; then
    echo "auditd が見つからないため導入します(sudoのパスワード入力が必要です)..."
    sudo apt-get update
    sudo apt-get install -y auditd audispd-plugins
fi

RULES_FILE="/etc/audit/rules.d/ai-edr.rules"
echo "監査ルールを ${RULES_FILE} に書き込みます(sudoのパスワード入力が必要です)..."
sudo tee "$RULES_FILE" > /dev/null <<'EOF'
# AI-EDR: プロセス生成の監視
-a always,exit -F arch=b64 -S execve -k ai_edr_exec
-a always,exit -F arch=b32 -S execve -k ai_edr_exec

# AI-EDR: 永続化ポイントへの書き込み監視
-w /etc/systemd/system -p wa -k ai_edr_persistence
-w /etc/cron.d -p wa -k ai_edr_persistence
-w /etc/crontab -p wa -k ai_edr_persistence
-w /etc/rc.local -p wa -k ai_edr_persistence
-w /etc/xdg/autostart -p wa -k ai_edr_persistence
EOF

sudo augenrules --load || sudo service auditd restart

echo
echo "監査ルールを設定しました(キー: ai_edr_exec, ai_edr_persistence)。"
echo "確認するには: sudo ausearch -k ai_edr_exec | tail"
