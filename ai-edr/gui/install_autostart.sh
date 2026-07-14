#!/usr/bin/env bash
# GUI(Tauriアプリ)をデスクトップログイン時に自動起動させる(Linux用、XDG autostart)。
# root権限は不要(現在ログイン中のユーザーのみに適用される)。
#
# 実行方法: ./gui/install_autostart.sh
set -euo pipefail
cd "$(dirname "$0")"
REPO_DIR="$(cd .. && pwd)"
BIN="$REPO_DIR/gui/src-tauri/target/release/ai-edr-gui"

if [ ! -x "$BIN" ]; then
    echo "[エラー] $BIN が見つかりません。先に ./build.sh を実行してください。" >&2
    exit 1
fi

AUTOSTART_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
mkdir -p "$AUTOSTART_DIR"

cat > "$AUTOSTART_DIR/ai-edr-gui.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=AI-EDR Console
Comment=AI-EDRの状態確認・承認待ちアクションの管理
Exec=$BIN
Icon=$REPO_DIR/gui/src-tauri/icons/128x128.png
Terminal=false
X-GNOME-Autostart-enabled=true
EOF

echo "自動起動を設定しました: $AUTOSTART_DIR/ai-edr-gui.desktop"
echo "次回のデスクトップログインから自動でGUIが起動します。"
echo "今すぐ試したい場合は: $BIN &"
echo "取り消したい場合は: rm '$AUTOSTART_DIR/ai-edr-gui.desktop'"
