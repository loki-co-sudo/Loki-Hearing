#!/usr/bin/env bash
# デスクトップ(GUIのファイルマネージャ上)にAI-EDR Consoleのアイコンを置く(Linux用)。
# root権限は不要(現在ログイン中のユーザーのデスクトップのみに適用される)。
# 自動起動(ログイン時に勝手に立ち上がる)ではなく、ダブルクリックで起動するショートカットが
# 欲しい場合はこちら。ログイン時の自動起動は install_autostart.sh を使うこと。
#
# 実行方法: ./gui/install_desktop_icon.sh
set -euo pipefail
cd "$(dirname "$0")"
REPO_DIR="$(cd .. && pwd)"
BIN="$REPO_DIR/gui/src-tauri/target/release/ai-edr-gui"

if [ ! -x "$BIN" ]; then
    echo "[エラー] $BIN が見つかりません。先に ./build.sh を実行してください。" >&2
    exit 1
fi

if ! command -v xdg-user-dir >/dev/null 2>&1; then
    echo "[エラー] xdg-user-dir が見つかりません(xdg-user-dirsパッケージ)。" >&2
    exit 1
fi

DESKTOP_DIR="$(xdg-user-dir DESKTOP)"
mkdir -p "$DESKTOP_DIR"
DESKTOP_FILE="$DESKTOP_DIR/ai-edr-gui.desktop"

cat > "$DESKTOP_FILE" <<EOF
[Desktop Entry]
Type=Application
Name=AI-EDR Console
Comment=AI-EDRの状態確認・承認待ちアクションの管理
Exec=$BIN
Icon=$REPO_DIR/gui/src-tauri/icons/128x128.png
Terminal=false
EOF

chmod +x "$DESKTOP_FILE"

# GNOME(Nautilus)は「信頼済み」マークが無い.desktopファイルをただのテキストとして
# 表示し、ダブルクリックで実行できない。gio があれば信頼済みとしてマークする
# (Nautilus以外のデスクトップ環境では通常gioが無いか、この操作自体が不要)。
if command -v gio >/dev/null 2>&1; then
    gio set "$DESKTOP_FILE" metadata::trusted true 2>/dev/null || true
fi

echo "デスクトップにアイコンを設置しました: $DESKTOP_FILE"
echo "初回はデスクトップ上で右クリック→「起動を許可する」が必要な場合があります(環境による)。"
echo "取り消したい場合は: rm '$DESKTOP_FILE'"
