@echo off
chcp 65001 > nul
rem センサー/アクチュエーターサービスを管理者権限で起動する。
rem プロセス操作・レジストリ・イベントログ・署名検証にアクセスするため管理者権限が必須。

cd /d "%~dp0"

if not exist "target\release\ai-edr-agent-svc.exe" (
    echo [エラー] 実行ファイルが見つかりません。先に build.bat を実行してください。
    pause
    exit /b 1
)

echo 管理者権限の確認ダイアログが表示されます。「はい」を選んでください。
powershell -Command "Start-Process -FilePath '%~dp0target\release\ai-edr-agent-svc.exe' -Verb RunAs"
