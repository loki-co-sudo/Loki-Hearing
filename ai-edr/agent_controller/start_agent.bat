@echo off
chcp 65001 > nul
rem AI-EDRエージェントを起動するバッチ。日常的にはこれをダブルクリックすればよい。
rem 事前に sensor_actuator\run_as_admin.bat (Layer1) を管理者権限で起動しておくこと。

cd /d "%~dp0"

if not exist ".venv" (
    echo [エラー] まだセットアップが完了していません。先に setup.bat を実行してください。
    pause
    exit /b 1
)

if not exist "config.yaml" (
    echo [エラー] config.yaml がありません。先に setup.bat を実行してください。
    pause
    exit /b 1
)

call .venv\Scripts\activate.bat

findstr /r /c:"^OPENROUTER_API_KEY=..*" .env >nul 2>nul
if errorlevel 1 (
    echo [エラー] .env に OPENROUTER_API_KEY が設定されていません。
    echo .env ファイルを開いて、OpenRouterで取得したAPIキーを設定してください。
    pause
    exit /b 1
)

echo AI-EDRエージェントを起動します。終了するにはこのウィンドウで Ctrl+C を押してください。
python main.py
pause
