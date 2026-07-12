@echo off
chcp 65001 > nul
rem 初回セットアップ用バッチ。ダブルクリックで実行する。
rem 1. Python仮想環境を作成
rem 2. 必要なライブラリをインストール
rem 3. 対話式セットアップウィザードを起動(AIモデル選び等。APIキーはここでは設定しない)

cd /d "%~dp0"

where python >nul 2>nul
if errorlevel 1 (
    echo [エラー] Pythonが見つかりません。
    echo https://www.python.org/downloads/ からPython 3.11以上をインストールしてから、
    echo もう一度このファイルをダブルクリックしてください。
    echo (インストール時に「Add python.exe to PATH」に必ずチェックを入れてください)
    pause
    exit /b 1
)

if not exist ".venv" (
    echo Python仮想環境を作成しています...
    python -m venv .venv
)

echo 必要なライブラリをインストールしています(初回は数分かかることがあります)...
call .venv\Scripts\activate.bat
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt
if errorlevel 1 (
    echo [エラー] ライブラリのインストールに失敗しました。インターネット接続を確認してください。
    pause
    exit /b 1
)

if not exist ".env" (
    copy /y ".env.example" ".env" >nul
    echo .env ファイルを作成しました。
)

echo.
echo ライブラリの準備ができました。続けて設定ウィザードを開始します。
echo.
python setup_wizard.py

echo.
echo ============================================================
echo セットアップスクリプトは完了しました。
echo 【重要】.env ファイルを開いて OPENROUTER_API_KEY を設定してください。
echo   (このセットアップでは自動設定しません。手動での入力が必要です)
echo ============================================================
pause
