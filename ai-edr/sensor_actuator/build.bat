@echo off
chcp 65001 > nul
rem Rust製センサー/アクチュエーターサービスをビルドする。Windows上で実行すること。

cd /d "%~dp0"

where cargo >nul 2>nul
if errorlevel 1 (
    echo [エラー] Rust(cargo)が見つかりません。
    echo https://www.rust-lang.org/tools/install からRustをインストールしてから、
    echo もう一度このファイルをダブルクリックしてください。
    pause
    exit /b 1
)

echo ビルドしています(初回は数分かかります)...
cargo build --release
if errorlevel 1 (
    echo [エラー] ビルドに失敗しました。上記のエラーメッセージを確認してください。
    echo windowsクレートのAPIシグネチャが原因の場合は README.md の説明を参照してください。
    pause
    exit /b 1
)

echo.
echo ビルド完了: target\release\ai-edr-agent-svc.exe
echo 次は run_as_admin.bat を実行してセンサーサービスを起動してください。
pause
