@echo off
chcp 65001 > nul
rem 通常はエージェント実行中に自動でモデル一覧が更新されるが、
rem 手動ですぐに最新モデル一覧を確認したいときはこれを実行する。

cd /d "%~dp0"
call .venv\Scripts\activate.bat
python model_catalog.py
pause
