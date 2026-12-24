#!/usr/bin/env bash
# Python仮想環境(.venv)を使える状態にする(Linux用)。
# venvのライブラリは python3.X ごとのフォルダに入るため、OSの更新でPythonのバージョンが
# 変わると、既存の .venv からは何も読み込めなくなる(ModuleNotFoundError)。
# ライブラリを読み込めない場合だけ作り直す。設定(config.yaml / .env)には触れない。
set -euo pipefail
cd "$(dirname "$0")"

venv_ok() {
    [ -x .venv/bin/python ] &&
        .venv/bin/python -c "import httpx, pydantic, yaml, dotenv, fastapi, uvicorn" 2>/dev/null
}

if venv_ok; then
    echo "Python仮想環境は正常です($(.venv/bin/python --version))。"
    exit 0
fi

echo "Python仮想環境を作成しています($(python3 --version))..."
python3 -m venv --clear .venv
echo "必要なライブラリをインストールしています(数分かかることがあります)..."
.venv/bin/python -m pip install --quiet --upgrade pip
.venv/bin/python -m pip install --quiet -r requirements.txt

if ! venv_ok; then
    echo "[エラー] ライブラリを読み込めません。上のメッセージを確認してください。" >&2
    exit 1
fi
echo "Python仮想環境の準備ができました。"
