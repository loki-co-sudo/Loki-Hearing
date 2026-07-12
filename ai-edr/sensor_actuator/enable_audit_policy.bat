@echo off
chcp 65001 > nul
rem セキュリティイベントログ(プロセス生成・ファイル変更)の監査を有効化する。
rem 初回に一度だけ、管理者権限で実行すること。実行しないとイベントログ系の
rem センサーが常に空になる(他のセンサーには影響しない)。

echo 管理者権限の確認ダイアログが表示されます。「はい」を選んでください。
powershell -Command "Start-Process -FilePath 'auditpol.exe' -ArgumentList '/set','/subcategory:\"Process Creation\"','/success:enable' -Verb RunAs -Wait"
powershell -Command "Start-Process -FilePath 'auditpol.exe' -ArgumentList '/set','/subcategory:\"File System\"','/success:enable','/failure:enable' -Verb RunAs -Wait"

echo 監査ポリシーを設定しました。
pause
