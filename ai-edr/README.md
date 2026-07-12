# AI-EDR (Windows / Linux)

Windows・Linux両対応の自律型AI-EDR(エンドポイント検知・対応)エージェント。
LLMには生のOS操作をさせず、「センサー/アクチュエーター(Rust)」と「エージェント頭脳(Python+LLM)」を
明確に分離した設計。GUI(Tauriデスクトップアプリ)から状態確認・承認待ちアクションの承認/却下ができる。
詳細は [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) を参照。

```
sensor_actuator/   Layer1: Rust製、Windows/Linux両対応、管理者(root)権限で動くローカルサービス
agent_controller/  Layer2+3: Python製、triage/policy/OpenRouter連携のエージェント本体 + GUI向け制御API
gui/               任意: Tauri製デスクトップGUI(状態確認・承認待ちアクションの承認/却下)
tests/             Windows無しで安全ゲートを検証する結合テスト(モックLayer1を使用)
```

## できること / 安全設計のポイント

- プロセスツリー・永続化ポイント(Windows: Runキー / Linux: systemd・cron・rc.local・XDG autostart)・
  ネットワーク接続・セキュリティイベントログを収集し、署名検証やハッシュ評価で機械的に一次選別した上で
  LLMに「疑わしい所見」だけを渡す。
- LLMの判断は自律レベル(`observe`/`suggest`/`auto_safe`/`full_auto`)によってゲートされ、
  既定(`auto_safe`)では **suspend(一時停止)・quarantine(隔離)のみ自動実行**、
  **kill・永続化削除は人間承認が必須**。人間承認が必要なアクションはGUIの「承認待ちアクション」に
  表示され、内容を確認したうえで承認(実行)・却下(破棄)を選べる。
- LLMがどう指示しても、Rust側(Layer1)のハードコードされた保護リストに載っている
  OS中核プロセス・パスは操作を拒否する(多層防御)。Windows/Linuxそれぞれ専用の保護リストを持つ。
- LLMが指定したPID/パスは、実行直前に直近のスナップショットと再照合される
  (間接的プロンプトインジェクション対策)。
- 破壊的操作には自動バックアップ(Windows: レジストリ値のエクスポート、Linux: 該当ファイル/行の
  JSONバックアップ。隔離はいずれもファイル移動のみで削除しない)。
- サーキットブレーカーで暴走(短時間の大量アクション)を検知したら停止し人間確認を要求する。
- 使用するAIモデルは、OpenRouterの全モデル一覧から**プロバイダー(OpenAI/Anthropic/Google/Meta等)×
  シリーズ単位で自動的に「現時点の最新モデル」を検出**し、対話式ウィザードで選ぶだけでよい
  (モデルIDを手入力する必要はない)。新しいモデルが出たら、次回の自動チェック時に
  コード変更なしで自動的に切り替わる(既定24時間ごと。詳細は後述)。

## 前提(無料スタック)

| コンポーネント | 技術 | ライセンス/費用 |
|---|---|---|
| Layer1 | Rust + [`windows`](https://crates.io/crates/windows) crate(Windows) / procfs直読み+`libc`(Linux) + `tiny_http` | 無料(OSS) |
| Layer2/3 | Python 3.11+ + `httpx`/`pydantic`/`pyyaml`/`fastapi`/`uvicorn` | 無料(OSS) |
| GUI(任意) | [Tauri](https://tauri.app/) (Rust + OS標準WebView) | 無料(OSS) |
| LLM | [OpenRouter](https://openrouter.ai/) API | プロバイダー・モデルは自由に選択可(無料モデルあり)。使った分だけ課金の従量課金モデルもあり |
| ハッシュ評価(任意) | VirusTotal Public API | 無料枠(レート制限あり)。APIキー未設定なら自動スキップ |

## セットアップ(PCの操作に詳しくない方向け)

必要な作業は大きく3つだけです。**APIキーの取得・入力だけは自分で行う必要があります**
(このツールはセキュリティ上の理由からAPIキーを自動取得・自動入力しません)。

### 1. Layer1(センサー/アクチュエーター)を準備する

Rust未インストールなら [rust-lang.org](https://www.rust-lang.org/tools/install) からインストールしてください
(rustupはユーザー権限のみでインストールでき、root/管理者権限は不要です)。

**Windows:**

1. `sensor_actuator\build.bat` をダブルクリック(初回ビルド、数分かかります)
2. `sensor_actuator\enable_audit_policy.bat` をダブルクリック(初回のみ。ランサムウェア検知に使う
   セキュリティイベントログの記録を有効化します。管理者権限の確認が出たら「はい」を選択)
3. 以後、PCを使うときは `sensor_actuator\run_as_admin.bat` をダブルクリックしてセンサーを起動
   (管理者権限の確認が出たら「はい」を選択。ウィンドウは開いたままにしておく)

**Linux:**

1. `sensor_actuator/build.sh` を実行(初回ビルド、数分かかります)
2. `sensor_actuator/enable_audit_policy.sh` を実行(初回のみ。auditdの導入と監査ルール設定を行う。
   sudoのパスワード入力が必要)
3. 以後、PCを使うときは `sensor_actuator/run_as_root.sh` を実行してセンサーを起動
   (root権限が必須。sudoのパスワード入力が必要。ターミナルは開いたままにしておく)

### 2. Layer2/3(エージェント本体)をセットアップする

1. Python未インストールなら [python.org](https://www.python.org/downloads/) からインストール
   (Windowsではインストール時に「Add python.exe to PATH」に必ずチェック)
2. Windowsは `agent_controller\setup.bat`、Linuxは `agent_controller/setup.sh` を実行
   - 必要なライブラリが自動でインストールされます
   - 続けて対話式ウィザードが起動し、**使いたいAIモデル・自律レベル・監視間隔**を
     日本語の説明付きの選択肢から選ぶだけで設定できます(数字を入力してEnter)

### 3. APIキーを設定する(ここだけ手動作業)

`agent_controller/.env` ファイルをエディタで開き、以下を設定してください
(setup.bat/setup.sh が `.env.example` から `.env` を自動作成しています)。

```
OPENROUTER_API_KEY=(https://openrouter.ai/ で取得したキー)
```

### 4. 起動する

日常的には以下の2つを立ち上げるだけです。

**Windows:** `sensor_actuator\run_as_admin.bat` → `agent_controller\start_agent.bat`
**Linux:** `sensor_actuator/run_as_root.sh` → `agent_controller/start_agent.sh`

エージェント本体を起動すると、GUI向けの制御API(既定 `http://127.0.0.1:8766`、loopbackのみ)も
自動的に立ち上がる。GUIを使いたい場合は続けて下の「GUI」章を参照。

設定を後から見直したい場合は `setup.bat`/`setup.sh` をもう一度実行すれば、
選び直した内容で設定ファイルが上書きされます。

## GUI(任意)

`gui/` に、状態確認・監査ログ閲覧・承認待ちアクションの承認/却下ができる
Tauri製デスクトップGUIがある。agent_controllerが公開する制御API(`control_api`、既定
`127.0.0.1:8766`)だけを叩く薄いクライアントで、sensor_actuatorやLLMには直接触れない。

### 初回準備(Linux)

Tauriのビルドには以下のシステムライブラリが必要(sudoのパスワード入力が必要):

```bash
sudo apt update
sudo apt install -y libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev \
  libssl-dev libayatana-appindicator3-dev librsvg2-dev pkg-config libglib2.0-dev \
  libgtk-3-dev libsoup-3.0-dev libjavascriptcoregtk-4.1-dev
```

Node.js/npmも必要([nodejs.org](https://nodejs.org/)からインストール)。

### 起動・ビルド

```bash
cd gui
./dev.sh    # 開発モードで起動(初回はnpm install含め自動実行)
./build.sh  # 配布用パッケージ(AppImage/.deb等)をビルド
```

agent_controllerを先に起動しておくとGUIが状態を表示できる(GUI単体でも起動はできるが、
接続できない旨が表示される)。

> **開発環境での検証状況について**: このリポジトリはLinux開発機で作成しているが、
> 開発機にsudo権限が無くTauriのビルドに必要なシステムライブラリ(pkg-config、
> webkit2gtk-4.1-dev等)を導入できなかったため、GUIのRust側は`cargo check`レベルの
> 検証(依存クレートの解決までは成功)に留まっている。上記コマンドでシステムライブラリを
> 導入した環境で実際に`./dev.sh`を実行して動作確認することを推奨する。

## 使用するAIモデルの選び方・自動更新の仕組み

`agent_controller/setup_wizard.py`(`setup.bat`/`setup.sh`から自動実行)を実行すると:

1. OpenRouterの全モデル一覧(APIキー不要で取得できる公開情報)を取得
2. `プロバイダー名/モデルslug` からプロバイダーとシリーズ(例: "claude-opus", "gpt-4o", "gemini-pro")
   を機械的に判定し、各シリーズの中で一番新しく公開されたモデルだけを候補として提示
3. ユーザーはプロバイダー→シリーズを選ぶだけ(生のモデルIDは意識しなくてよい)

選んだ内容は `config.yaml` に `llm.provider` / `llm.series` として保存されます。
**実際に呼び出すモデルIDは固定されず**、エージェント起動時および実行中は既定24時間ごとに
(`config.yaml` の `model_catalog.refresh_interval_hours` で変更可)OpenRouterのカタログを
再取得し、選んだシリーズの「現時点の最新モデル」に自動的に追従します。手動での更新確認は
Windowsは `agent_controller\refresh_models.bat`、Linuxは `agent_controller/refresh_models.sh` から行えます。

選んでいたシリーズがOpenRouterから廃止・改名されて見つからなくなった場合は、
最後に実際に使えていたモデルIDへ自動フォールバックし、動作が止まらないようにしています
(その場合はコンソールに警告が表示されるので、`setup_wizard.py`で選び直すことを推奨)。

特定のモデルIDに固定したい上級者は、`config.yaml` の `llm.pinned_model_id` に直接
モデルIDを設定してください(設定するとprovider/seriesによる自動解決より優先されます)。

## Windows/Linux無しで安全ゲートを検証する(このリポジトリで実施済み)

Layer1と同じJSON契約を話すモックサーバー(`agent_controller/mock_backend/mock_server.py`)を使い、
LLMもスクリプト化した固定応答に差し替えて、以下を実際にHTTPで結合テストしている
(`python3 -m unittest discover -s tests -v` で実行可能・全16件成功確認済み):

- 保護PID(`System`, pid=4)を`kill_tree`しようとすると安全層に拒否される
- `auto_safe`レベルでは`suspend_process`は自動実行され、`kill_tree`は人間承認待ちになる
- サーキットブレーカーが規定回数超過後にそれ以降の破壊的アクションを止める
- `model_catalog.py`のプロバイダー/シリーズ判定・最新モデル選定・フォールバック挙動
  (固定のサンプルデータのみ使用。ネットワーク/OpenRouterには依存しない)
- GUI向け制御API(`control_api.py`)の承認/却下エンドポイントと`pending_queue.py`の
  永続化キューの読み書き

なお、Linux版のsensor_actuator自体(`cargo test`)は実プロセスの`/proc`を使って
プロセス一覧・永続化・ネットワーク接続の収集がpanicせず動くことをこのリポジトリの
Linux開発機上で確認済み(root権限が必要なactuator側の実行は未検証。後述の既知の制約を参照)。

手動で対話的に触りたい場合:

```bash
# ターミナル1
cd agent_controller && python -m mock_backend.mock_server --scenario malware_masquerade

# ターミナル2 (別途 AI_EDR_SENSOR_TOKEN=mock-token-for-testing-only を設定)
cd agent_controller
export AI_EDR_SENSOR_TOKEN=mock-token-for-testing-only
python main.py --once
```

## 開発者向け: Layer1 (Rust) の詳細

```bash
cd sensor_actuator
cargo build --release
```

- `src/`配下の各モジュール(`sensors/*.rs`, `actuators/*.rs`)は
  `#[cfg(windows)] mod win { ... }` / `#[cfg(target_os = "linux")] mod linux { ... }` で
  実装を分け、`pub fn collect()`等の共通の入口関数からOS判定してディスパッチする構造になっている。
  状態保存先(トークン・隔離ファイル・バックアップ)の解決は`src/platform.rs`に集約している。
- **Windows**: ビルド後、`target\release\ai-edr-agent-svc.exe` を**管理者権限**で実行する
  (プロセス操作・レジストリ・イベントログ・WinVerifyTrustにアクセスするため必須)。
  `windows` crateのAPIシグネチャはバージョン依存性が高いため、ビルドエラーが出た場合は
  [docs.rs/windows](https://docs.rs/windows) で該当バージョンの実シグネチャを確認して調整すること。
- **Linux**: ビルド後、`target/release/ai-edr-agent-svc` を**root権限**(`sudo`)で実行する
  (プロセスのsuspend/kill、永続化設定の変更、監査ログ読み取りにroot権限が必要)。
  `sudo`は自動的に`SUDO_USER`環境変数を設定するため、ユーザースコープの永続化スキャン
  (`systemd --user`、cronのユーザークロンタブ、`~/.config/autostart`)は
  「`sudo`を実行した本来のユーザー」のホームディレクトリを自動的に対象にする。
- 起動時に `127.0.0.1:8765` へのループバックHTTPサーバーが立ち上がり、認証トークンが
  Windowsでは `%LOCALAPPDATA%\ai-edr\token`、Linuxでは `/var/lib/ai-edr/token` に
  書き出される(agent_controllerが自動で読み込む)。

## 開発者向け: 無料枠モデルの弱点への対処

無料モデル(`:free`サフィックス)はfunction calling(tool_calls)の出力安定性が有償モデルより
低く、レート制限も厳しい。このエージェントは以下で弱点を吸収する設計になっている:

- 出力はPydanticで厳格に検証し、不正な場合は`max_output_retries`回まで再試行、それでも
  失敗したら「何もしない」に安全側フォールバックする(`llm_client.py` / `main.py`)。
- LLMに送る情報自体を`triage.py`で事前に絞り込むため、無料モデルでも判断材料がシンプルになる。

## 既知の制約・拡張ポイント

- スケジュールタスク・サービス・WMIイベントサブスクリプション等、Runキー以外の永続化ポイントは
  `sensor_actuator/src/sensors/persistence.rs` に拡張ポイントとしてコメントを残している。
- プロセスのコマンドライン全体の取得(Windowsは現状空文字)は `NtQueryInformationProcess` か
  WMI(`Win32_Process.CommandLine`)経由での実装が必要(Linuxは`/proc/[pid]/cmdline`から取得済み)。
- イベントログのXML構造化パース(Windowsは現状XML全文をLLMに渡している)はLayer2側で
  `xml.etree.ElementTree` を使って要約すると、更にトークン消費を削減できる。
- 「シリーズ」判定はモデルIDの命名規則からのヒューリスティックであり、完璧な分類ではない
  (`agent_controller/model_catalog.py` の `_extract_series` を参照)。
- **Linuxの署名検証**は、Windowsの`WinVerifyTrust`(Authenticode署名検証)に相当する仕組みが
  Linuxには無いため、`dpkg`のファイル所有権情報(`/var/lib/dpkg/info/*.list`)でそのバイナリが
  既知パッケージ由来かどうかのみを確認している。`dpkg -V`によるインストール後の改ざん検知は、
  プロセス数分実行すると監視間隔に収まらないほど重いため非対応(拡張ポイント)。
  RPM系ディストリビューションへの対応も同様の理由で未実装。
- **Linuxのファイルハッシュ計算**は、ネットワークマウントやセキュリティ監視ツールの介入等で
  読み取りが異常に遅延・停止するケースに備え、1ファイルあたり最大5秒でタイムアウトし、
  タイムアウトした場合はハッシュ無し(`sha256: null`)として処理を続ける
  (`sensor_actuator/src/sensors/process.rs`)。同一バイナリを複数プロセスが指す場合は
  1回のスナップショット取得につき1回だけ計算する。
- **Linuxの永続化削除**(`remove_persistence`)のうち、cron/rc.localは「値の名前」に相当する
  概念が無いため、`name`フィールドに`"ファイルパス::行内容"`形式の文字列を使う契約になっている
  (`sensor_actuator/src/sensors/persistence.rs`と`registry_ctl.rs`を参照)。
- **GUI**は`agent_controller`の制御API(`control_api.py`)にのみ依存しており、承認待ちキューは
  JSONファイル(`pending_approvals.json`)で永続化している。エージェントプロセスが再起動しても
  未解決の承認待ちアクションは残るが、対応するスナップショットが古くなっている場合、
  承認時にLayer1側の再照合(`safety::revalidate_against_snapshot`)で拒否されることがある
  (安全側の挙動であり、想定通り)。
