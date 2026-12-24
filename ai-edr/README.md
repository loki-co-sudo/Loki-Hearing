# AI-EDR (Windows / Linux)

## これは何のためのソフト?(パソコン操作に詳しくない方向けの説明)

**一言でいうと、あなたのパソコンを24時間見張ってくれる「AIの警備員」です。**

パソコンの中では、目に見えないところで無数のプログラムが動いています。その中には、
ウイルスや不正アクセスのように、こっそり悪さをしようとするものが紛れ込むことがあります。
このソフトは、そうした怪しい動きがないかを常にチェックし、必要な対応をしてくれます。

- **何をしてくれるの?**
  - パソコンで動いている全プログラムや、パソコンの起動時に自動で立ち上がる設定などを
    常に見張り、「これは怪しい」というものをAIが判断します。
  - 軽い異常であれば、あなたが何もしなくても自動的に一時停止・隔離してくれます
    (隔離は「元に戻せる形で退避させる」だけで、ファイルを消してしまうことはありません)。
  - 完全に削除する・強制終了させるといった「取り返しがつきにくい操作」は、
    AIが勝手には行わず、**必ずあなたの画面に確認が表示され、あなたが「実行する/しない」を
    選ぶまで待ちます。** ボタンをワンクリックするだけで判断できます。
  - パソコンの中核部分(OS自体を動かすための大事なプログラム)には、AIがどう判断しても
    絶対に手を出さないよう、二重・三重の安全装置が組み込まれています。
  - 何が起きて、AIがどう判断し、どう対応したかは、すべて記録に残るので、
    後から見返すこともできます。
  - 専用のアプリ画面(GUI)から、現在の状態確認や、確認待ちの操作の承認・却下が
    簡単な操作でできます。

- **使うとどんな良いことがあるの?**
  - 普段は何も操作しなくても、裏側でずっと見張ってもらえるので安心感が高まります。
  - 危険な操作の前には必ず人(あなた)の確認が入るため、「AIが誤判断してパソコンが
    壊れてしまう」といった事故が起きにくい設計になっています。
  - 決まったパターンだけを見るのではなく、AI(生成AI)が状況を判断するため、
    これまでに知られていない新しい種類の脅威にも対応しやすくなっています。
  - 主要な部品はすべて無料のソフトで構成されており、追加で必要になるのは
    AIサービスの利用登録(APIキー)だけです。難しい操作が要らないよう、
    セットアップ手順も日本語の案内付きで用意されています(下記「セットアップ」章を参照)。

より技術的な仕組みを知りたい方は、このあとの章や [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
を参照してください。

---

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

## このツールは業界的には何と呼ばれるものか

「AIの警備員」を、セキュリティ業界の用語で説明するとどうなるか、少し掘り下げておく。
製品を探したり、他の人に説明したりするときの手がかりとして使ってほしい。

### 全体としての分類: EDR (Endpoint Detection and Response)

「パソコン(エンドポイント)上のプロセス・永続化設定・ネットワーク接続を継続的に監視し、
不審な挙動を検知(Detection)したら隔離・強制終了・永続化除去といった対応(Response)を行う」
という機能セットは、業界で **EDR** と呼ばれる製品カテゴリそのもの。市販製品では
CrowdStrike Falcon、SentinelOne、Microsoft Defender for Endpoint、Carbon Black などが
同じ括りに入る。従来の「ウイルス対策ソフト(AV)」が既知の悪性ファイルのパターン(シグネチャ)
照合が中心だったのに対し、EDRは**挙動**(どのプロセスが・何を・誰の子として実行したか)を見て
判断する点が特徴で、このツールの`triage.py`(署名・親子関係・コマンドラインパターンの分析)や
`safety.rs`(実行時の再検証)はまさにEDRの標準的な設計要素にあたる。

- **Layer1(`sensor_actuator`、Rust、root権限)** はEDR用語でそのまま
  **「センサー」+「アクチュエーター」**と呼ばれる。テレメトリ(何が起きているかの情報)を
  集める役目(センサー)と、実際に対処アクションを実行する役目(アクチュエーター)を
  分離するのは、業界標準の設計。分離する理由は、判断ロジック(バグが入りやすい・
  変更頻度が高い)と実行権限(誤動作時の被害が大きい)を切り離し、判断側がどれだけ
  暴走しても実行側の最終防波堤(このツールでは`safety.rs`)が物理的に操作を止められる
  ようにするため。

### 判断エンジンにLLMを使う部分: Agentic AI SOC / AIセキュリティアナリスト

従来のEDR/SIEM(ログ集約・相関分析システム)は「ルールベースの検知 + 人間のSOC
(Security Operations Center)アナリストが最終判断」という構成が一般的だった。
これに対し、この`agent_controller`のように**LLMが所見を読んで自律的に(または人間の承認を
得て)対処アクションを選ぶ**仕組みは、2024年頃から業界で **"Agentic SOC"** /
**"AI SOC Analyst"** / **"Autonomous Security Agent"** と呼ばれ始めている比較的新しい
カテゴリで、Dropzone AI、Radiant Security、Torq HyperSOC、Microsoft Security Copilot
などが同種の製品にあたる。「LLMを判断エンジンに使ったEDR」は、業界で名前が固まりつつある
このジャンルの自作版、という位置づけになる。

### 個別機能の呼び名

| このツールでの実装 | 業界での呼び名・補足 |
|---|---|
| `quarantine_file` | **検疫/隔離(quarantine)**。AV/EDRの最も基本的な対処で、「削除」ではなく「実行不可能な場所へ退避」させる可逆な操作を指す。 |
| `suspend_process` | **封じ込め(containment)のうち可逆なもの("soft containment")**。プロセスを終了させずに凍結するだけなので、誤検知だった場合に被害なく元に戻せる。 |
| `kill_tree` | **封じ込めのうち不可逆なもの("hard containment")**。子孫プロセスも含めて根絶する。EDR業界では"process tree kill"とも呼ぶ。 |
| `remove_persistence` | **永続化の除去(persistence eradication)**。MITRE ATT&CK([mitre.org](https://attack.mitre.org/))というマルウェアの攻撃手口を体系化した業界標準の分類体系では、この種の再起動後の生存戦略全般を**Persistence**という戦術(Tactic)としてまとめている。 |
| `revalidate_against_snapshot`(実行直前の再照合) | 直訳できる定訳は無いが、AIエージェント分野では**evidence binding**(判断根拠となったデータへアクションを紐付け、根拠が無い/古いアクションを拒否する仕組み)と呼ばれる考え方に近い。LLMの**ハルシネーション**(存在しない事実をもっともらしく生成する現象)対策として、AIエージェントにOS操作をさせる設計では特に重要視される。 |
| `autonomy_level`(observe/suggest/auto_safe/full_auto) | **自律レベル**。自動運転のSAEレベル(レベル0〜5)分類と同じ発想で、セキュリティ業界では **human-in-the-loop**(人間が都度承認)・**human-on-the-loop**(人間は監視のみで基本自動)・**full autonomous response**(完全自動)という区分がよく使われる。 |
| `CircuitBreaker`(暴走検知で停止) | ソフトウェア工学一般の**サーキットブレーカーパターン**(Michael Nygard著『Release It!』や、Netflixの障害対応ライブラリHystrixで広まった)を、セキュリティ自動化の暴走対策に転用したもの。SOAR(後述)の文脈では**「ガードレール」「blast radius(被害範囲)の制限」**とも呼ばれる。 |
| 破壊的操作の自動実行前の人間承認 + GUIでの一覧・承認/却下 | **SOAR (Security Orchestration, Automation and Response)** というカテゴリの中核機能。複数の検知源をまとめ、対処を自動化しつつ人間の判断ポイント(この製品では承認待ちキュー)を残す設計思想。 |

まとめると、このツールは「**EDR(検知・対応の型) + SOAR(自動化・人間承認の型) + LLMエージェント
(判断エンジン)**」を組み合わせた、**Agentic AI EDR/SOC**とでも呼べるジャンルのソフトウェアを
自作している、という位置づけになる。

## できること / 安全設計のポイント

- プロセスツリー・永続化ポイント(Windows: Runキー / Linux: systemd・cron・rc.local・XDG autostart)・
  ネットワーク接続・セキュリティイベントログを収集し、署名検証やハッシュ評価で機械的に一次選別した上で
  LLMに「疑わしい所見」だけを渡す。署名済み(Windows: Microsoft/その他正規発行元、Linux: dpkg等
  パッケージ管理下)かつシステムディレクトリ配下のプロセスは、この時点でLLMに送らず除外する
  (`low_risk_process_count_excluded`)。ただしLinuxでは、正規の`bash`や`python3`でも、コマンドラインが
  外部へのシェル接続・ダウンロードして即実行・マイニング等の典型に一致すれば除外しない(自動実行の根拠にはしない)。
  パッケージ更新で置き換わった実行中のファイル(`<パス> (deleted)`)は、同じパスにrootだけが書き換えられる
  ファイルがあれば、更新によるものとして除外する。プロセスのコマンドライン(Linux: `/proc/[pid]/cmdline`)にも
  難読化パターンの検知を適用し、digestに含める件数にも上限を設けている。
- system_prompt(LLMへの指示文)はWindows/Linux両対応の内容になっており、実行時に検知したOS種別を
  動的に追記する(`main.py::detected_os_label`)。また、tool呼び出しの`reason`と
  `conclude_cycle`の`summary`は必ず日本語で書くよう明示的に指示している
  (`prompts/system_prompt.txt`)。監査ログやGUIの「承認待ちアクション」に表示される
  判断根拠の説明文を日本語話者が読めるようにするため(英語で出力するモデルがあり、
  GUIで判別できないという指摘を受けて追加)。
- LLMの判断は自律レベル(`observe`/`suggest`/`auto_safe`/`full_auto`)によってゲートされ、
  既定(`auto_safe`)では **suspend(一時停止)・quarantine(隔離)のみ自動実行**、
  **kill・永続化削除は人間承認が必須**。人間承認が必要なアクションはGUIの「承認待ちアクション」に
  表示され、内容を確認したうえで承認(実行)・却下(破棄)を選べる。
- LLMがどう指示しても、Rust側(Layer1)のハードコードされた保護リストに載っている
  OS中核プロセス・パスは操作を拒否する(多層防御)。Windows/Linuxそれぞれ専用の保護リストを持つ。
- **自己保護**: LLMがAI-EDR自身を「不審なプロセス」と誤判定しても、自分自身を止められない。
  Layer1は自プロセスへのsuspend/killと、AI-EDR自身のサービス登録(`ai-edr-sensor`/`ai-edr-agent`)への
  remove_persistenceを無条件で拒否し(`safety.rs`)、Layer2も自プロセスPIDを対象とするアクションを
  ポリシー判定前に拒否する(`main.py`)。`quarantine_file`はpidを持たずpathだけを対象にするため、
  Layer1は自身の実行ファイルパス(Linux: `/proc/self/exe`とのinode(dev/ino)比較、
  それ以外: `std::env::current_exe()`とのパス比較)との一致もチェックする(`safety::is_self_path`)。
  Linuxでinode比較にしているのは、パス文字列比較(`std::env::current_exe()`や`canonicalize()`)は
  プロセス起動後に実行中のバイナリファイルが別のビルドで置き換わる(=inodeが変わり、
  `/proc/self/exe`が`<元のパス> (deleted)`を指すようになる)と一致しなくなり、実際にこの隙を
  突いてEDR自身のバイナリへの`quarantine_file`が成功してしまう事故が起きたため
  (開発中に`cargo build --release`でサービス稼働中のバイナリを上書きするたびに発生し得る)。
- **多重隔離ガード**: `rename(2)`は同一ファイルシステム上ではinodeを保ったまま移動するため、
  移動前からそのファイルを実行し続けていたプロセスは`/proc/[pid]/exe`が移動先を指したまま
  動作を継続してしまい、次のポーリングで「移動先パス」が新しい不審ファイルとして再度隔離され、
  `foo.quarantined.quarantined.quarantined...`のように無限にネストする自己ループが起き得る
  (実際に発生した事故)。これを防ぐため、(1) 隔離先が既に隔離ディレクトリ配下なら
  safety.rs / quarantine.rsの両方で二重に拒否し、(2) Linuxでは隔離(移動+chmod 0)後もなお
  同じファイルを実行しているプロセスが残っていればSIGSTOPで凍結する(`quarantine.rs`)。
  killではなくSIGSTOPを使うのは、quarantine_fileが「可逆」という前提でAUTO_SAFEから自動実行
  可能に設計されているため(不可逆にkillしてしまうとkill_tree相当になり、その前提が崩れる)。
  凍結したプロセスは誤検知と分かればresume_processで元に戻せる。
- `quarantine_file`のtargetパスも、SuspendProcess/KillTreeのpid+image_path再照合と同様に、
  直近のスナップショットに存在するいずれかのプロセスの`image_path`と一致するかを
  Layer1側で必ず再検証する(このEDRは独立したファイルスキャナを持たず、「不審なファイル」は
  常にプロセスのimage_pathとして観測されるため)。一致しないpathはLLMの幻覚または
  古いデータとみなして拒否する(`safety.rs`)。
- **弱い根拠での自動実行を抑止**: 未署名(Unsigned/CheckFailed)というだけで、親子関係の異常・
  command_lineの難読化パターン・VirusTotal検知のような「行動based」の根拠が一切無いプロセスは、
  `autonomy_level: auto_safe`であっても`quarantine_file`/`kill_tree`/`suspend_process`を
  自動実行させず人間承認待ちに降格する(`triage.py`の`weak_evidence_*` / `main.py`の
  `_has_only_weak_evidence`)。devマシンでは未パッケージの実行ファイル(自作ツール、
  npmでグローバルインストールしたCLI等)の大半が「未署名」というだけで該当してしまうため、
  署名の有無単体は破壊的操作の根拠として弱すぎる、という実際の誤検疫事故を踏まえた対策。
- Layer2はセンサー(Layer1)と通信できなくてもクラッシュせず動き続ける。通信失敗は監査ログに
  `sensor_unreachable`として記録し(AI側の失敗は`llm_unavailable`として区別する)、次のポーリング周期で自動的に再試行する。これによりLayer1停止中でも
  GUI向け制御APIは生きており、GUIから状態確認・設定変更ができる(以前はLayer1停止中にLayer2が
  クラッシュループになり、GUIが「接続できません」になった)。
- 承認の時点でスナップショットを取り直して対象を照合する。Layer1は直近20回分(約10分)しか保持しないため、
  以前は時間が経ってからの承認が必ず失敗していた。
- LLMが指定したPID/パスは、実行直前に直近のスナップショットと再照合される
  (間接的プロンプトインジェクション対策)。
- 破壊的操作には自動バックアップ(Windows: レジストリ値のエクスポート、Linux: 該当ファイル/行の
  JSONバックアップ。隔離はいずれもファイル移動のみで削除しない)。
- サーキットブレーカーで暴走(短時間の大量アクション)を検知したら停止し人間確認を要求する。
  トリップ状態は`state_dir()`(Linux: `/var/lib/ai-edr`)配下の`circuit_breaker_tripped`
  ファイルとして永続化されるため、サービスがクラッシュ再起動してもトリップは解除されない
  (以前はインメモリ状態のみだったため、クラッシュ→再起動を繰り返すシナリオでブレーカーが
  一度も作動しないまま暴走が続く抜け道があった)。解除するには、原因を確認したうえで
  Layer1の`POST /circuit_breaker/reset`(GUIの「サーキットブレーカー」パネルの「解除する」
  ボタンから叩ける。後述「GUI」章を参照)を呼ぶか、このファイルを直接削除する
  (どちらもインメモリのtripped状態とマーカーファイルの両方をクリアする必要がある点は同じ)。
- GUI向け制御API(`control_api.py`)もLayer1と同様にBearerトークン認証を要求する。loopback bind
  だけでは同一ホストの他ユーザー/他プロセスからの承認/却下を防げないため、GUIだけが知り得る
  トークンファイルを要求する多層防御になっている。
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
   - 初回起動時に`ai-edr`グループを自動作成し、`sudo`を実行した本来のユーザーをそのグループに
     追加します(Layer1↔Layer2間のトークンファイルを`0o640`+グループ限定で読めるようにするため)。
     **グループ追加はOSの新しいログインセッションから反映されるため、初回はPCに再ログイン
     (またはターミナルを開き直す)してからLayer2を起動してください。**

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

`gui/` に、状態確認・監査ログ閲覧・承認待ちアクションの承認/却下・**設定変更・Layer2の起動制御**が
できるTauri製デスクトップGUIがある。agent_controllerが公開する制御API(`control_api`、既定
`127.0.0.1:8766`)だけを叩く薄いクライアントで、sensor_actuatorやLLMには直接触れない。
control_apiはBearerトークン認証を要求するが、GUIはagent_controllerが書き出したトークンファイル
(Windows: `%LOCALAPPDATA%\ai-edr\control_token`、Linux: `~/.local/state/ai-edr/control_token`。
`$XDG_STATE_HOME`が設定されていればそちらを優先)を自動的に読み込むため、手動設定は不要。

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

> **開発環境での検証状況について**: 上記のシステムライブラリを導入したLinux環境で
> `./dev.sh`(開発モード、ウィンドウ表示を実機確認済み)および`./build.sh`
> (`AppImage`/`.deb`/`.rpm`のバンドル生成)の両方が実際に動作することを確認済み。

> **画面が更新されない場合**: `./build.sh`でビルドし直して再起動しても、WebKitGTKの
> ディスクキャッシュ(`~/.local/share/com.aiedr.console/WebKitCache`)により古い画面が
> 表示され続けることがある(index.htmlにキャッシュ禁止のmetaタグを追加済みだが、
> それより前にビルドしたバイナリで一度でも起動したことがある環境ではキャッシュが
> 残っている)。改善しない場合は上記ディレクトリを削除してから起動し直すこと。

### 設定変更

GUIの「設定」パネルから、AIプロバイダー・シリーズ(無料/有料タグ付きで一覧表示)・自律レベル・
監視間隔・VirusTotal照会の有無・1サイクルあたりの破壊的操作上限を変更できる
(`control_api`の`GET/PUT /config`、`GET /config/model-choices`)。保存すると`config.yaml`に
書き込まれるが、main.pyは起動時に一度だけ設定を読み込む構造のため、**反映には次項の「再起動」が
必要**。自律レベルをより自動実行の範囲が広い方向(例: `auto_safe`→`full_auto`)へ変更する場合は、
誤操作防止のため保存前に確認ダイアログが出る。

### Layer2の起動制御

「Layer2の制御」パネルのボタンから、Layer2(`ai-edr-agent.service`、ユーザーサービス)を
start/stop/restartできる。GUI(Tauriのバックエンド、Rust)が`systemctl --user`を直接呼び出す形で
実装しており、**root権限は不要**。

まだユーザーサービスとして登録されていない場合、start/stop/restartボタンの代わりに
「インストールする」ボタンが表示される。押すと`systemd/install-agent-user-service.sh`を
GUIから直接実行する(こちらもroot権限不要。venv未作成やAPIキー未設定等の前提条件が
満たされていない場合は、スクリプトが返す日本語のエラーメッセージがそのまま表示される)。
登録状態は`systemctl --user list-unit-files`で判定しており(`is-active`は「未登録」と
「登録済みだが停止中」を区別できないため専用のチェックにしている)、インストール完了後は
自動的に通常のstart/stop/restartボタン表示に切り替わる。

### Layer1の状態確認・サーキットブレーカー・隔離ファイルの管理

事故対応(EDR自身の誤検疫やクラッシュループ)を人間が診断・修復しやすくするための3パネル:

- **Layer1(センサー本体)の状態**: `ai-edr-sensor.service`(root権限のsystemサービス)の
  稼働状況を表示する(読み取りのみ。GUIからのstart/stop/restartは非対応、後述)。
- **サーキットブレーカー**: トリップ状態・理由・発生時刻を表示し、「解除する」ボタンで解除できる
  (`control_api`の`GET/POST /sensor/circuit_breaker`)。トリップ状態はLayer1のプロセス/サービス
  再起動をまたいで保持される設計のため、原因を確認したうえでここから明示的に解除する必要がある。
- **隔離ファイル一覧**: 検疫(quarantine_file)されたファイルの一覧と、「元の場所へ復元」
  「復元しない(一覧から消す)」の2つのボタン(`control_api`の`GET /sensor/quarantine`、
  `POST /sensor/quarantine/{id}/restore`・`POST /sensor/quarantine/{id}/dismiss`)。
  復元時、Layer1(`safety.rs`/`quarantine.rs`)側で保護パス・AI-EDR自身の実行ファイルへの
  書き戻しや、復元先に既にファイルがある場合の上書きを拒否するため、GUIから誤った操作をしても
  実行はブロックされる。「復元しない」は誤検知ではなく本物の脅威だった場合等、復元する必要が
  無いエントリを一覧から消すためのボタンで、隔離済みファイルの実体は削除せず隔離ディレクトリに
  残したまま、確認待ち一覧(`GET /quarantine/list`)からだけ除外する
  (`quarantine.rs::dismiss_by_id`。メタデータ`*.meta.json`だけを削除する)。
  一覧はメタデータが残っているだけで実体ファイルが既に無いエントリ(旧バージョンの
  多重隔離ループバグで発生した、ネストした隔離チェーンの中間段階等)を自動的に除外するため、
  復元ボタンを押しても常に"not found"になる原因不明の失敗は起きない。

いずれも実データはLayer1(`ai-edr-sensor.service`)が保持しているため、Layer1が停止している間や、
Layer1を更新したのにまだ再起動していない間はエンドポイントが404になり、GUI上は「不明」
「取得できませんでした」と正直に表示される(取得失敗を「0件」「正常」と誤表示しないよう、
`control_api`のHTTPステータスを必ず確認したうえでJSONを解釈している)。

Layer1はrootのsystemサービスなので、GUI(loki権限)からstart/stop/restartはできない
(パスワードなしsudoが無い前提。Layer2と同じ境界)。停止・異常時は「Layer1(センサー本体)の状態」
パネルに表示される`sudo systemctl restart ai-edr-sensor.service`をコピーして手動実行すること。
Layer1再起動で新しい認証トークンが発行されるが、Layer2(`sensor_client.py`)は401を受けた際に
自動でトークンファイルを再読込して再接続するため、通常はLayer2側の再起動は不要。

### アイコン

`gui/src-tauri/icons/`配下のアイコンはこのプロジェクト用に作成したオリジナルデザイン
(盾+AIチップ+チェックマークのモチーフ)。元のSVGは`icon-source.svg`にあり、編集後は
以下で全サイズを再生成できる(`cairosvg`が必要。システムのpipが
externally-managedな場合は`python3 -m venv`等で別途venvを用意すること):

```bash
pip install cairosvg
python3 -c "
import cairosvg
for name, size in [('icon.png',1024), ('128x128.png',128), ('128x128@2x.png',256), ('32x32.png',32)]:
    cairosvg.svg2png(url='gui/src-tauri/icons/icon-source.svg', write_to=f'gui/src-tauri/icons/{name}', output_width=size, output_height=size)
"
convert gui/src-tauri/icons/icon.png -define icon:auto-resize=16,32,48,64,128,256 gui/src-tauri/icons/icon.ico
```

## 自動起動(PC起動時にLayer1/Layer2を常駐、ログイン時にGUIを起動)

毎回手動で`run_as_root.sh`/`start_agent.sh`/GUIを起動したくない場合、以下で自動化できる(Linux用)。

### Layer1(systemサービス、root権限で登録)

```bash
cd ai-edr
sudo ./systemd/install.sh
```

- 実行には事前に「セットアップ」章の1(ビルド)が完了している必要がある(未完了だとエラーで止まる)。
- `sensor_actuator/target/release/ai-edr-agent-svc`をsystemサービス(`ai-edr-sensor.service`、
  root権限)として登録し、即座に有効化・起動する。
- 状態確認: `systemctl status ai-edr-sensor`
- ログ確認: `journalctl -u ai-edr-sensor -f`
- 取り消す場合: `sudo ./systemd/uninstall.sh`

### Layer2(ユーザーサービス、root権限不要)

```bash
cd ai-edr
./systemd/install-agent-user-service.sh
```

- 実行には事前に「セットアップ」章の2〜3(venv作成・APIキー設定)が完了している必要がある。
- **root権限は不要**(sudoを付けずに実行すること)。`agent_controller/.venv/bin/python main.py`を
  systemdの**ユーザーサービス**(`~/.config/systemd/user/ai-edr-agent.service`)として登録する。
  Layer1のようなsystemサービスにしていないのは、GUIの「設定」画面から同じユーザー権限のまま
  root権限なしでstart/stop/restartできるようにするため(下記GUI章を参照)。
  トークンファイル(`/var/lib/ai-edr/token`、`ai-edr`グループ限定)へのアクセスは、
  ユーザーサービスの起動時にOSが現在のグループ所属を読み直すため、手動での`newgrp`/再ログインは
  スクリプト実行後の初回起動時には不要(ただし`ai-edr`グループへの追加自体はLayer1の初回起動時に
  行われる点は従来通り)。
- 状態確認: `systemctl --user status ai-edr-agent`
- ログ確認: `journalctl --user -u ai-edr-agent -f`
- 取り消す場合: `./systemd/uninstall-agent-user-service.sh`(root権限不要)
- 起動に失敗し続ける場合、再試行の間隔は5秒から最長5分まで段階的に延びる(systemd 254以降)。
- **ログに`ModuleNotFoundError`が出て起動しない場合**: OSの更新でPythonのバージョンが変わり、
  仮想環境(`.venv`)のライブラリを読めなくなっている。以下で作り直す(設定とAPIキーはそのまま残る)。
  `setup.sh`と`start_agent.sh`も、読めない場合は自動で作り直す。

  ```bash
  systemctl --user stop ai-edr-agent
  ./agent_controller/ensure_venv.sh
  systemctl --user start ai-edr-agent
  ```
- PC起動直後(デスクトップにログインする前)からLayer2を自動起動させたい場合は、
  スクリプト実行後の案内に従って`sudo loginctl enable-linger <ユーザー名>`を一度だけ実行する
  (この1行のみroot権限が必要。実行しないと、デスクトップに一度ログインするまでLayer2は起動しない)。

### GUI(ログイン時に自動起動、XDG autostart)

```bash
cd ai-edr/gui
./build.sh                 # 未ビルドならリリースビルドを作成(root権限不要)
./install_autostart.sh     # ログイン時自動起動を設定(root権限不要)
```

- `~/.config/autostart/ai-edr-gui.desktop`(または`$XDG_CONFIG_HOME/autostart/`)に
  デスクトップエントリを作成し、次回のデスクトップログインからGUIが自動で開くようにする。
- 取り消す場合: `rm ~/.config/autostart/ai-edr-gui.desktop`

### デスクトップにアイコンを置く(ダブルクリックで起動)

自動起動ではなく、デスクトップ上にダブルクリックで起動できるアイコンだけが欲しい場合:

```bash
cd ai-edr/gui
./build.sh                  # 未ビルドならリリースビルドを作成(root権限不要)
./install_desktop_icon.sh   # デスクトップにアイコンを設置(root権限不要)
```

- 設置先は`xdg-user-dir DESKTOP`で解決する(日本語ロケールでは`~/デスクトップ`等、
  `~/Desktop`固定ではない環境がある)。
- GNOME(Nautilus)は「信頼済み」マークの無い`.desktop`ファイルを実行可能なアプリとして
  扱わないため、`gio`があれば`metadata::trusted true`を付与する。それ以外のデスクトップ環境
  (XFCE/Thunar等)では通常この処理は不要だが、実行しても害はない。
- 取り消す場合: `rm "$(xdg-user-dir DESKTOP)/ai-edr-gui.desktop"`

## 判定役をHuginn(同じPCの中のAI)にする

`config.yaml`の`llm.backend`を`huginn`にすると、OpenRouterの代わりに、同じPCで動く
Huginn(`~/projects/huginn`、Ollamaを使用)が判定する。プロセスの情報を外部のAIサービスへ送らず、
料金も無料枠の混雑による停止も無い(VirusTotalへのハッシュ照会は`triage.enable_virustotal_lookup`のとおり)。
OpenRouterのAPIキーは、このモードの判定には使わない。

CPUで動く小さいモデルは1回の判定に1〜2分かかるため、OpenRouterのときとは動きを変えている(`huginn_backend.py`):

- 同じ実行ファイルのプロセスを1件にまとめ、**まだ判定していないものだけ**を最大4件ずつ判定する。結果は
  `huginn_reviews.json`に保存して30日間使い回し、実行ファイルのハッシュや検知理由が変わればやり直す。
- 永続化設定は、初回に見つけたものを基準として記録し、その後に**増えた・変わった**ものだけを判定する。
  初回より前から仕込まれていたものは、コマンドの怪しいパターンに一致しない限り見つけられない。
- 判定は1時間に6回まで(具体的な兆候がある項目は30回まで)。
- **自動では何も実行しない**。`suspicious`・`malicious`は、`autonomy_level`が`full_auto`でも
  人間の承認待ちに入る(`observe`なら記録だけ)。却下した項目は、判定の期限まで再び出さない。
- 判定の使い回しは実行ファイル単位で行う。一度`benign`になったプログラムが、後から別の引数で起動されても、
  コマンドラインが危険の典型に一致しない限り再判定しない。
- 判定中(1〜2分)は次のスナップショットを取らない。その間に始まって終わったプロセスは見逃す。

監査ログには`huginn_judgment`(判定と理由)、`huginn_batch`(件数・所要時間)、`llm_unavailable`(AIが応答しない)が残る。
設定項目は`config.example.yaml`の`huginn`節を参照。

## 使用するAIモデルの選び方・自動更新の仕組み

(この章は`llm.backend: openrouter`のときの説明)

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

**無料版/有料版の同時公開への対応**: OpenRouterは同じモデルの無料版(`:free`サフィックス)と
有料版を同時刻(`created`が同一)で公開することがある。「シリーズごとに一番新しいものだけ残す」
グルーピングで単純に`max(created)`を取ると、Pythonの`max()`は同点の場合「並びの先頭に
出てきた方」を返す仕様があり、OpenRouterのAPIレスポンスでは有料版が先に並ぶことが多いため、
無料版だけが選択肢から消えてしまう不具合があった(`google/gemma-4-31b-it:free`等で発生し、
「無料モデルが選択肢に見当たらない」という指摘を受けて発覚)。`created`が同点の場合は
`:free`側を優先するようタイブレークを追加して解消した。

**選択肢からの性能足切り**: OpenRouterの各モデルには、Artificial Analysis社による独立
ベンチマークスコア(`benchmarks.artificial_analysis`、全モデルの一部のみ収載)が付随することが
あり、その中の`agentic_index`(複数ステップのtool呼び出しを伴うエージェント的タスクへの適性)を
このツールの用途に最も近い指標として使い、`agentic_index < 10`のモデルはセットアップウィザード/
GUIの選択肢そのものから除外しています(`model_catalog.py::_meets_capability_bar`)。ベンチマーク
未収載のモデル(判定材料が無いだけで性能不足と確認できたわけではない)は除外しません。

これは実際の事故を踏まえた対応です: 無料枠の軽量モデル(`cohere/north-mini-code:free`、
`agentic_index=3.1`)を使っていたところ、「署名なし」というだけの弱い根拠で20件中20件を
誤って疑わしいと判定する状態になりました。除外の基準・閾値は`model_catalog.py`の
`MIN_AGENTIC_INDEX_FOR_SELECTION`で調整できます。選択肢一覧(GUIの「設定」パネル、
`setup_wizard.py`のCLI)には各シリーズの`agentic_index`の値も表示されるので、
同じ「有料/無料」枠の中でもより適性の高いモデルを選ぶ判断材料にできます。

特定のモデルIDに固定したい上級者は、`config.yaml` の `llm.pinned_model_id` に直接
モデルIDを設定してください(設定するとprovider/seriesによる自動解決より優先されます)。

## Windows/Linux無しで安全ゲートを検証する(このリポジトリで実施済み)

Layer1と同じJSON契約を話すモックサーバー(`agent_controller/mock_backend/mock_server.py`)を使い、
LLMもスクリプト化した固定応答に差し替えて、以下を実際にHTTPで結合テストしている
(`python3 -m unittest discover -s tests -v` で実行可能):

- 保護PID(`System`, pid=4)を`kill_tree`しようとすると安全層に拒否される
- `auto_safe`レベルでは`suspend_process`は自動実行され、`kill_tree`は人間承認待ちになる
- サーキットブレーカーが規定回数超過後にそれ以降の破壊的アクションを止める
- `model_catalog.py`のプロバイダー/シリーズ判定・最新モデル選定・フォールバック挙動
  (固定のサンプルデータのみ使用。ネットワーク/OpenRouterには依存しない)
- GUI向け制御API(`control_api.py`)の承認/却下エンドポイントと`pending_queue.py`の
  永続化キューの読み書き(Bearerトークン認証の有無による401判定も含む)
- `triage.py`の決定論的除外(署名済み・システムディレクトリ配下のWindows/Linux両ケース)・
  command_lineの難読化パターン検知・VirusTotal照会のサイクル上限/キャッシュ/レート制限対応
- `main.py::digest_to_user_message`のプロセス件数上限・重要度ソート・command_line切り詰め
- `contract.rs`(Rust)とPydanticスキーマ・mock_backendの間でフィールドがズレていないかの
  スキーマ・ドリフト検知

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
  Linuxではトークンファイルを`0o640`+専用グループ(`ai-edr`)所有に絞っている
  (以前は`0o644`でworld-readableだったが、同一ホストの他ユーザーがroot権限で動く
  actuator APIのトークンを読めてしまう問題があったため)。初回起動時に`groupadd`/`usermod`で
  グループ作成・`SUDO_USER`の追加を試みるが、失敗した場合は起動ログの警告に従って
  手動で`sudo groupadd ai-edr && sudo usermod -aG ai-edr <ユーザー名>`を実行し、
  再ログイン後にサービスを起動し直すこと。

## 開発者向け: 無料枠モデルの弱点への対処

無料モデル(`:free`サフィックス)はfunction calling(tool_calls)の出力安定性が有償モデルより
低く、レート制限も厳しい。このエージェントは以下で弱点を吸収する設計になっている:

- 出力はPydanticで厳格に検証し、不正な場合は`max_output_retries`回まで再試行、それでも
  失敗したら「何もしない」に安全側フォールバックする(`llm_client.py` / `main.py`)。
- LLMに送る情報自体を`triage.py`で事前に絞り込むため、無料モデルでも判断材料がシンプルになる。

## 既知の制約・拡張ポイント

- スケジュールタスク・サービス・WMIイベントサブスクリプション等、Runキー以外の永続化ポイントは
  `sensor_actuator/src/sensors/persistence.rs` に拡張ポイントとしてコメントを残している。
- プロセスのコマンドライン全体の取得は、Linuxは`/proc/[pid]/cmdline`から取得済みで
  `triage.py`の難読化パターン検知にも使われる。Windowsは現状空文字のままで、
  `NtQueryInformationProcess`かWMI(`Win32_Process.CommandLine`)経由での実装が必要
  (拡張ポイント)。
- イベントログのXML構造化パースは、Windows側(Rust)が生XMLを渡してくるものを
  Layer2側(`agent_controller/eventlog_summary.py`)で`xml.etree.ElementTree`により
  EventID/TimeCreated/Provider/主要なEventDataだけに要約し、トークン消費を削減している。
  パース失敗時は生XMLの先頭2000文字にフォールバックする。Linux側(auditd/journalctl由来の
  プレーンテキスト行)はそのまま素通しする。
- 「シリーズ」判定はモデルIDの命名規則からのヒューリスティックであり、完璧な分類ではない
  (`agent_controller/model_catalog.py` の `_extract_series` を参照)。
- **Windowsの署名検証**は`WinVerifyTrust`で真偽を判定した後、証明書チェーンから発行元の
  表示名を取得し、"Microsoft"を含むものは`TrustedMicrosoft`、それ以外の有効署名は
  `TrustedOther`として区別する(`process.rs::verify_signature`/`extract_signer_subject`)。
  発行元の厳密な判定(証明書チェーンの信頼ルート検証等)までは行わない簡易実装であり、
  低リスク除外の判定材料としては十分だが、完全なコードサイニング検証ではない点に注意。
- **Linuxの署名検証**は、Windowsの`WinVerifyTrust`(Authenticode署名検証)に相当する仕組みが
  Linuxには無いため、`dpkg`のファイル所有権情報(`/var/lib/dpkg/info/*.list`)でそのバイナリが
  既知パッケージ由来かどうかのみを確認している。`dpkg -V`によるインストール後の改ざん検知は、
  プロセス数分実行すると監視間隔に収まらないほど重いため非対応(拡張ポイント)。
  RPM系ディストリビューションへの対応も同様の理由で未実装。
- **Linuxのカーネルスレッド**(`kthreadd`配下等、実行ファイルを持たないプロセス)は
  `/proc/[pid]/exe`が存在せず署名検証自体ができないため、`signature_status: "NotApplicable"`
  として区別する。これを検証失敗(`CheckFailed`)と誤って同一視すると、通常のLinux環境に
  常時大量に存在するカーネルスレッドが毎回「疑わしいプロセス」としてLLMに提示され続け、
  誤って`suspend_process`(SIGSTOP)等のアクションを提案・自動実行されるリスクがあるため、
  `triage.py::_is_kernel_thread`で`trust_signed_microsoft_system_binaries`の設定に関わらず
  常にlow-risk除外している。権限不足等で実行ファイルを読み取れなかった場合は引き続き
  `CheckFailed`として疑わしい扱いのままになる(`process.rs::ExeLink`で区別)。
- **信頼済みパスの除外**(`triage.trusted_path_substrings`)は、`image_path`にこの文字列群の
  いずれかを含むプロセスを署名の有無にかかわらずlow-riskとして除外する
  (`triage.py::_is_trusted_path`)。npmでグローバルインストールした開発ツールの
  ネイティブバイナリ(例: `claude-code`)はdpkg管理下になくOS署名も無いため、
  `trust_signed_microsoft_system_binaries`の仕組みでは救えず、毎回LLM審査に回って
  誤って`quarantine_file`されるおそれがある(実際にClaude Codeのバイナリが誤検疫され
  起動不能になった事故を受けて追加)。パスの断片一致で判定するため、nvmでNode.jsの
  バージョンが変わってもパスの前半が変化するだけで除外が壊れないようにしている。
- **Windowsの隔離(`quarantine.rs::win::quarantine`)は、ファイルを`C:\AI_Quarantine`へ
  移動するのみでACL/実行権限の変更を一切行わない**(Linux側は`chmod 0`で実行・読み取り不可に
  している)。そのため隔離後もダブルクリックやコマンドラインからの再実行が可能な状態が残る。
  Linux開発機での動作確認を優先したため今回は未対応。Windows環境で運用する場合は、
  移動後に対象ファイルのACLを剥奪する(例: 全ユーザーの実行権限を明示的に拒否する)対応を
  別途行うことを推奨する。
- **ファイルハッシュ計算**は、ネットワークマウントやセキュリティ監視ツールの介入等で
  読み取りが異常に遅延・停止するケースに備え、1ファイルあたり最大5秒でタイムアウトし、
  タイムアウトした場合はハッシュ無し(`sha256: null`)として処理を続ける
  (`sensor_actuator/src/sensors/process.rs`)。タイムアウトしたスレッドはデタッチされ、
  詰まったI/Oを抱えたまま単独で終了するに任せるが、同時に存在しうるそうしたスレッド数には
  上限(既定8、`HashThreadPermit`)を設けており、詰まりが多発してもスレッド/FDが
  無制限に積み上がることはない。Linuxでは同一バイナリを複数プロセスが指す場合、
  1回のスナップショット取得につき1回だけ計算する。
- **VirusTotal照会**は無料枠のレート制限(4 req/分)に対応するため、1サイクルあたりの
  照会数に上限(既定4、`triage.max_virustotal_lookups_per_cycle`)を設け、既に決定論シグナルで
  疑わしいと分かっているプロセスのみを対象にする。同一ハッシュの結果は既定1時間
  (`triage.virustotal_cache_ttl_seconds`)メモリキャッシュし、429(レート制限)を受け取ったら
  そのサイクルの残り照会を即座に打ち切る。
- **Linuxの永続化削除**(`remove_persistence`)のうち、cron/rc.localは「値の名前」に相当する
  概念が無いため、`name`フィールドに`"ファイルパス::行内容"`形式の文字列を使う契約になっている
  (`sensor_actuator/src/sensors/persistence.rs`と`registry_ctl.rs`を参照)。
- **GUI**は`agent_controller`の制御API(`control_api.py`)にのみ依存しており、承認待ちキューは
  JSONファイル(`pending_approvals.json`)で永続化している。エージェントプロセスが再起動しても
  未解決の承認待ちアクションは残るが、対応するスナップショットが古くなっている場合、
  承認時にLayer1側の再照合(`safety::revalidate_against_snapshot`)で拒否されることがある
  (安全側の挙動であり、想定通り)。
