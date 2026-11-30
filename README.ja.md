# Obscura Attack Intelligence

[English](README.md) | **日本語**

HTTP / HTTPS / SSH / SMB / LDAP / WinRM への攻撃を観測するハニーポットと、攻撃を分析する管理画面です。Linux 上の Docker で動作する、低〜中インタラクション型のハニーポットです。

<table>
  <tr>
    <td width="33%" valign="top"><a href="docs/screenshots/dashboard-activity.jpg"><img src="docs/screenshots/thumbs/dashboard-activity.jpg" width="300" height="149" alt="Dashboard: 集計とプロトコル別のアクティビティ"></a></td>
    <td width="33%" valign="top"><a href="docs/screenshots/dashboard-sources.jpg"><img src="docs/screenshots/thumbs/dashboard-sources.jpg" width="300" height="149" alt="Dashboard: 攻撃元の国と内訳（検索エンジン・スキャナー・クラウド）"></a></td>
    <td width="33%" valign="top"><a href="docs/screenshots/ssh-session.jpg"><img src="docs/screenshots/thumbs/ssh-session.jpg" width="300" height="149" alt="SSH セッション: 擬似シェルでの攻撃者のコマンド"></a></td>
  </tr>
  <tr>
    <td width="33%" valign="top"><sub>Dashboard: 集計とプロトコル別のアクティビティ</sub></td>
    <td width="33%" valign="top"><sub>Dashboard: 攻撃元の国と内訳（検索エンジン・スキャナー・クラウド）</sub></td>
    <td width="33%" valign="top"><sub>SSH セッション: 擬似シェルでの攻撃者のコマンド</sub></td>
  </tr>
</table>

ほかの画面と解説: [画面の解説](#画面の解説)

## クイックスタート

**前提条件**
- Linux ホスト（VPS やサーバー）に、Docker Engine 24 以降と Docker Compose v2 プラグイン（`docker compose`）、`git`、`openssl`。`egress-guard` サービスが `DOCKER-USER` チェーンにルールを追加するため、Docker が iptables を管理している（既定）必要があります。Docker Desktop（macOS / Windows）は試用には使えますが、送信元 IP がすべて Docker ゲートウェイとして記録されます。
- センサー用に空いているホストポート（既定値。`.env` で変更可）: 80、443、22（本物の sshd を先に別のポートへ移すか、`SSH_PORT` を変更）、SMB / LDAP / WinRM 用の 445、389、636、5985、5986。
- ディスク: 生ログと検体で約 1 GB（センサーごとにログ 50 MB × 6 ファイル、検体 200 MB）に加えて管理画面の DB（通信量に応じて増加。既定の保持期間は 30 日）。

**ビルド済みイメージからインストール**（おすすめ。[詳細](#ビルド済みイメージからのインストールghcr)）

```bash
git clone https://github.com/sixbyte/Obscura-Attack-Intelligence.git obscura && cd obscura
./scripts/install.sh                     # 最新のイメージ。または ./scripts/install.sh --version X.Y.Z
```

`.env` を作成し（`ADMIN_PASSWORD` を生成）、イメージを取得して起動し、`egress-guard` がファイアウォールのルールを適用するのを待ってから `./scripts/verify-egress.sh` を実行します。`.env`（ポート、`BIND_ADDR`）を確認し、変更したらもう一度実行してください。

**ソースからビルドする場合**（[詳細](#セットアップ)）

```bash
cp .env.example .env && vi .env          # ポート、ADMIN_PASSWORD など
docker compose up -d --build
./scripts/verify-egress.sh               # センサーがインターネットに出られないことを確認
```

**管理画面を開く** ホストの `127.0.0.1:8088` でのみ待ち受けます。手元の PC から:

```bash
ssh -L 8088:127.0.0.1:8088 <ユーザー>@<ホスト>   # その後 http://127.0.0.1:8088/ を開く
```

`ADMIN_USER`（既定 `admin`）と `.env` の `ADMIN_PASSWORD` でログインします。接続元 IP を制限してネットワークに公開する方法は[管理画面をネットワークに公開する](#管理画面をネットワークに公開する任意)を参照してください。

**更新** イメージの場合は `./scripts/install.sh --version <新しい版>`（最新なら `--version` なし。スクリプトがリポジトリも更新します）、ソースの場合は `git pull && docker compose up -d --build`。データは Docker のボリュームに残ります。

> 製品名は管理画面にのみ表示され、攻撃者に見える応答（バナー・ヘッダー・証明書）には一切含まれません。

| 構成要素 | 役割 |
|---|---|
| `sensor` コンテナ | HTTP / HTTPS / SSH を待ち受け、すべての通信を JSON Lines で記録 |
| `winsensor` コンテナ | SMB / LDAP / LDAPS / WinRM (HTTP/HTTPS) を待ち受け（同じイメージ・別コンテナ・別ネットワーク・別ログ） |
| `rules-updater` コンテナ | 管理画面から要求されたときに GitHub から公式ルールを取得（外向きは HTTPS のみ） |
| `enricher` コンテナ | 送信元 IP を調べる（RDAP whois・逆引き DNS・AS・Tor 出口）（外向きは HTTPS と固定の DNS サーバーのみ） |
| `egress-guard` コンテナ | 外向き通信の遮断ルールを自動で適用し、消えたら再適用。ルールが入るまでセンサーは起動しない |
| `admin` コンテナ | ログを読み取り専用で取り込み、統計・IOC・SSH 操作記録・分析画面を表示（**ホストの 127.0.0.1 のみ**で公開） |

## 機能

### HTTP / HTTPS
- **すべてのリクエスト**（メソッド・パス・不正な形式を問わず）に、選択中のデコイのページで応答します（通常 `200 OK`）。HEAD にはボディなしで応答します。
- 記録内容: 送信元 IP/ポート、メソッド、リクエストターゲット、パス、分解済みのクエリ、HTTP バージョン、全ヘッダー（順序保持）、Host、User-Agent、ボディ（先頭 16KB を base64、全体の SHA-256/MD5）、TLS の SNI・バージョン・暗号スイート。
- HTTP 以外のバイト列（平文ポートへの TLS などのスキャン）も `raw` イベントとして記録します。
- TLS 証明書は初回起動時に自己署名で自動生成します（`TLS_CN` で CN を指定）。`/data/tls/cert.pem` と `key.pem` を差し替えれば任意の証明書を使えます。
- **デコイサイト**（`WEB_DECOY`。管理 UI の **Settings** ページから再起動なしで切り替え可能）:
  - `apache` — Ubuntu の Apache 既定ページ（既定。`HTTP_RESPONSE_FILE` で差し替え可能）。
  - `wordpress` — 初期状態の WordPress: "Hello world!" のトップページ、`wp-login.php`、`/wp-admin/` のリダイレクト、`xmlrpc.php`（ログイン失敗の fault）、`/wp-json/` と `admin` を含むユーザー一覧。
  - `portal` — 顧客ポータルのサインインページ（パスワードリセット付き）。
  - `admin` — 管理コンソールのログインページ。
  ページはすべて静的で起動時に一度だけ生成され、クライアントの送信内容は一切反映しません。ログインは常に「パスワードが違います」で失敗します（送信された認証情報は記録されるリクエストボディに残ります）。`WEB_SITE_NAME` でページ上のサイト名・会社名を指定します。各リクエストイベントには応答したデコイ（`decoy`）を記録します。

### SSH（完全エミュレーション）
- 通常の SSH クライアントでログインでき、Ubuntu 22.04 風のプロンプトとシェルが表示されます。
- **コマンドは一切実行しません。** `ls` `cat` `cd` `uname` `ps` `wget` `curl` `chmod` `crontab` `base64 -d | bash` など 150 以上のコマンドを Python で「表示だけ」エミュレートします（`subprocess` / `os.system` / `eval` は不使用）。
- ファイル操作（`echo > file`、`cp`、`rm -rf /` など）は**セッションごとのメモリ上の仮想ファイルシステム**に対して行われ、セッション終了とともに消えます。実際のファイルシステムは変更されません。
- `wget` / `curl` / `tftp` / `nc` / `ping` / `ssh` は名前解決に失敗した体裁で失敗し、**外部への通信は発生しません**。URL とホストは IOC として記録します。
- 攻撃者が作成・実行しようとしたファイル（スクリプトやバイナリ）は SHA-256 / MD5 を記録し、検体として `/data/quarantine/<sha256>.bin`（実行権限なし・容量上限あり）に保存します。
- 拒否して記録するもの: SFTP / SCP、ローカル/リモートのポート転送（転送先を IOC として記録）、エージェント転送、X11 転送。
- 記録内容: クライアントバージョン、すべての認証試行（ユーザー名・パスワード・公開鍵フィンガープリント）、入力行、コマンドと出力、作成ファイル、ダウンロード試行、`chpasswd` などによるパスワード変更、crontab による永続化の試行など。
- ログインポリシー（`SSH_AUTH_MODE`）: `any`（何でも成功）/ `list`（`sensor/credentials.txt` のみ）/ `none`（常に失敗・認証情報の収集のみ）。`SSH_MIN_ATTEMPTS` / `SSH_MAX_ATTEMPTS` を指定すると、送信元 IP ごとにその範囲のランダムな回数のパスワード試行の後で成功します（接続をまたいで 1 時間カウント。`1`/`1` で初回成功）。ブルートフォースはより多くの認証情報を送ってから「当たり」を引き、その認証情報はその IP では以後も通ります。範囲は **Settings** ページから実行中に変更できます。認証イベントには `ip_attempt` と `attempts_needed` を記録します（Docker Desktop ではすべてのクライアントがゲートウェイのアドレスになるため、カウンターも 1 つになります）。
- SSH ホスト鍵は初回生成後ボリュームに保存され、再起動しても変わりません。

### SMB / LDAP / WinRM（Windows 系サービス）
共通: Windows ドメイン環境（既定 `CORP` / `corp.local` / ホスト名 `FS01`）を装います。NTLM 認証は**チャレンジを発行して応答を記録するだけ**で、パスワード検証・セッション鍵の生成・署名/暗号化は一切行いません。捕獲した Net-NTLMv1/v2 は hashcat 形式（`-m 5500` / `-m 5600`）で記録され、管理画面からコピーできます。

**SMB（TCP 445、SMB2 2.0.2 / 2.1）**
- 記録: SMB1/SMB2 の dialect 一覧、クライアント GUID・capabilities（ツールの指紋）、NTLM のユーザー/ドメイン/ワークステーション/ハッシュ、匿名（null session）、Kerberos トークン、tree connect（共有名）、ファイル・名前付きパイプのオープン（パス・アクセス権・作成モード）、IOCTL（DFS 参照など）、書き込みデータ（検体として保存）。
- `SMB_AUTH_MODE=guest`（既定）: NTLM 応答を記録したあと**ゲスト**として受け入れ、`C$` や `ADMIN$` への接続とファイル操作の試行まで観測します。ファイル・パイプのオープンは**すべて ACCESS_DENIED** です（ファイルシステムも DCE/RPC も存在しません）。`none` は認証情報を記録して拒否します。
- SMB1 だけを話すクライアント（EternalBlue / MS17-010 スキャナなど）は negotiate を記録して切断します（SMB1 は実装していません）。
- SMB3 は署名が必須になるため提供しません（2.1 までで応答します）。

**LDAP（TCP 389）/ LDAPS（TCP 636）**
- 記録: simple bind の DN とパスワード（平文）、SASL（GSS-SPNEGO / NTLM）と Microsoft Sicily による NTLM、検索（ベース DN・スコープ・**文字列に復元したフィルタ**・要求属性）、変更/追加/削除/改名/比較の内容、拡張操作（StartTLS、WhoAmI など）。
- RootDSE はドメインコントローラー風の値を返し、それ以外の検索は 0 件です。変更系はすべて権限不足で拒否します。
- `LDAP_BIND_MODE`: `any`（既定。simple bind を成功させ後続の検索を観測）/ `anonymous` / `none`。NTLM bind は常に記録後に拒否します。
- **CLDAP（UDP 389）は意図的に実装していません**（DDoS の反射に悪用されるため）。

**WinRM（TCP 5985 / 5986）**
- 未認証の `Identify` に Windows Server 2019 として応答します。
- Basic 認証: ユーザー名とパスワードを記録します。`WINRM_AUTH_MODE=any`（既定）なら受け入れ、cmd シェルの作成、**コマンドと引数**、標準入力、`powershell -EncodedCommand` のデコード結果を記録します。`whoami` などにはそれらしい固定応答、それ以外には「Access is denied.」を返します（何も実行しません）。
- PowerShell Remoting（PSRP、evil-winrm など）: セッション作成時のデータをデコードして記録し、拒否します。
- Negotiate / NTLM: NTLM 応答を記録して拒否します（暗号化されたセッションはどのみち復号できないため）。Kerberos トークンは記録して拒否します。
- SOAP は XML パーサーを使わず、長さ制限付きの正規表現で項目を取り出します（XXE やエンティティ展開の影響を受けません）。

### 管理画面（http://127.0.0.1:8088/）
- **Dashboard**: 送信元 IP の国別世界地図と、攻撃元の内訳（カテゴリ別の IP / イベントの割合と、上位のホスティング事業者 / AS）を表示します（[送信元 IP の調査](#送信元-ip-の調査と分類)の結果を使用）。表示期間を選べます（24 時間、48 時間、1 週間、2 週間＝既定、1・3・6 か月、カスタム）。総数、Web / SSH / SMB / LDAP / WinRM の積み上げ時系列グラフ（期間に応じて 1 時間・6 時間・1 日単位）、上位の送信元 IP・ユーザー名・パスワード・認証情報ペア・SSH コマンド・HTTP パス・User-Agent・URL・SSH クライアント・NTLM ユーザー・SMB 共有・WinRM コマンド、最近のログイン成功。
- **Web analysis**: IP・メソッド・パス・Host・UA・Content-Type・攻撃タグ・期間・ヘッダー/本文の全文検索で絞り込めるリクエスト一覧と、上位のパス/IP/UA。詳細画面では、パスの生値/デコード後/二重デコード後、GET パラメータ（生値とデコード値）、POST 本文のパラメータ（form / JSON / multipart のファイル名まで）、受信順の全ヘッダー、本文の 16 進ダンプ、同じ IP の前後のリクエストへのリンクを表示します。
- **Attacker timeline**: IP を選ぶと、時系列の散布図、リクエスト間隔の分布と統計、時間帯の分布、無通信時間で区切った「フェーズ」、全リクエストの時系列（前回からの間隔・フェーズ内の経過時間付き）を表示します。SSH / SMB / LDAP / WinRM の動きも重ねて表示できます。
- **SMB/LDAP/WinRM**: 捕獲した NTLM ハッシュ（hashcat 形式）、平文の認証情報、NTLM ユーザーとワークステーション、SMB 共有とファイル、LDAP フィルタとベース DN、WinRM コマンド、イベント一覧。
- **Rules / Detections / CVEs / LLM-MCP**: [検知ルールと LLM による検知エンジニアリング](#検知ルールと-llm-による検知エンジニアリング)を参照。
- **Events**: プロトコル・イベント種別・IP・キーワードで絞り込み。詳細画面ではヘッダー、ペイロードのテキスト表示と 16 進ダンプ、生 JSON を表示します。
- **SSH sessions**: セッション一覧と端末風の操作記録（コマンドと出力）。
- **IOC**: `source_ip` `credential` `username` `password` `password_set` `url` `domain` `ip_in_payload` `sha256` `md5` `user_agent` `ssh_client` `ssh_key` `tls_sni` `forward_target` `ntlm_hash` `ntlm_user` `ntlm_workstation` を件数・初回/最終観測付きで一覧し、CSV / JSON でエクスポートできます。
- **Source IP**: IP ごとの Web / SSH / SMB / LDAP / WinRM の件数と、カテゴリ・ネットワーク・AS。[送信元 IP の調査と分類](#送信元-ip-の調査と分類)を参照。
- **Networks / ASNs**: レジストリのネットワーク（CIDR）または AS ごとに、IP 数・イベント・検知・SSH セッション・初回/最終観測・カテゴリ・上位ルールを集計し、IP 一覧へ掘り下げられます。
- **データ削除**: Source IP・Attacker timeline・SSH セッションの各画面（と Settings）から、1 つの IP またはセッションのデータを、テーブルごとの件数を示す確認画面を経て削除できます。削除後は Settings の **Reclaim space (VACUUM)** で DB ファイルを縮小できます。
- **Settings**: データの保持日数（既定 **30 日**、`0` で無期限）と Dashboard の既定の表示期間。管理コンテナ内の定期処理が 1 時間ごと（と設定の保存直後）に、保持期間より古いイベント・Web リクエスト・検知・セッション・IP 統計・IOC を削除します。ルールと設定は削除されません。センサーの生ログはサイズでローテーション（`LOG_MAX_BYTES` × `LOG_BACKUPS`）、検体は合計サイズで上限（`QUARANTINE_MAX_TOTAL`）があります。`ADMIN_MAX_EVENTS` は任意の件数上限です（0 = なし）。

分析画面の時刻は `ADMIN_TZ`（既定 `Asia/Tokyo`）で表示します。期間フィルタは `YYYY-MM-DD` または `YYYY-MM-DD HH:MM` で入力します。

### 送信元 IP の調査と分類
送信元 IP を自動で調べて分類し、検索エンジンのクローラーや Censys・Shodan などの ASM スキャナーを実際の攻撃と見分けやすくします。

- **調べる内容**: レジストリのネットワーク（RDAP whois: CIDR / 範囲、ネット名、組織、国）、AS と AS 名（Team Cymru の DNS による IP→AS）、正引きで確認した逆引き名（逆引き名が同じ IP に戻ること）、Tor 出口かどうか（Tor Project の DNS 出口リスト）。結果は IP ごとに 14 日間キャッシュします（Settings の *Source IP lookups*）。新しい IP は到着時に自動でキューに入り、Attacker timeline の **Re-lookup** で 1 件ずつ再取得できます。
- **カテゴリ**: `Search engine`、`Spoofed crawler`、`ASM / scanner`、`Research`、`Tor exit`、`Cloud / hosting`、`Unknown`。定義は [`admin/hpadmin/ipcategories.yml`](admin/hpadmin/ipcategories.yml) にあり、ASN・CIDR・逆引き名の接尾辞/パターン・RDAP / AS 名・HTTP User-Agent で判定します。追加するにはこのファイルにエントリを足して admin イメージを再ビルドします（既存の IP は自動で再分類されます）。
- **クローラーの検証**: 検索エンジンと判定するのは、逆引き名がそのクローラーのもの（例: `*.googlebot.com`）で、**かつ**その名前が同じ IP に正引きできる場合だけです。クローラーの User-Agent を名乗っているのに確認できない IP は **Spoofed crawler** になります。スキャナーの逆引き判定も正引き確認が必要で、User-Agent だけの一致は「(unverified)」と表示します。
- **表示場所**: Events・Source IP・Attacker timeline・SSH セッション・Networks / ASNs にカテゴリのバッジを表示します。Events・Source IP・Networks・ASNs ではカテゴリで絞り込み、「Hide」で検索エンジンやスキャナーを除外できます。IP のカテゴリは Attacker timeline の画面で手動設定でき、手動の設定は別に保存されて常に優先されます。
- **分離**: 管理画面は引き続きインターネットに出ません。調査は別の `enricher` コンテナ（同じイメージ、非 root、読み取り専用、公開ポートなし）で行い、管理画面とは `enrich-sync` ボリュームの JSON ファイルだけでやり取りします。`egress-guard` がそのネットワーク（`hp-enr0`）を、公開アドレスへの TCP 443 と `ENRICH_DNS`（既定 `1.1.1.1,9.9.9.9`）への DNS だけに制限し、コンテナにはシステムのリゾルバーがありません。HTTPS の接続先は `data.iana.org` と 5 つの RIR の RDAP サーバー（`rdap.arin.net`、`rdap.db.ripe.net`、`rdap.apnic.net`、`rdap.lacnic.net`、`rdap.afrinic.net`）だけで、TLS 検証・サイズ上限あり、リダイレクトもこれらの間だけです。送るのは IP だけです（正引き確認では、その IP 自身が返した逆引き名も送ります）。応答はすべて信頼できないデータとして扱い、両方のコンテナで型と長さを検査し、エスケープした文字列として表示してリンクにはしません。
- IP のデータを削除すると調査結果と自動カテゴリも削除され、保持期間の処理でも IP 統計と一緒に消えます。手動カテゴリは残ります。`ENRICH_ENABLED=false` で新しい調査を止められます。

## 検知ルールと LLM による検知エンジニアリング

すべてのイベントは、取り込まれた時点で有効な検知ルールと照合されます。一致したものは **Detections**、ルールは **Rules**、**CVEs** ではどの CVE がカバーされ何回検知されたかを確認できます。

### 公式ルールとローカルルール
- **公式ルール**は [`rules/`](rules/) にあり（1 ルール 1 YAML ファイル、テスト埋め込み）、このリポジトリで配布されます。管理画面は起動時とファイル変更時に読み込むので、`git pull` するだけで新しいルールや改良版が入ります。公式ルールは画面上では読み取り専用ですが、ローカルで**無効化**でき（更新後も維持）、**ローカルルールに複製**して手直しもできます。
- **ルールだけの更新**: **Rules → Update official rules → Check for updates** で、ソフトウェアを更新せずに GitHub（`RULES_REPO` / `RULES_BRANCH`）から最新の `rules/` を取得します。取得元のコミット、ファイルごとの差分、検証結果を表示し、すべてのルールが CI と同じ検査（構文、RE2、メタデータ、埋め込みテスト、機微データ）を通ったときだけ **Apply** できます。適用前のルールはバックアップされ、1 クリックで戻せます（10 世代）。検証や取得に失敗しても、現在のルールは変わりません。
  - 取得は専用の `rules-updater` コンテナ（同じイメージ、非 root、読み取り専用、公開ポートなし）が独自のネットワークで行い、`egress-guard` がその外向き通信を TCP 443 だけに制限します。接続先は `api.github.com` と `codeload.github.com` のみで、TLS 検証あり、リダイレクトは拒否、サイズ上限あり、アーカイブからは通常ファイルの `rules/<service>/<name>.yml` だけを取り出します。センサーはインターネットから完全に遮断されたままです。
  - `git pull` と `docker compose up -d --build` のあとは、リポジトリ同梱の `rules/` が変わっていれば自動でインストールされます（バックアップ付き）。
- **ローカルルール**は画面で作成したもの、または LLM が提案したもので、各環境のデータベースに保存されます。
- ローカルルールを共有するには、ルール一覧の **PR ↗**（またはルール詳細の **Contribute**）を押し、作者名と説明を入力します。CI と同じ検査が走り、**Open pull request on GitHub** で GitHub の「新規ファイル作成」画面が `rules/<service>/<name>.yml` と内容が入った状態で開きます（コラボレーター以外は GitHub が自動で fork します。*Propose new file* → *Create pull request*）。ハニーポットには GitHub のトークンを置かず、外部への通信もしません（ブラウザが行います）。長いルールはコピー用の欄と、ファイル名だけ入ったリンクになります。宛先は `RULES_CONTRIB_REPO` で変更できます。まだ共有していない有効なローカルルールがあると Dashboard の最上段に帯が出ます。**Send as pull request** を押すと対象ルールがすべてチェックされた一覧が開き、共有しないルールのチェックを外して進むと、ルールごとの **Open PR ↗** リンク（1 ルール 1 プルリクエスト）と *Mark as submitted* が表示されます。「提出済み」「今後は表示しない」にもでき、公式ルールに取り込まれたルール（同じ id か同じ検知内容）は自動で対象外になります。clone からまとめて書き出すには `./scripts/export-rules.sh` を使います。書き出しには捕獲データを含めません。攻撃者 IP・認証情報・ハッシュ・メールアドレスを参照するルールは拒否し、自動生成するテストイベントは伏せ字にします。詳しくは [CONTRIBUTING.md](CONTRIBUTING.md) と [docs/rule-guide.md](docs/rule-guide.md) を参照してください。CI がすべてのルールを検証します（`scripts/validate_rules.py`）。

### ルールの書式: Sigma のサブセット
ルールは Suricata/Snort ではなく、[Sigma](https://github.com/SigmaHQ/sigma)（YAML）のサブセットで書きます。

- このハニーポットが出力するのはパケットではなく、構造化されたイベント（デコード済みの HTTP リクエスト、SSH コマンド、SMB のオープン、LDAP フィルタ、WinRM コマンド）です。Sigma はイベント向け検知のオープンな標準で、Suricata/Snort はパケットとフローを記述するため「このフィルタの LDAP 検索」や「デコード後の PowerShell コマンド」を表現できません。
- 1 つの書式ですべてのプロトコルを扱え、フィールド名はイベントの項目名そのものです（`path_decoded`、`header.user-agent`、`command`、`filter`、`decoded_powershell` など）。
- CVE と MITRE ATT&CK はタグとしてそのまま書けます（`cve.2021-44228`、`attack.t1190`）。CVE 画面はこのタグを使います。
- 人にも LLM にも読み書き・レビューしやすく、Sigma を使っている SIEM とも共有できます。

```yaml
title: Log4Shell JNDI lookup in HTTP request
logsource: {product: obscura, service: http, category: request}   # service: http|ssh|smb|ldap|winrm|any
detection:
  jndi:                                  # マップのリスト = OR、マップ = 各フィールドの AND
    - target|contains: '${jndi:'
    - headers_text|contains: '${jndi:'
    - body|contains: '${jndi:'
  condition: jndi                        # and / or / not / ( ) / 1 of sel* / all of them
level: critical                          # informational|low|medium|high|critical
tags: [cve.2021-44228, attack.t1190]
```

修飾子: `contains` `startswith` `endswith` `re` `cidr` `all` `exists`（文字列の比較は大文字小文字を区別しません）。フィールドの一覧は **LLM/MCP** 画面にあります。

エンジンの安全性: YAML は `safe_load` でサイズ制限付きで読み込み、正規表現は **RE2**（線形時間で ReDoS なし）で処理します。値・選択・条件の深さには上限があり、評価は文字列の比較だけです。保存のたびに直近のイベント（`RULE_BACKTEST_EVENTS`、既定 20,000 件）で**検証とバックテスト**を行い、一致件数と送信元 IP 数を表示し、一致が多すぎる（対象イベントの `RULE_NOISY_RATIO` 超）ルールを **noisy** として警告します。

ルールの状態: `proposed` → `enabled` / `rejected`、`enabled` ⇄ `disabled`。**Rules** 画面で作成・テスト・編集・承認・削除できます（POST フォームは同一オリジンの確認と CSRF トークンで保護）。

### MCP インターフェイス
管理画面は `http://127.0.0.1:${ADMIN_PORT}/mcp` で [MCP](https://modelcontextprotocol.io) サーバー（Streamable HTTP）を公開します。127.0.0.1 からのみ利用でき、`Authorization: Bearer <MCP_TOKEN>` が必要です（初回起動時に生成され **LLM/MCP** 画面に表示。`MCP_TOKEN` で指定、`MCP_ENABLED=false` で無効化）。

| ツール | 用途 |
|---|---|
| `overview` | プロトコル/イベント別の件数、ルールの状態、最近の検知 |
| `uncovered_patterns` | **まだどのルールにも検知されていない**最近のイベントを、送信元 IP 数の多い順にグループ化 |
| `search_events`、`get_event`、`top_values` | 観測データの調査 |
| `list_rules`、`get_rule`、`list_detections` | 既存のカバー状況 |
| `rule_schema` | 書式、フィールド、修飾子、例 |
| `test_rule` | 保存せずに検証とバックテスト |
| `propose_rule` | ルールを `proposed` として保存（自動承認の条件を満たせば `enabled`） |

LLM にできるのは閲覧・テスト・提案だけです。ルールの有効化・無効化・削除はできず、それ以外の権限もありません。攻撃者由来の値は `untrusted` オブジェクトに入れ、制御文字・双方向制御文字を取り除いて切り詰めたうえで返します。サーバーの指示で、それをデータとしてのみ扱うよう LLM に伝えています（プロンプトインジェクション対策）。

Claude Code から接続する例:

```bash
claude mcp add --transport http obscura http://127.0.0.1:8088/mcp --header "Authorization: Bearer <MCP_TOKEN>"
```

### 自動ループ（攻撃 → LLM → ルール）
`scripts/llm-rule-loop.sh` は Claude Code をヘッドレスで 1 回実行し、`uncovered_patterns` → 調査 → ルール作成 → `test_rule` → `propose_rule` を行って、まとめを `llm-loop-logs/` に保存します。モデルに渡すのは Obscura の MCP ツール**だけ**です（シェル・ファイル・Web は使えません）。

```bash
SINCE_HOURS=24 ./scripts/llm-rule-loop.sh
```

Linux では cron（`0 */6 * * * cd /path/to/repo && SINCE_HOURS=6 ./scripts/llm-rule-loop.sh`）、macOS では launchd（`scripts/com.obscura.rule-loop.plist.example`）で定期実行できます。Claude Code がログイン済み（`claude` → `/login`）か、`ANTHROPIC_API_KEY` が設定されている必要があります。他の MCP クライアントでも `detection_loop` プロンプトで同じループを実行できます。

`RULE_AUTO_APPROVE=false`（既定）: LLM のルールは **Rules** 画面で人が承認するまで待機します。`true`: 検証を通り、観測済みのイベントに 1 件以上一致し、noisy でないルールは提案と同時に有効になります。それ以外はレビュー待ちのままです。

## 画面の解説

テスト用センサーの実データです（攻撃元の IP、認証情報、URL は記録されたまま表示しています）。

**Dashboard: 集計とアクティビティ** 表示期間（24 時間〜6 か月、またはカスタム）を選べます。タイルはイベント、Web リクエスト、SSH の接続 / コマンド、Windows 系プロトコルの接続、検知の件数です。Activity グラフは Web / SSH / SMB / LDAP / WinRM を 1 時間・6 時間・1 日単位で積み上げ表示し、棒にカーソルを合わせると件数が出ます。

![Dashboard: 集計とアクティビティ](docs/screenshots/dashboard-activity.jpg)

**Dashboard: 攻撃元** whois / RDAP の調査結果から、送信元 IP の国別の世界地図と上位の国（それぞれ絞り込んだ Source IP 一覧へのリンク）、攻撃元の内訳（検索エンジン・スキャナー・クラウドなどカテゴリ別の IP / イベントの割合と、上位のホスティング事業者 / AS）を表示します。

![Dashboard: 国別と攻撃元の内訳](docs/screenshots/dashboard-sources.jpg)

**Networks** 送信元 IP をレジストリのネットワークごとにまとめ（ASNs は AS ごと）、IP 数・イベント・検知・SSH セッション・カテゴリ・当たったルールを表示します。「Hide」で既知の検索エンジン・スキャナー・クラウドを除くと、本当の攻撃者が見つけやすくなります。ネットワークを押すとその IP の一覧に移ります。

![Networks](docs/screenshots/networks.jpg)

**Web request analysis** HTTP/HTTPS リクエストを送信元 IP・メソッド・パス・Host・User-Agent・Content-Type・攻撃タグ・期間・全文検索で絞り込み、上位のパス・IP・メソッドを表示します。*Timeline for this source* でその IP の攻撃タイムラインを開きます。

![Web request analysis](docs/screenshots/web-analysis.jpg)

**SSH セッション** 攻撃者が入力したコマンドと、偽のシェルの応答を端末風に表示します（この例は、アーキテクチャを調べ、バイナリのダウンロードを試み、`echo -e "\x.."` でバイナリを書き込むボット）。コマンドは実行されず、ダウンロードは必ず失敗します。**Delete data** でこのセッションのデータをすべて削除できます。

![SSH セッション](docs/screenshots/ssh-session.jpg)

**検知ルール** 公式ルールとローカルルール（Sigma 形式）を、レベル・サービス・ATT&CK タグ・ヒット数・最終ヒットとともに一覧します。状態・CVE・サービス・レベル・出所で絞り込み、有効 / 無効の切り替え、LLM が提案したルールの承認ができ、**Update official rules** で GitHub から最新の公式ルールを取得します。

![検知ルール](docs/screenshots/rules.jpg)

**Source IP** すべての送信元 IP を、カテゴリ・ネットワーク / AS・プロトコルごとの件数とともに表示します。合計・最終観測・SSH 試行・Web の件数で並べ替え、国やカテゴリで絞り込めます。各行のリンクから、タイムライン（whois 情報・カテゴリの手動設定・データ削除）、イベント、SSH セッションを開けます。

![Source IP](docs/screenshots/source-ips.jpg)

## セットアップ

前提: Docker Engine 24 以降と Docker Compose v2。

```bash
cp .env.example .env
vi .env            # ポート、ADMIN_PASSWORD などを設定
docker compose up -d --build

# センサーが外部に接続できないことを確認
./scripts/verify-egress.sh
```

### ビルド済みイメージからのインストール（GHCR）
GitHub Actions（`.github/workflows/docker-publish.yml`）が、`main` への push とリリースタグ（`1.2.3` または `v1.2.3`）のたびに 3 つのイメージを公開します:
`ghcr.io/sixbyte/obscura-attack-intelligence-sensor`、`-admin`、`-egress-guard`（タグ: `latest` = 最新の `main`、`X.Y.Z`、`X.Y`、`sha-…`）。
`docker-compose.release.yml` は `docker-compose.yml` と同じ構成で、ビルドせずにこれらのイメージを使います。

```bash
git clone https://github.com/sixbyte/Obscura-Attack-Intelligence.git obscura && cd obscura
./scripts/install.sh                    # 最新のイメージ
./scripts/install.sh --version 1.2.0    # またはリリースを固定（そのタグのイメージ・rules/・スクリプト）
```

`install.sh` は何度実行しても安全です。チェックアウトを指定のリリースに切り替え（ローカルの変更があれば切り替えません）、`.env.example` から `.env` を作って `ADMIN_PASSWORD` を生成し（既存の値は上書きしません）、`HP_VERSION` を設定します。続いて `docker-compose.release.yml` で `docker compose pull` / `up -d` を行い、`egress-guard` がファイアウォールのルールを適用し終えるのを待ってから（適用は自動で、センサーはその後に起動します）、`scripts/verify-egress.sh` を実行します。センサーを公開する前に `.env`（ポート、`BIND_ADDR`）を確認してください。手動の場合:

```bash
cp .env.example .env && vi .env         # HP_VERSION=latest または X.Y.Z、ADMIN_PASSWORD、ポート
export COMPOSE_FILE=docker-compose.release.yml
docker compose pull && docker compose up -d
./scripts/verify-egress.sh
```

- **バージョンの固定**: 本番では `HP_VERSION=1.2.0` のように固定すると、変更したときだけ更新されます。`latest` は `main` に追従します。`rules/` とスクリプトはチェックアウトから使うので、チェックアウトも同じタグにしてください。更新は `./scripts/install.sh --version <新しい版>`。
- **既存のソースからの構成（`docker compose up -d --build`）からの切り替え**: compose のプロジェクト名とボリュームが同じなので、データはそのまま引き継がれます。一度 `docker compose -f docker-compose.release.yml up -d` を実行し（または `COMPOSE_FILE` を設定）、以後はそのファイルを使います。
- **イメージを公開するには**: GHCR のパッケージは最初は非公開です。GitHub のプロフィール → **Packages** → 各 `obscura-attack-intelligence-*` パッケージ → **Package settings** → **Change visibility** → **Public**。同じ画面の **Manage Actions access** にこのリポジトリが *Write* で入っていること（このリポジトリのワークフローが作ったパッケージなら入っています）を確認し、**Connect repository** でリポジトリと関連付けます。非公開のまま使う場合は、`read:packages` 権限のトークンで `docker login ghcr.io` が必要です。
- ワークフローより前に作られたリリース（例: `1.0.0`）にはイメージがありません。`latest` か、より新しいタグを使ってください。

### 外向き通信の遮断（自動）
`egress-guard` サービスがスタックの起動のたびに遮断ルールを適用するので、**clone 後・再起動後・Docker / Docker Desktop の再起動後に手作業は不要**です。

- Docker ホストのネットワーク名前空間（`network_mode: host`）で動きます。Linux ではホスト自身、Docker Desktop（macOS / Windows）では Docker の VM なので、どちらでも同じ設定で動作します。
- dockerd が nf_tables と legacy のどちらの iptables を使っているかを判別し、同じものを使います。
- `EGRESS_CHECK_INTERVAL` 秒（既定 30）ごとにルールを確認し、消えていれば（ファイアウォールの再読み込みなど）再適用します。
- `rules-updater` のネットワーク（`hp-upd0`）は外向き TCP 443 だけ、`enricher` のネットワーク（`hp-enr0`）は公開アドレスへの TCP 443 と `ENRICH_DNS` への DNS だけを許可します。`ENRICH_DNS` を変えたら `docker compose up -d --force-recreate egress-guard enricher` で再適用してください。
- **フェイルクローズ**: `sensor`、`winsensor`、`admin` は `egress-guard` が healthy になるまで起動しません。
- 持つ権限は `NET_ADMIN` / `NET_RAW` だけで、ルート FS は読み取り専用、公開ポートはなく、攻撃トラフィックを受けることはありません。
- スタックを止めてもルールは残ります。手動で外す場合は `sudo ./scripts/egress-firewall.sh remove`（Docker Desktop では「運用上の注意」のとおり VM 内で実行）。

`scripts/egress-firewall.sh apply|remove|status|check` は手動でも使えます。

### ポート
ホスト側のポートは `.env` で変更できます（`HTTP_PORT` `HTTPS_PORT` `SSH_PORT` `SMB_PORT` `LDAP_PORT` `LDAPS_PORT` `WINRM_PORT` `WINRMS_PORT`）。コンテナ内ではすべて非特権ポート（8080 / 8443 / 2222 / 4445 / 10389 / 10636 / 5985 / 5986）で待ち受けます。
本物の sshd が 22 番を使っている場合は、**先に本物の sshd を別のポートへ移し、そのポートでログインできることを確認してから** `SSH_PORT=22` にしてください。

### 管理画面へのアクセス
既定では、管理画面はホストの `127.0.0.1:${ADMIN_PORT}` にのみ公開されます。リモートから見る場合は SSH トンネルを使ってください。

```bash
ssh -L 8088:127.0.0.1:8088 <本物のsshdのユーザー>@<サーバー> -p <本物のsshdのポート>
# 手元のブラウザで http://127.0.0.1:8088/ を開く
```

`ADMIN_PASSWORD` が空の場合は初回起動時に生成され、`docker compose logs admin` に表示されます（`admin-data` ボリュームにも保存されます）。

### 管理画面をネットワークに公開する（任意）
既定では管理画面は `127.0.0.1` にだけ公開されます（`ADMIN_BIND=127.0.0.1`）。いちばん安全なのは SSH トンネル経由での利用です。ネットワークに公開する場合:

1. `.env` で `ADMIN_BIND=0.0.0.0`（または特定のインターフェイスのアドレス）にし、`ADMIN_ALLOWED_HOSTS` にブラウザで指定する名前 / IP を書きます（例: `ADMIN_ALLOWED_HOSTS=admin.example.com,203.0.113.5`）。それ以外の Host ヘッダーは 421 で拒否されるので（DNS リバインディング対策）、この設定がないとネットワークからは入れません。
2. 接続元を制限します。`.env` の `ADMIN_ALLOW_CIDRS=198.51.100.10/32,2001:db8::/48`、または **Settings → Admin UI access**（1 行に 1 つの IP / CIDR）。毎回のリクエストでパスワードより先に確認し、許可外は 403 です。ループバックは常に許可、2 つのリストは合算され、両方空なら接続元の制限はありません。画面には自分の接続元アドレスが表示され、自分が締め出されるリストは保存できません。
3. `docker compose up -d`（新規導入なら `./scripts/install.sh --admin-bind 0.0.0.0`。既存の `ADMIN_BIND` を黙って変えることはありません）。
4. TLS を前段に置いてください。平文 HTTP の Basic 認証ではパスワードが暗号化されずに送られ、その場合は画面に警告が出ます。同じホストで Caddy を使う例（`ADMIN_BIND=127.0.0.1` のままにして Caddy だけを公開）:

   ```
   admin.example.com {
       reverse_proxy 127.0.0.1:8088
   }
   ```
   プロキシを置く場合は `ADMIN_ALLOWED_HOSTS=admin.example.com` とし、許可リストで本当の接続元を判定できるように、プロキシの接続元アドレス（Settings の「Your address」に表示。通常は `172.31.251.1` などの Docker ゲートウェイ）を `ADMIN_TRUSTED_PROXIES` に設定します。`X-Forwarded-For` は、接続元が信頼済みプロキシのときしか使いません。

- **接続元アドレス**: 許可リストは TCP の接続元アドレスで判定します。Linux では他のホストからの接続は本当のアドレスのままですが、ホスト自身からの接続と Docker Desktop ではすべて Docker ゲートウェイからに見えます。その場合は Settings に警告が出るので、ホストのファイアウォールで制限してください。例: `iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 8088 ! -s 198.51.100.10 -j DROP`（公開ポートについては Docker が ufw を迂回します）。
- **ログイン失敗**は接続元アドレスごとに制限します（5 分で 10 回、全体の上限もあり）。
- **締め出されたら**: `docker compose exec admin python -m hpadmin.cli reset-allowlist` で Settings のリストを消すか、`.env` の `ADMIN_ALLOW_CIDRS` に自分のアドレスを入れて `docker compose up -d admin`。`ADMIN_BIND=127.0.0.1` に戻せば SSH トンネルで必ず入れます。

## セキュリティ設計

| 脅威 | 対策 |
|---|---|
| ハニーポット経由のホスト侵害 | コマンドはすべて Python 上のエミュレーション。実行系 API（subprocess / eval / exec / 外向きソケット）は使わない。仮想 FS はメモリ上のみ |
| コンテナ脱出・権限昇格 | 非 root ユーザー（UID 10001/10002）、`read_only` ルート FS、`cap_drop: ALL`、`no-new-privileges`、Docker 既定の seccomp、`/tmp` は `noexec,nosuid,nodev`、`pids_limit`・メモリ・CPU 制限、コアダンプ無効、実行イメージから pip/apt を削除 |
| 踏み台化（外部への攻撃・C2 通信） | センサー用ネットワークは NAT（マスカレード）とコンテナ間通信を無効化し、DNS も無効。さらに `egress-guard` がホストのファイアウォールで新規の外向き通信を破棄（応答は許可）し、ルールが入るまでセンサーを起動しない |
| 管理画面への外部からのアクセス | 既定は 127.0.0.1 にのみ公開。Host ヘッダーはループバック名か `ADMIN_ALLOWED_HOSTS` のものだけ許可（DNS リバインディング対策）。認証より前に接続元 IP の許可リストを確認（ループバックは常に許可、自分を締め出す設定は拒否、X-Forwarded-For は信頼済みプロキシからのみ）。Basic 認証（定数時間比較・接続元ごとの失敗回数制限）。ネットワーク越しの平文 HTTP では警告を表示 |
| 管理画面での XSS など | Jinja2 の自動エスケープ、制御文字・双方向制御文字・ゼロ幅文字を可視化（例 `‮`）、攻撃者データをリンクや属性 URL に使わない、JavaScript を一切使わず CSP でスクリプトを禁止、`X-Frame-Options: DENY`。状態を変える操作（ルール管理）は、同一オリジン（`Sec-Fetch-Site`、管理画面自身のループバック host:port と一致する Origin/Referer）と CSRF トークンを必須にした POST フォームのみ |
| CSV インジェクション | `=` `+` `-` `@` で始まるセルの先頭に `'` を付与 |
| ディスク枯渇・DoS | ログのローテーション（既定 50MB × 6 世代）、各フィールド長の上限、HTTP ヘッダー 32KB・ボディ 1MB の上限、接続タイムアウト、同時接続数（全体/IP ごと）の制限、SSH のセッション時間・アイドル・コマンド数の上限、仮想 FS は 1 セッション 4MB、検体保存は合計 200MB まで、管理 DB は最大イベント数を超えたら古いものから削除 |
| SMB / LDAP / WinRM のパーサーへの攻撃 | 自前の最小実装で、すべてのフィールドの長さとオフセットを検査。フレーム上限（SMB 256KB、LDAP 128KB、WinRM ヘッダー 16KB / 本文 512KB）、LDAP フィルタは深さ 24・ノード 600 まで、1 接続あたりのコマンド数と時間に上限。XML パーサー不使用。impacket などの大きなサーバー実装は使わない |
| Windows 系サービス経由の侵害 | ファイル・パイプ・DCE/RPC・コマンド実行は存在しない（すべて拒否または固定応答）。HTTP/SSH センサーとも管理画面とも別コンテナ・別ネットワーク（`hp-win0`、NAT なし） |
| ReDoS | 偽シェルの `grep` は部分一致のみ。検知ルールは RE2（線形時間） |
| 攻撃者データ経由のプロンプトインジェクション（LLM ループ） | MCP は攻撃者データを `untrusted` で包み、無害化・切り詰めして返す。LLM が使えるのは閲覧・テスト・提案のツールだけ（同梱のループではシェル・ファイル・Web なし）。LLM のルールは検証とバックテストを通し、既定では人の承認が必要 |
| MCP / ルール操作の悪用 | 127.0.0.1 のみ。MCP はベアラートークン、ルールのフォームは Basic 認証 + CSRF トークン + 同一オリジンの確認。連続失敗でロック、リクエストサイズは 256KB まで |
| センサー侵害時の管理画面への波及 | 管理コンテナは別ネットワークで、センサーからは到達不可。ログは読み取り専用でマウントし、不正な JSON や巨大な行は破棄 |

### 運用上の注意
- ハニーポットは攻撃を呼び込むものです。**本番システムやデータのあるホストとは分離した**専用の VM / サーバーで運用してください。
- Docker の公開ポートは ufw などのホストファイアウォールの設定をバイパスします。管理画面は 127.0.0.1 に限定済みですが、ホスト側でも不要なポートは閉じてください。
- iptables のルールは再起動（や Docker Desktop の再起動）で消えますが、`egress-guard` がスタックの起動時に自動で再適用します（`restart: unless-stopped`）。
- 保存された検体（センサーのボリューム内の `quarantine/`）はマルウェアの可能性があります。取り扱いに注意してください。管理画面からはダウンロードできないようにしています。
- **Docker Desktop for Mac**: 1024 未満のポート（445 / 389 / 636 など）を `127.0.0.1` に公開しても、LAN 側から到達できる状態になることを確認しています。ノート PC では `.env` で 1024 以上のポート（例: `SMB_PORT=4445` `LDAP_PORT=10389` `LDAPS_PORT=10636`）を使ってください。また Docker Desktop では送信元 IP が常に Docker のゲートウェイとして記録されます。`egress-firewall.sh` を手動で実行する場合は Docker の VM 内で実行します:
  `docker run --rm --privileged --pid host -i alpine nsenter -t 1 -m -u -n -i bash -s apply < scripts/egress-firewall.sh`
- ホスト上からテストすると（例 `curl http://127.0.0.1:80/`）、送信元 IP は Docker のゲートウェイ（例 172.31.250.1）として記録されます。外部からの通信では実際の送信元 IP が記録されます。

## ファイル構成

```
docker-compose.yml            コンテナ・ネットワーク・ハードニング設定
.env.example                  設定項目
sensor/hp/web.py              HTTP/HTTPS ハニーポット
sensor/hp/ssh_server.py       SSH サーバー（asyncssh）
sensor/hp/fakeshell.py        エミュレートされたシェルとコマンド群
sensor/hp/vfs.py              メモリ上の仮想ファイルシステム
sensor/hp/eventlog.py         JSONL ログ（ローテーション・切り詰め）、検体保存、接続数制限
sensor/hp/winmain.py          Windows 系センサーの起動（winsensor コンテナ）
sensor/hp/ntlm.py             NTLM チャレンジの発行と応答の記録（hashcat 形式）
sensor/hp/smb.py              SMB2 ハニーポット
sensor/hp/ldap.py             LDAP/LDAPS ハニーポット（BER 解析・フィルタ復元）
sensor/hp/winrm.py            WinRM ハニーポット（WS-Management）
sensor/credentials.txt        SSH_AUTH_MODE=list で許可する認証情報
admin/hpadmin/ingest.py       ログの取り込みと IOC 抽出（SQLite）
admin/hpadmin/webanalysis.py  Web リクエストの解析・攻撃タグ・タイムライン計算
admin/hpadmin/app.py          管理画面（aiohttp + Jinja2）
admin/hpadmin/rules.py        検知ルールエンジン（Sigma サブセット、RE2）
admin/hpadmin/detect.py       ルールの保存・検証/バックテスト・検知
admin/hpadmin/ruleviews.py    Rules / Detections / CVEs / MCP 設定の画面
admin/hpadmin/mcp.py          MCP サーバー（LLM による検知エンジニアリング用ツール）
admin/hpadmin/contrib.py      ルールの書き出し・伏せ字化・埋め込みテスト
admin/hpadmin/officialset.py  公式ルールの管理（同梱分のインストール、GitHub 更新、差分、適用、ロールバック）
admin/hpadmin/updater.py      rules-updater コンテナ（GitHub から rules/ を取得）
admin/hpadmin/enricher.py     enricher コンテナ（RDAP・逆引き DNS・AS・Tor 出口の調査）
admin/hpadmin/dnsclient.py    enricher が使う最小限の DNS クライアント
admin/hpadmin/ipcat.py        調査キュー / 結果の取り込み、IP の分類
admin/hpadmin/ipcategories.yml  送信元 IP のカテゴリ定義（検索エンジン・スキャナー・クラウドなど）
admin/hpadmin/ipviews.py      Networks / ASNs 画面、カテゴリの手動設定、再取得
admin/hpadmin/access.py       管理画面の公開制御（許可ホスト名・接続元 IP の許可リスト・ログイン失敗の制限）
admin/hpadmin/cli.py          保守用コマンド（reset-allowlist）
admin/hpadmin/datadelete.py   IP / セッション単位のデータ削除、VACUUM
admin/hpadmin/dashgeo.py      Dashboard の世界地図と攻撃元の内訳
admin/hpadmin/worldmap.json   地図の国境データ（Natural Earth 1:110m、パブリックドメイン）
scripts/build_worldmap.py     Natural Earth の GeoJSON から worldmap.json を作り直す
rules/                        公式検知ルール（1 ルール 1 YAML ファイル）
docs/rule-guide.md            ルールの書き方
.github/                      CI ワークフロー、PR・Issue テンプレート
scripts/llm-rule-loop.sh      ヘッドレスの LLM 検知ループ（Claude Code）
scripts/export-rules.sh       ローカルルールを PR 用に rules/ へ書き出し
scripts/validate_rules.py     ルールの検証（構文・テスト・機微データ）。CI でも使用
scripts/egress-firewall.sh    外向き通信の遮断ルール（apply / remove / status / check）
scripts/egress-guard.sh       egress-guard サービスの起動スクリプト（適用と定期確認）
scripts/Dockerfile.egress-guard  egress-guard サービスのイメージ
scripts/verify-egress.sh      遮断の確認
scripts/install.sh            GHCR のイメージからのインストール / 更新（docker-compose.release.yml）
docker-compose.release.yml    ローカルでビルドせず、ビルド済みイメージを使う構成
tests/                        堅牢性テスト（偽シェル、Web 解析、SMB/LDAP/WinRM パーサー）とエスケープのテスト
```

## ログの直接参照

```bash
docker compose exec admin sh -c 'tail -f /sensor/logs/events.jsonl'      # HTTP/HTTPS/SSH
docker compose exec admin sh -c 'tail -f /sensor/winlogs/events.jsonl'   # SMB/LDAP/WinRM
```

各行が 1 イベントの JSON です（`ts` `sensor` `proto` `event` `src_ip` …）。SIEM などに送る場合はこのファイルを転送してください。

## テスト

```bash
pip install pytest asyncssh cryptography jinja2 aiohttp PyYAML google-re2
python -m pytest -q tests
```
