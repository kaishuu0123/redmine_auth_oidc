# Redmine Auth OIDC

English: [README.md](README.md)

Redmine / RedMica に OpenID Connect（認可コードフロー + PKCE）でログインするためのプラグインです。
パスワードログインはそのまま残るため、IdP の設定を誤っても管理者が締め出されることはありません。

## 動作環境

- Redmine 6.1 / 7.0、RedMica 4.2
- Ruby 3.2 以上 (RedMica 4.2 は 3.3 以上)
- MySQL、MariaDB、PostgreSQL、SQLite

実際の IdP で確認したのは Keycloak 26.8 だけです (ログイン、ユーザー作成、sudo モードの再認証)。
Entra ID、Okta、Google では未確認です。

依存 gem は [jwt](https://github.com/jwt/ruby-jwt) 3.2.0 以上だけです。

## インストール

```sh
cd /path/to/redmine
git clone https://github.com/kaishuu0123/redmine_auth_oidc.git plugins/redmine_auth_oidc   # ディレクトリ名は redmine_auth_oidc 固定
bundle install
bundle exec rails redmine:plugins:migrate RAILS_ENV=production
```

Redmine を再起動し、「管理 > プラグイン > Redmine Auth OIDC > 設定」を開きます。

アンインストール:

```sh
bundle exec rails redmine:plugins:migrate NAME=redmine_auth_oidc VERSION=0 RAILS_ENV=production
rm -rf plugins/redmine_auth_oidc
```

## 事前確認

* 「管理 > 設定 > 全般」の **ホスト名とパス** と **プロトコル** を、利用者がアクセスする URL に合わせてください。
  リダイレクト URI（`https://<ホスト名とパス>/oidc/callback`）はここから生成します。
  利用者が別のホスト名でアクセスすると、セッションが引き継がれずログインに失敗します。
* 本番では HTTPS を使ってください。IdP 側の URL は HTTPS が必須です（`localhost` / `127.0.0.1` のみ HTTP 可）。
* Redmine サーバーから IdP へ HTTPS で接続できる必要があります（環境変数 `https_proxy` に従います）。

## 設定項目

### 導入時の初期値

「ユーザーの自動作成」は**有効**です。**IdP で認証できる人は全員、Redmine のアカウントを持てます**
(「ユーザーによるアカウント登録」が無効でも、有効なアカウントができます)。利用者を限る場合は、IdP 側で割り当てを絞るか、この設定を無効にしてください。
Google (Issuer URL が `https://accounts.google.com`) では、**許可するGoogle Workspaceドメイン**が空欄の間は自動作成しません。

既存の利用者を IdP に結び付けるには、「ユーザー自身による連携」か「メールアドレスで自動連携」(どちらも初期値は無効) を有効にします。
どちらも無効のままだと、IdP のメールアドレスが既存の利用者と同じ場合は、ログインできません。違う場合は、別の新しいアカウントが作られます。

### 一覧

| 項目 | 説明 |
| --- | --- |
| Issuer URL | ディスカバリ文書の `issuer` と完全に一致させます（末尾の `/` の有無も含む） |
| クライアントID / シークレット | シークレットは画面に再表示されません。空欄で保存すると現在値を維持します。`config/configuration.yml` の `database_cipher_key` を設定していれば暗号化して保存します。パブリッククライアントの場合は空欄 |
| スコープ | 既定は `openid profile email` |
| ユーザー自身による連携 | 既定は無効。有効にすると「個人設定」の「OpenID Connect連携」から本人が連携できます |
| メールアドレスで自動連携 | 既定は無効（下記参照） |
| ユーザーの自動作成 | 既定は有効（下記参照） |
| 許可するGoogle Workspaceドメイン | 指定すると ID トークンの `hd` クレームを必須にします（Google 専用） |
| ユーザー情報に使うクレーム名 | ログインID、メール、名、姓、メール確認済みのクレーム |

## 重要な操作の前の再認証 (sudo モード)

Redmine は、API キーの表示やユーザーの管理などの前にパスワードの再入力を求めます (`sudo_mode`、既定で有効)。
OpenID Connect で作られたアカウントの利用者はパスワードを知らないため、OpenID Connect でログインした利用者には、次のどちらかで対応します。

パスワードでのログインと違い、ログインしただけでは再確認済みになりません (IdP のログインが残っていると、何も入力せずに入れるためです)。
そのログインで IdP が実際に認証した場合 (`auth_time` が新しい場合) は、再確認済みになります。

* **IdP で再認証する (既定)**: パスワード欄の上に「IDプロバイダで再認証」ボタンを出します。IdP には `prompt=login` と `max_age=0` を指定して
  再ログインを求め、戻ったときに ID トークンの `auth_time` を確認します。指定を無視する IdP では再認証に失敗します。
  入力中の内容は引き継がれないため、戻ったあとに操作し直してください。パスワードを持つ利用者は、従来どおりパスワードでも確認できます。
* **再確認を省く (設定「パスワードの再確認」、既定は無効)**: `prompt=login` と `max_age=0` による再認証に対応していない IdP 向けです。
  OpenID Connect でログインした利用者には再確認を求めません。その分、ログインしたままの端末を他人が操作した場合の歯止めがなくなります。
  パスワードでログインした利用者には、これまでどおり求めます。

Google は再認証の要求に対応していません ([公式の説明](https://developers.google.com/identity/siwg/security-bundle))。
Google を使う場合は設定「パスワードの再確認」にチェックを入れてください。

## ログアウト (RP-Initiated Logout)

通常、Redmine でログアウトしても IdP のログインは残り、もう一度ボタンを押すとパスワードなしでログインできます。
設定「IDプロバイダのログアウト」(既定は無効) を有効にすると、OpenID Connect でログインした利用者がログアウトしたときに、IdP からもログアウトします。
同じ IdP を使うほかのサービスにも影響します。

* IdP には、ログアウト後のリダイレクト URI (`https://<ホスト名とパス>/`) も登録してください。
* IdP が対応していない場合 (ディスカバリ文書に `end_session_endpoint` がない場合) は、Redmine だけをログアウトします。
* IdP に渡すため、ID トークンをサーバー側に保存します (`database_cipher_key` があれば暗号化)。

| IDプロバイダの例 | RP-Initiated Logout |
| --- | --- |
| Keycloak | 対応 |
| Microsoft Entra ID | 対応 |
| Okta | 対応 |
| Google | 非対応 |


## アカウントの紐付け

ユーザーは `(iss, sub)` の組で識別します。メールアドレスやログインIDが変わっても影響を受けません。

1. **ユーザー自身による連携**（設定「ユーザー自身による連携」を有効にした場合のみ）: パスワードでログインし、「個人設定 > OpenID Connect連携 > アカウントを連携する」。
   連携すると本人にセキュリティ通知メールが届きます。管理者アカウントはこの方法でのみ連携できます。
2. **メールアドレスで自動連携**（設定で有効化した場合のみ）: 次をすべて満たすときに連携します。
   * IdP が確認済み（`email_verified` が true）のメールアドレスを返す
   * そのアドレスが、有効なユーザーの **デフォルトの** メールアドレスと一致する
   * そのユーザーが管理者ではなく、同じプロバイダの別の ID と未連携
3. **自動作成**（初期値は有効）: 「管理 > 設定 > 認証」の「ユーザーによるアカウント登録」に従います。

| ユーザーによるアカウント登録 | 自動作成の動作 |
| --- | --- |
| 無効 | 有効な状態で作成 |
| メールでアカウントを有効化 | メール確認済みなら有効、未確認なら有効化メールを送信 |
| 手動でアカウントを有効化 | 承認待ちで作成し、管理者に通知 |
| 自動でアカウントを有効化 | 有効な状態で作成 |

ログインIDは、設定「ログインID」に指定したクレーム（既定 `preferred_username`）、使えない場合はメールアドレスです。
どちらも使用済みなら作成しません。許可/禁止メールドメインの設定も適用されます。
必須のユーザーカスタムフィールドがある場合、自動作成は失敗します。

管理者は「管理 > OpenID Connect連携ユーザー」で連携の一覧確認と解除ができます。

### メールアドレスで自動連携を有効にする前に

Redmine では、ユーザーが自分のメールアドレスを所有確認なしで変更できます。
悪意のある利用者が、まだ Redmine にいない他人のアドレスを自分のアカウントに先に登録しておくと、
その人が OpenID Connect で初めてログインしたときに、そのアカウントに紐付いてしまいます。
Redmine の利用者を信頼できる環境でのみ有効にし、移行が終わったら無効に戻すことをおすすめします。

### IdP のメールアドレスは信頼する前提です

自動作成では、IdP が未確認とするメールアドレスでも、有効なアカウントを作ります。利用者が IdP で他人のアドレスを確認なしに
設定できる場合、そのアドレスのアカウントを先に作られ、本人が「パスワードの再設定」を使うと同じアカウントを使うことになります。
そのような IdP では「ユーザーの自動作成」を無効にするか、「ユーザーによるアカウント登録」を手動での有効化にしてください。

## IdP ごとの設定

管理画面の表示名は変更されることがあります。いずれの IdP でも、リダイレクト URI には
プラグイン設定画面に表示される値を登録してください。

### Microsoft Entra ID

1. Microsoft Entra 管理センターの「Entra ID > アプリの登録 > 新規登録」で、サポートするアカウントの種類を
   **この組織ディレクトリのみ（シングルテナント）** にします。
2. 「認証」でプラットフォーム「Web」を追加し、リダイレクト URI を登録します。
   「暗黙的な許可およびハイブリッド フロー」のチェックは不要です。
3. 「証明書とシークレット」でクライアントシークレットを作成し、**値** を控えます（有効期限に注意）。
4. 「トークン構成 > オプションの要求の追加」で ID トークンに `email`、必要に応じて `given_name`、`family_name` を追加します。
5. プラグイン設定:
   * Issuer URL: `https://login.microsoftonline.com/<ディレクトリ(テナント)ID>/v2.0`
   * `common` / `organizations` / `consumers` は使えません（issuer が一致しないため）。

注意点:

* Entra ID は通常 `email_verified` を返しません。そのため既定ではメールアドレスでの自動連携は行われません。
  自動連携が必要な場合は、オプションの要求 `xms_edov`（メールドメインの所有者が確認済みかを示す。`email` も必要）を追加し、
  「メール確認済みの判定」を `xms_edov` にしてください。`xms_edov` の発行にはアプリ マニフェスト側の
  追加設定が必要になる場合があります。発行されたトークンに値が入ることを実環境で確認してください。
* `email` クレームは変更可能な値で、Microsoft は認可の根拠にしないよう注意しています。可能ならユーザー自身による連携を使ってください。
* `sub` はアプリごとに異なる値です。アプリを登録し直すと、連携はやり直しになります。

参考: [OpenID Connect](https://learn.microsoft.com/entra/identity-platform/v2-protocols-oidc) /
[オプションの要求](https://learn.microsoft.com/entra/identity-platform/optional-claims-reference)

### Okta

1. 管理コンソールの「Applications > Create App Integration」で「OIDC - OpenID Connect」「Web Application」を選びます。
2. Grant type は「Authorization Code」、「Sign-in redirect URIs」にリダイレクト URI を登録します。
3. 「Assignments」で利用者を割り当て、Client ID と Client secret を控えます。
4. プラグイン設定の Issuer URL（使う認可サーバーによって異なります）:
   * 組織の認可サーバー: `https://<Okta ドメイン>`
   * カスタム認可サーバー: `https://<Okta ドメイン>/oauth2/default`（`default` は認可サーバーの ID）

`email` などのクレームが ID トークンにない場合は、UserInfo エンドポイントから取得します。

参考: [Authorization servers](https://developer.okta.com/docs/concepts/auth-servers/)

### Keycloak

1. 対象レルムの「Clients > Create client」で Client type を「OpenID Connect」にします。
2. 「Client authentication」を On、「Standard flow」を有効にします。
3. 「Valid redirect URIs」にリダイレクト URI を登録します。
4. 「Credentials」タブの Client secret を控えます。PKCE を強制する場合は Code challenge method を `S256` にします。
5. プラグイン設定の Issuer URL: `https://<Keycloak ホスト>/realms/<レルム名>`

メールアドレスで自動連携する場合は、ユーザーの「Email verified」が On である必要があります。

### Google

1. Google Cloud コンソールの「Google Auth Platform > クライアント」で、「ウェブ アプリケーション」のクライアントを作成します。
2. 「承認済みのリダイレクト URI」にリダイレクト URI を登録し、クライアントIDとシークレットを控えます。
3. プラグイン設定:
   * Issuer URL: `https://accounts.google.com`
   * **許可するGoogle Workspaceドメイン**: 組織のドメイン（例: `example.co.jp`）

ドメインを指定しないと、任意の Google アカウントが認証まで到達できます。指定するまで、ユーザーは自動作成しません。
`preferred_username` は返らないため、自動作成時のログインIDはメールアドレスになります。

参考: [OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect)

## セキュリティ上の仕様

* state / nonce / PKCE (S256) を毎回生成し、10分間・1回だけ有効です。
* ID トークンは署名（JWKS、鍵ローテーション対応）、`iss`、`aud`、`azp`、`exp`、`iat`、`nbf`、`nonce`、`sub` を検証します。
  署名アルゴリズムは RS / PS / ES 系のみで、`none` と HMAC は拒否します。
* ログイン後の処理は Redmine 標準と同じです（セッション再生成、ロック中ユーザーの拒否、二要素認証、
  パスワード変更の強制、`back_url` の検証）。IdP 側で多要素認証をしていても、Redmine の二要素認証は省略しません。
* 認可コードとクライアントシークレットはログのパラメータから除外します。トークンはログに出しません。データベースに保存するのは、下の「ログアウト」を有効にした場合の ID トークンだけです。

## 制限事項

* IdP 側でログアウトしても、Redmine のログインは残ります。
* 「ログインしたままにする」（自動ログイン）には対応していません。
* IdP でユーザーを無効化しても、Redmine のアカウントはロックされません。パスワードや API キーは使い続けられるため、
  Redmine 側でもロックしてください。
* 自動作成したユーザーのパスワードはランダムです。必要な場合は「パスワードの再発行」で設定できます。
* JWE（暗号化 ID トークン）、EdDSA、署名付き UserInfo 応答、`private_key_jwt` には対応していません。
* 設定できるプロバイダは 1 つです。
* REST API の認証は変わりません。

## テスト

Redmine のディレクトリで実行します（`plugins/redmine_auth_oidc` に配置した状態）。

```sh
bundle exec rails redmine:plugins:migrate RAILS_ENV=test
bundle exec rails redmine:plugins:test NAME=redmine_auth_oidc RAILS_ENV=test
```

## ライセンス

GPL-2.0-or-later（[LICENSE](LICENSE)）
