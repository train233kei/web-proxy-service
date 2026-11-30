# Relay — Cloudflare Workers Web Proxy

Cloudflare Workers をプロキシ本体、Render をフロントエンド兼サーバー側中継とする Web プロキシサービスです。
**ユーザーのブラウザがアクセスするのは onrender.com だけ**で、Worker（workers.dev）や接続先サイトへブラウザから直接通信することはありません。

```
Browser ──HTTPS──▶ Render Web Service (frontend/server.js)    UI 配信 + 中継（ブラウザの唯一の接続先）
                        │  /go, /p/*, /ws/*, /api/*, /__px/* をサーバー側で転送
                        │  + X-PX-Relay: <RELAY_SECRET>, X-PX-Client-IP
                        ▼
                   Cloudflare Worker (worker/)                 直接アクセスは 403
                        │  SSRF検査 → Cookie Jar(Durable Object) → 上流fetch → URL書き換え
                        ▼
                   Target website
```

## 本番環境

| コンポーネント | URL |
|---|---|
| Frontend + 中継（Render Web Service） | https://web-proxy-ckq8.onrender.com |
| Worker（プロキシ本体・直接アクセス不可） | https://web-proxy-worker.train233kei.workers.dev |
| 旧 URL（静的サイト、新 URL へ転送のみ） | https://web-proxy-frontend.onrender.com |

## Render 中継の仕組み

- `frontend/server.js`（依存パッケージなしの Node.js）が `/`, `/app.js`, `/style.css` を自前で配信し、それ以外のパスはすべて Worker へストリーミング転送します（リクエスト/レスポンスボディ、複数 `Set-Cookie`、リダイレクトをそのまま中継）。
- WebSocket（`/ws/*`）は HTTP Upgrade を受けて Worker との TLS 接続へ双方向トンネルします。
- 転送時に共有シークレット `X-PX-Relay` とクライアント IP `X-PX-Client-IP` を付与します。クライアントが送ってきた同名ヘッダーや `X-Forwarded-*` は破棄して付け直します。
- Worker は `RELAY_SECRET` が設定されていると、シークレットが一致しないリクエストを `403 direct_access_forbidden` で拒否します（監視用の `/api/health` を除く）。一致した場合はリクエスト URL を `PUBLIC_ORIGIN`（Render の URL）に付け替えてから処理するため、生成される中継 URL・`Location`・Cookie・Origin 検証はすべて onrender.com 基準になります。
- 中継ページには `default-src 'self' …; connect-src 'self'` の CSP を付与し、URL 書き換えで取りこぼしたリソースがあってもブラウザから外部へ直接通信しないよう封じ込めます。動的に挿入される CSS（`<style>` テキスト、CSSOM、inline style）の `url()`/`@import` もクライアント側で書き換えます。
- 同一オリジンになったため、セッション Cookie は `SameSite=Lax; Secure` になり、CORS は不要になりました。

## 機能

- **HTTP/HTTPS 中継**: 全メソッド（CONNECT/TRACE を除く）、リクエストボディ、Range、条件付きリクエスト。
- **URL 書き換え**: HTML（`href`/`src`/`srcset`/`action`/`formaction`/`poster`/`data`/inline `style`/`<style>`/`<base>`/meta refresh）、CSS（`url()`/`@import`）、`Location`/`Refresh` ヘッダー。Workers 上では `HTMLRewriter` によるストリーミング処理。
- **宛先を URL に出さない**: 中継 URL は `/p/<不透明トークン>` 形式で、宛先 URL は平文・URL エンコード・Base64 のいずれの形でも含まれません。
  - トークン = セッション鍵による決定的な認証付き暗号（SIV 方式: `tag = HMAC(K_mac, URL)[0..16)`, `ct = URL ⊕ SHA256(K_enc‖tag‖ctr)`）。
  - セッション鍵 = `HMAC-SHA256(PROXY_SECRET, "session:" + セッションID)`。別セッションのトークンや改ざんされたトークンは `400 invalid_token` で拒否されます（CSRF・リンク共有による悪用も防止）。
  - フロントエンドからの開始は `POST /go`（フォーム本文に URL）→ `303` でトークン URL へ遷移。検証用の `/api/resolve` も JSON 本文の POST のみで、クエリ文字列に宛先を載せる経路はありません（`GET /go?url=` は 405）。
  - 動的に生成される URL（fetch/XHR/WebSocket/DOM 操作）は、ページに埋め込まれたセッション鍵を使いブラウザ側で同じトークンを生成します。キャッシュされる `/__px/client.js` 自体には鍵を含みません。
  - レスポンスヘッダーにも宛先は出しません（`x-proxy-target` は廃止）。
  - パス埋め込みのため GET フォーム送信（クエリ置換）でも宛先が失われません。
- **クライアントランタイム** (`/__px/client.js`): `fetch`、`XMLHttpRequest`、`WebSocket`、`EventSource`、`sendBeacon`、`window.open`、`history.pushState/replaceState`、動的な `src`/`href`/`setAttribute`、`document.cookie` をフック。
- **Cookie Jar**: セッション ID（`__pxs`, HttpOnly/Secure/SameSite=Lax。Render 中継なしでフロントエンドを別オリジンに置く構成では SameSite=None）ごとに Durable Object（強整合。KV は予備）へ保存。上流の `Set-Cookie` はブラウザへ渡しません。
  - `Domain`（ホスト一致・公開サフィックス拒否）、`Path`（デフォルトパス算出）、`Expires`/`Max-Age`（Max-Age 優先、0 以下で削除）、`Secure`（HTTPS のみ）、`HttpOnly`（スクリプトから不可視・上書き不可）、`SameSite`（Strict/Lax/None、None は Secure 必須、Lax はトップレベル GET のみクロスサイト送信）、`__Host-`/`__Secure-` プレフィックス。
  - クロスサイト判定は Referer から復元した元ページ URL と宛先 URL の登録可能ドメイン比較。
- **リダイレクト**: `redirect: "manual"` で受け、`Location` をプロキシ URL に書き換えてブラウザに返却（各ホップを再度 SSRF 検査）。
- **WebSocket**: `/ws/<token>` で `WebSocketPair` と上流 WebSocket を双方向中継（サブプロトコル・Cookie 転送）。
- **エラー処理**: ナビゲーション時は HTML エラーページ、それ以外は `{"error":{status,code,message}}` JSON。タイムアウト 504、到達不能 502、サイズ超過 413、レート制限 429。

## セキュリティ / SSRF 対策

- `http`/`https`/`ws`/`wss` 以外のスキーム拒否、URL 内認証情報拒否。
- ポート許可リスト（既定 80,443,8080,8443）。
- ループバック、RFC1918、CGNAT、リンクローカル（169.254.169.254 等のメタデータ）、マルチキャスト、予約帯、IPv6 ULA/リンクローカル、IPv4-mapped/NAT64/6to4 埋め込みアドレスを拒否。
- `localhost`、`*.local`、`*.internal`、`metadata.google.internal`、単一ラベルホスト、非正規 IP 表記を拒否。
- DNS over HTTPS（1.1.1.1）で A/AAAA を解決し、プライベート IP を指すホスト（DNS リバインディング）を拒否。
- Worker 自身・公開オリジン（Render）へのプロキシ（ループ）を拒否。
- Render 中継経由以外のアクセスを共有シークレットで拒否（`RELAY_SECRET`）。
- `ALLOWED_HOSTS` / `BLOCKED_HOSTS`（`*.example.com` 形式可）。
- 上流の CSP・X-Frame-Options・HSTS・CORS・Clear-Site-Data 等を除去し、プロキシ独自の封じ込め CSP と `Referrer-Policy: same-origin` を付与。
- IP 単位の簡易レート制限、リクエスト/書き換えサイズ上限、上流タイムアウト。

> **注意**: すべてのプロキシ先ページは Render の同一オリジン上で動作します。悪意あるサイトのスクリプトが同じセッションで他サイトへのリクエストを発行できるため、信頼できないサイトと機密サイトを同一セッションで併用しないでください。公開運用では `ALLOWED_HOSTS` の設定と Cloudflare Access / Turnstile / WAF の併用を強く推奨します。

## ディレクトリ構成

```
web-proxy-service/
├── worker/
│   ├── wrangler.toml
│   ├── package.json
│   ├── src/
│   │   ├── index.js       ルーター・エラー処理・レート制限
│   │   ├── proxy.js       HTTP 中継・ヘッダー処理・リダイレクト
│   │   ├── websocket.js   WebSocket 中継
│   │   ├── rewrite.js     HTML/CSS/URL 書き換え
│   │   ├── client.js      ブラウザ側ランタイム
│   │   ├── cookies.js     Cookie Jar
│   │   ├── session.js     セッション（DO > KV > メモリ）
│   │   ├── sessiondo.js   Durable Object（セッション単位の Cookie Jar、TTL アラームで自動削除）
│   │   ├── ssrf.js        SSRF 防御
│   │   ├── urlcodec.js    URL エンコード
│   │   └── config.js      環境変数
│   └── test/              node:test（ssrf / cookies / rewrite / worker 統合）
├── frontend/              Render Web Service
│   ├── server.js          UI 配信 + Worker へのサーバー側中継（HTTP/WebSocket）
│   ├── index.html, app.js, style.css
│   ├── build.js           旧静的サイト用（REDIRECT_TO があれば転送ページを生成）
│   └── test/              中継サーバーのテスト（模擬 Worker）
├── render.yaml            Render Blueprint
└── .github/workflows/ci.yml
```

## エンドポイント

すべて onrender.com 上のパスです（Render が Worker へ中継）。

| パス | 説明 |
|---|---|
| `POST /go`（本文 `url=<URL or 検索語>`） | 入力を正規化・検証し `303` でトークン URL へ遷移 |
| `ANY /p/<token>` | HTTP/HTTPS プロキシ |
| `GET /ws/<token>` | WebSocket プロキシ |
| `GET /api/health` | 稼働状態 |
| `POST /api/resolve`（JSON `{"url": ...}`） | URL 検証のみ |
| `GET /healthz` | Render 中継サーバー自身の稼働確認 |
| `GET /__px/session` | Cookie Jar の内容（値は非表示） |
| `POST /__px/clear` | セッション破棄（Origin 検証あり） |
| `POST /__px/cookie` | `document.cookie` 書き込みの同期（内部用） |

## ローカル開発

```bash
npm test                       # 全テスト（Node.js 20+）
cd worker && echo 'PROXY_SECRET=dev-secret' > .dev.vars && npx wrangler dev  # http://localhost:8787
cd frontend && WORKER_URL=http://localhost:8787 node server.js   # http://localhost:10000（RELAY_SECRET 未設定時は Worker 側も未設定で）
```

## デプロイ

### Cloudflare Workers

```bash
cd worker
npx wrangler login
npx wrangler kv namespace create PROXY_SESSIONS   # 出力された id を wrangler.toml へ
openssl rand -hex 32 | npx wrangler secret put PROXY_SECRET   # トークン暗号化用（必須）
openssl rand -hex 32 | tee /dev/stderr | npx wrangler secret put RELAY_SECRET   # Render と共有する値
# wrangler.toml の FRONTEND_URL / PUBLIC_ORIGIN を Render の URL に設定
npx wrangler deploy
```

GitHub Actions を使う場合は、リポジトリ Secrets に `CLOUDFLARE_API_TOKEN`（Workers Scripts:Edit / Workers KV Storage:Edit。Durable Object は wrangler.toml の migrations で自動作成）と `CLOUDFLARE_ACCOUNT_ID` を設定すると、`main` への push でテスト後に自動デプロイされます。

### Render

1. Render ダッシュボードで **New → Web Service**（または Blueprint で `render.yaml`）。Runtime: Node。
2. Root Directory: `frontend`、Build Command: `node --version`、Start Command: `node server.js`（Root Directory 未指定ならリポジトリ直下から `node frontend/server.js`）。
3. 環境変数 `WORKER_URL`（Worker の URL）と `RELAY_SECRET`（Worker と同じ値）を設定。
4. Worker の `PUBLIC_ORIGIN` / `FRONTEND_URL` に Render の URL を設定して再デプロイ。

Free プランの Web Service は15分間アクセスがないとスリープし、次のアクセスの起動に数十秒かかります。

### 環境変数（Render）

| 変数 | 説明 |
|---|---|
| `WORKER_URL` | 転送先 Worker の URL |
| `RELAY_SECRET` | Worker と共有するシークレット |
| `UPSTREAM_TIMEOUT_MS` | Worker 応答待ちのタイムアウト（既定 60000） |

## 環境変数（Worker）

| 変数 | 既定 | 説明 |
|---|---|---|
| `PROXY_SECRET`（シークレット） | なし（未設定時は開発用固定値） | セッション鍵導出用の秘密値。必ず設定 |
| `RELAY_SECRET`（シークレット） | なし | 設定すると Render 中継経由のみ受け付ける（本番では必須） |
| `PUBLIC_ORIGIN` | `FRONTEND_URL` | ブラウザから見えるオリジン（Render の URL） |
| `FRONTEND_URL` | `""` | `/` やセッション破棄後の戻り先 |
| `STRICT_CSP` | `true` | 中継ページに封じ込め CSP を付与 |
| `ALLOWED_HOSTS` | `""` | 許可ホスト（空=全公開ホスト） |
| `BLOCKED_HOSTS` | `""` | 拒否ホスト |
| `ALLOWED_PORTS` | `80,443,8080,8443` | 許可ポート |
| `DNS_CHECK` | `true` | DoH による DNS リバインド対策 |
| `ENABLE_WEBSOCKET` | `true` | WebSocket 中継 |
| `RATE_LIMIT_PER_MINUTE` | `300` | IP あたり/分（0 で無効） |
| `SESSION_TTL` | `604800` | セッション保持秒数 |
| `MAX_REQUEST_BODY` | `10485760` | リクエストボディ上限 |
| `MAX_REWRITE_BYTES` | `8388608` | 書き換え対象レスポンス上限 |
| `UPSTREAM_TIMEOUT_MS` | `30000` | 上流タイムアウト |

## 既知の制約

- Cookie Jar はセッションごとの Durable Object に保存します。KV はエッジで最大約60秒キャッシュされる結果整合性のため、リダイレクト直後に Cookie が失われる問題があり、DO（読み取り直後の一貫性あり）に切り替えました。`SESSION_DO` が未設定の環境では KV にフォールバックします。同一セッションで並行する複数レスポンスが同時に異なる Cookie を書き換えた場合は後勝ちになり得ます（値が変わらない Cookie の再送では書き込みは発生しません）。

- `location.href = "/path"` のような直接代入は JS からフックできないため、Referer を用いたフォールバックリダイレクトで処理します。
- Service Worker、`<iframe srcdoc>` 内の動的コード、WebAssembly 内の通信は書き換え対象外です。
- 一部サイト（例: Hacker News は HTTP 419 を返す）は Cloudflare Workers からのアクセス自体を拒否します。
- reCAPTCHA や厳格なボット対策のあるサイト、DRM 動画は動作しない場合があります。
- Render 中継を挟むため、Worker 直結より1ホップ分レイテンシが増えます。Render の Free プランではスリープからの起動待ちも発生します。
- Worker のレート制限は Render が付与する `X-PX-Client-IP`（`X-Forwarded-For` の先頭）を基準にします。
