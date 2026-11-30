# Relay — Cloudflare Workers Web Proxy

Cloudflare Workers をプロキシ本体、Render をフロントエンド（静的サイト）とする Web プロキシサービスです。

```
Browser ──▶ Render Static Site (frontend/)      URL入力・履歴・セッション操作
   │
   └──────▶ Cloudflare Worker (worker/)          /go, /p/<target>, /ws/<target>
                 │  SSRF検査 → Cookie Jar(Durable Object) → 上流fetch → URL書き換え
                 ▼
             Target website
```

## 本番環境

| コンポーネント | URL |
|---|---|
| Worker（プロキシ） | https://web-proxy-worker.train233kei.workers.dev |
| Frontend（Render） | https://web-proxy-frontend.onrender.com |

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
- **Cookie Jar**: セッション ID（`__pxs`, HttpOnly/Secure/SameSite=None ※フロントエンドからのクロスサイト POST でもセッションを維持するため。CSRF はセッション束縛トークンと Origin 検証で防止）ごとに Durable Object（強整合。KV は予備）へ保存。上流の `Set-Cookie` はブラウザへ渡しません。
  - `Domain`（ホスト一致・公開サフィックス拒否）、`Path`（デフォルトパス算出）、`Expires`/`Max-Age`（Max-Age 優先、0 以下で削除）、`Secure`（HTTPS のみ）、`HttpOnly`（スクリプトから不可視・上書き不可）、`SameSite`（Strict/Lax/None、None は Secure 必須、Lax はトップレベル GET のみクロスサイト送信）、`__Host-`/`__Secure-` プレフィックス。
  - クロスサイト判定は Referer から復元した元ページ URL と宛先 URL の登録可能ドメイン比較。
- **リダイレクト**: `redirect: "manual"` で受け、`Location` をプロキシ URL に書き換えてブラウザに返却（各ホップを再度 SSRF 検査）。
- **WebSocket**: `/ws/<base64url(ws-url)>` で `WebSocketPair` と上流 WebSocket を双方向中継（サブプロトコル・Cookie 転送）。
- **エラー処理**: ナビゲーション時は HTML エラーページ、それ以外は `{"error":{status,code,message}}` JSON。タイムアウト 504、到達不能 502、サイズ超過 413、レート制限 429。

## セキュリティ / SSRF 対策

- `http`/`https`/`ws`/`wss` 以外のスキーム拒否、URL 内認証情報拒否。
- ポート許可リスト（既定 80,443,8080,8443）。
- ループバック、RFC1918、CGNAT、リンクローカル（169.254.169.254 等のメタデータ）、マルチキャスト、予約帯、IPv6 ULA/リンクローカル、IPv4-mapped/NAT64/6to4 埋め込みアドレスを拒否。
- `localhost`、`*.local`、`*.internal`、`metadata.google.internal`、単一ラベルホスト、非正規 IP 表記を拒否。
- DNS over HTTPS（1.1.1.1）で A/AAAA を解決し、プライベート IP を指すホスト（DNS リバインディング）を拒否。
- Worker 自身へのプロキシ（ループ）を拒否。
- `ALLOWED_HOSTS` / `BLOCKED_HOSTS`（`*.example.com` 形式可）。
- 上流の CSP・X-Frame-Options・HSTS・CORS・Clear-Site-Data 等を除去し、`Referrer-Policy: same-origin` を付与。
- IP 単位の簡易レート制限、リクエスト/書き換えサイズ上限、上流タイムアウト。

> **注意**: すべてのプロキシ先ページは Worker の同一オリジン上で動作します。悪意あるサイトのスクリプトが同じセッションで他サイトへのリクエストを発行できるため、信頼できないサイトと機密サイトを同一セッションで併用しないでください。公開運用では `ALLOWED_HOSTS` の設定と Cloudflare Access / Turnstile / WAF の併用を強く推奨します。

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
├── frontend/              Render 静的サイト（build.js が PROXY_BASE から config.js を生成）
├── render.yaml            Render Blueprint
└── .github/workflows/ci.yml
```

## エンドポイント

| パス | 説明 |
|---|---|
| `POST /go`（本文 `url=<URL or 検索語>`） | 入力を正規化・検証し `303` でトークン URL へ遷移 |
| `ANY /p/<token>` | HTTP/HTTPS プロキシ |
| `GET /ws/<token>` | WebSocket プロキシ |
| `GET /api/health` | 稼働状態（CORS: FRONTEND_URL） |
| `POST /api/resolve`（JSON `{"url": ...}`） | URL 検証のみ（CORS: FRONTEND_URL） |
| `GET /__px/session` | Cookie Jar の内容（値は非表示） |
| `POST /__px/clear` | セッション破棄（Origin 検証あり） |
| `POST /__px/cookie` | `document.cookie` 書き込みの同期（内部用） |

## ローカル開発

```bash
npm test                       # 全テスト（Node.js 20+）
cd worker && echo 'PROXY_SECRET=dev-secret' > .dev.vars && npx wrangler dev  # http://localhost:8787
cd frontend && PROXY_BASE=http://localhost:8787 node build.js && python3 -m http.server 3000
```

## デプロイ

### Cloudflare Workers

```bash
cd worker
npx wrangler login
npx wrangler kv namespace create PROXY_SESSIONS   # 出力された id を wrangler.toml へ
openssl rand -hex 32 | npx wrangler secret put PROXY_SECRET   # トークン暗号化用（必須）
# wrangler.toml の FRONTEND_URL を Render の URL に設定
npx wrangler deploy
```

GitHub Actions を使う場合は、リポジトリ Secrets に `CLOUDFLARE_API_TOKEN`（Workers Scripts:Edit / Workers KV Storage:Edit。Durable Object は wrangler.toml の migrations で自動作成）と `CLOUDFLARE_ACCOUNT_ID` を設定すると、`main` への push でテスト後に自動デプロイされます。

### Render

1. Render ダッシュボードで **New → Static Site**（または Blueprint で `render.yaml`）。
2. Root Directory: `frontend`、Build Command: `node build.js`、Publish Directory: `.`
3. 環境変数 `PROXY_BASE` に Worker の URL を設定。

## 環境変数（Worker）

| 変数 | 既定 | 説明 |
|---|---|---|
| `PROXY_SECRET`（シークレット） | なし（未設定時は開発用固定値） | セッション鍵導出用の秘密値。必ず設定 |
| `FRONTEND_URL` | `""` | CORS 許可オリジン、`/` のリダイレクト先 |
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
