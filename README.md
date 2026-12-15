<div align="center">

<img src="./assets/hero.svg" alt="Boonmark — Local-First, Security-Hardened Reading Tracker" width="100%"/>

<br/><br/>

[**Features**](#core-capabilities) · [**UI Preview**](#interface-preview) · [**Architecture**](#system-architecture) · [**Security Model**](#security--privacy-model) · [**Quick Start**](#quick-start-macos) · [**Android & Tailscale**](#android--tailscale-guide) · [**API**](#api-reference)

</div>

---

**Boonmark** is a private, local-first reading tracker for **macOS** and **Android**. Your library metadata, reading history, ratings, notes, and cover thumbnails live strictly on your own machine inside **PostgreSQL 16** and an owner-only local folder—served through a security-hardened **FastAPI** web app (`127.0.0.1:8000`) and captured via a cross-browser **Manifest V3** extension.

---

## Interface Preview

<div align="center">
  <img src="./assets/ui-preview.svg" alt="Boonmark Cover-Grid Web UI Preview" width="100%"/>
</div>

- **Shoulder-Surfing Privacy Mode:** Launches with **`Privacy Mode: ON`** by default (pure CSS class under strict CSP) so thumbnails stay obscured in public workspaces, with an individual toggle inside each detail modal.
- **Instant Multi-Facet Filtering:** Search across titles, tags, authors, series, notes, or entry IDs (escaped `ILIKE`), or filter by **Site**, **Tags**, **Authors**, **Series**, **Languages**, **Favorites**, and **Unrated**.
- **Full Read History:** Tracks `read_count`, `first_read_at`, `last_read_at`, and per-event timestamps (`read_events` with client source) with a 30-minute refresh debounce and automatic metadata healing.

---

## Core Capabilities

| Capability | How It Works |
|---|---|
| **PostgreSQL 16 Storage** | Native `TEXT[]` arrays with `GIN` indexes (`tags @> ARRAY['...']`), `entries_id_seq` multi-site IDs, and `read_events` history—all under a non-superuser `boonmark_app` role. |
| **Dynamic Sites Manager** | Add, toggle, or remove allowed reading sites directly from the **Sites** modal in the Web UI, supporting `generic` metadata (`h1` / `document.title` / `og:image` + SPA session cache) or `custom_css` selectors. |
| **Split Private Window Support** | Chromium MV3 runs with `"incognito": "split"` (isolated runtime per Private session); Firefox runs `"incognito": "spanning"`. Includes a one-click **Log in Private Windows** pause toggle in the popup. |
| **Android + Offline Queue** | Packages cleanly via `build_extension.sh` for **Firefox for Android** (pairs with uBlock Origin). When your Mac is asleep or unreachable, payloads queue locally in `storage.local` (up to 100 items) and auto-flush on wakeup. |
| **Zero-Touch macOS Ops** | Includes a user `launchd` service template (`com.boonmark.server.plist.example`) and an atomic `pg_dump` backup script (`backup.sh`) writing `chmod 600` `.sql.gz` snapshots. |

---

## System Architecture

<div align="center">
  <img src="./assets/architecture.svg" alt="Boonmark System Architecture and Trust Boundaries" width="100%"/>
</div>

### Ingestion, Offline Queue & Cover Pipeline

<div align="center">
  <img src="./assets/pipeline.svg" alt="Boonmark Ingestion, Offline Queue, and 5 MB Cover Pipeline" width="100%"/>
</div>

---

## Security & Privacy Model

| Layer | Protection Implemented |
|---|---|
| **Network Binding** | `uvicorn` binds strictly to `127.0.0.1:8000` (never `0.0.0.0`). Remote Android access uses private **`tailscale serve`** only—never `tailscale funnel`—and pairs cleanly with **Tailnet Lock** so only hardware-signed nodes can join your Tailnet. |
| **DNS-Rebinding Defense** | Pure ASGI `HostAllowlistMiddleware` rejects any `Host` header not in `{"127.0.0.1:8000", "localhost:8000"}` or explicit `.env` `EXTRA_ALLOWED_HOSTS` (`400`). |
| **Least-Privilege DB** | App connects as `boonmark_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`), granted access only to `entries`, `read_events`, `allowed_sites`, and their sequences (`REVOKE CREATE ON SCHEMA public FROM PUBLIC`). |
| **Read & Write Auth + CSRF** | Every data endpoint (`GET /api/*`), cover image (`GET /covers/*`), and write endpoint requires either `X-API-Key` (`hmac.compare_digest`) or a stateless HMAC-SHA256 signed **`HttpOnly; SameSite=Strict`** session cookie (`Secure` over HTTPS) issued via `POST /api/auth/login`. Browser writes/logout also enforce strict `Origin` allowlisting + `X-Requested-With: boonmark`. Raw keys are never embedded in static JS, stored in `localStorage`, or accepted in query strings. |
| **Surface & Body Limits** | `/docs`, `/redoc`, `/openapi.json`, and `debug` disabled. `BodySizeLimitMiddleware` enforces a **64 KB** cap on both `Content-Length` and chunked/streamed bodies (`413`). |
| **Dynamic SSRF Guard** | Site rules reject raw IPs, wildcards (`*`), `localhost`, and `.local`/`.internal`/`.lan`/`.home`/`.arpa`. Cover downloads enforce HTTPS-only, port `443`, `follow_redirects=False`, live DNS global-IP checks (including IPv4-mapped IPv6), a **5 MB** streaming byte cap, and magic-byte validation. |
| **Safe Media & CSP** | `/covers/{filename}` requires authentication, matches `^\d+\.(jpg|png|webp)$` only (SVG blocked), and sets `X-Content-Type-Options: nosniff` + `Cache-Control: private, no-store`. Every response enforces `Content-Security-Policy: default-src 'self'; img-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'` and `Referrer-Policy: no-referrer`. |
| **Zero-Leak Logging & XSS** | `--no-access-log` + custom middleware log only method, path (no query string), and status code. UI renders all user/site strings via `textContent` (never `innerHTML`). |
| **Extension Isolation** | Zero hardcoded `<all_urls>`—uses `optional_host_permissions` (`permissions.request` per domain). `background.js` validates `sender.id` and `sender.tab.url`, and never sends `apiKey` to `content.js`. |
| **Disk & Spotlight Privacy** | `.env` and `covers/` files use `chmod 600`; `.metadata_never_index` markers prevent Spotlight indexing of covers and backups. |

---

## Quick Start (macOS)

### 1. Install PostgreSQL 16 & Create the Least-Privilege Database
```bash
brew install postgresql@16
brew services start postgresql@16
export PATH="/opt/homebrew/opt/postgresql@16/bin:$PATH"

createdb boonmark

DB_PASS=$(openssl rand -hex 24)
API_KEY=$(openssl rand -hex 32)

psql boonmark -c "CREATE ROLE boonmark_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD '${DB_PASS}';"
psql boonmark -f schema.sql
```

### 2. Write `.env` (`chmod 600`)
```bash
umask 077
cat > .env <<EOF
DATABASE_URL=postgresql://boonmark_app:${DB_PASS}@127.0.0.1:5432/boonmark
API_KEY=${API_KEY}
EOF
chmod 600 .env
```

### 3. Install Pinned Dependencies & Start the Server
```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

uvicorn server:app --host 127.0.0.1 --port 8000 --no-access-log
```

Open **`http://127.0.0.1:8000`**, click **Unlock**, paste `API_KEY` from `.env` (exchanged for an `HttpOnly; SameSite=Strict` session cookie), and add your reading sites under **Sites**.

### 4. Run the Security Test Suite (No Live DB Required)
```bash
python3 -m unittest discover -s tests -v
```
Verifies disabled API docs, security headers, DNS-rebinding `Host` allowlisting, 64 KB declared & streamed body caps, full read/write auth, signed `HttpOnly` session login/logout & tamper/expiry rejection, `Origin`/`X-Requested-With` CSRF defenses, SSRF IP/DNS/host allowlisting, 5 MB cover cap, magic-byte validation (blocking SVG/HTML), and `ILIKE` escaping.

---

## Guides & Reference

<details>
<summary><strong>1. Dynamic Sites Manager &amp; Browser Extension Setup (Brave / Chromium)</strong></summary>

1. In `http://127.0.0.1:8000`, open **Sites** and add a site (hostname, path pattern, cover CDN hosts, adapter type `generic` or `custom_css`, and optional CSS selectors / auto-log path regex).
2. Open `brave://extensions`, enable **Developer mode**, click **Load unpacked**, and select `extension/`.
3. *(Optional)* Click **Details** → enable **Allow in Private** (runs in isolated `"incognito": "split"` mode; toggleable anytime in the popup).
4. Click the **Boonmark** toolbar icon → expand **Server URL & API Key** → paste your `API_KEY`.
5. Click **Sync Sites** → click **Enable** next to each domain to grant its per-site permission prompt.

</details>

<details id="android--tailscale-guide">
<summary><strong>2. Android Setup (Firefox for Android + Private Tailscale HTTPS)</strong></summary>

1. Install **Tailscale** on macOS and Android under the same account, and enable **MagicDNS** + **HTTPS Certificates** in the Tailscale Admin DNS settings.
2. Expose `127.0.0.1:8000` privately to your Tailnet (never use `tailscale funnel`):
   ```bash
   /Applications/Tailscale.app/Contents/MacOS/Tailscale serve --bg 8000
   /Applications/Tailscale.app/Contents/MacOS/Tailscale serve status
   ```
3. Add your Tailnet hostname and origin to `.env` and restart the server:
   ```env
   EXTRA_ALLOWED_HOSTS=your-node.your-tailnet.ts.net
   EXTRA_ALLOWED_ORIGINS=https://your-node.your-tailnet.ts.net
   ```
4. Package the Firefox Android `.xpi` (`manifest.firefox.json` includes `gecko_android >= 142.0` and `data_collection_permissions: ["none"]`):
   ```bash
   chmod 700 build_extension.sh
   ./build_extension.sh
   # Outputs dist/boonmark-firefox.xpi
   ```
5. Self-distribute/sign `dist/boonmark-firefox.xpi` via Mozilla Developer Hub (*"On your own"*), transfer it to Android, and install via **Firefox → Settings → About Firefox (tap logo 5×) → Install extension from file**.
6. In the extension popup (`⋮ → Extensions → Boonmark`), set **Server URL** to `https://your-node.your-tailnet.ts.net`, save your `API_KEY`, tap **Sync Sites**, and **Enable** your sites.
7. *(Optional, zero-trust hardening)* Enable **Tailnet Lock** (`Tailscale lock init` + `Tailscale lock sign`) so every node joining your Tailnet must be cryptographically signed by your own trusted device rather than Tailscale's coordination server alone.

</details>

<details>
<summary><strong>3. macOS Auto-Start (launchd) &amp; Secure Backups</strong></summary>

1. Copy `com.boonmark.server.plist.example` to `~/Library/LaunchAgents/com.boonmark.server.plist`, replace `YOUR_USERNAME` with your macOS username (runs as your user, never root; zero secrets inline), and load it:
   ```bash
   launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.boonmark.server.plist
   ```
2. Run compressed `chmod 600` database backups anytime:
   ```bash
   chmod 700 backup.sh
   ./backup.sh
   ```
3. Add `covers/` and `backups/` to **System Settings → Siri & Spotlight → Search Privacy**, and ensure Time Machine encryption is enabled.

</details>

<details id="api-reference">
<summary><strong>4. API Endpoints &amp; Repository Layout</strong></summary>

| Method &amp; Path | Purpose | Auth |
|---|---|---|
| `GET /health` | Database connectivity check | Host allowlist |
| `GET /api/auth/status` | Check whether current request/cookie is authenticated | Host allowlist |
| `POST /api/auth/login` | Exchange `API_KEY` for signed `HttpOnly; SameSite=Strict` session cookie | `API_KEY` body + `Origin` + `X-Requested-With` |
| `POST /api/auth/logout` | Clear session cookie | `Origin` + `X-Requested-With` |
| `POST /log` | Log/debounce entry (`created \| updated \| debounced`) + queue cover download | `X-API-Key` |
| `GET /api/entries` | Paginated search, facet filtering (`site`, `tag`, `author`, `series`, `language`, `favorite`, `unrated`), sort | `X-API-Key` or `HttpOnly` session |
| `GET /api/entries/{id}` | Entry detail + recent `read_events` | `X-API-Key` or `HttpOnly` session |
| `PATCH /api/entries/{id}` | Update `rating`, `favorite`, `notes` | `X-API-Key` or `HttpOnly` session + `Origin` + `X-Requested-With` |
| `DELETE /api/entries/{id}` | Delete entry + local cover image | `X-API-Key` or `HttpOnly` session + `Origin` + `X-Requested-With` |
| `GET /api/facets` | Library stats + top sites/tags/authors/series/languages | `X-API-Key` or `HttpOnly` session |
| `GET /api/sites` | List configured `allowed_sites` | `X-API-Key` or `HttpOnly` session |
| `POST /api/sites` | Add a validated site &amp; cover CDN rule | `X-API-Key` or `HttpOnly` session + `Origin` + `X-Requested-With` |
| `PATCH /api/sites/{id}` | Toggle or update a site rule | `X-API-Key` or `HttpOnly` session + `Origin` + `X-Requested-With` |
| `DELETE /api/sites/{id}` | Remove a site rule | `X-API-Key` or `HttpOnly` session + `Origin` + `X-Requested-With` |
| `GET /covers/{filename}` | Serve regex-validated local cover (`jpg \| png \| webp`, `no-store`) | `X-API-Key` or `HttpOnly` session |

```text
boonmark/
├── assets/                          # Self-contained animated SVG visuals
├── extension/                       # Cross-browser MV3 extension (Brave + Firefox Android)
│   ├── manifest.json                # Chromium MV3 (incognito: split)
│   ├── manifest.firefox.json        # Firefox Android MV3 (incognito: spanning)
│   ├── background.js                # Dynamic scripting, offline queue, sender checks
│   ├── content.js                   # Generic & custom_css extractors + SPA cache
│   └── popup.{html,css,js}          # Site sync, per-domain grants, Private toggle
├── static/                          # Self-contained Web UI (zero CDNs, strict CSP)
├── tests/
│   └── test_security.py             # Standalone security & SSRF unittest suite
├── .env.example
├── .gitignore
├── backup.sh                        # chmod 600 pg_dump snapshot script
├── build_extension.sh               # Firefox Android .xpi packager
├── com.boonmark.server.plist.example
├── migration_v2.sql                 # Non-destructive V1 -> V2 DB migration
├── requirements.txt                 # Strictly pinned PyPI dependencies
├── schema.sql                       # Fresh V2 Postgres schema & least-privilege grants
└── server.py                        # Hardened FastAPI server & 5 MB SSRF cover fetcher
```

</details>
