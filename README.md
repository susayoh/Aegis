# Aegis

[![CI](https://github.com/susayoh/Aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/susayoh/Aegis/actions/workflows/ci.yml)

**Aegis** is a production-grade reverse proxy and web application firewall (WAF) written in TypeScript on Node.js (`>=20`). It sits in front of any HTTP/WebSocket application with minimal runtime dependencies (`zod` and `yaml`), streaming I/O, layered security inspection, escalating automatic bans, structured JSON logging, Prometheus + JSON metrics, hot-reloadable configuration, and a self-contained admin dashboard.

---

## Architecture

```mermaid
flowchart LR
  C["Client (HTTP / HTTPS / WebSocket)"] --> S["Aegis Proxy Server"]
  subgraph Pipeline["Request Pipeline"]
    direction TB
    A1["1. Request ID + Real Client IP (Trusted Proxy XFF Walk)"]
    A2["2. Admin Routes (/_aegis/*, Optional API Key / Basic Auth)"]
    A3["3. IP Allowlist / Denylist & Active Ban Check"]
    A4["4. Longest-Prefix Router + CORS Preflight"]
    A5["5. Token Bucket Rate Limiter (Per IP + Route / Auth Tier)"]
    A6["6. Canonicalizer (URL Multi-Decode, HTML Entities, Unicode NFKC, Base64 Query)"]
    A7["7. WAF Rules (Limits, Smuggling, Null, Encoding, Honeypot, Bots, Traversal, SQLi, XSS, Cmd, SSRF, Custom)"]
    A8["8. Bounded Body Inspect + Streaming Replay"]
    A1 --> A2 --> A3 --> A4 --> A5 --> A6 --> A7 --> A8
  end
  S --> Pipeline
  Pipeline -->|Allowed| P["Upstream Keep-Alive Pool (HTTP/HTTPS Agent)"]
  P --> U1["Upstream: web"]
  P --> U2["Upstream: api / ws"]
  U1 --> R["Strip Fingerprints + Security Headers + CSP Passthrough + CORS"]
  U2 --> R
  R --> C
  Pipeline -->|Blocked| B["Security Event Log + Metrics + Escalating Ban Manager"]
  B --> C
```

---

## Features

### Core Reverse Proxy
- **Multi-upstream path-based routing**: longest-prefix match with exact segment boundaries, optional `stripPrefix`, `preserveHost`, method restrictions (`405`), and custom upstream request headers.
- **WebSocket upgrade passthrough**: raw HTTP Upgrade tunneling preserving `Sec-WebSocket-*` headers, forwarding `X-Forwarded-*` and `X-Request-Id`, running IP/ban/rate-limit/WAF inspection before switching protocols, and tracking open tunnels for graceful shutdown.
- **Streaming bodies**: response bodies always stream directly (`upstreamRes.pipe(res)`) with zero buffering. Request bodies bypass buffering entirely when `inspectBody: false` or for non-inspected content types (e.g., binary uploads). When body inspection is enabled, Aegis buffers at most `maxInspectBodyBytes`, inspects it, replays the prefix, and streams any remaining bytes live up to `maxBodyBytes` (`413` on overflow).
- **Connection pooling & resilience**: per-upstream `http.Agent`/`https.Agent` keep-alive pools, connect & request timeouts (`504`/`502`), and graceful shutdown draining active HTTP and WebSocket connections before closing agents and flushing log files.
- **Single-file config + env overrides + hot reload**: JSON or YAML config validated with Zod, `AEGIS_*` env overrides, `fs.watch` directory watching (atomic editor rename safe), `SIGHUP` reload on POSIX, and `POST /_aegis/api/reload`. Invalid edits are rejected atomically while keeping the previous valid config live.

### Security Layers
- **Token bucket rate limiting**: per IP and per route/tier (`default`, `auth`, `strict`, `relaxed`, `none`, or inline `customRateLimit`), automatic stricter `auth` tier for `/login`, `/auth`, `/api/auth`, `/oauth/token`, `/register`, `/password/reset`, standard `X-RateLimit-*` and `Retry-After` headers.
- **IP filtering & escalating bans**: IPv4, IPv6, IPv4-mapped IPv6 normalization (`::ffff:1.2.3.4`), CIDR matching, rolling violation window auto-ban, escalating ban durations (default `60s -> 300s -> 1800s -> 86400s`), instant honeypot bans, and manual ban/unban via API or dashboard.
- **Trusted proxy extraction**: walks `X-Forwarded-For` right-to-left only when the immediate peer matches `trustedProxies`, preventing client-spoofed header bypasses.
- **Pre-inspection decoder pipeline**:
  - Iterative percent-decoding up to `maxDecodeDepth` (catches single, double, and over-encoding)
  - Strict UTF-8 validation (catches overlong sequences like `%c0%af`)
  - HTML entity decoding (`&#x3c;`, `&#60;`, `&lt;`, etc.)
  - JS/CSS hex & unicode escapes (`\x3c`, `\u003c`, `\u{3c}`)
  - Unicode NFKC folding (e.g. fullwidth `＜script＞`) and zero-width character stripping
  - Strict base64/base64url query parameter decoding
- **WAF inspection rules** (all individually toggleable, `enforce` or `monitor` mode, per-route `disabledRules`, plus custom regex rules):
  - SQL injection (tautologies, UNION SELECT, comment-collapsed `UN/**/ION`, stacked queries, time-based, metadata enumeration, error-based, hex-encoded)
  - XSS (`<script>`, active HTML tags, event handlers, executable `javascript:`/`data:text/html` URIs, DOM sinks)
  - Path traversal (`../`, `..\`, `....//`, sensitive OS files, Windows absolute paths)
  - Command injection (`;`, `|`, `||`, `&&`, newline exec, `$(...)`, backticks, binary paths, `${IFS}`, PowerShell/reverse shells)
  - SSRF (private/loopback/reserved IPs, cloud metadata endpoints, decimal/hex/octal obfuscated IPv4, userinfo `@` bypasses, dangerous schemes `file://`/`gopher://`/`dict://`, `X-Forwarded-Host`)
  - Header injection & smuggling (CRLF in URL/headers, control chars, duplicate/malformed `Host`, `Transfer-Encoding` + `Content-Length` conflict, duplicate conflicting `Content-Length`, invalid `TE`)
  - Request limits (`414` URL length, `431` header count/size/total, query param count, `413` body size)
  - Malformed encoding (`%ZZ`, invalid/overlong UTF-8, over-encoding, optional `strictJsonBody`)
  - Null bytes (`\x00`, `%00`, `%2500`, `\u0000`)
- **Bot, scanner & honeypot detection**: known scanner user-agents, optional empty-UA blocking, suspicious probe paths (`/.env`, `/.git`, `/wp-admin`, `/phpmyadmin`, etc.), and honeypot routes (`/__aegis_trap`, `/wp-admin/install.php`, `/.env.secret`, etc.) that trigger instant escalating bans.
- **Response hardening**: HSTS, CSP passthrough with fallback default policy, `X-Content-Type-Options: nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, `X-XSS-Protection: 0`, and server fingerprint header stripping (`Server`, `X-Powered-By`, `X-AspNet-Version`, etc.).
- **CORS handling**: exact/wildcard/subdomain origin matching, safe handling so `allowCredentials: true` never emits `*`, `Vary` header merging, and `OPTIONS` preflight short-circuiting (`204`/`403`).
- **Admin authentication**: optional timing-safe (`crypto.timingSafeEqual`) API key (`X-API-Key` or `Authorization: Bearer`) and/or HTTP Basic Auth for `/_aegis/*` endpoints and routes marked `requireAdminAuth: true`.

### Observability
- **Structured JSON access log** & **separate security event log** (with CR/LF/control-char log-injection sanitization and header redaction), writing to stdout/stderr and/or append files.
- **Metrics endpoint** (`/_aegis/metrics`): JSON by default, Prometheus `0.0.4` text format via `?format=prometheus` or `Accept: text/plain`. Tracks request counts by status class, blocks by rule & category, rate limit hits, ban blocks, honeypot hits, upstream errors, active HTTP/WS connections, active bans, latency histogram + `p50`/`p95`/`p99`, top offending IPs, and reload counters.
- **Self-contained admin dashboard** (`/_aegis/dashboard`): live auto-refreshing HTML UI with zero external CDN dependencies, strict CSP, XSS-safe DOM rendering (`textContent`), live traffic feed, recent block events, rule breakdown bars, top offenders, banned IPs table with Unban buttons, manual IP ban form, and Reload Config button.
- **Health endpoints**: `/_aegis/health` (liveness) and `/_aegis/ready` (upstream TCP/HTTP health probe).

---

## Quick Start

```bash
npm install
npm run build

# Validate config
node dist/cli.js validate --config aegis.example.json

# Start Aegis in front of your app
node dist/cli.js start --config aegis.example.json
```

### Run locally with the included dummy upstream & attack script

```bash
# Terminal 1: Start dummy web (3000) and api (3001) upstreams with WS echo & streaming
npm run demo:upstream

# Terminal 2: Start Aegis (enable trustProxy=true in config if using XFF mode in attack-test.sh)
AEGIS_TRUST_PROXY=true node dist/cli.js start --config aegis.example.json

# Terminal 3: Run the curl-based attack suite
chmod +x scripts/attack-test.sh
./scripts/attack-test.sh http://127.0.0.1:8080
```

Open `http://127.0.0.1:8080/_aegis/dashboard` to view live traffic, blocks, metrics, and active bans.

### Desktop App (Electron)

A standalone desktop wrapper lives in [desktop/](desktop/README.md) with Start/Stop/Restart controls, system tray, Demo / Quick Proxy / Config File modes, live embedded dashboard, process log console, and a one-click **Fire Sample Traffic & Attacks** button:

```bash
npm run desktop:install
npm run desktop:start
```

Build a portable Windows executable with `npm run desktop:dist:win` (output in `desktop/release/`).

---

## Deploying in Front of an Existing App

1. Bind your existing app (Express, Next.js, Fastify, Django, Go, Rails, etc.) to loopback (e.g. `127.0.0.1:3000`) so clients cannot bypass Aegis directly.
2. Point an upstream in `aegis.json` (or `aegis.yaml`) to `http://127.0.0.1:3000`.
3. Enable TLS directly via `server.tls` **or** run Aegis behind a TLS terminator (Caddy, nginx, cloud ALB) with `server.trustProxy: true` and `server.trustedProxies` locked to the terminator's IP/CIDR.
4. Enable admin authentication (`AEGIS_ADMIN_API_KEY` or `AEGIS_ADMIN_BASIC_USER` + `AEGIS_ADMIN_BASIC_PASS`) and ideally restrict `/_aegis/*` to internal networks.
5. Start in `security.mode: "monitor"` first to verify zero false positives against real traffic before switching to `"enforce"` (via hot reload, zero downtime!).

### Docker

```bash
docker build -t aegis-waf .
docker run -p 8080:8080 \
  -e AEGIS_UPSTREAM_URL=http://host.docker.internal:3000 \
  -e AEGIS_ADMIN_API_KEY=change-me-strong-secret \
  -v $(pwd)/aegis.json:/app/aegis.json:ro \
  -v $(pwd)/logs:/app/logs \
  aegis-waf
```

---

## Configuration Reference

See [aegis.example.json](aegis.example.json) and [aegis.example.yaml](aegis.example.yaml) for full annotated examples.

| Section | Key Fields | Default |
|---|---|---|
| `server` | `host`, `port`, `tls.{enabled,keyFile,certFile}`, `trustProxy`, `trustedProxies`, `requestTimeoutMs`, `headersTimeoutMs`, `keepAliveTimeoutMs`, `shutdownTimeoutMs`, `maxConnections` | `0.0.0.0:8080`, `trustProxy: false` |
| `upstreams.<name>` | `url`, `timeoutMs`, `connectTimeoutMs`, `keepAlive`, `maxSockets`, `maxFreeSockets`, `rejectUnauthorized`, `healthPath` | `keepAlive: true`, `maxSockets: 64`, `timeoutMs: 30000` |
| `routes[]` | `name`, `pathPrefix`, `upstream`, `stripPrefix`, `preserveHost`, `methods`, `websocket`, `inspectBody`, `maxBodyBytes`, `maxInspectBodyBytes`, `onInspectOverflow`, `rateLimitTier`, `customRateLimit`, `isAuthRoute`, `requireAdminAuth`, `cors`, `timeoutMs`, `disabledRules`, `extraHeaders` | `preserveHost: true`, `websocket: true`, `inspectBody: true`, `onInspectOverflow: "inspect_prefix"` |
| `security.mode` | `"enforce"` \| `"monitor"` | `"enforce"` |
| `security.ipFilter` | `allowlist`, `denylist`, `allowlistBypassesWaf` | `[]`, `[]`, `false` |
| `security.bans` | `enabled`, `violationThreshold`, `violationWindowMs`, `durationsSec`, `maxEntries`, `honeypotInstantBan`, `responseStatus` | `threshold: 5`, `window: 10m`, `[60, 300, 1800, 86400]` |
| `security.rateLimit` | `enabled`, `maxBuckets`, `tiers.{default,auth,strict,relaxed}.{capacity,refillPerSecond}`, `authPathPatterns` | `default: 60/10s⁻¹`, `auth: 10/0.5s⁻¹` |
| `security.limits` | `maxUrlLength`, `maxHeaderCount`, `maxHeaderSizeBytes`, `maxTotalHeadersBytes`, `maxQueryParams`, `maxBodyBytes`, `maxInspectBodyBytes`, `maxDecodeDepth`, `maxBase64DecodeBytes`, `maxBase64Params`, `strictJsonBody` | `4096`, `100`, `8192`, `32768`, `100`, `10MB`, `64KB`, `5` |
| `security.rules` | `sqli`, `xss`, `pathTraversal`, `commandInjection`, `ssrf`, `headerInjection`, `requestLimits`, `malformedEncoding`, `nullBytes`, `botScanner`, `honeypot` | all `true` |
| `security.customRules[]` | `id`, `description`, `category`, `severity`, `target`, `pattern`, `flags`, `action`, `score` | `[]` |
| `security.headers` | `hsts`, `contentSecurityPolicy`, `xContentTypeOptions`, `xFrameOptions`, `referrerPolicy`, `permissionsPolicy`, `crossOriginOpenerPolicy`, `crossOriginResourcePolicy`, `xXssProtection`, `stripHeaders`, `addHeaders` | strict defaults + CSP passthrough |
| `security.cors` | `enabled`, `allowedOrigins`, `allowedMethods`, `allowedHeaders`, `exposedHeaders`, `allowCredentials`, `maxAgeSec`, `handlePreflight` | `allowedOrigins: []` |
| `admin` | `enabled`, `prefix`, `auth.{enabled,mode,apiKeys,basicUsers,exemptHealth,exemptReady,realm}`, `dashboard.{enabled,refreshIntervalMs}`, `metrics.{...}` | `prefix: "/_aegis"`, `auth.enabled: false` |
| `logging` | `accessLog.{enabled,stdout,file}`, `securityLog.{enabled,stdout,file}`, `level`, `redactHeaders` | access stdout on, security file/ring buffer |
| `hotReload` | `enabled`, `debounceMs`, `watchSignals` | `enabled: true`, `debounceMs: 300` |

### Environment Variable Overrides

| Variable | Effect |
|---|---|
| `AEGIS_CONFIG` | Path to JSON/YAML config file |
| `AEGIS_HOST` / `AEGIS_PORT` | Override bind address and port |
| `AEGIS_UPSTREAM_URL` | Override default (or first) upstream URL |
| `AEGIS_MODE` | `enforce` or `monitor` |
| `AEGIS_TRUST_PROXY` / `AEGIS_TRUSTED_PROXIES` | Enable proxy header trust and CSV CIDR list |
| `AEGIS_TLS_ENABLED` / `AEGIS_TLS_KEY_FILE` / `AEGIS_TLS_CERT_FILE` | TLS listener settings |
| `AEGIS_IP_ALLOWLIST` / `AEGIS_IP_DENYLIST` | Comma-separated IP/CIDR lists |
| `AEGIS_RATE_LIMIT_ENABLED` | `true` / `false` |
| `AEGIS_ADMIN_ENABLED` / `AEGIS_ADMIN_PREFIX` | Admin endpoint toggle & prefix |
| `AEGIS_ADMIN_AUTH_ENABLED` / `AEGIS_ADMIN_AUTH_MODE` | Toggle & mode (`any`, `apiKey`, `basic`) |
| `AEGIS_ADMIN_API_KEY` / `AEGIS_ADMIN_API_KEYS` | Set API key(s) (auto-enables auth) |
| `AEGIS_ADMIN_BASIC_USER` / `AEGIS_ADMIN_BASIC_PASS` | Set Basic Auth user (auto-enables auth) |
| `AEGIS_ACCESS_LOG_FILE` / `AEGIS_ACCESS_LOG_STDOUT` | Access log destinations |
| `AEGIS_SECURITY_LOG_FILE` / `AEGIS_SECURITY_LOG_STDOUT` | Security log destinations |
| `AEGIS_LOG_LEVEL` | `debug` \| `info` \| `warn` \| `error` |
| `AEGIS_HOT_RELOAD` | `true` / `false` |

---

## Development & Testing

```bash
npm run typecheck          # Strict TypeScript check
npm run build              # Compile dist/
npm test                   # Run unit + integration tests
npm run test:coverage      # Run with V8 coverage report
```

---

## Known Limitations

- **Signature-based WAF vs. parameterized security**: Regex/heuristic inspection is defense-in-depth, not a replacement for parameterized SQL queries, output encoding, strict allowlist SSRF egress rules, or CSRF tokens in the origin app.
- **No AST/parser-level SQLi/XSS modeling**: Unlike libinjection or full HTML/JS parsers, highly novel polyglot payloads or multi-step application-logic flaws may evade pattern matching.
- **In-memory state**: Rate limit buckets, bans, metrics, and dashboard ring buffers live in a single Node.js process; horizontal multi-instance deployments need sticky sessions or a shared store (e.g., Redis) for coordinated global bans/limits.
- **Bounded request-body inspection**: When a body exceeds `maxInspectBodyBytes` and `onInspectOverflow` is `"inspect_prefix"` (default), bytes past the prefix stream through uninspected to preserve bounded memory. Set `"block"` on routes where full-body inspection is mandatory.
- **No WebSocket frame-level inspection**: Upgrade handshakes (URL, headers, IP, rate limit, auth) are inspected before switching protocols, after which binary/text frames tunnel transparently without parsing.
- **No HTTP/2 or HTTP/3 frontend**: Uses Node.js `http`/`https` (HTTP/1.1). Terminate HTTP/2/3 at an edge proxy if required.
- **Log rotation**: Log files are opened in append mode; use `logrotate` (or container stdout/stderr log drivers) in production to rotate and archive files.
- **No ACME/Let's Encrypt built-in**: Provide TLS certs via config/env or terminate TLS upstream.
