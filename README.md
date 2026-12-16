# strava-cli

Rust CLI (`strava`) for the [Strava API v3](https://developers.strava.com/docs/reference/): all 31 operations of the
official Swagger spec, per-user OAuth profiles, OS-keyring credential storage, rotation-safe token refresh.

## Install

```sh
cargo install --path .        # or: cargo build --release  -> target/release/strava
```
Development shell: `devenv shell` (Rust toolchain, git, curl, jq, ripgrep).
On Linux the keyring uses the Secret Service (GNOME Keyring / KWallet); there is no plaintext fallback.

## Register your own Strava app

Strava has no API keys and this repo ships no client id or secret. Per tool, create your own app at
<https://www.strava.com/settings/api>:

- **Authorization Callback Domain:** `localhost`
- Note the numeric **Client ID** and the **Client Secret**.

Use one app per tool: sharing one app/athlete grant between tools can invalidate rotated refresh tokens.

## Authenticate

```sh
strava auth create me --client-id 123456 --scopes read,activity:read_all,profile:read_all
strava auth login me          # hidden prompt (or stdin) for the client secret, once; opens the browser
strava auth default me        # optional explicit default
strava auth list
strava --profile me auth status
strava auth logout me         # revokes at Strava (best effort) and clears the keyring
```

Scopes: `read, read_all, profile:read_all, profile:write, activity:read, activity:read_all, activity:write`.
Users may untick scopes on Strava's consent page; `auth login` prints granted and missing scopes.
`--force-approval` re-shows the consent screen (e.g. to add scopes). The client secret is never taken from a flag
or environment variable. Profile selection: `--profile`, then `STRAVA_PROFILE`, then the explicit default; an unknown
profile is an error.

## Use

```sh
strava api list
strava api describe getLoggedInAthleteActivities
strava --profile me api getLoggedInAthlete
strava --profile me api getLoggedInAthleteActivities --page 1 --per-page 5
strava --profile me api getStats --id 123456
strava --profile me api getActivityStreams --id 987 --keys time,watts --key-by-type true
strava --profile me api updateActivityById --id 987 --json '{"name":"Morning ride"}'
strava --profile me api createUpload --file @ride.fit --data-type fit
strava --profile me --out-file route.gpx api getRouteAsGPX --id 55
strava --profile me --output json api getLoggedInAthlete      # envelope with status + rate limits + body
strava --profile me request GET /athlete/activities --query per_page=2
strava --profile me request POST /activities --form name=Run --form sport_type=Run ...
```

Parameters are `--name value` (snake or kebab case); arrays are comma separated; `--json` takes a literal, `@file`, or `-`.
Global options (`--profile`, `--output`, `--out-file`, `-v`) go before the subcommand.

## Robot mode

`--robot-mode` (explicit flag only; no env var enables it) makes the CLI a non-interactive machine
interface for cron, CI and sync jobs. It never prompts, never launches a browser, never uses color,
and **never reads or writes the OS keyring**. Without the flag, behavior is unchanged and the
`STRAVA_*_<PROFILE>` credential variables below are **never read**. The two credential worlds never
mix: a robot-mode profile is its own OAuth grant, separate from any keyring profile.

Every invocation prints exactly one JSON document on stdout (stderr carries redacted diagnostics
only):

```json
{"ok":true,"data":{...},"meta":{"operation":"getLoggedInAthlete","profile":"my-main","http_status":200,"rate_limit":{...},"pagination":{"page":"2","per_page":"5"}}}
{"ok":false,"error":{"kind":"rate_limit","message":"...","http_status":429,"exit_code":6,"retryable":true,"hint":"..."}}
```

`kind` is one of `usage|auth|scope|not_found|rate_limit|server|transport|config`; exit codes are the
typed codes in [Exit status](#exit-status). `retryable` is true for `rate_limit`, `server`,
`transport`. Secrets are redacted everywhere, including `error.message`. `api list`, `api describe`
and `auth status` (which includes `credential_source: "env"`) return envelopes too. A binary
download requires `--output-file <path>` (alias of `--out-file`); `data` is then
`{path,size,sha256,content_type}`.

### Environment variables

`<P>` is the profile name (from `--profile`, `STRAVA_PROFILE`, or the config default) normalized:
uppercase, every character outside `[A-Z0-9]` becomes `_` (`my-main` -> `MY_MAIN`). Two known
profiles that normalize to the same suffix are rejected. A missing variable fails with
`kind=config` naming the exact variable(s). Un-namespaced variables are never read. Secrets are
never accepted as flag values.

| Variable | Required | Meaning |
|---|---|---|
| `STRAVA_CLIENT_ID_<P>` | yes | Strava app client id |
| `STRAVA_CLIENT_SECRET_<P>` | yes | Strava app client secret (secret) |
| `STRAVA_BASE_URL_<P>` | no | Bare origin; default `https://www.strava.com` (https, or loopback http for tests). Credentials only go to this origin; cross-origin redirects are refused |
| `STRAVA_REDIRECT_PORT_<P>` | no | Port of the registered redirect URI `http://localhost:<port>/callback`; default `8484` |
| `STRAVA_SCOPES_<P>` | no | Comma-separated scopes requested at login; default `read,activity:read_all,profile:read_all` |
| `STRAVA_STATE_DIR_<P>` | no | Directory of the state file; else `$XDG_STATE_HOME/strava/robot/`, else `~/.local/state/strava/robot/` |

### State file

Strava refresh tokens rotate (each refresh invalidates the old one), so they cannot live in env.
The tokens (and a pending login attempt) are kept in `<state dir>/<p>.json` (`<p>` = normalized
suffix, lowercase): created `0600` in a `0700` directory, written atomically (temp file created
`0600`, fsync, rename), guarded by an exclusive `flock` around read-refresh-write so concurrent
processes refresh exactly once. The rotated refresh token is persisted before the new access token
is used. A state file with group/world permissions, a symlink, or one owned by another user is
refused.

### First-time login (no keyring, no seed)

Register your own app (callback domain `localhost`), export the two credential variables, then:

```sh
# one machine, browser on the same machine: listens on the registered redirect port.
# Authorize URL goes to stderr (diagnostic); ONE final envelope on stdout when finished.
strava --robot-mode auth login my-main --timeout 300

# headless: print the authorize URL as an envelope and exit...
strava --robot-mode auth login my-main --no-listen      # data.authorize_url, redirect_uri, expires_in, mode:"manual"
# ...open it on any machine; the browser ends on a (possibly failing) http://localhost:8484/callback?... page.
# Save that full URL to a file (or pipe it) -- never pass it as a flag value:
strava --robot-mode auth complete my-main --redirect-url-file ./redirect.txt
strava --robot-mode auth complete my-main --redirect-url-stdin < ./redirect.txt
```

`auth complete` checks scheme/host/port/path against the registered redirect URI, verifies `state`
against the state file, rejects expired (`--timeout`, default 300 s), missing or replayed attempts,
and handles `error=access_denied`. A malformed or mismatched URL is a `usage` error and does not
burn the attempt. Granted scopes (from the callback) are shown by `auth status`.
`auth create|list|logout|default` are refused in robot mode.

### Examples

```sh
# cron: pull recent activities (state file keeps the rotating token fresh)
export STRAVA_CLIENT_ID_SYNC=12345 STRAVA_CLIENT_SECRET_SYNC="$(cat /run/secrets/strava)"
strava --robot-mode --profile sync api getLoggedInAthleteActivities --per-page 30 | jq '.data[].id'

# CI: fail on non-retryable errors, back off on retryable ones
out=$(strava --robot-mode --profile sync api getLoggedInAthlete) || {
  [ "$(jq -r .error.retryable <<<"$out")" = true ] && sleep 60 || exit 1; }

# workout sync: save any response body (binary or not) to a file; data has path/size/sha256
strava --robot-mode --profile sync --output-file ./athlete.json request GET /athlete | jq -r .data.sha256
```

## MCP server

`strava mcp serve` exposes the Strava API as an [MCP](https://modelcontextprotocol.io) server, so agents can use Strava
without holding Strava credentials. The server owns the single Strava grant (keyring profile, or `--robot-mode`
env + state file); clients only ever see tool results, never Strava tokens or the client secret, and they cannot see each
other's sessions. One process can serve many agents.

```sh
strava mcp serve --profile me                      # stdio: one client on stdin/stdout, logs on stderr
strava mcp token create agent-a --tools read --expires 30d     # prints the client token ONCE
strava mcp serve --profile me --listen 127.0.0.1:8787          # Streamable HTTP: POST /mcp, GET /healthz
strava mcp token list | revoke agent-a
```

### Tools

One tool per registry operation (all 31), named by `operationId`, plus `server_info` (profile, granted scopes, rate-limit
and budget status; never tokens). `inputSchema` is generated from the spec: path/query/form parameters by name, the JSON
body as `body`. Annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`) come from the HTTP method. A result is
JSON text plus `structuredContent` (JSON arrays are wrapped as `{"result": [...]}`) and `_meta.strava` (HTTP status,
rate limit, cached). Failures are `isError: true` results whose `structuredContent.error` has `kind` (`auth`, `scope`,
`not_found`, `rate_limit`, `server`, `transport`, plus `usage`, `forbidden`, `unsupported`, `config`), `message`,
`retryable`, `http_status` and, for rate limits, `retry_after_seconds`.

- **Read-only by default.** Write operations (PUT/POST/DELETE) are neither listed nor callable unless the server runs with
  `--allow-write` **and** the client token grants them. A client can never exceed the server's setting.
- **Uploads** (`createUpload`, `updateLoggedInAthlete`): file parameters take the file content as inline base64; the server
  never reads its own filesystem on behalf of a client.
- **Binary downloads** (`getRouteAsGPX`, `getRouteAsTCX`): returned as text when valid UTF-8 and up to 1 MiB, otherwise
  an `unsupported` error. Use the CLI with `--output-file` for anything larger.

### Client tokens

`strava mcp token create <name> [--tools read|all|id,id,...] [--expires 30d]` creates a random 256-bit base64url token and
stores only its SHA-256 in `~/.config/strava-cli/mcp-tokens.json` (mode 0600; override with `--token-file`). The file holds
names, creation/expiry, tool grants and last use. `revoke` takes effect on the next request, no restart. Tokens go in the
`Authorization: Bearer <token>` header only; query-string tokens are never read, and the client's header is never
forwarded to Strava.

### Network security

- Loopback bind by default. A non-loopback `--listen` address requires `--tls-cert/--tls-key` (rustls), or
  `--insecure-allow-plaintext` (prints a loud warning; only behind a TLS-terminating reverse proxy or a tailnet).
- Every `/mcp` request needs a valid token. There is no anonymous mode. (`GET /healthz` returns `{"status":"ok"}` and nothing else.)
- `Host` must be a loopback name or the bind address (add reverse-proxy names with `--allow-host`); a present `Origin` is
  rejected with 403 unless listed with `--allow-origin` (DNS-rebinding protection).
- Request bodies are capped (`--max-body-bytes`, default 8 MiB), connections time out, `--max-clients` bounds sessions
  and connections, SIGINT/SIGTERM drain in-flight requests and exit 0.
- Strava's rate limit (about 100 requests/15 min, 1000/day) is shared by all clients: a server-side budget
  (`--rate-limit-15min`, `--rate-limit-day`) gives each token a fair share (idle shares are reserved, spare capacity is
  borrowable), identical GETs share one in-flight request and a short cache (`--cache-ttl-secs`, default 5, 0 = off), and a
  Strava 429 blocks further upstream calls until the window resets and surfaces as a retryable `rate_limit` error.
  Token refresh is serialized in-process and across processes, so concurrent clients trigger exactly one refresh.
- Audit log as JSON lines on stderr (and `--audit-file`, 0600): client name, tool, status, duration, cache outcome. No
  arguments, bodies, tokens or athlete data.

Recommended deployments:

1. **Loopback + SSH forward** (simplest): `strava mcp serve --listen 127.0.0.1:8787` on the host, then
   `ssh -N -L 8787:127.0.0.1:8787 host` on each agent machine.
2. **Tailscale**: `strava mcp serve --listen <tailscale-ip>:8787 --insecure-allow-plaintext` (WireGuard already encrypts
   the hop), or use `tailscale serve` to terminate TLS in front of a loopback listener.
3. **Reverse proxy with TLS** (Caddy, nginx): keep the server on loopback, proxy `/mcp` to it, and pass
   `--allow-host mcp.example.com`. Or terminate TLS in the server: `--tls-cert fullchain.pem --tls-key key.pem`.

### Protocol

Implements MCP revision **2026-07-28** (stateless: every request carries `_meta["io.modelcontextprotocol/protocolVersion"]`,
HTTP mirrors `MCP-Protocol-Version`/`Mcp-Method`/`Mcp-Name`, `server/discover`) and, on the same endpoint, the earlier
`initialize` flow (2025-03-26 to 2025-11-25) with `Mcp-Session-Id` sessions bound to the token that opened them (idle
timeout `--session-idle-secs`). Responses are always a single JSON object (never SSE); `GET /mcp` is 405 (no standalone
stream); `DELETE /mcp` ends a legacy session.

### Agent configuration

Claude Code (`.mcp.json`), stdio (the agent launches the server; credentials come from the keyring or env):

```json
{ "mcpServers": { "strava": { "command": "strava", "args": ["mcp", "serve", "--profile", "me"] } } }
```

Claude Code, shared network server (keep the token out of the file: `${STRAVA_MCP_TOKEN}` is expanded from the environment):

```json
{ "mcpServers": { "strava": { "type": "http", "url": "https://mcp.example.com/mcp",
    "headers": { "Authorization": "Bearer ${STRAVA_MCP_TOKEN}" } } } }
```

Other clients (Pi and others) use the same shapes: a `command`/`args` entry for stdio, or a `url` plus an
`Authorization` header for HTTP.

## Exit status

| code | meaning |
|---|---|
| 0 | ok |
| 1 | other failure |
| 2 | usage error (bad args, unknown profile/operation) |
| 3 | auth: not logged in, 401, refresh/login failed |
| 4 | 403: missing scope (names the required scope) |
| 5 | 404 |
| 6 | 429 rate limited |
| 7 | 5xx |
| 8 | transport error |
| 9 | other 4xx |
| 10 | refused: foreign origin / cross-origin redirect |

## Rate limits

Strava limits per app (defaults: 200 requests/15 min and 2000/day overall; 100/15 min and 1000/day for non-upload
"read" endpoints). Usage comes back in `X-RateLimit-Limit/Usage` and `X-ReadRateLimit-Limit/Usage`. The CLI prints a
`rate-limit:` line on stderr with `-v`, when usage reaches 80%, and on 429 (exit 6); `--output json` always includes it.

## Limitations

- Access is limited to what Strava grants your app (e.g. `exploreSegments` needs an extended-access app; some
  endpoints need a Strava subscription). A 403 despite a granted scope usually means this.
- Live API deviates from the spec in places (see `spec/README.md`); the spec's OAuth URLs differ from the auth docs.
- `updateActivityById` has no typed body: pass raw JSON.
- No pagination helper; iterate `--page`.
- MCP server: clients authenticate with static bearer tokens, not the MCP OAuth 2.1 authorization flow (no protected-resource
  metadata, no dynamic client registration); use a client that can send a fixed `Authorization` header. Writes need
  both `--allow-write` and a token that grants them.
- Respect the [Strava API Agreement](https://www.strava.com/legal/api): do not redistribute or sell Strava data, and
  honour athletes' privacy settings.

## Development

```sh
devenv shell
python3 -I tools/gen_registry.py --check
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test --locked
```
Tests use a loopback mock server and an in-memory credential store; `STRAVA_ORIGIN` (validated: only
`https://www.strava.com` or loopback http) is the test hook. `tests/registry.rs` fails if any spec operation is
missing, duplicated or not executable.
