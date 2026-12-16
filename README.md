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

# workout sync: download an export to a file
strava --robot-mode --profile sync --output-file ./export.gpx api getActivityStreams --id 1 --keys time
jq -e .data.sha256 <<<"$(strava --robot-mode --profile sync auth status)"  # status never prints secrets
```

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
