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
