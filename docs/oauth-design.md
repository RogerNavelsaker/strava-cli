# OAuth design

Facts checked against https://developers.strava.com/docs/authentication/ (2026-12-16):

- Authorization code flow only. Token exchange needs `client_id` + `client_secret`; PKCE is not documented,
  so it is not used. Each user registers their own app (no shared client id/secret in this repo).
- Authorize: `GET https://www.strava.com/oauth/authorize` with `client_id`, `redirect_uri`,
  `response_type=code`, `approval_prompt=auto|force`, comma-separated `scope`, `state`.
  The callback carries `code` and the granted `scope`; users may untick scopes (reported by `auth login`).
- The callback host must match the app's *Authorization Callback Domain* (`localhost`); the port is free,
  so the loopback listener uses `http://localhost:<port>/callback` (127.0.0.1 only, state verified).
- Access tokens last 6h. Every refresh returns a new refresh token and the old one dies immediately. If more
  than 1h remains Strava returns the existing token. The CLI refreshes with <10 min left, or after a 401.
- Rotation safety: refresh is serialized per profile by an exclusive file lock; the new access and refresh
  token are written in one keyring entry before the new access token is used; waiting processes re-read it.
- Revocation: `POST /oauth/revoke` (HTTP Basic client credentials), falling back to `/oauth/deauthorize`.
- Credentials are only sent to `https://www.strava.com` (loopback http only for tests via `STRAVA_ORIGIN`);
  redirects must stay same-origin.
- Rate limits (docs): default 200/15min + 2000/day overall, and 100/15min + 1000/day for non-upload
  ("read") endpoints; headers `X-RateLimit-Limit/Usage` and `X-ReadRateLimit-Limit/Usage` are
  `15min,daily`. Limits differ per app; the CLI reports whatever the headers say.
- Sharing one app/athlete grant between tools can invalidate rotated refresh tokens; use one app per tool.
