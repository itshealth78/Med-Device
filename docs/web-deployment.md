# Web deployment notes

Start the service with `python -m fda_sbom.web` (configuration from the environment). It runs uvicorn
with one worker, no `Server` header, no uvicorn access log (the app writes its own constant access line)
and `proxy_headers=False` (the app handles `X-Forwarded-For` itself).

## Required and optional environment

| Variable | Meaning |
|---|---|
| `FDA_SBOM_DATA_DIR` | required: jobs, `users.sqlite3`, `secret.key` (all created 0600/0700) |
| `FDA_SBOM_TRUSTED_HOSTS` | required, comma separated host names; startup is refused without it |
| `FDA_SBOM_HOST` | bind address (default `127.0.0.1`) |
| `FDA_SBOM_PORT` | bind port (default `8000`) |
| `FDA_SBOM_BEHIND_PROXY` | `1`: trust `X-Forwarded-For` from that many proxies (see below) |
| `FDA_SBOM_TRUSTED_PROXY_COUNT` | number of proxies appending to `X-Forwarded-For` (default 1) |
| `FDA_SBOM_ALLOW_REGISTRATION` | `1` enables self-registration (off by default, see below); the old name `FDA_ALLOW_REGISTRATION` is not an alias and only logs a warning |
| `FDA_SBOM_INSECURE_COOKIES` | `1`: development over plain HTTP only |
| `FDA_SBOM_MAX_UPLOAD_BYTES` | per-file upload cap in bytes (default 104857600 = 100 MiB) |

## Things that bite

- **The app port must be reachable only through the proxy.** With `FDA_SBOM_BEHIND_PROXY=1` the client
  address comes from `X-Forwarded-For`; anyone who can reach the app directly can forge it. Requests whose
  address is missing or malformed share one `unknown` rate-limit key (and the per-account login bucket is
  keyed on the email alone), and a warning is logged at most once a minute. IPv6 clients are limited per /64.

- **Single process.** The login and registration rate limiter is in-process; several workers or hosts
  multiply the limits. Run one process (or put a shared limiter in front).
- **HTTPS terminator.** `secure_cookies` is on by default, so the session cookie is `__Host-fda_session`
  with `Secure`. Over plain HTTP browsers drop it and login silently fails. Terminate TLS in front of the
  app and keep the `Host` header intact (the Origin check compares it).
- **Proxy timeouts.** Uploads are streamed (at most `concurrent_uploads` x `max_upload_bytes` in memory,
  200 MiB by default) and a slot is held for at most `upload_timeout_seconds` (15 minutes). Set the proxy
  request-body timeout and size limit consistently, otherwise a truncated upload is refused (400).
- **Registration is off by default.** Self-registration has no email verification: anyone can claim an
  address, registering then logging in reveals whether an address existed, and anonymous visitors could
  fill the disk. Create accounts with `python -m fda_sbom.web.admin create-user <email>` (the password is
  read from a hidden prompt or stdin, never argv), `disable-user <email>`, `reset-password <email>`
  (drops all sessions). Enabling registration logs "registration enabled without email verification".
- **Quotas.** `max_jobs_per_user` (100) and `max_bytes_per_user` (5 GiB of unpurged uploads) are enforced
  on job creation (409) and uploads (413, checked from `Content-Length` before the body is read and again
  after). Deleting a job frees its quota.
- **CSRF for API clients.** State-changing requests need the token in the `csrf` form field or in the
  `X-CSRF-Token` header (the contract for `DELETE /jobs/{id}` and any non-form client). The token is the
  one embedded in the authenticated pages.
