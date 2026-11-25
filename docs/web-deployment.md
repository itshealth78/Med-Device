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
| `FDA_SBOM_CONCURRENT_RUNS` | analyses that may run at once in this process (default 2); see below |
| `FDA_SBOM_LLM_EXTRACTION` | `1` lets `document` uploads be sent to the LLM provider to extract component names (default off, even when an API key is set; any other value is refused at startup) |
| `FDA_SBOM_CONCURRENT_RESULT_LOADS` | stored results that may be parsed at once by the job page and downloads (default 2); see below |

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

## Analyses, review and downloads

- **Concurrent runs.** An analysis runs in a bounded in-process worker pool of `FDA_SBOM_CONCURRENT_RUNS`
  workers (default 2). There is no queue: when every worker is busy `POST /jobs/{id}/run` answers `503`
  with `Retry-After: 30`, and a second run for a job that already has one answers `409`. Each run holds
  its job's parsed inputs and result in memory, so size the variable to the host. A run that ends in an
  unexpected error is logged by exception class and job id only; the job page then says the analysis did
  not finish (this note is kept in memory and is lost on restart; the run flag itself is released by the
  store). On shutdown (SIGINT) the pool stops
  accepting runs and the process waits for the analyses in progress. SIGTERM stops the process
  immediately (uvicorn re-raises it and workers are not joined); the run lock it leaves is released at
  the next start (`JobStore.release_orphaned_runs`, once in `create_app`, before the pool starts; the
  count is logged) and the interrupted run's `work/` directory is removed. This assumes ONE process per
  data directory: a second instance started on the same directory would release the first one's live
  runs (the in-process rate limiter already requires a single process).
- **Concurrent result loads.** The job page (only when a result exists) and every download parse the whole stored result (up to
  32 MiB, a multiple of that in memory while parsing). At most `FDA_SBOM_CONCURRENT_RESULT_LOADS`
  (default 2) do so at once; a request beyond that gets `503` with `Retry-After: 30`. Ownership checks,
  unknown or foreign jobs and jobs with no result never take a slot. Size it to the
  host's memory. A summary-only page for large results is deferred (known v1 limit).
- **Export bodies stay in memory** until the client reads them (a finished 20-24 MB export held per slow or
  non-reading connection: 20 such connections held about 660 MiB). A known v1 limit; the proxy's response
  buffering and timeouts and uvicorn's `limit_concurrency` (64) bound it. Future fix: spool the export to a
  0600 temp file and stream it.
- **Result size.** Pages, review and downloads load the stored result (at most 32 MiB). A larger result
  shows its summary and a constant "needs a smaller input" message and downloads answer `413`: a known
  limit of this version.
- **Download API.** `GET /jobs/{id}/download/{cyclonedx|spdx|report}` with the session cookie. `404`
  for an unknown format or job (identical for another user's job), `409` before any analysis or when the
  stored result fails its hash check (a finalized job is checked against the hash pinned at finalization),
  `413` for a result over the load limit. Success is an attachment named `fda-sbom-<job id>.<ext>` (never
  the device name) with `Cache-Control: no-store` and `Content-Type` `application/vnd.cyclonedx+json`,
  `application/json` or `text/html; charset=utf-8`. The HTML report carries its own
  `Content-Security-Policy` (`default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox; frame-ancestors 'none'`).
  Exports reflect the stored analysis; review changes made since the last run are not in them.
- **State-changing routes** (`/run`, `/questionnaire`, `/gaps/{key}`, `/components/{id}/confirm|edit`,
  `/review/reset`, `/finalize`) all need the CSRF token (`csrf` field or `X-CSRF-Token` header). `{key}` and
  `{id}` are URL-encoded in the path (encode `/` as `%2F`).

## Outbound connections and LLM extraction

The service makes these outbound calls and nothing else (`syft`, if you use it, runs with a stripped environment):

| Host | Used for | What is sent |
|---|---|---|
| `api.osv.dev` | known vulnerabilities | package URLs (without version) and component versions, for package types OSV covers only |
| `www.cisa.gov` | CISA known-exploited list | nothing about the customer: the public list is downloaded and matched locally by vulnerability id |
| `endoflife.date` | support status and end-of-support dates | the product name of components that map to a known product (as the URL path; no version) |
| `api.anthropic.com` or `generativelanguage.googleapis.com` | extracting components from `document` uploads | the text of those documents (only when `FDA_SBOM_LLM_EXTRACTION=1`) |

Environment for LLM extraction (not read at all unless `FDA_SBOM_LLM_EXTRACTION=1`):

| Variable | Meaning |
|---|---|
| `LLM_PROVIDER` | `anthropic` (default) or `gemini`; any other value is refused at startup |
| `ANTHROPIC_API_KEY` | key for the `anthropic` provider |
| `GEMINI_API_KEY` | key for the `gemini` provider |

An API key alone does not enable extraction: the operator opt-in is required. When enabled, the upload form tells
customers that `document` files are sent to the named provider; when disabled it says documents are not read.
Operators remain responsible for their own agreement with the provider.

## Retention

Jobs (uploads, results, review data, finalized ones too) are kept until the customer deletes the job, **unless you
purge them**: nothing runs by itself. Choose a retention period and schedule the purge, for example a daily
systemd timer or cron entry running as the service user with the service environment:

    python -m fda_sbom.web.admin purge --older-than 365

It deletes every job at least that many days old (1 to 36500), skips jobs with a live analysis (the next run
retries them) and prints one line of counts only (`purged N jobs; M failed; K skipped`); exit status 1 when a
job could not be removed. Without this schedule data stays until the user deletes the job. Tell your customers
the period you choose.
