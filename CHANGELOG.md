# Changelog

All notable changes to AtomicLoop are documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [2.0.0-dev] — unreleased

### Added

- **WinRM remote execution** (`core/remote_executor.py`) — new
  `execute_remote_winrm()` function wraps an arbitrary allowlisted atomic
  command in a `New-PSSession` / `Invoke-Command` / `Remove-PSSession`
  PowerShell script and dispatches it to a remote Windows host.
  MITRE ATT&CK: T1021.006 — Remote Services: Windows Remote Management.

- **Credential support for WinRM** — optional `credential` dict
  (`username` / `password`) is converted to a `PSCredential` object and
  passed as `-Credential` to `New-PSSession`.

- **`target_host` injection prevention** — `_HOST_RE` regex restricts
  the `-ComputerName` value to RFC 1123 hostnames, dotted-decimal IPv4,
  and bare IPv6 notation; shell metacharacters are rejected before string
  interpolation.

- **`POST /execute` route** (`app.py`) — direct command execution
  endpoint that routes to local `execute()` or `execute_remote_winrm()`
  based on the `transport` field. Fields: `command_id`, `executor_type`,
  `target_host`, `transport`, `credential`, `timeout`, `dry_run`.
  `command_id` is resolved against a server-side command catalog instead of
  accepting raw command text; the catalog is currently empty, so every
  request returns `400` with `"error": "unknown command_id"`.

- **API key authentication on `/execute`** — `ATOMICLOOP_API_KEY`
  environment variable is required. All `POST /execute` requests must carry
  a matching `X-API-Key` header; missing or incorrect values return
  `401 {"error": "unauthorized"}`, and every request is rejected while the
  variable is unset. The app refuses to start without it, both with
  `python app.py` and in the Docker image (gunicorn loads `create_app()`).

- **WinRM Prerequisites** section added to `README.md` — covers
  `Enable-PSRemoting`, `TrustedHosts`, port requirements (5985/5986),
  and credential handling notes.

- **`POST /execute` API reference** added to `README.md` — full field
  table, local and WinRM request examples, dry-run example, and all error
  response codes.

### Security

- **Command injection in WinRM remote execution** (`core/remote_executor.py`,
  fixed in `a3312aa`, CodeQL alert #14, critical). The WinRM username (and,
  until 2026-04-26, the password) could carry arbitrary PowerShell that ran
  on the AtomicLoop host. Until 2026-04-25 these values were interpolated
  into single-quoted strings in the script; the escaping doubled `'` but not
  the typographic quotes (`‘` `’`) that PowerShell also treats as string
  delimiters. From 2026-04-25 (`c2e182a`) they were passed as arguments after
  `-Command`, which PowerShell appends to the script text and executes. Until
  2026-04-26 (`abb1182`) the password was also visible in the process list.
  The target host was validated against a strict hostname/IP regex throughout
  and was not an injection vector. The host, username and password are now
  passed over stdin and treated as data, not code.
  - **Affected:** `main` from 2026-04-14 to 2026-12-21. Not part of 1.0.0;
    no tagged release has been published.
  - **Mitigating factors:**
    - The only HTTP path to this code is `POST /execute`, which accepted a
      request-supplied command only from 2026-04-14 to 2026-04-25. Since
      `38c418a` (2026-04-25) it resolves `command_id` against a server-side
      catalog that is empty, so the WinRM path has not been reachable over
      HTTP since then.
    - During that window `X-API-Key` was enforced only when
      `ATOMICLOOP_API_KEY` was set (the route had no key check at all for
      its first 37 minutes). Since `f5b67a2` (2026-04-25) requests are
      rejected while `ATOMICLOOP_API_KEY` is unset, and `python app.py`
      refuses to start without it.
    - `python app.py` bound to `127.0.0.1` until 2026-04-18 and to
      `0.0.0.0` from then until 2026-04-26, when `--host` was added with a
      default of `127.0.0.1`. The Docker image binds `0.0.0.0:5011`.
  - Found during an internal audit of the Nebula Forge suite.

### Fixed

- **LogNorm Wazuh adapter** (`LogNorm/adapters/wazuh.py`) — added
  mapping `data.win.eventdata.commandLine` → `process.command_line`
  (ECS-lite field `process_cmdline`). Previously this field was silently
  dropped; Windows process-creation events (e.g. EventID 4688) now
  populate `process.command_line` correctly. The Linux audit path
  (`data.audit.command` / `execve.a0`) is retained as a fallback.

- **WinRM sessions did not receive the target host or username** from
  2026-04-25 (`c2e182a`) until this fix, so remote execution could not
  connect (fixed in `a3312aa`).

- **Docker image never initialized the engine** — the image ran
  `gunicorn app:app`, which skipped `create_app()`, so `/api/atomics`,
  `/api/atomics/<id>` and `/run/<id>` returned 500 and a missing
  `ATOMICLOOP_API_KEY` did not stop startup. The image now runs
  `gunicorn "app:create_app()"`, and `create_app()` raises instead of calling
  `sys.exit()` so gunicorn halts rather than respawning workers.

- **`atomicloop_runs` was never created on PostgreSQL** — the table was only
  created for SQLite and relied on Nebula-Forge `init-db/`, which failed
  before reaching `07_atomicloop.sql`, so every run save, list and lookup
  failed with "relation does not exist". `RunStorage` now creates the table
  on both backends from one `_SCHEMA` (identical to `init-db/schema.sql` and
  Nebula-Forge `init-db/07_atomicloop.sql`), under a PostgreSQL advisory
  lock so the image's two gunicorn workers cannot race on first start.

- **gunicorn logged `Control server error: [Errno 13] Permission denied:
  '/nonexistent'`** — gunicorn 25's control socket defaults to
  `~/.gunicorn/`, and the image's system user has no home directory. The
  image now runs gunicorn with `--no-control-socket`.

- Without `ATOMICLOOP_API_KEY` the container exits non-zero with "Worker
  failed to boot". With the image's two workers the exit status is 1, not 3:
  gunicorn re-raises the second worker's boot error while shutting down.

---

## [1.0.0] — initial release

### Added

- **20 embedded MITRE ATT&CK techniques** (T1059.001 – T1190) with
  curated test and cleanup commands; no internet or external framework
  required at runtime.

- **Local execution engine** (`core/executor.py`) — PowerShell, cmd,
  bash, and sh executors via `subprocess.run`. Includes:
  - Atomic allowlist check (`_is_allowed_atomic_command`) — exact-match
    guard against the embedded technique library.
  - Variable substitution with ReDoS-safe regex
    (`#\{[A-Za-z0-9_]+\}` pattern, `_MAX_SUBST_LEN` cap).
  - Shell-safe value escaping per executor type (`_escape_for_executor`).
  - `dry_run` mode, configurable timeout, and hard process kill on
    `TimeoutExpired`.

- **AtomicEngine** (`core/engine.py`) — orchestrates test lookup,
  execution, event capture, LogNorm normalization, and DriftWatch
  validation in a single `run_test()` call.

- **Event capture** — reads Windows Security and Sysmon event logs
  during the test window; events normalized to ECS-lite format.

- **Flask web application** (`app.py`) with routes:
  - `GET /api/health`
  - `GET /api/atomics`, `GET /api/atomics/<technique_id>`
  - `POST /api/run` — full engine path with confirm gate, dry-run,
    event capture, and Sigma validation.
  - `POST /api/validate` — validate a Sigma rule against stored events.
  - `GET /api/results`, `GET /api/result/<run_id>`,
    `DELETE /api/result/<run_id>`, `GET /api/result/<run_id>/export`

- **Web UI** — technique browser, execution panel, detection validation,
  and persistent run history.

- **CLI** (`cli.py`) — `--list`, `--technique`, `--test`, `--dry-run`,
  `--confirm`, `--validate`, `--sigma`, `--arg`, `--output`, `--results`.

- **SQLite result storage** (`core/storage.py`) — persistent run history
  with search and paginated listing.

- **LogNorm integration** — event normalization forwarded to port 5006.

- **DriftWatch integration** — Sigma rule validation forwarded to
  port 5008 with local fallback gap analysis.

- **Safety controls** — `confirm` flag, `dry_run`, server-side
  `require_confirm` config gate, per-execution timeout.

- **Configuration** — `config.yaml` with deep-merge defaults for port,
  database path, execution settings, and integration URLs.
