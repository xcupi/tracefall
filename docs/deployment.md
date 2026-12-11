# Deployment: access control, LAN access, uploads

Tracefall runs in one of exactly two supported modes. Which one you get
is determined by the address you bind to, and the unsafe combination is
**refused at startup** rather than warned about.

| Mode | Bind | Authentication | Who can reach it |
|---|---|---|---|
| **Single operator** | loopback (`127.0.0.1`, `localhost`, `::1`) | optional, off by default | only processes on that machine |
| **Shared / LAN** | any non-loopback address | **required** | anyone who can route to the port |

Binding to a non-loopback address **without** authentication does not
start:

```
tracefall: refusing to start: Tracefall is configured to listen on a
non-loopback address with authentication disabled.
```

Before Phase 12 that configuration started and logged a warning, which
meant one mis-set environment variable published every case, all
evidence, the full audit log and every destructive endpoint to the
network. A warning in a log nobody reads is not a control.

## Configuration

All of these can be set as an environment variable or a CLI flag; an
explicit flag wins over the environment variable, which wins over the
built-in default. See `internal/config` for the implementation.

| Flag | Env var | Default | Meaning |
|---|---|---|---|
| `-host` | `TRACEFALL_HOST` | `127.0.0.1` | listen host/IP |
| `-port` | `TRACEFALL_PORT` | `8080` | listen port |
| `-db` | `TRACEFALL_DB` | `tracefall.db` | SQLite database file path |
| `-data-dir` | `TRACEFALL_DATA_DIR` | `./data` | root directory for uploaded/extracted case evidence |
| `-max-upload-mb` | `TRACEFALL_MAX_UPLOAD_MB` | `2048` (2 GiB) | maximum accepted upload size |
| `-auth` | `TRACEFALL_AUTH` | `false` | require username/password. **Mandatory for any non-loopback bind.** |
| `-session-ttl-minutes` | `TRACEFALL_SESSION_TTL_MINUTES` | `720` (12 h) | how long one login stays valid |
| `-secure-cookies` | `TRACEFALL_SECURE_COOKIES` | `false` | mark session cookies `Secure`. Only behind HTTPS -- **breaks login over plain HTTP** |
| `-tls-cert` | `TRACEFALL_TLS_CERT` | none | PEM certificate chain. With `-tls-key`, Tracefall serves HTTPS itself (TLS 1.2 or newer, HSTS) and marks session cookies `Secure`. |
| `-tls-key` | `TRACEFALL_TLS_KEY` | none | PEM private key for `-tls-cert`. Both or neither. |
| `-insecure-http` | `TRACEFALL_INSECURE_HTTP` | `false` | Allow plain HTTP on a non-loopback bind. Only when a reverse proxy you control terminates TLS in front of Tracefall. |
| `-trusted-proxies` | `TRACEFALL_TRUSTED_PROXIES` | none | Comma-separated IPs or CIDRs of the reverse proxies whose `X-Forwarded-For` is believed. Used only to count failed logins per client address; see "Login throttling" in `docs/security.md`. Without it, behind a proxy, every client looks like the proxy and the per-address counters are off. |
| | `TRACEFALL_MAX_IMPORTS` | `1` | Evidence imports that run at once. An import holds every event of its files in memory until they are saved, so the others wait. See `docs/capacity.md`. |
| | `TRACEFALL_MAX_HEAVY_OPS` | `2` | Report builds and analyses that run at once. |
| | `TRACEFALL_PARSER_CONCURRENCY` | `min(NumCPU, 4)` | Parser worker processes that run at once across small ordinary files (<= 4 MiB); large/streaming files remain serialized per import. Each worker is bounded by `TRACEFALL_PARSER_MEM_MB` (default 4096) of address space. |
| (env only) | `TRACEFALL_ADMIN_PASSWORD` | *(generated)* | password for the bootstrap `admin` account, first start only |
| (env only) | `TRACEFALL_EVIDENCE_ROOTS` | *(unset)* | folders the server may read for path-based ingest, separated like `PATH` (`:` on Linux). Unset: path ingest is refused, except in local no-auth loopback mode, where any path is accepted. See `docs/security.md`, *Server-path ingest* |

`TRACEFALL_AUTH` accepts `1/true/yes/on/enabled` and their negatives.
`TRACEFALL_ADMIN_PASSWORD` is environment-only, deliberately: a flag
would put the password in the process table.

The default (`127.0.0.1`) is deliberately loopback-only, matching "safe
by default." This is a change from Tracefall's very first version, where
the default `:8080` address bound to all interfaces without anyone
intending that.

## VirusTotal integration settings

Open **Settings → Integrations** from the top bar (also linked from each
case's Outside services page). In authenticated mode this is administrator-only;
in local single-operator mode it belongs to the local operator.

- **Save key** accepts a 64-character hexadecimal API key, activates it immediately,
  and makes no provider request. A saved key survives server restarts.
- **Test connection** requires a separate acknowledgement. It sends one fixed
  public EICAR SHA-256 to VirusTotal (no case data, no upload), consumes one
  request, and uses the same spacing and daily/monthly allowance ledger as
  case lookups. The free API is subject to VirusTotal's non-commercial terms.
- **Remove key** disables future lookups and deletes the saved server file;
  existing enrichment results are kept. A key cannot be changed while a request
  is in flight; wait for that request to finish and retry.

Saved credentials live at `<data-dir>/.integrations/virustotal.key`, outside
all case folders. The directory is 0700 and the file is 0600, replaced atomically.
It is **not encrypted**: the OS account running Tracefall and administrators can
read it. Protect or exclude it in backups; deletion cannot erase snapshots,
backups, swap or existing process memory. The key is never returned through the
API, stored in the case database, or included in report bundles. Do not add it
to source control; `.integrations/` is ignored even under a custom data folder.
A Docker deployment must persist the data directory if it wants saved keys to
survive container replacement.

`TRACEFALL_VT_API_KEY`, if set on startup, takes precedence over the saved file.
The UI then reports **Managed by server environment** and disables Save/Remove.
Remove that environment variable and restart the server to switch to UI-managed
credentials. The environment key is never copied into the saved file.

Configuring a key does not grant case egress permission. Each case still defaults
to `none`; explicitly select `hashes` (or a higher permitted level) in Outside
services before starting case lookups. Deterministic analysis works without VT.

## LLM API integration (API-key only)

Open **Settings → Integrations → LLM API Integration** (or configure
`TRACEFALL_LLM_API_KEY`, `TRACEFALL_LLM_MODEL`, and optionally
`TRACEFALL_LLM_BASE_URL` / `TRACEFALL_LLM_PROVIDER` in the server environment)
to connect an OpenAI-compatible chat completions endpoint. OAuth and CLI login
providers are not supported.

Saving credentials sends no provider request and grants no case egress
permission. All case data is pseudonymized before sending, and each external
case request still requires case egress level `pseudonymized` and explicit
per-request acknowledgement. Environment variables take precedence over saved
UI configuration and make the UI read-only.

See [LLM API integration](llm-integration.md) for storage security limits,
administrative API routes, mandatory pseudonymization, and the value-add
insight gate. Deterministic analysis remains fully functional without any LLM
configured.

## Single-operator mode (default)

```bash
go run ./cmd/tracefall
```

Binds `127.0.0.1:8080`, no authentication, nothing to configure. The
dashboard shows *"Local operator · no authentication"* so the mode is
never ambiguous. This is unchanged from earlier phases.

## Shared / LAN mode

```bash
TRACEFALL_AUTH=on TRACEFALL_HOST=0.0.0.0 ./tracefall
```

On the **first** start with authentication enabled and no accounts,
Tracefall creates a `tracefall` administrator and prints its password
once:

```
==================================================
 Tracefall First-Run Setup
==================================================

Administrator account created.

Username: tracefall
Password: eQ1RGGmtEERC18PGhtftrbS9EOs7S__s

IMPORTANT:
This password is displayed only once.
Sign in and change the password immediately.

==================================================
```

That account is **gated behind a mandatory password change**: it can
sign in and change its password, and nothing else, until it does. The
password was displayed in plaintext on a terminal, where it can survive
in scrollback, a screenshot or a CI log, so it is treated as a
short-lived enrolment credential rather than a working one. The gate is
enforced by the server, not the UI, so it cannot be skipped by calling
the API directly.

Whether the credential is printed is decided by **persisted state** —
"the users table is empty" — so restarting never regenerates, reprints
or overwrites anything.

The password is generated from `crypto/rand`, printed to stdout only,
and never written to the structured log or the audit trail. It is
generated rather than defaulted because a well-known default credential
on a forensic tool is worse than no authentication: it looks secure.

Set `TRACEFALL_ADMIN_PASSWORD` instead for unattended provisioning.

Then sign in and create per-analyst accounts under **admin → users**
(`POST /api/admin/users`). Do not share the `admin` account: the audit
trail records the username that acted, and a shared account makes every
entry say the same thing.

### Transport is still plain HTTP

Authentication controls *who* may act. It does nothing about *who can
read the traffic*. Tracefall speaks plain HTTP and does not terminate
TLS. On a shared network, put it behind a reverse proxy that does
(nginx, Caddy, a corporate ingress) and set `TRACEFALL_SECURE_COOKIES=1`
so session cookies are marked `Secure`.

Setting `TRACEFALL_SECURE_COOKIES=1` **without** TLS makes login fail
silently -- the browser accepts the cookie and refuses to send it back.
That is why it is opt-in rather than inferred.

From another machine on the same LAN, open
`http://<the-host-machine's-LAN-IP>:8080`.

### Firewall requirements

The host running Tracefall needs to allow **inbound TCP** on whatever
port you configured (`8080` by default) from the LAN segment your other
machine is on. How to do that depends on the host OS:

- **Linux (ufw)**: `sudo ufw allow 8080/tcp` (or scope it to a subnet:
  `sudo ufw allow from 192.168.1.0/24 to any port 8080 proto tcp`)
- **Linux (firewalld)**: `sudo firewall-cmd --add-port=8080/tcp --permanent && sudo firewall-cmd --reload`
- **macOS**: System Settings → Network → Firewall → Options, allow
  incoming connections for the `tracefall` binary
- **Windows**: `netsh advfirewall firewall add rule name="Tracefall" dir=in action=allow protocol=TCP localport=8080`,
  or add a rule via Windows Defender Firewall's GUI

No outbound rules are needed -- Tracefall makes no outbound network
calls in this phase (no telemetry, no update checks, no threat intel
lookups).

### What LAN mode does *not* add

Binding to `0.0.0.0` makes Tracefall reachable, not authenticated.
**There is still no login, no access control, and no encryption
(plain HTTP)** in this phase. Anyone who can reach the configured
host:port -- including anyone else on the same Wi-Fi/LAN segment -- can
create cases, upload evidence, and read findings. Do not run Tracefall
on a network you don't trust, and:

- **Never** port-forward this to the public internet.
- **Never** put it directly on a network shared with untrusted devices
  (e.g. a guest Wi-Fi network).
- If you need it reachable outside a trusted LAN, put a reverse proxy
  with real authentication (and TLS) in front of it -- Tracefall itself
  doesn't provide either yet (see ARCHITECTURE.md's Phase 2 list, which
  includes authentication).

## Uploaded evidence: the security model

An uploaded KAPE package is untrusted input: it was collected on a
(possibly compromised) machine, and Tracefall has no reason to trust its
contents beyond "this is data to parse, never code to run." The upload
pipeline (`POST /cases/{id}/upload`, `internal/api.Service.UploadCase`,
`internal/archive`) applies several independent layers of protection:

1. **HTTP body size cap.** `http.MaxBytesReader` rejects a request body
   larger than `-max-upload-mb` before any of it is parsed or written to
   disk (413 Payload Too Large).
2. **Format validation.** The uploaded file must open as a well-formed
   ZIP (`archive.ErrInvalidArchive` if not) before anything is extracted.
3. **Path safety.** Every entry's name is checked for absolute paths
   (both `/foo` and `C:\foo` styles) and `..` path-traversal (Zip Slip)
   before it's joined onto the destination directory, and the resolved
   path is independently re-verified to stay inside that directory as a
   second check. See `internal/archive.safeJoin`.
4. **No symlinks.** Any entry whose stored mode marks it a symlink is
   rejected outright -- Tracefall never creates a real filesystem
   symlink from archive content, and never treats archive content as
   something that could plausibly be "followed."
5. **Zip-bomb protection.** Extraction enforces a maximum entry count, a
   maximum per-file uncompressed size, a maximum total uncompressed
   size, and a maximum compression ratio for files above a size floor --
   and the per-file cap is enforced against bytes actually decompressed,
   not just the (attacker-controlled) size the zip header declares.
6. **Fail closed.** Any single unsafe or over-limit entry aborts
   extraction of the *entire* archive -- a crafted archive is rejected as
   a whole, never partially trusted.
7. **Never executable.** Extracted files are always written with fixed
   `0644`/`0755` permissions, ignoring whatever mode bits the archive
   itself declared. Nothing Tracefall extracts is ever executed --
   ingestion only ever *reads* file contents through the artifact
   parsers in `internal/parsers`.
8. **Isolated, cleaned-up storage, per collection.** A case can hold
   more than one evidence collection (see docs/data-model.md), and each
   one gets its own subtree:

   ```
   <data-dir>/cases/<case-id>/collections/<collection-id>/upload.zip
   <data-dir>/cases/<case-id>/collections/<collection-id>/evidence/
   <data-dir>/cases/<case-id>/collections/<collection-id>/metadata.json
   ```

   (`internal/casefiles`). A failed or partial upload/extraction removes
   only *that collection's* directory -- never a sibling collection's,
   even one already successfully ingested into the same case -- so no
   partial or untrusted state lingers on disk and the case is left ready
   for the next attempt without any risk to evidence already in hand.
   `metadata.json` is a best-effort, human-readable copy of the
   collection's database record (source type, timestamps, file/event
   counts) written alongside the evidence itself, so the collection's
   provenance travels with it even if the folder is copied or archived
   independently of Tracefall's database.

Full details and the exact defaults (file count, size, and ratio limits)
are documented in `internal/archive`'s package comment and
`archive.DefaultLimits`.

A file that isn't one of the four supported artifact formats (EvtxECmd
CSV, PECmd CSV, RECmd CSV, Scheduled Task XML) is not a security
concern -- it's simply extracted and then reported as unsupported by
`internal/ingest.Walk`, exactly as an unrecognized file in a local-path
ingest already was in Phase 1. Ingestion never fails because of files it
doesn't know how to parse; it only fails if the archive itself is
malformed or unsafe.

## Transport security (required on a network)

A non-loopback bind is refused unless it has authentication **and** one of:

- `-tls-cert` and `-tls-key`: Tracefall terminates TLS (1.2 or newer), sends
  `Strict-Transport-Security`, and marks session cookies `Secure`.
- `-insecure-http`: your statement that TLS is terminated by a reverse proxy in
  front of Tracefall. The proxy must send HSTS itself, because Tracefall only
  sends it on a connection that is really TLS. Set `-secure-cookies` too.

Loopback binds still work over plain HTTP.

A self-signed certificate for a lab:

    openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem \
      -days 365 -subj /CN=tracefall.lab -addext subjectAltName=DNS:tracefall.lab

Checked against a running server: HTTPS (HTTP/2) answers, TLS 1.1 is rejected
by the server, a plain HTTP request to the TLS port is refused, and the
startup of a LAN bind without TLS fails with an explanation.

## Production deployment packaging

Ready-to-use container and bare-metal packaging lives under `deploy/`:

- `deploy/Dockerfile`: multi-stage build (`golang:1.26-bookworm` builder to
  `debian:bookworm-slim` runtime) bundling `tracefall`, `tracefall-inspect`,
  `bubblewrap`, `chromium` (for headless PDF reports), and Python 3 +
  Volatility 3 in `/opt/volatility3`. Runs as non-root user `tracefall` with
  persistent volume `/var/lib/tracefall`, exposes port `8080`, and defines a
  `HEALTHCHECK` against `/api/healthz`.
- `deploy/docker-compose.yml`: ready-to-run Compose stack mounting
  `/var/lib/tracefall` as a named volume, mounting `./evidence:/evidence:ro`
  read-only for server-path ingestion (`TRACEFALL_EVIDENCE_ROOTS=/evidence`),
  and documenting commented environment variables for `TRACEFALL_LLM_BASE_URL`,
  `TRACEFALL_LLM_MODEL`, `TRACEFALL_LLM_API_KEY`, `TRACEFALL_VOLATILITY`, and
  `TRACEFALL_VT_API_KEY`.
- `deploy/tracefall.service`: hardened `systemd` unit file for bare-metal Linux
  forensic servers running `/usr/local/bin/tracefall --status-read-isolation`
  with `EnvironmentFile=/etc/tracefall/tracefall.env` and `Restart=on-failure`.

### Running with Docker Compose

```bash
mkdir -p deploy/evidence
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml logs -f tracefall
```

Check container health:

```bash
curl -fsS http://127.0.0.1:8080/api/healthz
```

**Note on `bubblewrap` (`bwrap`) sandboxing inside Docker:** Tracefall isolates
untrusted parser workers and Volatility 3 executions using `bwrap` user/mount
namespaces. Docker's default seccomp profile blocks `unshare(2)`/`clone(2)`.
To keep `bwrap` isolation active inside Docker, either supply a custom seccomp
profile permitting user/mount namespaces or uncomment `cap_add: [SYS_ADMIN]`
and `security_opt: [seccomp=unconfined]` in `deploy/docker-compose.yml`.
Never expose port `8080` directly to an untrusted network without a TLS reverse
proxy (or native `-tls-cert`/`-tls-key`) and `TRACEFALL_AUTH=on`.

### Running on bare-metal Linux with systemd

1. Build and install binaries:

   ```bash
   go build -trimpath -o /usr/local/bin/tracefall ./cmd/tracefall
   go build -trimpath -o /usr/local/bin/tracefall-inspect ./cmd/tracefall-inspect
   ```

2. Create the service user, state directory, and environment file:

   ```bash
   sudo useradd --system --home-dir /var/lib/tracefall --shell /usr/sbin/nologin tracefall
   sudo install -d -m 0700 -o tracefall -g tracefall /var/lib/tracefall /var/lib/tracefall/data
   sudo install -d -m 0750 -o root -g tracefall /etc/tracefall
   ```

3. Populate `/etc/tracefall/tracefall.env` (`chmod 0640`, owned by `root:tracefall`):

   ```dotenv
   TRACEFALL_HOST=127.0.0.1
   TRACEFALL_PORT=8080
   TRACEFALL_DB=/var/lib/tracefall/tracefall.db
   TRACEFALL_DATA_DIR=/var/lib/tracefall/data
   TRACEFALL_AUTH=on
   TRACEFALL_EVIDENCE_ROOTS=/srv/evidence
   # Optional: TLS (required for non-loopback binds unless behind a TLS reverse proxy)
   # TRACEFALL_TLS_CERT=/etc/tracefall/cert.pem
   # TRACEFALL_TLS_KEY=/etc/tracefall/key.pem
   # Optional: Volatility 3
   # TRACEFALL_VOLATILITY=/opt/volatility3/bin/vol
   # TRACEFALL_VOLATILITY_SYMBOLS=/var/lib/tracefall/vol-symbols
   # TRACEFALL_VOLATILITY_CACHE=/var/lib/tracefall/vol-cache
   # Optional: API-key-only LLM integration
   # TRACEFALL_LLM_BASE_URL=https://api.openai.com/v1
   # TRACEFALL_LLM_MODEL=gemini-4-neon
   # TRACEFALL_LLM_API_KEY=your-provider-api-key
   ```

4. Install and start the `systemd` service:

   ```bash
   sudo install -m 0644 deploy/tracefall.service /etc/systemd/system/tracefall.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now tracefall.service
   sudo systemctl status tracefall.service
   ```

`deploy/tracefall.service` starts Tracefall with `--status-read-isolation` so
status/read endpoints stay responsive during heavy imports, and applies
filesystem/kernel hardening (`ProtectSystem=strict`, `ProtectHome=yes`,
`PrivateTmp=yes`, `UMask=0077`) while preserving unprivileged namespace support
for `bubblewrap` parser and Volatility isolation.
