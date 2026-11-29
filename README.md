# Tracefall

[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Zero Runtime Deps](https://img.shields.io/badge/Runtime-Single%20Static%20Binary-2ea44f)](#requirements)

**Tracefall** is a deterministic, self-hosted Digital Forensics & Incident Response (DFIR) triage and investigation platform written in pure Go. It ingests multi-source endpoint, network, memory, and disk evidence into a single case, normalizes artifacts into a unified chronological timeline, runs deterministic detections and cross-artifact correlation, maps findings to MITRE ATT&CK, and exports cryptographically verifiable forensic reports — through both an embedded web dashboard and a headless CLI.

Every finding and correlation traces directly back to the exact underlying raw evidence record and source collection. Detection and correlation are **100% deterministic and never depend on an LLM**. Optional, fail-closed AI case review and VirusTotal enrichment remain strictly off unless explicitly enabled and configured (see [docs/ai-case-review.md](docs/ai-case-review.md) and [docs/security.md](docs/security.md)).

---

## Interface Overview

*Captured against the bundled synthetic dataset in [testdata/synthetic_case](testdata/synthetic_case).*

### Deterministic Findings & Evidence Provenance
Filterable findings with MITRE ATT&CK tags, analyst assessment workflow, explicit severity rationale, correlation memberships, and drill-down into raw source records.

![Tracefall Findings and Evidence Provenance](docs/screenshots/findings-provenance.png)

### Reconstructed Activity Chains & Cross-Artifact Correlation
Deterministic process chains, credential chains, service chains, temporal clusters, clock-skew estimates, host-to-host relations, and cross-artifact entity linkages spanning all collections in a case.

![Tracefall Reconstructed Activity Chains](docs/screenshots/activity-chains.png)

### Global Quick Search (`Ctrl+K`)
Instant case-wide search grouped across Findings, Events, Correlations, Source Files, and IOCs with keyboard navigation and direct Timeline pivot.

![Tracefall Global Quick Search](docs/screenshots/quick-search.png)

### Unified Multi-Artifact Forensic Timeline
Chronological view combining all imported collections with facet filters (Severity, Artifact, Event Type, Host, User, Process, ATT&CK, Date Range) and source-collection attribution.

![Tracefall Unified Forensic Timeline](docs/screenshots/timeline-view.png)

---

## Key Capabilities

- **Single-Binary, Zero External Runtime Dependencies**: Pure Go (including pure-Go SQLite) with an embedded vanilla JS/CSS dashboard — no cgo, no Node.js runtime, no Docker, no external database required.
- **Multi-Evidence Case Correlation**: Add multiple collections to one case (e.g., Windows KAPE triage + PCAP + memory dump + Linux server logs). Timeline, findings, investigations, and correlations span the complete case, linking shared processes, users, hosts, delivered web objects, clock skew, and external IP addresses across independent artifact sources.
- **Sandboxed Parser Isolation**: Untrusted evidence files are parsed in isolated worker subprocesses with Linux `bubblewrap` / `seccomp` / memory and timeout limits when available.
- **Deterministic Detection + Custom YAML Rules**: Built-in Windows, Active Directory, Linux, SQL Server, web, container, memory, and packet-capture rules plus user-authored declarative YAML rules ([docs/custom-rules.md](docs/custom-rules.md)).
- **Verifiable Reporting & IOC Export**: Self-contained HTML reports, PDF export (optional headless Chromium), SHA-256 manifest-verified ZIP bundles (`tracefall verify-report`), and IOC export in CSV, JSON, and **STIX 2.1**.
- **Headless CLI Automation (`tracefall analyze`)**: Run the full autonomous pipeline (`discover -> import -> correlate -> detect -> verified report`) in CI/IR scripts with `--json` output.
- **Optional BYO AI Case Review**: Fail-closed, pseudonymized review using any OpenAI-compatible endpoint with configurable reasoning effort ([docs/llm-integration.md](docs/llm-integration.md)).

---

## Supported Evidence & Artifacts

| Domain | Supported Formats & Artifacts |
|---|---|
| **Containers & Disk Images** | ZIP, TAR / `.tar.gz`, 7z, AccessData **AD1** (v3/v4), raw/dd, **E01**, **VHD / VHDX / VMDK** (MBR/GPT; NTFS, FAT, EXT4), KAPE, Velociraptor, CatScale |
| **Windows Endpoints & AD** | Native **EVTX** (including live-acquired truncated tail recovery) & EvtxECmd CSV, Registry hives (`SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT`, `UsrClass.dat`, `Amcache.hve`), Prefetch (`.pf`), Shimcache, `$MFT`, `$UsnJrnl:$J`, `$LogFile`, SRUM, Scheduled Tasks & TaskCache, WMI Repository, Defender logs & Detection History, Windows Firewall (`pfirewall.log`), LNK & Jump Lists, Recycle Bin (`$I`), UserAssist, Shellbags, MUICache, ActivitiesCache, Windows Notifications (`wpndatabase.db`), Notepad++ session/backups, Browser History/Cache/Downloads, CryptnetUrlCache, FileZilla |
| **Linux & Server Logs** | `auth.log` / `secure`, `syslog` / `messages`, `auditd` (`audit.log`), `wtmp` / `btmp`, `bash_history`, `systemd` journal, Linux persistence (`cron`, `systemd` units, `authorized_keys`, shell profiles), package logs, Nginx / Apache / IIS W3C web access logs, SQL Server (`ERRORLOG`, Extended Events, Server Audit, `msdb`, Application EVTX), PostgreSQL, MongoDB, Exim mail logs, Grafana DB & logs, Docker container logs |
| **Network Captures** | Native **PCAP / PCAPNG** parser (no `libpcap`/`tshark`): TCP/UDP conversations, HTTP transaction & body reassembly (SHA-256 + magic signature), DNS / mDNS / LLMNR, TLS SNI, RDP handshake & session tracking, **SMB2 / NTLMSSP** (Tree Connect shares, Create filenames, NTLM domain/user/workstation/target), **ActiveMQ OpenWire** (CVE-2023-46604), NTP & HTTP Date clock observations |
| **Memory Forensics** | Native zero-dep memory scanner (`.raw`, `.vmem`, `.mem`, `.dmp`, `.lime`, `.bin`, Linux `kdump`) for carved EVTX, PE headers, command fragments, and indicators — plus optional sandboxed **Volatility 3** integration (`TRACEFALL_VOLATILITY`) |

> Coverage is explicit and documented per artifact family. See [docs/](docs) for exact parser scope and known boundaries.

---

## Requirements

- **Go 1.26.7+** (for building from source). No other runtime dependencies.
- Optional: **Volatility 3** (`TRACEFALL_VOLATILITY`) for deep OS-symbol memory analysis; headless **Chrome/Chromium** (`TRACEFALL_CHROME`) for PDF report rendering.

---

## Quick Start

### 1. Build the Single Binary

```bash
git clone https://github.com/xcupi/tracefall.git
cd tracefall
make build
# Produces ./bin/tracefall
```

### 2. Run the Web Dashboard (Localhost)

```bash
./bin/tracefall
# Or directly without building: go run ./cmd/tracefall
```

Open `http://127.0.0.1:8080` in your browser. By default Tracefall binds strictly to loopback (`127.0.0.1`), creating `tracefall.db` and `./data/` in the working directory.

### 3. Run Headlessly via CLI (`tracefall analyze`)

Analyze one or more evidence inputs together inside a single correlated case and produce a SHA-256 verified report bundle:

```bash
# Single evidence directory, archive, AD1, disk image, PCAP, or memory dump
./bin/tracefall analyze \
  --evidence ./testdata/synthetic_case \
  --case "WKSTN-042 Triage" \
  --out ./wkstn-042-report.zip \
  --html ./wkstn-042-report.html

# Multi-evidence correlation in one case (repeatable --evidence)
./bin/tracefall analyze \
  --evidence /path/to/host-kape.zip \
  --evidence /path/to/capture.pcapng \
  --evidence /path/to/memory.raw \
  --case "Incident-2026-014" \
  --out ./incident-report.zip \
  --json

# Verify report bundle integrity offline
./bin/tracefall verify-report ./incident-report.zip
```

### 4. LAN Deployment (Authentication Required)

Tracefall refuses to bind to a non-loopback interface unless authentication is enabled:

```bash
TRACEFALL_AUTH=on TRACEFALL_HOST=0.0.0.0 ./bin/tracefall
```

On first start with `TRACEFALL_AUTH=on`, Tracefall creates a `tracefall` administrator account, prints its generated password **once**, and requires a password change before normal use. Place a TLS reverse proxy (Caddy, Nginx, Traefik) in front of Tracefall on any shared network. See [docs/security.md](docs/security.md) and [docs/deployment.md](docs/deployment.md).

---

## Configuration

Flags take precedence over environment variables, which take precedence over defaults:

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `-host` | `TRACEFALL_HOST` | `127.0.0.1` | Listen address (`0.0.0.0` requires `TRACEFALL_AUTH=on`) |
| `-port` | `TRACEFALL_PORT` | `8080` | Listen port |
| `-db` | `TRACEFALL_DB` | `tracefall.db` | SQLite database path |
| `-data-dir` | `TRACEFALL_DATA_DIR` | `./data` | Storage directory for uploaded/extracted evidence and reports |
| `-max-upload-mb` | `TRACEFALL_MAX_UPLOAD_MB` | `2048` | Maximum single archive upload size (MiB) |
| — | `TRACEFALL_AUTH` | `off` | Enable local user authentication (`on` required for non-loopback) |
| — | `TRACEFALL_EVIDENCE_ROOTS` | *(unrestricted on loopback)* | Comma-separated allowlist for local-path ingestion |
| — | `TRACEFALL_CUSTOM_RULES_DIR` | — | Optional directory of custom declarative YAML detection rules |
| — | `TRACEFALL_VOLATILITY` | — | Optional path to Volatility 3 `vol` binary for memory images |
| — | `TRACEFALL_CHROME` | — | Optional path to Chrome/Chromium for PDF report rendering |

Optional AI review (`TRACEFALL_LLM_BASE_URL`, `TRACEFALL_LLM_API_KEY`, `TRACEFALL_LLM_MODEL`, `TRACEFALL_LLM_REASONING_EFFORT`) is documented in [docs/llm-integration.md](docs/llm-integration.md).

---

## Web Dashboard Walkthrough

1. Open `http://127.0.0.1:8080`, enter a case name, and click **Create case**.
2. Click **+ Add Evidence** to upload a ZIP/AD1/PCAP/disk/memory image (or ingest from a local path — pre-filled with `testdata/synthetic_case` to try immediately).
3. Tracefall automatically discovers supported artifacts, imports them in sandboxed workers, and runs correlation and deterministic detection.
4. Explore **Findings**, **Investigations**, **Timeline**, **Activity Chains**, **ATT&CK**, and **Evidence** — or press **`Ctrl+K`** to search any keyword, IP, filename, user, or technique across the entire case.
5. Click **+ Add Evidence** again to add more collections (e.g., a PCAP or second host triage) into the same case; analysis automatically re-correlates across all collections.
6. Use **Export** to download HTML, PDF, verified ZIP bundles, or IOC lists (CSV / JSON / STIX 2.1).

---

## HTTP API

All API routes live under `/api` (see [ARCHITECTURE.md](ARCHITECTURE.md) for full schemas):

```text
POST /api/cases                                create a case
GET  /api/cases                                list cases
GET  /api/cases/{id}                           case detail & summary (spans all collections)
POST /api/cases/{id}/evidence                  upload evidence archive / container (multipart "file")
POST /api/cases/{id}/ingest                    ingest evidence from a local directory or image path
GET  /api/cases/{id}/evidence                  list collections in the case
GET  /api/cases/{id}/sources                   list source files across all collections
POST /api/cases/{id}/analyze                   run correlation + detection across the complete case
GET  /api/cases/{id}/search?q=<query>          global quick search (findings, events, correlations, files, IOCs)
GET  /api/cases/{id}/timeline                  unified chronological timeline (filterable)
GET  /api/cases/{id}/findings                  deterministic findings list
GET  /api/cases/{id}/findings/{fid}            finding detail + resolved supporting evidence
GET  /api/cases/{id}/correlations              process, credential, service, activity, host, clock & entity chains
GET  /api/cases/{id}/attack                    MITRE ATT&CK technique coverage
GET  /api/cases/{id}/iocs?format=csv|json|stix export extracted IOCs (CSV, JSON, or STIX 2.1)
GET  /api/cases/{id}/report.html               self-contained HTML forensic report
GET  /api/cases/{id}/report.zip                SHA-256 manifest-verified ZIP bundle
GET  /api/cases/{id}/report.pdf                PDF report (requires headless Chromium)
```

Resumable chunked uploads (`/api/cases/{id}/uploads`) and background server-side jobs (`/api/cases/{id}/pipeline/jobs`) are documented in [docs/pipeline.md](docs/pipeline.md).

---

## Development & Testing

```bash
make run        # local development on 127.0.0.1:8080
make build      # compile ./bin/tracefall
make test       # go test ./...
make test-race  # go test -race ./...
make clean      # remove ./bin (never touches DB or data/)
```

JavaScript dashboard tests (`TestUI_*` in `internal/api`) run automatically when `node` is in `PATH`; set `TRACEFALL_REQUIRE_NODE=1` (enabled in CI) to enforce them.

```bash
TRACEFALL_REQUIRE_NODE=1 go test -timeout 25m ./...
```

---

## Project Layout

```text
cmd/tracefall/          CLI & HTTP server entrypoint (serve, analyze, verify-report, memory-symbols)
internal/model/         normalized event, finding, correlation, and case domain types
internal/parsers/       60+ artifact parsers (EVTX, Registry, NTFS, PCAP, Linux, SQL, Memory, ...)
internal/pcap/          zero-dependency PCAP/PCAPNG, HTTP, DNS, TLS, RDP, SMB2/NTLM, OpenWire, NTP decoder
internal/detect/        deterministic detection rules & custom YAML rule engine
internal/correlate/     cross-artifact correlation engine (process/activity/credential/service/entity/clock/host)
internal/attck/         MITRE ATT&CK technique registry
internal/store/         pure-Go SQLite persistence layer
internal/api/           HTTP API, pipeline orchestration, sandboxed ingestion & report builders
internal/web/           embedded static dashboard (HTML/CSS/vanilla JS)
testdata/synthetic_case synthetic multi-artifact Windows triage package for testing & demos
docs/                   architecture, parser coverage, security, and operational documentation
```

---

## Documentation

- [ARCHITECTURE.md](ARCHITECTURE.md) — system design, trust boundaries, and data flow
- [docs/detection-engine.md](docs/detection-engine.md) & [docs/custom-rules.md](docs/custom-rules.md) — deterministic rules & custom YAML authoring
- [docs/correlation-engine.md](docs/correlation-engine.md) — multi-evidence correlation mechanics
- [docs/windows-artifacts.md](docs/windows-artifacts.md) & [docs/disk-images.md](docs/disk-images.md) — artifact & forensic image coverage
- [docs/memory-analysis.md](docs/memory-analysis.md) — native memory scanning & Volatility 3 integration
- [docs/forensic-report.md](docs/forensic-report.md) — report verification & chain-of-custody manifest
- [docs/llm-integration.md](docs/llm-integration.md) & [docs/ai-case-review.md](docs/ai-case-review.md) — optional BYO AI review
- [docs/security.md](docs/security.md) & [docs/deployment.md](docs/deployment.md) — threat model, auth, and production deployment

---

## Known Limitations & Design Boundaries

- **No built-in TLS**: Tracefall speaks plain HTTP; deploy behind a TLS reverse proxy on shared networks.
- **Team-scoped access model**: Roles separate analysis from administration/deletion rather than per-case ACLs ([docs/security.md](docs/security.md)).
- **No password cracking**: SAM NTLM hashes are extracted when `SYSTEM` + `SAM` hives are present, never cracked; `SECURITY` hive LSA secrets are not extracted.
- **Deterministic core**: AI review and VirusTotal lookups are optional, fail-closed, and never part of deterministic detection or correlation.

---

## License

MIT — see [LICENSE](LICENSE).
