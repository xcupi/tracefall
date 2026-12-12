# Tracefall

[![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Single Binary](https://img.shields.io/badge/Runtime-Single%20Static%20Binary-2ea44f)](#requirements)
[![Parsers](https://img.shields.io/badge/Parsers-144-6366f1)](#supported-evidence--artifacts)
[![Rules](https://img.shields.io/badge/Detection%20Rules-319-f59e0b)](#key-capabilities)

**Tracefall** is a self-hosted Digital Forensics & Incident Response (DFIR) triage and investigation platform written in pure Go. It ingests multi-source endpoint, network, memory, cloud, mobile, and disk evidence into a unified case, builds a chronological timeline across collections, runs deterministic detection and cross-artifact correlation mapped to MITRE ATT&CK, and exports SHA-256 verifiable forensic reports — via both an embedded web UI and a headless CLI.

Every finding and correlation links directly back to the exact raw evidence record and source collection. Detection and correlation are **100% deterministic and never require an LLM**; optional fail-closed AI case review and VirusTotal lookups remain off unless explicitly configured (see [docs/ai-case-review.md](docs/ai-case-review.md) and [docs/security.md](docs/security.md)).

---

## Screenshots

*Captured in Light theme against the bundled dataset in [testdata/synthetic_case](testdata/synthetic_case). The web dashboard supports Light, Dark, and Auto (system) themes.*

### Case Overview & Triage Summary
At-a-glance counts for collections, imported source files, normalized events, severity distribution, correlation chains, and ATT&CK technique coverage.

![Tracefall Case Overview](docs/screenshots/case-overview.png)

### Deterministic Findings & Evidence Provenance
Filterable findings with MITRE ATT&CK tags, analyst assessment workflow, explicit severity rationale (*Why this severity?*), correlation memberships, and direct drill-down to supporting raw records.

![Tracefall Findings and Evidence Provenance](docs/screenshots/findings-provenance.png)

### Reconstructed Activity Chains & Cross-Artifact Correlation
Deterministic process, credential, service, host-to-host, clock-skew, and entity correlation chains linking activity across independent collections in the same case.

![Tracefall Reconstructed Activity Chains](docs/screenshots/activity-chains.png)

### Unified Multi-Artifact Forensic Timeline
Chronological event view across all imported collections with facet filters (Severity, Artifact, Event Type, Host, User, Process, ATT&CK, Date Range) and source-collection attribution.

![Tracefall Unified Forensic Timeline](docs/screenshots/timeline-view.png)

### Global Quick Search (`Ctrl+K`)
Case-wide instant search grouped across Findings, Events, Correlations, Source Files, and IOCs with keyboard navigation and direct Timeline pivot.

![Tracefall Global Quick Search](docs/screenshots/quick-search.png)

---

## Key Capabilities

- **Single Static Binary, Zero External Runtime Dependencies**: Pure Go (including pure-Go SQLite) with an embedded vanilla JS/CSS dashboard — no cgo, no Node.js runtime, no Docker, and no external database required.
- **144 Artifact Parsers Across 7 Forensic Domains**: Endpoint (Windows/AD, Linux, macOS), mobile (iOS/Android), cloud/Kubernetes/containers, native packet captures, disk images, and memory dumps.
- **319 Deterministic Detection Rules + Custom YAML Rules**: Built-in rules mapped to **224 MITRE ATT&CK techniques**, explicit severity rationale on every finding, plus declarative user-authored YAML rules ([docs/custom-rules.md](docs/custom-rules.md)).
- **Multi-Evidence Case Correlation**: Combine multiple collections inside one case (e.g., Windows KAPE triage + PCAP + memory dump + Linux/cloud logs) to reconstruct cross-artifact activity chains, delivered web objects, clock skew, and lateral movement.
- **Sandboxed Parser Isolation**: Untrusted evidence files are parsed inside isolated worker subprocesses with Linux `bubblewrap`, `seccomp`, memory caps, and per-file timeouts when available.
- **Verifiable Reporting & IOC Export**: Self-contained HTML reports, optional PDF export (headless Chromium), SHA-256 manifest-verified ZIP bundles (`tracefall verify-report`), and IOC export in CSV, JSON, and **STIX 2.1**.
- **Headless CLI Automation (`tracefall analyze`)**: Run `discover -> import -> correlate -> detect -> verified report` non-interactively in IR pipelines with `--json` output.

---

## Supported Evidence & Artifacts

| Domain | Supported Formats & Artifacts |
|---|---|
| **Containers & Disk Images** | ZIP, TAR / `.tar.gz`, 7z, AccessData **AD1** (v3/v4), raw/dd, **E01**, **VHD / VHDX / VMDK** (MBR/GPT; **NTFS**, **FAT**, **EXT4**, **XFS**), BitLocker & LUKS triage, KAPE, Velociraptor, CatScale |
| **Windows & Active Directory** | Native **EVTX** (including truncated-tail recovery) & EvtxECmd CSV, Registry hives (`SYSTEM`, `SOFTWARE`, `SAM`, `NTUSER.DAT`, `UsrClass.dat`, `Amcache.hve`), **NTDS.dit**, Prefetch, Shimcache, `$MFT`, `$UsnJrnl:$J`, `$LogFile`, SRUM, Scheduled Tasks & TaskCache, WMI `OBJECTS.DATA`, Windows Defender logs & Detection History, `pfirewall.log`, LNK & Jump Lists, Recycle Bin (`$I`), UserAssist, Shellbags, ActivitiesCache, Windows Search & Notifications (`wpndatabase.db`), SQLite WAL deleted-record carving, Chromium/Firefox/Edge history/cache/credentials/extensions, CryptnetUrlCache, Procmon (`.pml`), API Monitor, PowerShell/VBS/JS/PHP/Office (VBA & XLM4)/PDF/EML static triage & deobfuscation |
| **macOS & Mobile** | macOS Unified Logs, FSEvents, KnowledgeC, Biome, `launchd` persistence, Quarantine events, Safari history/downloads, TCC, Apple `.dmg`, Sysdiagnose, iOS backups, Android APKs, UsageStats, NotificationLog, SharedPrefs, AppOps, mobile databases & chat logs |
| **Linux & Server Apps** | `auth.log` / `secure`, `syslog` / `messages`, `auditd`, `wtmp` / `btmp`, `bash_history`, `systemd` journal, Linux persistence (`cron`, `systemd`, `authorized_keys`, shell profiles, APT hooks, eBPF), Nginx / Apache / IIS / Squid / PHP error logs, SQL Server (`ERRORLOG`, Extended Events, Server Audit, `msdb`), MySQL, PostgreSQL, MongoDB, Exim, Grafana, Slack / Zoom / Teams / SoftEther / RMM logs |
| **Cloud & Containers** | AWS CloudTrail, GuardDuty, VPC Flow Logs; Azure Activity, Entra ID, Microsoft 365 UAL; GCP Audit & Google Workspace; Kubernetes Audit & YAML Manifests; Docker container logs/configs & CRIU checkpoints |
| **Network Captures (PCAP / PCAPNG)** | Pure-Go dissector (no `libpcap`/`tshark`): TCP/UDP conversations, **HTTP/1.x & HTTP/2**, TLS SNI/JA3/JA4 + `SSLKEYLOGFILE` & PCAPNG DSB decryption, DNS / mDNS / LLMNR, **SMB2 / NTLMSSP**, FTP control + PASV/EPSV data channels, SMTP, Kerberos, DCE/RPC, LDAP, **MySQL** (including chunked `INSERT`/`INTO DUMPFILE` binary reassembly), Redis, TDS, WebSocket, SIP, PJL, Wi-Fi, RDP, ActiveMQ OpenWire, Havoc C2 Demon framing, **USB HID Keyboard** (`USBMon`/`USBPcap`), NTP & HTTP Date clock skew |
| **Memory Forensics** | Native zero-dep scanner (`.raw`, `.vmem`, `.mem`, `.dmp`, `.lime`, `.bin`, Linux `kdump`, Windows minidump & pagefile) for carved EVTX, PE/ELF headers, command fragments, and indicators — plus optional sandboxed **Volatility 3** integration (`TRACEFALL_VOLATILITY`) |

> Exact parser scope, evidence boundaries, and validation notes are documented in [docs/](docs).

---

## Requirements

- **Go 1.26+** to build from source (no other runtime dependencies).
- Optional: **Volatility 3** (`TRACEFALL_VOLATILITY`) for OS-symbol memory plugins; headless **Chrome/Chromium** (`TRACEFALL_CHROME`) for PDF report export.

---

## Quick Start

### 1. Build

```bash
git clone https://github.com/xcupi/tracefall.git
cd tracefall
make build
# Produces ./bin/tracefall
```

### 2. Run the Web Dashboard (Localhost)

```bash
./bin/tracefall
# Or without building: go run ./cmd/tracefall
```

Open `http://127.0.0.1:8080`. By default Tracefall binds strictly to loopback (`127.0.0.1`) and creates `tracefall.db` and `./data/` in the working directory.

### 3. Run Headlessly via CLI (`tracefall analyze`)

```bash
# Single evidence directory, archive, AD1, disk image, PCAP, or memory dump
./bin/tracefall analyze \
  --evidence ./testdata/synthetic_case \
  --case "WKSTN-042 Triage" \
  --out ./wkstn-042-report.zip \
  --html ./wkstn-042-report.html

# Correlate multiple evidence sources in one case (repeatable --evidence)
./bin/tracefall analyze \
  --evidence /path/to/host-kape.zip \
  --evidence /path/to/capture.pcapng \
  --evidence /path/to/memory.raw \
  --case "Incident-2026-014" \
  --out ./incident-report.zip \
  --json

# Verify report bundle SHA-256 manifest offline
./bin/tracefall verify-report ./incident-report.zip
```

### 4. LAN / Team Deployment

Tracefall refuses to bind to a non-loopback interface unless authentication is enabled:

```bash
TRACEFALL_AUTH=on TRACEFALL_HOST=0.0.0.0 ./bin/tracefall
```

On first start with `TRACEFALL_AUTH=on`, Tracefall creates a `tracefall` admin account, prints its generated password **once**, and requires a password change on first sign-in. Place a TLS reverse proxy (Caddy, Nginx, Traefik) in front of Tracefall on any shared network. See [docs/security.md](docs/security.md) and [docs/deployment.md](docs/deployment.md).

---

## Configuration

CLI flags take precedence over environment variables, which take precedence over defaults:

| Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `-host` | `TRACEFALL_HOST` | `127.0.0.1` | Listen address (`0.0.0.0` requires `TRACEFALL_AUTH=on`) |
| `-port` | `TRACEFALL_PORT` | `8080` | Listen port |
| `-db` | `TRACEFALL_DB` | `tracefall.db` | SQLite database path |
| `-data-dir` | `TRACEFALL_DATA_DIR` | `./data` | Directory for uploaded/extracted evidence and reports |
| `-max-upload-mb` | `TRACEFALL_MAX_UPLOAD_MB` | `2048` | Maximum single archive upload size (MiB) |
| — | `TRACEFALL_AUTH` | `off` | Enable local authentication (`on` required for non-loopback) |
| — | `TRACEFALL_EVIDENCE_ROOTS` | *(unrestricted on loopback)* | Comma-separated allowlist for local-path ingestion |
| — | `TRACEFALL_CUSTOM_RULES_DIR` | — | Optional directory of custom declarative YAML detection rules |
| — | `TRACEFALL_VOLATILITY` | — | Optional path to Volatility 3 `vol` binary |
| — | `TRACEFALL_CHROME` | — | Optional path to Chrome/Chromium for PDF report rendering |

Optional BYO LLM review settings (`TRACEFALL_LLM_*`) are documented in [docs/llm-integration.md](docs/llm-integration.md).

---

## HTTP API

All API routes live under `/api` (full schemas in [ARCHITECTURE.md](ARCHITECTURE.md)):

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
make run        # run locally on 127.0.0.1:8080
make build      # compile ./bin/tracefall
make test       # go test ./...
make test-race  # go test -race ./...
make clean      # remove ./bin (never touches DB or data/)
```

JavaScript UI tests (`TestUI_*` in `internal/api`) run automatically when `node` is in `PATH`; set `TRACEFALL_REQUIRE_NODE=1` (enabled in CI) to enforce them:

```bash
TRACEFALL_REQUIRE_NODE=1 go test -timeout 25m ./...
```

---

## Project Layout

```text
cmd/tracefall/          CLI & HTTP server entrypoint (serve, analyze, verify-report, memory-symbols)
internal/model/         normalized event, finding, correlation, and case domain types
internal/parsers/       144 artifact parser packages (Windows, macOS, Linux, Cloud, Mobile, Network, Memory)
internal/pcap/          pure-Go PCAP/PCAPNG & protocol dissectors (HTTP/1-2, TLS, SMB2, MySQL, USB HID, ...)
internal/payload/       static deobfuscation & binary/script triage helpers
internal/detect/        319 deterministic detection rules & custom YAML rule engine
internal/correlate/     cross-artifact correlation engine (process, activity, credential, service, host, clock)
internal/attck/         MITRE ATT&CK technique registry (224 techniques)
internal/store/         pure-Go SQLite persistence layer
internal/api/           HTTP API, pipeline orchestration, sandboxed ingestion & report builders
internal/web/           embedded static dashboard (HTML/CSS/vanilla JS, Light & Dark themes)
testdata/synthetic_case bundled multi-artifact triage dataset for testing & demos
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

## Design Boundaries

- **No built-in TLS**: Tracefall speaks plain HTTP; deploy behind a TLS reverse proxy on shared networks.
- **Team-scoped access model**: Roles separate analysis from administration/deletion rather than per-case ACLs ([docs/security.md](docs/security.md)).
- **No password cracking**: Credential hashes and DPAPI metadata are audited/extracted for forensic investigation, never cracked.
- **Deterministic core**: Optional AI review and VirusTotal enrichment are fail-closed and never part of deterministic detection or correlation.

---

## License

MIT — see [LICENSE](LICENSE).
