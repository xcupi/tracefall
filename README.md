# Tracefall

[![CI](https://github.com/xcupi/tracefall/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xcupi/tracefall/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/Go-1.26.7%2B-007d9c?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Tracefall is a self-hosted workspace for digital forensics and incident response.** Bring logs, disk images and packet captures into one case, reconstruct the timeline and follow a finding back to its supporting records.

Use the embedded dashboard for interactive review or the CLI for repeatable analysis. Detection and correlation run locally without an AI provider. Tracefall stores cases in SQLite and serves the dashboard from the Go binary.

[Quick start](#quick-start) · [Dashboard tour](docs/screenshots/README.md) · [Evidence types](#evidence-types) · [Deployment](docs/deployment.md) · [Analyst guide](docs/analyst-workflow.md) · [API](#api)

[![Tracefall case overview in light mode, with separate severity counts for findings and investigations and a list of priorities](docs/screenshots/case-overview.png)](docs/screenshots/README.md)

*Workstation triage, a [synthetic case](testdata/synthetic_case/). The screenshot shows a local, single-operator session. [Dark mode](docs/screenshots/case-overview-dark.png) · [Mobile view](docs/screenshots/case-mobile.png)*

## Quick start

Use [Go 1.26.7 or later](go.mod) to build from source. The module suggests Go 1.26.9. No frontend build or external database is required.

```sh
git clone https://github.com/xcupi/tracefall.git
cd tracefall
go build -o ./bin/tracefall ./cmd/tracefall
```

### Explore the dashboard

```sh
./bin/tracefall -host 127.0.0.1 -port 8080
```

Open `http://127.0.0.1:8080`. By default, the server writes `tracefall.db` and `data/` in the working directory. Use a private directory and a fresh database for demonstrations.

1. Zip the **contents** of [`testdata/synthetic_case/`](testdata/synthetic_case/), preserving subdirectories. On a system with `zip`, run this from the repository root in a second terminal:

   ```sh
   (cd testdata/synthetic_case && zip -qr ../../workstation-input.zip .)
   ```

2. Choose **New Case**, name the case and leave AI disabled. Open **Evidence → Add Evidence** and upload `workstation-input.zip` with **Automatic analysis** enabled.
3. Check **Evidence** before interpreting results. In this sample, five of six files produce events. The remaining file is the sample README.
4. In **Findings**, open **Reason & evidence** for the logon finding. Compare the four failures with the following success. The sequence alone does not establish who signed in.

### Run the same sample from the CLI

No server or input ZIP is needed. The CLI uses a temporary workspace by default, so this run does **not** create a case in the dashboard.

```sh
./bin/tracefall analyze --evidence ./testdata/synthetic_case \
  --case "Workstation triage" --out ./workstation.zip --html ./workstation.html
./bin/tracefall verify-report ./workstation.zip
```

The sample run shown here imported **5 sources** and produced **19 events, 10 findings, 10 correlations and 3 investigations**. Results can change with the rule set. Repeat `--evidence` to analyze related collections together, or add `--json` for a machine-readable summary.

`verify-report` checks five files against the SHA-256 manifest in the ZIP. It does not authenticate the author or prove that the original acquisition was complete. Keep a trusted copy of the bundle digest separately. [Report contents and limits](docs/forensic-report.md)

## Investigate a case

| Question | Where to look |
| --- | --- |
| Did all the evidence make it in? | [Evidence](docs/screenshots/evidence.png) shows source status and import outcomes. Check [integrity and provenance](docs/evidence-integrity.md) before relying on a record. |
| What happened around a given time? | Filter the [Timeline](docs/forensic-search.md) by time and source. Use `Ctrl+K` or `Cmd+K` for [Quick Search](docs/screenshots/quick-search.png) across the case. |
| Why did a rule fire? | Open the [finding](docs/screenshots/findings-provenance.png), inspect the severity rationale and follow the supporting events to their raw records when available. |
| Which observations belong together? | Review [Investigations](docs/screenshots/investigation.png) and [Activity Chains](docs/screenshots/activity-chains.png). Time order and shared identifiers are leads, not proof of causation. |
| How does the activity map to ATT&CK? | [Technique cards](docs/screenshots/attack.png) link back to findings. A technique may appear under more than one tactic. The count is not a measure of detection coverage. |
| What did the analyst conclude? | Record status, notes and tags separately from engine severity. Check [Audit History](docs/screenshots/audit-history.png) for recorded actions and chain verification. |

[![Dark timeline with time controls, filters and normalized events from the synthetic Windows collection](docs/screenshots/timeline-view.png)](docs/screenshots/timeline-view.png)

[Browse the full dashboard tour →](docs/screenshots/README.md)

## Evidence types

These are examples, not a guarantee that every version, partition or record will parse. Review skipped files, warnings and failed imports for each collection.

| Source | Examples and reading |
| --- | --- |
| Endpoint artifacts | [Windows events, Registry, Prefetch and scheduled tasks](docs/windows-artifacts.md), [native files](docs/native-artifacts.md), Linux system and authentication logs, macOS activity records |
| Collections and images | KAPE ZIPs, [AD1 logical images](docs/ad1-ingestion.md), [raw, E01, VHD, VHDX and VMDK](docs/disk-images.md). A separate [NTFS inspection tool](cmd/tracefall-inspect/) inventories and exports selected streams. |
| Network and infrastructure | [PCAP and PCAPNG](internal/pcap/), DNS, HTTP and TLS metadata, cloud audit logs, [container and application logs](docs/container-grafana-forensics.md) |
| Memory | [Native scanning and optional Volatility 3 analysis](docs/memory-analysis.md). Available results depend on the image, plugins and symbols. |
| Databases | [SQL Server logs and traces](docs/sql-server-forensics.md). Native Extended Events decoding uses an [optional offline reader](tools/mssql-xe-reader/). |
| Photos | [Photo Map](docs/photo-map.md) plots embedded GPS coordinates on a local map and distinguishes files without coordinates. |

Find additional examples in the [scenario collection](testdata/scenarios/), [native artifact samples](testdata/native_samples/) and [AD1 sample](testdata/ad1_samples/).

## Reports

**Export** offers case JSON, timeline and findings CSVs, indicators in CSV, text or STIX JSON, and reports in HTML, PDF or ZIP. PDF rendering requires Chrome or Chromium. Reports can contain sensitive records and analyst notes. Restrict access to the output directory.

## API

For API integrations, start with the [upload and job protocol](docs/pipeline.md) and the [registered routes](internal/api/handlers.go). These read endpoints are useful for following a case:

| Request | Returns |
| --- | --- |
| `GET /api/healthz` | Server health |
| `GET /api/cases/{id}` | Case and analysis summary |
| `GET /api/cases/{id}/timeline` | Timeline page |
| `GET /api/cases/{id}/findings/{findingID}` | Finding and supporting evidence |
| `GET /api/cases/{id}/report.zip` | Report bundle with manifest |

## Deployment and privacy

- **One operator:** loopback is the default. Authentication is off by default there, so other processes on the same machine may have access. Set `TRACEFALL_EVIDENCE_ROOTS` to restrict which server paths can be ingested.
- **Shared server:** require authentication and HTTPS. Configure native TLS or use a trusted TLS proxy. Roles separate analyst and administrator actions, not access to individual cases. Read the [deployment guide](docs/deployment.md) and [security model](docs/security.md) before sharing a server.
- **Optional services:** local analysis needs neither VirusTotal nor an LLM. Check server configuration, case permissions and what a request will send in [Outside services](docs/screenshots/outside-services.png). Treat [AI summaries](docs/llm-integration.md) and [case reviews](docs/ai-case-review.md) as drafts, not evidence.

## Development

The dashboard lives in [`internal/web/static/`](internal/web/static/). Rebuild the Go binary after editing embedded files. Node.js is used for UI checks, not for serving the application. The [CI workflow](.github/workflows/ci.yml) uses Node.js 22 and Linux with bubblewrap.

```sh
node --check internal/web/static/app.js
go vet ./...
TRACEFALL_REQUIRE_NODE=1 go test -count=1 -timeout 25m ./...
```

[Add a parser](docs/adding-parsers.md) · [Detection engine](docs/detection-engine.md) · [Custom YAML rules](docs/custom-rules.md) (`TRACEFALL_RULES_DIR`) · [Correlation engine](docs/correlation-engine.md) · [All documentation](docs/)

## License

[MIT](LICENSE). Optional third-party tools and libraries have their own license terms.
