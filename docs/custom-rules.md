# Custom Declarative Detection Rules

Tracefall supports loading operator-supplied declarative detection rules at startup without recompiling the binary or adding external dependencies. Custom rules run alongside Tracefall's built-in deterministic rules, participate in SQL `EventFilter` pushdown, produce deterministic `StableID` findings, and are explicitly labelled as `custom` in the rule catalog and forensic report Appendix B.

## Enabling Custom Rules

Pass `--rules-dir` on the command line or set the `TRACEFALL_RULES_DIR` environment variable (the CLI flag takes precedence):

```bash
tracefall --rules-dir /etc/tracefall/rules.d
```

```bash
TRACEFALL_RULES_DIR=/etc/tracefall/rules.d tracefall
```

Tracefall walks the configured directory in deterministic lexical order and loads all `.yaml`, `.yml`, and `.json` files. Non-rule files (such as `README.md`) and hidden dotfiles or hidden directories are ignored.

**Fail-fast startup validation:** If `--rules-dir` does not exist, is unreadable, or contains any invalid rule file, schema error, malformed regex, or rule ID collision, Tracefall refuses to start with a clear diagnostic error rather than silently dropping broken rules.

## Supported Formats

Custom rules may be authored in:

- **YAML** (`.yaml`, `.yml`): Single rule document, multi-document stream separated by `---`, a `rules:` list wrapper, or a top-level list of rule objects. Tracefall uses a bounded, zero-dependency in-repo declarative YAML subset parser supporting mappings, lists, quoted/unquoted scalars, inline flow lists (`[]`), multiline block scalars (`|`, `>`), and `#` comments (anchors/aliases are intentionally disallowed).
- **JSON** (`.json`): Single rule object (`{...}`), a JSON array of rule objects (`[...]`), or a pack object (`{"rules": [...]}` with optional `name`, `description`, and `version` fields).

## Rule Schema

### YAML Example

```yaml
id: custom-suspicious-rclone-exfil
title: Rclone Cloud Exfiltration Command
description: Detects rclone invocation copying data to external remote storage.
severity: high            # critical | high | medium | low
confidence: medium        # high | medium | low
attack_techniques:
  - T1567.002
event_types:
  - process_create
  - powershell_history_command
artifact_types: []        # optional
threshold: 1              # optional minimum matching events per (host, rule) group; default 1
match:                    # ALL listed match clauses must match (AND); values within a clause are OR
  process_name|endswith:
    - rclone.exe
    - rclone
  command_line|contains:
    - copy
    - sync
    - mega
exclude:                  # optional; if ANY exclude clause matches, the event is skipped
  user|equals:
    - backup-svc
```

### Multi-Document YAML Example

```yaml
---
id: custom-rclone-copy
title: Rclone Data Transfer Observed
description: Detects rclone transfer commands in process creation logs.
severity: high
confidence: medium
attack_techniques:
  - T1567.002
event_types:
  - process_create
match:
  process_name|endswith:
    - rclone.exe
    - rclone
  command_line|contains:
    - copy
    - sync
---
id: custom-suspicious-egress-port
title: Repeated Outbound Connections to Non-Standard TLS Port
description: Detects repeated outbound connections to port 8443 over TCP.
severity: medium
confidence: low
attack_techniques:
  - T1071.001
event_types:
  - network_connection
threshold: 3
match:
  dest_port|equals:
    - 8443
  protocol|equals:
    - tcp
```

### JSON Pack Example

```json
{
  "name": "exfil-pack",
  "version": "1.0",
  "rules": [
    {
      "id": "custom-7z-archive-staging",
      "title": "Archive Tool Staging Sensitive Directory",
      "description": "Detects 7-Zip archiving files under a temporary or public staging path.",
      "severity": "medium",
      "confidence": "medium",
      "attack_techniques": ["T1560.001"],
      "event_types": ["process_create"],
      "match": {
        "process_name|endswith": ["7z.exe", "7za.exe"],
        "command_line|regex": ["\\ba\\b.*(temp|public|programdata)"]
      },
      "exclude": {
        "user|equals": ["backup-svc"]
      }
    }
  ]
}
```

## Schema Fields

| Field | Required | Description |
|---|---|---|
| `id` | Yes | Unique rule identifier matching `^[a-z0-9][a-z0-9._-]{2,80}$`. Cannot collide with any built-in rule ID or another custom rule ID. |
| `title` | Yes | Short human-readable title used on findings and in report Appendix B. |
| `description` | Yes | Concise statement of what the rule observes. |
| `basis` | No | Optional analyst rationale explaining why the severity/confidence level was chosen. Prefixed with `Custom declarative rule:` in explanations and Appendix B. |
| `severity` | Yes | One of `critical`, `high`, `medium`, `low`. |
| `confidence` | Yes | One of `high`, `medium`, `low`. |
| `attack_techniques` | No | List of MITRE ATT&CK technique IDs matching `^T\d{4}(\.\d{3})?$`. |
| `event_types` | Conditional | Normalized `event_type` values this rule inspects (e.g. `process_create`, `network_connection`). |
| `artifact_types` | Conditional | Normalized `artifact_type` values this rule inspects (e.g. `windows_event_log`, `powershell_history`). |
| `all_events` | No | Defaults to `false`. At least one `event_types` or `artifact_types` entry is required unless `all_events: true` is set explicitly. |
| `threshold` | No | Minimum number of matching events per `(host, rule)` group required to emit a finding. Defaults to `1`; must be `>= 1`. |
| `match` | Yes | Non-empty map of `field` / `field\|op` clauses to one or more target values. All clauses must match (logical AND); values within a single clause are logical OR. |
| `exclude` | No | Optional map of `field` / `field\|op` clauses. If **any** exclude clause matches an event, that event is skipped. |

## Supported Event Fields

| Field | Normalized Event Source |
|---|---|
| `event_type` | `Event.EventType` |
| `artifact_type` | `Event.ArtifactType` |
| `host` | `Event.Host` |
| `user` | `Event.User` |
| `process_name` | `Event.ProcessName` |
| `process_path` | `Event.ProcessPath` |
| `parent_process` | `Event.ParentProcessName` |
| `parent_process_path` | `Event.ParentProcessPath` |
| `command_line` | `Event.CommandLine` |
| `file_path` | `Event.FilePath` |
| `registry_path` | `Event.RegistryPath` |
| `provider` | `Event.Provider` |
| `event_id` | `Event.EventID` (formatted as base-10 string when non-zero) |
| `source_ip` | `Event.NetworkSource` |
| `dest_ip` | `Event.NetworkDest` |
| `dest_port` | `Event.NetworkDestPort` (formatted as base-10 string when non-zero) |
| `source_port` | `Event.Extra["source_port"]` |
| `protocol` | `Event.Extra["protocol"]` |
| `extra.<key>` | `Event.Extra["<key>"]` |

## Supported Match Operators

Clauses use the syntax `field`, `field|op`, `field|cs`, or `field|op|cs`.

- Default operator (when omitted): `equals`.
- Default case handling: **case-insensitive** unless the `|cs` suffix is present.

| Operator | Semantics |
|---|---|
| `equals` | Exact string equality (case-insensitive by default; case-sensitive with `\|cs`). |
| `contains` | Substring match. |
| `startswith` | Prefix match. |
| `endswith` | Suffix match. |
| `regex` | Go RE2 regular expression (`regexp.Compile`). Guaranteed linear-time execution (immune to catastrophic backtracking / ReDoS), compiled once at load time, maximum 512 bytes per pattern. |

## Safety & Forensic Integrity Guardrails

1. **No built-in rule shadowing:** Custom rules cannot reuse the ID of any built-in Tracefall rule or duplicate another custom rule ID.
2. **Strict load-time validation:** Unknown schema fields, invalid severities/confidences, malformed ATT&CK IDs, invalid operators/fields, empty match clauses, and invalid regexes fail immediately at startup.
3. **Bounded resources:** Each rule file is capped at 2 MiB, regex patterns are capped at 512 bytes, YAML nesting is capped at 16 levels, and a rules directory may load at most 500 custom rules.
4. **Automatic SQL `EventFilter` pushdown:** Every custom rule implements `Inputs() model.EventFilter`. Requiring `event_types` or `artifact_types` (unless `all_events: true` is explicitly declared) prevents accidental case-wide full-table scans on large cases while leveraging Tracefall's composite SQLite indexes.
5. **Deterministic output & StableIDs:** Matching events are grouped deterministically by `(host, rule.ID)`, sorted by `(timestamp, event_id)`, and assigned content-derived `StableID` finding identifiers identical to built-in rules.
6. **Report transparency:** Custom rules are tagged with `source: "custom"` in the severity model catalog (`/api/severity-model`), in finding explanations, and in **Appendix B** of generated forensic reports (`report.html` / PDF) so examiners can always distinguish custom operator rules from built-in Tracefall detections.
