# Tracefall dashboard tour

[Quick start](../../README.md#quick-start) · [Analyst guide](../analyst-workflow.md) · [Security model](../security.md)

These screenshots show the embedded dashboard running locally with **Auto** theme in light and dark environments. The workstation case uses the [synthetic Windows collection](../../testdata/synthetic_case/). The accounts, hostnames and Windows paths belong to the sample. The photo case uses separately generated JPEGs. No external provider was configured.

**Follow one lead:** [Overview](#overview) → [Evidence](#evidence) → [Timeline and search](#timeline-and-search) → [Findings](#findings) → [Investigations and activity chains](#investigations-and-activity-chains) → [ATT&CK](#attck)

## Overview

The case list shows the analyst's priority and workflow status. Inside a case, check when analysis last ran before relying on a result.

[![All Cases with workstation and photo metadata examples](all-cases.png)](all-cases.png)

Findings and investigations have separate severity counts. In this case, two investigations are critical even though no individual finding is critical.

[![Overview with severity counts, evidence coverage and priority investigations](case-overview.png)](case-overview.png)

[Dark overview](case-overview-dark.png) · [Narrow screen](case-mobile.png)

## Evidence

The collection contains six files. Five imported successfully; the sixth is the README. Compare discovery and import status before assuming that an absent event rules anything out.

[![Evidence inventory with per-source status and provenance controls](evidence.png)](evidence.png)

## Timeline and search

Use the [timeline filters](../forensic-search.md) to narrow the event list. The timestamps here are displayed in UTC.

[![Dark timeline with event filters and source rows](timeline-view.png)](timeline-view.png)

Press **Ctrl+K** or **Cmd+K** inside the case and search for `powershell`. Follow a result to the relevant record or finding.

[![Quick Search results for powershell in the workstation case](quick-search.png)](quick-search.png)

## Findings

Open **Reason & evidence**. Here, the rule matched four failed logons followed by a success. Inspect the five supporting records before accepting or dismissing that interpretation. The analyst's decision stays separate from the engine rating.

[![Expanded logon finding, severity explanation, analyst assessment and five supporting events](findings-provenance.png)](findings-provenance.png)

## Investigations and activity chains

An investigation groups related observations. Start with its assessment, then inspect the findings and events behind it.

[![Investigation detail with supporting evidence and analyst controls](investigation.png)](investigation.png)

**Activity Chains** puts related steps in order. A sequence can suggest where to look next without proving that one event caused another.

[![Activity Chains with ordered observations and links to supporting events](activity-chains.png)](activity-chains.png)

## ATT&CK

The same technique can appear under several tactics. Open a card to review the associated findings rather than treating the number of cards as the number of unique techniques.

[![Dark ATT&CK view showing nine distinct techniques across seven tactics](attack.png)](attack.png)

## Photo Map

The separate photo collection contains seven generated images. Six include GPS coordinates and two share a position. The image without coordinates has no marker. [How the map interprets EXIF data](../photo-map.md)

[![Local map with grouped GPS markers and the selected photo's metadata](photo-map.png)](photo-map.png)

## Audit History

**Verify Audit Chain** checks the stored hash links. This example has nine verified entries. Unchained entries, if present, are reported separately. The local operator label is not an authenticated identity. [Verification limits](../security.md#hash-chain-on-audit_log)

[![Audit verification result and nine recorded actions in the synthetic case](audit-history.png)](audit-history.png)

## Outside services and settings

**Outside services** shows what this case permits. A policy change alone does not send evidence. Review the destination and data before approving a request.

[![Case sharing set to none, with VirusTotal unavailable](outside-services.png)](outside-services.png)

**Settings → Integrations** controls server configuration. Neither provider is required for the workflow above. [Deployment settings](../deployment.md) · [AI review limits](../ai-case-review.md)

[![Server integration settings with both providers unconfigured](integrations.png)](integrations.png)
