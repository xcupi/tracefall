# Synthetic workstation case

**Test data only.** These records describe a fictional Windows workstation.
They were written for Tracefall, not collected from a device. No executable
payload is needed to reproduce the timeline.

## Try the case

From the repository root, after [building Tracefall](../../README.md#quick-start):

```sh
./bin/tracefall analyze --evidence ./testdata/synthetic_case \
  --case "Workstation triage" --out ./workstation.zip
./bin/tracefall verify-report ./workstation.zip
```

For the dashboard, create a case and upload a ZIP containing this directory's
contents. Keep the subdirectories intact. **Evidence** should list six files:
five supported artifacts and this README. The README is intentionally
unsupported. Its presence in the inventory does not mean it produced an event.

## What to check

| Source | Question to investigate |
| --- | --- |
| [EvtxECmd](EvtxECmd/) | Which process started PowerShell? Which events show a network connection? |
| [PECmd](PECmd/) | Which recorded execution times corroborate the process events? |
| [RECmd](RECmd/) | What does the Run key reference? |
| [Tasks](Tasks/) | How does the unusual task differ from the maintenance task? |

Search for `powershell` with **Ctrl+K** or **Cmd+K**. Compare the process
records with the task and registry entries. A separate series of failed
logons followed by a success is also present. Proximity in time alone does
not connect those logons to the process activity.

See the [fixture maintenance notes](../../docs/adding-parsers.md#regenerating-or-extending-the-synthetic-test-dataset)
before adding files. Tests depend on the inventory.
