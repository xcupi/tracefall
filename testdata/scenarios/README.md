# Synthetic investigation scenarios

Each directory isolates one behavior so you can check what the parser,
detection rules and correlation engine contribute. The records are fictional
and deliberately small. They are not a throughput benchmark.

Run the [API checks](../../internal/api/phase4_scenarios_test.go) for scenarios
B through G from the repository root:

```sh
go test -count=1 ./internal/api -run '^TestScenario[B-G]_'
```

| Case | Input | What to look for |
| --- | --- | --- |
| A | [Workstation triage](../synthetic_case/) | Compare process, network and persistence records across several artifact types. |
| B | [Logons](b_brute_force/) | Four failed logons followed by a successful one. |
| C | [Scheduled task](c_scheduled_task_persistence/) | A task that references PowerShell under a user profile. |
| D | [Run key](d_registry_run_key_persistence/) | An autostart entry referring to an executable in AppData. |
| E | [Service installation](e_suspicious_service/) | Event 7045 with a binary in a user-writable location. |
| F | [PowerShell activity](f_powershell_download/) | An encoded command and a subsequent connection, without an Office parent. |
| G | [Routine administration](g_benign_admin_activity/) | A negative control with remote logons, software installation and scheduled maintenance. |

For a manual comparison, load each directory in a **separate case**. Importing
them together lets the engine correlate records across scenarios.

The negative control should still produce observations. Its test rejects a
finding that combines **high confidence** with **high or critical severity**.
Zero findings would not demonstrate that the input was processed. See the
[detection engine](../../docs/detection-engine.md) for the rule model.
