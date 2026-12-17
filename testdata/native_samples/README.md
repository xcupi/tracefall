# Native Windows artifact samples

These synthetic files exercise the native readers without a Windows host.
They include valid records, intentionally damaged files and untimed history.
Use this collection to check how Tracefall reports partial or failed imports,
not to measure completeness on real devices. For a clean first run, use the
[workstation case](../synthetic_case/) instead.

## Files

| File | What it is |
|---|---|
| `Security.evtx` | Valid EVTX. Four failed logons (4625), a success (4624), a privileged logon (4672), explicit-credential use (4648), and a service install (7045). |
| `Sysmon.evtx` | Valid EVTX. Sysmon 11 (file create), 1 (process create), 22 (DNS), 3 (network connect), 13 (registry set to a Run key). |
| `SYSTEM` | Valid REGF hive. Machine name `WKSTN-042` under `ControlSet001\Control\ComputerName`, plus a service `ImagePath` in a user-writable directory. |
| `SOFTWARE` | Valid REGF hive. One of each remaining persistence location: Run, Winlogon `Userinit`, IFEO `Debugger`, `AppInit_DLLs`. |
| `NTUSER.DAT` | Valid REGF hive. Per-user `Run` and `RunOnce` entries. |
| `Broken.evtx` | **Deliberately damaged**: a valid EVTX whose first chunk fails its CRC. Exercises partial recovery — the reader must skip that chunk, keep the rest, and report the failure. |
| `Truncated.dat` | **Deliberately damaged**: a hive cut off at 2500 bytes, before its bins data. Must be rejected cleanly. |
| `UPDATE.EXE-0BADF00D.pf` | Valid uncompressed SCCA Prefetch. Several retained execution times, so the parser emits one event per recorded run rather than one per file. |
| `EDGE.EXE-11111111.pf` | **Deliberately unreadable**: a MAM Prefetch header with an undecodable compressed stream. This is a damaged sample, not a blanket limitation on compressed Prefetch. |
| `ConsoleHost_history.txt` | PSReadLine console history. Records no timestamps at all, so its events carry no recorded time. Do not infer one from the file modification time. |
| `History` | Valid Chromium history database (SQLite, tables `urls` + `visits`, WebKit epoch). Also the fixture proving parsing never mutates evidence: it is copied, with any sidecars, before SQLite opens it. |
| `places.sqlite` | Valid Firefox history database (SQLite, tables `moz_places` + `moz_historyvisits`, Unix-microsecond epoch). |

## Check the readers

From the repository root:

```sh
go test -count=1 ./internal/evtx ./internal/regf ./internal/prefetch
```

In **Evidence**, compare each source's status with its imported event count.
An unreadable source is different from a successfully parsed file that yielded
no events. Check the uncompressed and damaged Prefetch files separately.

## Regeneration

The [sample generator](../../internal/nativegen/) uses the same
[EVTX](../../internal/evtx/evtxgen/) and [Registry](../../internal/regf/regfgen/)
writers as the reader tests. To deliberately rewrite the generated samples,
run this in a clean working tree and inspect the resulting diff:

```sh
go test -count=1 ./internal/nativegen -run '^TestGenerateSamples$' -write-samples
git diff --stat -- testdata/native_samples
```

Generated structures test specific reader behavior, not every variant used by
Windows providers. See [native artifact coverage](../../docs/native-artifacts.md).
