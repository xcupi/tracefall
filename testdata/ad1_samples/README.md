# AD1 ingestion sample

`DiskDrigger.ad1` is a synthetic AD1 v4 container. The
[Go fixture writer](../../internal/ad1/ad1gen/) generated the image; it is
not a device acquisition or an export from FTK Imager. It exercises the
[AD1 reader](../../internal/ad1/) with compressed entries and stored metadata.

## Inspect the collection

In a new case, open **Evidence → Add Evidence** and select the AD1 file itself.
For a selective import, turn off automatic analysis before submitting. Compare
the listed entries with the inventory below, then inspect the internal paths
on the imported records.

Declared root: `C:\Users\jdoe\Desktop\DiskDrigger`. Contents:

| Path (inside the AD1) | Artifact | Supported |
|---|---|---|
| `EvtxECmd/20260115_090000_EvtxECmd_Output.csv` | Windows Event Log (EvtxECmd) | yes |
| `PECmd/20260115_090000_PECmd_Output.csv` | Prefetch (PECmd) | yes |
| `RECmd/20260115_090000_RECmd_Batch_RunKeys_Output.csv` | Registry Run key (RECmd) | yes |
| `README.txt` | -- | no (deliberately unsupported, to exercise "visible but unselectable") |

The event sequence mirrors the [workstation case](../synthetic_case/).
The unsupported text file is intentional: discovery should list it without
offering it for import as an artifact.

The Prefetch and registry exports include hashes supplied by the container.
Keep **reported acquisition metadata** separate from a digest computed during
import. Neither validates who acquired the original evidence. See
[AD1 ingestion](../../docs/ad1-ingestion.md) and
[evidence integrity](../../docs/evidence-integrity.md).
