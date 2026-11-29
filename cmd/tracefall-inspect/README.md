# tracefall-inspect (Linux)

Read-only native NTFS image metadata, named-record inventory, and selected exports.
Uses image.FindSegments/Open, partition.Read, ntfsvol.Open/AsVolume and fsvol.Volume.
Does not mount, execute, repair or write evidence. Does not call image.Verify.

```
go build -o /path/to/tracefall-inspect ./cmd/tracefall-inspect
tracefall-inspect -image /evidence/host.E01 -partition 1 -output /results/new-inspection
tracefall-inspect -image /evidence/host.E01 -partition 1 -output /results/new-export -inventory=false -selection /results/selection.json -max-bytes 134217728
tracefall-inspect -image /evidence/host.E01 -partition 1 -output /results/new-sparse-export -inventory=false -selection /results/journal.json -sparse
```

Output directory must NOT exist, and its parents must already exist. Every output
path component is opened with Linux O_NOFOLLOW; symlink parents are refused.
Files use O_EXCL and generated flat names containing record/sequence/index, never
evidence-supplied paths. Directories are 0700, files 0600. Failed partial exports
are removed; cleanup failures are included in the manifest. Existing files are
never overwritten.

Selection JSON (maximum 4 MiB; unknown fields/trailing JSON rejected):

```json
{"records":[42,53705],"paths":["/Windows/System32/config/SYSTEM"],"prefixes":["/ProgramData/Microsoft/Windows Defender/Support"]}
```

Selectors are ORed, exact paths are case-sensitive, prefixes honor a slash
boundary. Root prefix `/` selects everything. All streams of selected files are
exported, including named streams; directories are not exported. A selected
record encountered as a directory is considered matched without content.
Missing selectors and failed exports give a nonzero process exit after recording
errors. Over-cap streams are rejected, never silently truncated. Default cap is
64 MiB per stream. LZNT1, WOF (WofCompressedData), and EFS content are explicitly
unsupported.

## Outputs and coverage

- `metadata.json`: absolute source segment paths, sizes, modification times;
  container metadata/stored acquisition hashes; partition table/chosen index;
  NTFS geometry/warnings; `whole_image_verification: "NOT performed"`.
- `inventory.jsonl` (default enabled): every named base record returned by native
  NTFS Walk, with `InUse`, `Orphan`, explicit `deleted`, record/sequence, resolved
  path, attributes, timestamps and stream flags/sizes. This is not a full hard-link
  alias inventory, raw record dump, VSS enumeration, or unallocated carving.
- `summary.json`: walk completed flag, exact emitted entry count, native WalkStats
  including corrupt count and the native reader's bounded corrupt-record sample.
  `complete` means the walk/output finished, NOT that corrupt records were decoded.
- `manifest.jsonl` with selection: source identity, record/seq/path/stream/size,
  copy byte count, generated output filename, SHA256 on successful full logical
  copy, and per-stream errors. This is source identity, not independently verified
  acquisition identity. Deleted clusters may have been overwritten.

## Sparse extent-only mode

`-sparse` truncates each output to its original logical size, then reads/writes
ONLY `Reader.AllocatedRanges()` at their original offsets, in fixed 128 KiB chunks.
Holes are neither read nor hashed. The cap applies to total allocated-copy bytes,
not logical size. Manifest `allocated_ranges` uses `[start,end)` logical offsets;
`extent_bytes_sha256` hashes their concatenated bytes in listed order and is NOT
a logical-stream hash. `sha256` is omitted and `logical_stream_sha256` explicitly
says `NOT performed (extent-only export)`. Local sparse-file holes read as zero.
Empty allocated-range lists can be omitted by JSON serialization. Avoid tools
that densify sparse files or hash logical holes; use range-aware readers/parsers.

## Tests

```
go test -race ./internal/imageinspect ./cmd/tracefall-inspect ./internal/image ./internal/partition ./internal/ntfsvol -count=1 -v
go vet ./internal/imageinspect ./cmd/tracefall-inspect
```

Tests include real libewf/mkntfs fixture inventory and independently recorded file
hashes, output traversal/symlink/overwrite rejection, bounded stream hashing,
short/error reads, caps, partial cleanup, WOF rejection, and sparse offset/hole
read exclusion. No production image verification is performed by this CLI.
