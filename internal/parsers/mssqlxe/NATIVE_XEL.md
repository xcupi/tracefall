# Native SQL Server Extended Events reader

Binary `.xel` files use the pure-Go streaming reader by default (`New()` / `NewNative()`). It needs neither .NET nor bubblewrap inside the parser. The normal Tracefall parse worker still provides process limits/isolation; the native parser does **not** claim its own sandbox. Explicit XML/CSV/JSONL exports retain the existing export parser. Binary `.sqlaudit` support is unchanged.

`TRACEFALL_MSSQL_XEL_ENGINE=xelite` explicitly selects the existing external adapter with its normal runtime, reader and sandbox requirements. Unknown engine values fail closed. There is no automatic fallback from a failed native parse to another engine.

## Bounds and coverage

- Buffer, record, metadata and string lengths are checked before indexing/allocation. Malformed, truncated, unsupported and checksum-invalid input fails; no complete final row is produced for an unsuccessful dump.
- Streaming uses batches of at most 128 events, with a 1 MiB raw-data flush threshold. One oversized bounded record may exceed that threshold. The collecting API retains its 10,000-record cap and refuses partial success. Use streaming imports for large sessions.
- The worker retains its default 1 GiB whole-source output limit. All 30 available real-case files pass with that limit, but this is not a guarantee for every possible session. A larger or more verbose capture can still return an explicit output-limit error.
- XEL buffer checksums cover only the last up-to-1,024 bytes of the buffer data, matching the observed XELite check. They are **not** full-payload integrity checks. Streaming records the source SHA-256 and rehashes the source after parsing to reject changes during the read.
- The format implementation was derived by static/black-box analysis and checked against XELite 2024.2.5.1 for these samples. This is not a claim of universal SQL Server/XEL version compatibility. Non-default timestamp frequencies are disclosed as unvalidated.
- `ParseCoverage` explicitly distinguishes validated EOF from partial output. A consumer must honor worker/parser errors and must not treat previously delivered batches as a complete source.

## Verification

```sh
go test ./internal/parsers/mssqlxe/... -count=1
go test ./internal/parsers/mssqlxe/... -race -count=1
TRACEFALL_XEL_PARITY_MANIFEST=/absolute/parity-manifest.jsonl \
  go test ./internal/parsers/mssqlxe -run '^TestNativeXELParityWithXELiteOnRealFiles$' -v -count=1
TRACEFALL_XEL_E2E_WORKER=/absolute/tracefall \
TRACEFALL_XEL_E2E_FILE=/absolute/capture.xel \
TRACEFALL_XEL_E2E_EVENTS=370440 \
  go test ./internal/parsers/mssqlxe -run '^TestNativeXELThroughRealParseWorker$' -v -count=1
```

The real parity manifest supplies `label`, `bin`, `gt` and `sha256`. Five sample classes are required: telemetry, managed backup, setup-bootstrap, large system health and SQLDIAG. Every event's identity, timestamp, offsets, size, field/action keys, types and values are compared, including the complete final record count and source hash. Real evidence must never be committed to this repository; only the synthetic fixture and its official-reader output are committed artifacts.

The static case summarizer in `tools/xel-analysis/` consumes reader protocol JSONL as data. It hashes inputs, requires contiguous event ordinals and a matching complete final count, reads to actual EOF, and retains counts without presentation caps. Its SQL keyword results are literal **pivots**, not proof of execution, maliciousness, or absence of activity. It does not evaluate SQL/XML or resolve/contact any address.
