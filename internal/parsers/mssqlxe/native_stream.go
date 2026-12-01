package mssqlxe

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// XEL engine selection. The native pure-Go reader is the default. The
// external XELite helper stays available, explicitly, with
// TRACEFALL_MSSQL_XEL_ENGINE=xelite (it then needs its usual reader, runtime
// and bubblewrap configuration and fails closed without them; there is no
// silent fallback in either direction). Binary SQL Audit (.sqlaudit) is
// unchanged: it only has the external, experimental path.
const xelEngineEnv = "TRACEFALL_MSSQL_XEL_ENGINE"

// errXELEngine marks an unrecognised engine selection.
var errXELEngine = errors.New("mssqlxe: invalid " + xelEngineEnv + " (want native or xelite)")

// NativeParser is the .xel parser backed by the native reader. It embeds the
// export/XELite Parser for every non-binary path and adds bounded streaming.
type NativeParser struct {
	Parser
	invalidEngine bool
}

// New returns the Extended Events parser for the configured engine: the
// native streaming parser by default, the external XELite adapter when
// TRACEFALL_MSSQL_XEL_ENGINE=xelite. The value is read when the registry is
// built, so a server and its parse workers must agree on it.
func New() parsers.ArtifactParser {
	switch os.Getenv(xelEngineEnv) {
	case "xelite":
		return &Parser{}
	case "", "native":
		return &NativeParser{}
	}
	return &NativeParser{invalidEngine: true}
}

// NewXELite returns the external-reader adapter regardless of the environment.
func NewXELite() *Parser { return &Parser{} }

// NewNative returns the native-reader parser regardless of the environment.
func NewNative() *NativeParser { return &NativeParser{} }

// OwnSandbox is false: the native reader is ordinary bounded Go code and runs
// wherever the configured parse runner (and its isolation) puts it.
func (p NativeParser) OwnSandbox(string) bool { return false }

func isBinaryXEL(path string) bool { return strings.HasSuffix(strings.ToLower(path), ".xel") }

func (p NativeParser) Parse(path string) (parsers.ParseResult, error) {
	return p.ParseWithContext(path, parsers.ParseContext{})
}

// ParseWithContext collects a native read. It keeps the historic record cap:
// a file with more than maxRecords events fails explicitly (no partial
// success); the streaming path has no such cap.
func (p NativeParser) ParseWithContext(path string, c parsers.ParseContext) (parsers.ParseResult, error) {
	if !isBinaryXEL(path) {
		return p.Parser.ParseWithContext(path, c)
	}
	var out parsers.ParseResult
	cov, err := p.native(context.Background(), path, c, maxRecords, func(batch parsers.ParseResult) error {
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	if err != nil {
		return parsers.ParseResult{}, err
	}
	out.Coverage = cov
	return out, nil
}

// ParseStream streams native .xel records in bounded batches. Explicit
// exports keep their single-batch bounded parse.
func (p NativeParser) ParseStream(ctx context.Context, path string, c parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	if !isBinaryXEL(path) {
		r, err := p.Parser.ParseWithContext(path, c)
		if err != nil {
			return &model.ParseCoverage{RecordsFailed: 1, Notes: []string{"export did not parse; no records emitted"}}, err
		}
		cov := r.Coverage
		r.Coverage = nil
		if len(r.Events) > 0 || len(r.Raw) > 0 {
			if err = sink(r); err != nil {
				return cov, err
			}
		}
		return cov, nil
	}
	return p.native(ctx, path, c, 0, sink)
}

const (
	nativeBatchEvents = 128
	nativeBatchBytes  = 1 << 20
)

// native performs one bounded native read. limit > 0 caps the record count
// (collecting callers); 0 means stream without a record cap.
func (p NativeParser) native(ctx context.Context, path string, c parsers.ParseContext, limit int, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	emitted := 0
	cov := &model.ParseCoverage{EmittedEvents: &emitted}
	partial := func(err error) (*model.ParseCoverage, error) {
		cov.LimitReached = errors.Is(err, ErrXELLimit) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		if !cov.LimitReached {
			cov.RecordsFailed++
		}
		cov.Notes = append(cov.Notes, fmt.Sprintf("Native .xel read did not reach a validated end of file after %d records; emitted batches are PARTIAL coverage, not the file's content.", cov.RecordsRead))
		return cov, err
	}
	if p.invalidEngine {
		return partial(fmt.Errorf("%w: %v", ErrReaderUnavailable, errXELEngine))
	}
	path, err := cleanPath(path, false)
	if err != nil {
		return partial(err)
	}
	f, err := os.Open(path)
	if err != nil {
		return partial(err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return partial(err)
	}
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return partial(err)
	}
	hash := fmt.Sprintf("%x", h.Sum(nil))
	size := st.Size()
	var batch parsers.ParseResult
	batchBytes := 0
	flush := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		err := sink(batch)
		batch = parsers.ParseResult{}
		batchBytes = 0
		return err
	}
	rec := parsers.ParseResult{Coverage: &model.ParseCoverage{}}
	stats, err := readNativeXEL(ctx, f, size, func(row *xelRow) error {
		if limit > 0 && cov.RecordsRead >= limit {
			return xelLimit("more than %d records; the collecting path refuses partial success (use the streaming import)", limit)
		}
		raw := string(row.protocolJSON())
		rec.Events, rec.Raw = rec.Events[:0], rec.Raw[:0]
		p.append(&rec, c, row.fieldMap(), raw, xelTimestampText(row.Timestamp))
		cov.RecordsRead++
		if len(rec.Events) > 0 {
			cov.Mapped++
		} else {
			cov.Unmapped++
		}
		baseRef := "record:" + strconv.FormatInt(row.Ordinal, 10)
		for i := range rec.Events {
			e := rec.Events[i]
			if i == 0 {
				e.SourceReference = baseRef
			} else {
				e.SourceReference = baseRef + ":proc:" + strconv.Itoa(i)
			}
			rawEv := rec.Raw[i]
			rawEv.SourceReference = e.SourceReference
			e.Extra["sql_evidence_form"] = "native_xel_go"
			e.Extra["sql_source_sha256"] = hash
			e.Extra["sql_xe_start_offset"] = strconv.FormatInt(row.Start, 10)
			e.Extra["sql_xe_end_offset"] = strconv.FormatInt(row.End, 10)
			e.Extra["sql_xe_size"] = strconv.FormatInt(row.End-row.Start, 10)
			e.Extra["sql_xe_package"] = row.Package
			// The event UUID is in Raw; constant reader/isolation facts are kept
			// short because the worker's whole-source output cap is shared by
			// every event of a 100 MB system_health file.
			if row.RecordFlags != 0 {
				e.Extra["sql_xe_record_flags"] = strconv.FormatUint(uint64(row.RecordFlags), 16)
			}
			e.Extra["sql_reader"] = xelNativeReader
			e.Extra["sql_isolation"] = "parse worker"
			if id, seq := row.activity(); id != "" {
				e.Extra["sql_activity_id"] = id
				e.Extra["sql_activity_sequence"] = seq
			}
			if len(row.Notes) > 0 {
				e.Extra["sql_xe_decode_notes"] = strings.Join(row.Notes, "; ")
			}
			emitted++
			if e.Timestamp.IsZero() {
				cov.Undated++
			}
			batch.Events = append(batch.Events, e)
			batch.Raw = append(batch.Raw, rawEv)
		}
		batchBytes += len(raw)
		if len(batch.Events) >= nativeBatchEvents || batchBytes >= nativeBatchBytes {
			return flush()
		}
		return nil
	})
	if err == nil {
		err = flush()
	}
	if err != nil {
		return partial(err)
	}
	// The source must not have changed under the read.
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return partial(err)
	}
	h.Reset()
	if _, err = io.Copy(h, f); err != nil {
		return partial(err)
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != hash {
		return partial(xelErr("source changed during the read"))
	}
	cov.Notes = append(cov.Notes,
		fmt.Sprintf("Native .xel reader %s: complete read to validated end of file; %d records in %d buffers (%d metadata, %d event).", xelNativeReader, stats.Events, stats.Buffers, stats.MetadataBuffers, stats.EventBuffers),
		fmt.Sprintf("Buffer checksums verified on %d of %d buffers, the same check XELite makes; that checksum covers only the last 1 KiB of each buffer's data, so it is NOT content integrity. Structure, bounds and source SHA-256 are verified.", stats.ChecksumVerified, stats.Buffers),
		"Format derived black-box; decoded values validated against XELite 2024.2.5.1 on the case sample set only. An event session captures only what it was configured to capture, and ring/rollover files lose older events: no record is not absence of activity.")
	if stats.UnmappedValues > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("%d map/bitmap values (or bits) were not in the file's metadata and are rendered in decimal, as XELite renders them.", stats.UnmappedValues))
	}
	if stats.NonDefaultFreq {
		cov.Notes = append(cov.Notes, "Timestamp frequency differs from 10 MHz; conversion not validated against XELite.")
	}
	return cov, nil
}

var _ parsers.StreamingParser = (*NativeParser)(nil)
