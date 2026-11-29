package sqltrace

// Streaming layer: bounded batches over the row stream, with coverage returned
// even when the read fails. A sink error is propagated without reading further.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	batchEvents    = 128
	batchByteLimit = 1 << 20
	maxNotes       = 32
	// settingsBlockBytes is the size of the opaque 0xFFFD block in every real
	// file this parser was built against.
	settingsBlockBytes = 34
)

// ParseStream reads the file in bounded batches. Coverage is returned on every
// path. A nil error means the row stream reached a clean end, or ended on a
// final record the file does not hold in full: that last case is stated in
// coverage as a TruncatedTail (records kept, where the tail begins, how many
// bytes are unread) and the pipeline decides whether to keep the complete
// records. Any other failure is returned as an error.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	cov := &model.ParseCoverage{}
	if sink == nil {
		return cov, errors.New("sqltrace: nil record sink")
	}
	f, err := os.Open(absPath)
	if err != nil {
		cov.RecordsFailed++
		return cov, err
	}
	defer f.Close()
	// The claim's byte count is measured against the file, never guessed from
	// the reader's position: a short read alone does not say how much of the
	// file was left.
	size, sizeOK := int64(0), false
	if st, statErr := f.Stat(); statErr == nil && st.Mode().IsRegular() {
		size, sizeOK = st.Size(), true
	}
	rd, err := newReader(f)
	if err != nil {
		cov.RecordsFailed++
		cov.Notes = append(cov.Notes, "the file header or definition container did not match the trace layout; nothing was emitted: "+err.Error())
		return cov, err
	}
	p.describeContainer(cov, rd)

	counts := map[uint16]*[2]int{}
	missingStart := 0
	sinkFailed := false
	finish := func(err error) (*model.ParseCoverage, error) {
		if err != nil {
			cov.LimitReached = errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
			if !cov.LimitReached && !sinkFailed {
				cov.RecordsFailed++
			}
			if cov.LimitReached {
				cov.Notes = append(cov.Notes, "the read was cancelled before the end; emitted batches are partial coverage")
			} else if sinkFailed {
				cov.Notes = append(cov.Notes, "the record sink refused a batch; the rest of the file was not read")
			} else {
				cov.Notes = append(cov.Notes, "the row stream did not reach a clean end; emitted batches are partial coverage: "+err.Error())
			}
		}
		if missingStart > 0 {
			cov.Notes = append(cov.Notes, fmt.Sprintf("%d rows carried no plausible start-time reading; each is reported undated with its raw value kept", missingStart))
		}
		p.census(cov, counts)
		if s := rd.slack(); s > 0 {
			cov.Notes = append(cov.Notes, fmt.Sprintf("%d trailing zero bytes after the last record (file preallocation slack)", s))
		}
		return cov, err
	}

	var batch parsers.ParseResult
	pending := 0
	flush := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		err := sink(batch)
		sinkFailed = err != nil
		batch = parsers.ParseResult{}
		pending = 0
		return err
	}

	recNum := 0
	for {
		if recNum%64 == 0 {
			if err := ctx.Err(); err != nil {
				return finish(err)
			}
		}
		r, nextErr := rd.next()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			// Deliver the complete records already read: a truncated tail is
			// partial coverage, not silence.
			if ctx.Err() == nil {
				_ = flush()
			}
			// A short read at the end of the data is the one failure this
			// parser can describe exactly: the record chain is intact up to
			// here and the file stops inside the next record. State it, keep
			// the records already read, and let the pipeline decide.
			if tail := truncatedTail(rd, nextErr, recNum, size, sizeOK); tail != nil {
				cov.TruncatedTail = tail
				cov.RecordsFailed++
				cov.Notes = append(cov.Notes, cov.TailSummary())
				return finish(nil)
			}
			return finish(nextErr)
		}
		recNum++
		e, raw, hasStart, notes := buildEvent(r, rd.header(), recNum, pc.EvidencePath)
		batch.Events = append(batch.Events, e)
		batch.Raw = append(batch.Raw, raw)
		pending += len(raw.Raw) + len(e.Extra["text"])
		if !hasStart {
			missingStart++
		}
		countRow(cov, counts, r.Event, e.Extra["sql_trace_mapped"] == "true")
		for _, n := range notes {
			if len(cov.Notes) < maxNotes {
				cov.Notes = append(cov.Notes, n)
			} else if len(cov.Notes) == maxNotes {
				cov.Notes = append(cov.Notes, "further per-record notes suppressed")
			}
		}
		if len(batch.Events) >= batchEvents || pending >= batchByteLimit {
			if err := flush(); err != nil {
				return finish(err)
			}
		}
	}
	if err := flush(); err != nil {
		return finish(err)
	}
	return finish(nil)
}

// truncatedTail decides whether a failed row read is a final record the file
// does not hold in full. It returns nil unless the reader hit the end of the
// data inside a record: a damaged marker, an oversized length or a damaged
// field fails the read in the middle of the file and must keep failing it.
// The three numbers come from the reader's position and the file's measured
// size, so the claim can be checked against the bytes.
func truncatedTail(rd *reader, err error, records int, size int64, sizeOK bool) *model.TruncatedTail {
	if !sizeOK || !errors.Is(err, ErrTruncated) {
		return nil
	}
	off := rd.tailOffset()
	// A tail must start inside the file and leave something unread; the
	// reader only sets tailOffset on a short read, so a zero here means the
	// failure was not one.
	if off <= 0 || off >= size {
		return nil
	}
	return &model.TruncatedTail{Records: records, StartOffset: off, BytesUnread: size - off}
}

// countRow maintains the census. Every row counts as undated in the model's
// sense -- these events carry a local reading, never an instant -- while a row
// whose start-time value was implausible is additionally noted by buildEvent.
func countRow(cov *model.ParseCoverage, counts map[uint16]*[2]int, ev uint16, mapped bool) {
	c := counts[ev]
	if c == nil {
		c = &[2]int{}
		counts[ev] = c
	}
	c[0]++
	if mapped {
		c[1]++
		cov.Mapped++
	} else {
		cov.Unmapped++
	}
	cov.Undated++
	cov.RecordsRead++
}

// describeContainer flags a definition container whose opaque settings block
// is not the 34 bytes every real file in this case holds. A clean container adds
// no note: Notes means "something is incomplete", and marking every trace file
// incomplete would be false.
func (p Parser) describeContainer(cov *model.ParseCoverage, rd *reader) {
	if n := rd.header().SettingsLen; n != settingsBlockBytes {
		cov.Notes = append(cov.Notes,
			fmt.Sprintf("the definition container's settings block is %d bytes, not the %d seen in every reference file; the block is not interpreted", n, settingsBlockBytes))
	}
}

// census renders the per-event table, including event ids the catalogue does
// not name, so an unmapped class is visible rather than merely counted.
func (p Parser) census(cov *model.ParseCoverage, counts map[uint16]*[2]int) {
	ids := make([]int, 0, len(counts))
	for id := range counts {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	for _, id := range ids {
		c := counts[uint16(id)]
		cov.ByEvent = append(cov.ByEvent, model.CoverageEvent{
			Provider: "Microsoft SQL Server",
			Channel:  "default trace",
			EventID:  id,
			Records:  c[0],
			Mapped:   c[1],
		})
	}
}

var _ parsers.StreamingParser = Parser{}
