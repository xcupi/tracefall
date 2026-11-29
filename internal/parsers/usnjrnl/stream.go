package usnjrnl

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"tracefall/internal/model"
	"tracefall/internal/ntfs"
	"tracefall/internal/parsers"
)

// ParseStream keeps only one synchronous batch. Legacy Parse retains its event
// ceiling; import instead relies on the unchanged worker and staging budgets.
func (p Parser) ParseStream(ctx context.Context, path string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	cov := &model.ParseCoverage{EmittedEvents: new(int), Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceUSN}}
	var batch parsers.ParseResult
	sinkFailed := false
	flush := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if len(batch.Events) == 0 {
			return nil
		}
		err := sink(batch)
		sinkFailed = err != nil
		batch = parsers.ParseResult{}
		return err
	}
	cancelled := func() bool { return ctx.Err() != nil || (p.cancelled != nil && p.cancelled()) }
	skippedBytes := int64(0)
	firstSkipped := int64(-1)
	gap := func(offset int64, n int) {
		if firstSkipped < 0 {
			firstSkipped = offset
		}
		skippedBytes += int64(n)
	}
	// An extractor-recorded allocation map (the NTFS runlist) is authoritative
	// for which logical ranges hold stored clusters; the scanner validates it
	// against the opened file and never falls back when it does not match.
	allocation, allocationSource := usnAllocation(pc.Allocation)
	sparseCoverage := func(s ntfs.UsnSparseCoverage) {
		if s.Explicit {
			cov.Notes = append(cov.Notes, fmt.Sprintf("USN allocated ranges taken from %s (supplied by Tracefall's extractor, not by evidence content or the storage filesystem).", allocationSource))
		}
		cov.Notes = append(cov.Notes, fmt.Sprintf("USN sparse processing: logical=%d bytes, allocated=%d bytes, planned_scan=%d bytes in %d ranges, planned skipped filesystem holes=%d bytes; complete=%t. Logical record offsets and stored USNs are preserved; skipped holes are not recovered history.", s.LogicalBytes, s.AllocatedBytes, s.PlannedScanBytes, len(s.Ranges), s.SkippedHoleBytes, s.Complete))
	}
	err := ntfs.ScanUsnJournal(path, ntfs.UsnScanOptions{Strict: true, NonRecordRegion: gap, Limits: p.limits, Cancelled: cancelled, EnableSparse: p.EnableSparse, Allocation: allocation, SparseCoverage: sparseCoverage}, func(r ntfs.UsnRecord) error {
		cov.RecordsRead++
		if r.MajorVersion != 2 && r.MajorVersion != 3 {
			cov.Unmapped++
			cov.Ntfs.UnmappedUnsupported++
			return nil
		}
		if r.Timestamp.IsZero() {
			cov.Unmapped++
			cov.Ntfs.UnmappedUndated++
			return nil
		}
		e, raw := p.eventFor(r, filepath.Base(path))
		batch.Events = append(batch.Events, e)
		batch.Raw = append(batch.Raw, raw)
		cov.Mapped++
		*cov.EmittedEvents++
		if len(batch.Events) >= 128 {
			return flush()
		}
		return nil
	})
	if skippedBytes > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("USN contains %d bytes in nonzero non-record alignment words (first at offset %d); these bytes were not decoded as journal records. Source coverage is incomplete.", skippedBytes, firstSkipped))
	}
	cov.Ntfs.NonRecordBytes = skippedBytes
	if firstSkipped >= 0 {
		cov.Ntfs.FirstNonRecordOffset = &firstSkipped
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil {
		err = flush()
	}
	if err != nil {
		cov.LimitReached = errors.Is(err, ntfs.ErrLimitExceeded) || errors.Is(err, ntfs.ErrCancelled) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		if !cov.LimitReached && !sinkFailed {
			cov.RecordsFailed++
		}
		if !sinkFailed {
			var at *int64
			if firstSkipped >= 0 {
				at = &firstSkipped
			}
			ntfs.RecordFailure(cov.Ntfs, err, at)
		}
		cov.Notes = append(cov.Notes, "USN stream did not reach complete EOF; emitted batches are partial coverage.")
	}
	return cov, err
}

func usnAllocation(a *parsers.Allocation) (*ntfs.UsnAllocation, string) {
	if a == nil {
		return nil, ""
	}
	out := &ntfs.UsnAllocation{LogicalSize: a.LogicalSize, Ranges: make([]ntfs.UsnSparseRange, len(a.Ranges))}
	for i, r := range a.Ranges {
		// Shape errors (end before start) become an empty/negative range that
		// the scanner's validation rejects.
		out.Ranges[i] = ntfs.UsnSparseRange{Offset: r[0], Length: r[1] - r[0]}
	}
	source := a.Source
	if source == "" {
		source = "an unnamed allocation map"
	}
	return out, source
}

var _ parsers.StreamingParser = (*Parser)(nil)
