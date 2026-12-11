package mft

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"tracefall/internal/model"
	"tracefall/internal/ntfs"
	"tracefall/internal/parsers"
)

// directoryReader uses read-only random access plus a fixed 4096-entry LRU,
// not a directory-cardinality-sized map. Every edge checks the recorded sequence.
type directoryReader struct {
	f      *os.File
	stride int
	size   int64
	limits ntfs.Limits
	cache  map[uint64]*list.Element
	lru    *list.List
}
type directoryEntry struct {
	number   uint64
	sequence uint16
	name     ntfs.FileName
	valid    bool
}

func openDirectories(path string, lim ntfs.Limits) (*directoryReader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*directoryReader, error) { f.Close(); return nil, err }
	st, err := f.Stat()
	if err != nil {
		return fail(err)
	}
	if st.Size() > lim.MaxFileBytes {
		return fail(ntfs.ErrLimitExceeded)
	}
	b := make([]byte, 64<<10)
	n, err := f.ReadAt(b, 0)
	if err != nil && err != io.EOF {
		return fail(err)
	}
	b = b[:n]
	stride := 0
	for off := 0; off+48 <= len(b); off += 512 {
		if ntfs.Sniff(b[off:]) {
			s, e := ntfs.DetectRecordSize(b[off:])
			if e == nil && off%s == 0 {
				stride = s
				break
			}
		}
	}
	if stride == 0 {
		return fail(ntfs.ErrNotMFT)
	}
	if st.Size()%int64(stride) != 0 {
		return fail(fmt.Errorf("%w: trailing partial MFT slot", ntfs.ErrCorrupt))
	}
	return &directoryReader{f: f, stride: stride, size: st.Size(), limits: lim, cache: map[uint64]*list.Element{}, lru: list.New()}, nil
}
func (d *directoryReader) get(number uint64) directoryEntry {
	if el := d.cache[number]; el != nil {
		d.lru.MoveToFront(el)
		return el.Value.(directoryEntry)
	}
	e := directoryEntry{number: number}
	if number < uint64(d.size/int64(d.stride)) {
		b := make([]byte, d.stride)
		if _, err := d.f.ReadAt(b, int64(number)*int64(d.stride)); err == nil {
			r, ok, err := ntfs.ParseRecord(b, number, d.limits)
			if err == nil && ok && len(r.Warnings) == 0 && r.IsDirectory && r.IsBaseRecord() {
				e.name, e.valid = r.BestName()
				e.sequence = r.SequenceNumber
			}
		}
	}
	if len(d.cache) >= 4096 {
		el := d.lru.Back()
		delete(d.cache, el.Value.(directoryEntry).number)
		d.lru.Remove(el)
	}
	d.cache[number] = d.lru.PushFront(e)
	return e
}
func (d *directoryReader) path(ctx context.Context, n ntfs.FileName) (string, bool, error) {
	parts := []string{n.Name}
	seen := map[uint64]bool{}
	finish := func(prefix string) string {
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
		return prefix + strings.Join(parts, "\\")
	}
	current, seq := n.ParentRef, n.ParentSeq
	for depth := 0; depth < 256; depth++ {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		if seen[current] {
			return finish("<cycle>\\"), false, nil
		}
		seen[current] = true
		e := d.get(current)
		if !e.valid || e.sequence != seq {
			return finish(fmt.Sprintf("<unresolved:%d>\\", current)), false, nil
		}
		if current == ntfs.RootRecordNumber {
			return finish("\\"), true, nil
		}
		parts = append(parts, e.name.Name)
		current, seq = e.name.ParentRef, e.name.ParentSeq
	}
	return finish("<depth-limit>\\"), false, nil
}

// ParseStream emits baseline eligible base records unconditionally up to
// DefaultStreamPriorityThreshold (strictly above legacy Parse's
// DefaultMaxEvents). Beyond that threshold, ParseStream switches into
// forensic-priority-only overflow mode up to DefaultMaxOverflowEvents so high-
// value artifacts (executables, scripts, archives, credential dumps, tasks, and
// timestomped entries) are retained without unbounded volume bloat.
func (p Parser) ParseStream(ctx context.Context, path string, _ parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	streamThreshold := p.streamPriorityThreshold
	if streamThreshold <= 0 {
		streamThreshold = DefaultStreamPriorityThreshold
	}
	maxOverflow := p.maxOverflowEvents
	if maxOverflow <= 0 {
		maxOverflow = DefaultMaxOverflowEvents
	}

	emitted := 0
	cov := &model.ParseCoverage{EmittedEvents: &emitted, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceMFT}}
	lim := p.limits
	lim.StrictNames = true
	lim.MaxRecords = int(lim.MaxFileBytes/512) + 1
	d, err := openDirectories(path, lim)
	if err != nil {
		cov.LimitReached = errors.Is(err, ntfs.ErrLimitExceeded)
		if !cov.LimitReached {
			cov.RecordsFailed++
		}
		ntfs.RecordFailure(cov.Ntfs, err, nil)
		return cov, err
	}
	defer d.f.Close()
	rr := wrapResidentReader(d.f, d.stride, d.size)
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
	var regularEmitted, overflowEmitted, overflowFiltered int
	reservoir := newOverflowReservoir(maxOverflow)
	err = ntfs.Scan(path, ntfs.ScanOptions{Strict: true, Limits: lim, Cancelled: cancelled, EmptySlot: func(int) { cov.Ntfs.ZeroSlots++ }}, func(r ntfs.Record) error {
		cov.RecordsRead++
		if len(r.Warnings) > 0 {
			return &ntfs.OffsetError{Offset: int64(r.RecordNumber) * int64(d.stride), Err: fmt.Errorf("%w: MFT record %d: %s", ntfs.ErrCorrupt, r.RecordNumber, strings.Join(r.Warnings, "; "))}
		}
		n, ok := r.BestName()
		switch {
		case !r.IsBaseRecord():
			// Extension records belong to their base record.
			cov.Unmapped++
			cov.Ntfs.UnmappedNonBase++
			return nil
		case !ok:
			cov.Unmapped++
			cov.Ntfs.UnmappedNoName++
			return nil
		case !r.HasSI || !r.SI.Any():
			cov.Unmapped++
			cov.Ntfs.UnmappedNoTime++
			return nil
		}
		inOverflow := regularEmitted >= streamThreshold
		if inOverflow {
			if r.IsDirectory {
				overflowFiltered++
				cov.Unmapped++
				cov.Ntfs.UnmappedUnsupported++
				return nil
			}
			timestomped := isTimestompedMFTRecord(r, n)
			hasMotWURL := r.HostURL != ""
			if !timestomped && !hasMotWURL && !isPriorityMFTNameCandidate(n.Name) {
				overflowFiltered++
				cov.Unmapped++
				cov.Ntfs.UnmappedUnsupported++
				return nil
			}
			full, complete, err := d.path(ctx, n)
			if err != nil {
				return err
			}
			tier := classifyMFTOverflowTier(full, n.Name, timestomped, hasMotWURL, r.DataResident)
			if tier == mftOverflowTierNone {
				overflowFiltered++
				cov.Unmapped++
				cov.Ntfs.UnmappedUnsupported++
				return nil
			}
			evCount := countSIEvents(r)
			if evCount == 0 {
				overflowFiltered++
				cov.Unmapped++
				cov.Ntfs.UnmappedUnsupported++
				return nil
			}
			admitted, evicted := reservoir.Offer(overflowItem{
				rec:        r,
				name:       n,
				fullPath:   full,
				complete:   complete,
				tier:       tier,
				recency:    mftRecordRecency(r, n),
				eventCount: evCount,
			})
			if !admitted {
				overflowFiltered++
				cov.Unmapped++
				cov.Ntfs.UnmappedUnsupported++
			} else if evicted > 0 {
				overflowFiltered += evicted
				cov.Unmapped += evicted
				cov.Ntfs.UnmappedUnsupported += evicted
			}
			return nil
		}
		full, complete, err := d.path(ctx, n)
		if err != nil {
			return err
		}
		preview := rr.extractPreview(r, n.Name)
		events, raw := p.eventsFor(r, n, full, complete, filepath.Base(path), preview)
		for i := range events {
			off := r.RecordNumber * uint64(d.stride)
			events[i].Extra["mft_record_offset"] = strconv.FormatUint(off, 10)
			events[i].Extra["mft_record_offset_hex"] = fmt.Sprintf("0x%x", off)
			events[i].Extra["mft_record_size"] = strconv.Itoa(d.stride)
		}
		if len(batch.Events)+len(events) > 128 {
			if err := flush(); err != nil {
				return err
			}
		}
		cov.Mapped++
		if !r.InUse {
			cov.Ntfs.FreeMapped++
		}
		if r.HasAttributeList {
			cov.Ntfs.AttributeListRecords++
		}
		emitted += len(events)
		regularEmitted += len(events)
		batch.Events = append(batch.Events, events...)
		batch.Raw = append(batch.Raw, raw...)
		if len(batch.Events) >= 128 {
			return flush()
		}
		return nil
	})
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err == nil {
		source := filepath.Base(path)
		survivors, dropped := reservoir.Drain()
		if dropped > 0 {
			overflowFiltered += dropped
			cov.Unmapped += dropped
			cov.Ntfs.UnmappedUnsupported += dropped
		}
		for idx, item := range survivors {
			preview := rr.extractPreview(item.rec, item.name.Name)
			events, raw := p.eventsFor(item.rec, item.name, item.fullPath, item.complete, source, preview)
			if item.keepEvents < len(events) {
				events = events[:item.keepEvents]
				raw = raw[:item.keepEvents]
			}
			if len(events) == 0 {
				overflowFiltered++
				cov.Unmapped++
				cov.Ntfs.UnmappedUnsupported++
				continue
			}
			for i := range events {
				off := item.rec.RecordNumber * uint64(d.stride)
				events[i].Extra["mft_record_offset"] = strconv.FormatUint(off, 10)
				events[i].Extra["mft_record_offset_hex"] = fmt.Sprintf("0x%x", off)
				events[i].Extra["mft_record_size"] = strconv.Itoa(d.stride)
				events[i].Extra["mft_overflow_priority"] = "true"
			}
			if len(batch.Events)+len(events) > 128 {
				if err = flush(); err != nil {
					remaining := len(survivors) - idx
					overflowFiltered += remaining
					cov.Unmapped += remaining
					cov.Ntfs.UnmappedUnsupported += remaining
					break
				}
			}
			cov.Mapped++
			if !item.rec.InUse {
				cov.Ntfs.FreeMapped++
			}
			if item.rec.HasAttributeList {
				cov.Ntfs.AttributeListRecords++
			}
			emitted += len(events)
			overflowEmitted += len(events)
			batch.Events = append(batch.Events, events...)
			batch.Raw = append(batch.Raw, raw...)
			if len(batch.Events) >= 128 {
				if err = flush(); err != nil {
					remaining := len(survivors) - (idx + 1)
					overflowFiltered += remaining
					cov.Unmapped += remaining
					cov.Ntfs.UnmappedUnsupported += remaining
					break
				}
			}
		}
	} else if queued := reservoir.Len(); queued > 0 {
		overflowFiltered += queued
		cov.Unmapped += queued
		cov.Ntfs.UnmappedUnsupported += queued
	}
	if overflowFiltered > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("MFT forensic priority overflow mode activated after %d baseline events: retained %d high-priority overflow events and filtered %d lower-priority records out of %d total records.", streamThreshold, overflowEmitted, overflowFiltered, cov.RecordsRead))
	}
	if err == nil {
		err = flush()
	}
	if err != nil {
		cov.LimitReached = errors.Is(err, ntfs.ErrLimitExceeded) || errors.Is(err, ntfs.ErrCancelled) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
		if !sinkFailed && !cov.LimitReached {
			cov.RecordsFailed++
		}
		if !sinkFailed {
			ntfs.RecordFailure(cov.Ntfs, err, nil)
		}
		cov.Notes = append(cov.Notes, "MFT stream did not reach complete EOF; emitted batches are partial coverage.")
	}
	return cov, err
}

var _ parsers.StreamingParser = (*Parser)(nil)
