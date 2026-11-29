// Package evtx parses raw Windows Event Log (.evtx) files into
// normalized events, reading the binary format directly via
// internal/evtx rather than depending on EvtxECmd having been run first.
//
// The channel/EventID mapping is NOT implemented here: it lives in
// internal/parsers/winevent and is shared with the EvtxECmd CSV parser,
// so the same Windows record read from either source produces identical
// normalized fields -- and therefore one deduplicated Event with two
// observations, rather than two events that every detection rule would
// count twice. See docs/native-artifacts.md.
package evtx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/evtx"
	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/winevent"
)

const parserName = "evtx@1"

// Parser implements parsers.ArtifactParser (and parsers.ContentDetector)
// for raw .evtx files.
type Parser struct {
	limits evtx.Limits
}

func New() *Parser { return &Parser{limits: evtx.DefaultLimits()} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsEventLog }

// Detect matches the .evtx extension. This is only the fast path: a file
// with the extension is still content-checked when it is parsed, and a
// file WITHOUT the extension is still recognized by DetectContent, so
// nothing depends on the name being right.
func (Parser) Detect(relPath string) bool {
	return strings.HasSuffix(strings.ToLower(filepath.Base(relPath)), ".evtx")
}

// DetectContent identifies an event log by its file signature, so a log
// saved as "Security.bak" is still found and a ZIP renamed to
// "Security.evtx" is still rejected.
func (Parser) DetectContent(header []byte) bool { return evtx.Sniff(header) }

// Parse reads every record and normalizes the ones Tracefall maps.
//
// Records that parse cleanly but belong to a channel/EventID pair with
// no mapping are counted and skipped, exactly as the CSV parser already
// behaves -- an under-specified event is worse than no event. Records
// that fail to parse, and chunks that fail validation, are reported
// through the summary event's Extra rather than being passed over in
// silence: a partially recovered log must never look like a clean one.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.parse(context.Background(), absPath, nil)
}

func (p Parser) ParseStream(ctx context.Context, path string, _ parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	// The bounded import reader may scan larger logs than the compatibility
	// whole-result API. Derive record count from the byte ceiling and the minimum
	// physical record size; process, deadline, nesting and output caps are unchanged.
	p.limits.Strict = true
	p.limits.MaxFileBytes = 8 << 30
	p.limits.MaxRecords = int(p.limits.MaxFileBytes/28) + 1
	out, err := p.parse(ctx, path, sink)
	if out.Coverage == nil {
		out.Coverage = &model.ParseCoverage{}
	}
	if errors.Is(err, evtx.ErrLimitExceeded) {
		out.Coverage.LimitReached = true
	}
	return out.Coverage, err
}

func (p Parser) parse(ctx context.Context, absPath string, sink parsers.RecordSink) (parsers.ParseResult, error) {
	if err := ctx.Err(); err != nil {
		return parsers.ParseResult{}, err
	}
	f, err := evtx.Open(absPath, p.limits)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("evtx: %w", err)
	}
	defer f.Close()

	out := parsers.ParseResult{Coverage: &model.ParseCoverage{}}
	coverage := out.Coverage
	batchBytes := 0
	flush := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if sink == nil || len(out.Events) == 0 {
			return nil
		}
		err := sink(parsers.ParseResult{Events: out.Events, Raw: out.Raw})
		out.Events = nil
		out.Raw = nil
		batchBytes = 0
		return err
	}
	type kind struct {
		provider, channel string
		id                int
	}
	kinds := map[kind]*model.CoverageEvent{}
	const maxKinds = 512
	stats, err := f.Walk(func(rec evtx.Record) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		c := coverage
		ev, ok := toEvent(rec)
		if rec.System.TimeCreated.IsZero() && (sink == nil || ok) {
			c.Undated++
		}
		k := kind{rec.System.Provider, rec.System.Channel, rec.System.EventID}
		row := kinds[k]
		if row == nil && len(kinds) < maxKinds {
			row = &model.CoverageEvent{Provider: k.provider, Channel: k.channel, EventID: k.id}
			kinds[k] = row
		}
		if row != nil {
			row.Records++
			if ok {
				row.Mapped++
			}
		} else {
			c.UnlistedRecords++
		}
		if !ok {
			c.Unmapped++
			return nil
		}
		c.Mapped++

		// The raw record is preserved as the resolved System + EventData
		// pairs, not as re-serialized BinXML: that is what was actually
		// read, it is auditable by a human, and it is bounded. The
		// original bytes remain in the evidence file itself, which
		// Tracefall never modifies.
		rawJSON, _ := json.Marshal(map[string]any{
			"system":     rec.System,
			"event_data": rec.Data,
			"chunk":      rec.ChunkNumber,
			"offset":     rec.Offset,
		})
		raw := model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)}
		if sink != nil {
			if len(rawJSON) > 4<<20 {
				return fmt.Errorf("%w: resolved raw record exceeds 4 MiB", evtx.ErrLimitExceeded)
			}
			pair, err := json.Marshal([]any{ev, raw})
			if err != nil {
				return err
			}
			if len(pair) > 8<<20 {
				return fmt.Errorf("%w: resolved event/raw pair exceeds 8 MiB", evtx.ErrLimitExceeded)
			}
			if batchBytes+len(pair) > 1<<20 {
				if err := flush(); err != nil {
					return err
				}
			}
			batchBytes += len(pair)
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, raw)
		if sink != nil && len(out.Events) >= 128 {
			return flush()
		}
		return nil
	})
	// Recovery facts belong on every event from this file, so an analyst
	// looking at any one of them can see the file it came from was not
	// fully readable.
	if stats.Partial() || stats.LimitReached {
		note := fmt.Sprintf("chunks_read=%d chunks_failed=%d records_read=%d records_failed=%d limit_reached=%t",
			stats.ChunksRead, stats.ChunksFailed, stats.RecordsRead, stats.RecordsFailed, stats.LimitReached)
		for i := range out.Events {
			out.Events[i].Extra["evtx_partial_parse"] = note
			out.Events[i].Confidence = 0.9
		}
	}
	c := out.Coverage
	if stats.ZeroChunks > 0 {
		c.Notes = append(c.Notes, fmt.Sprintf("%d zero-filled preallocated chunks; no physical records in these chunks", stats.ZeroChunks))
	}
	c.RecordsRead, c.RecordsFailed, c.ChunksRead, c.ChunksFailed, c.LimitReached = stats.RecordsRead, stats.RecordsFailed, stats.ChunksRead, stats.ChunksFailed, stats.LimitReached
	for _, v := range kinds {
		c.ByEvent = append(c.ByEvent, *v)
	}
	sort.Slice(c.ByEvent, func(i, j int) bool {
		a, b := c.ByEvent[i], c.ByEvent[j]
		if a.Channel != b.Channel {
			return a.Channel < b.Channel
		}
		if a.Provider != b.Provider {
			return a.Provider < b.Provider
		}
		return a.EventID < b.EventID
	})
	if err != nil {
		return parsers.ParseResult{Coverage: c}, fmt.Errorf("evtx: %w", err)
	}
	if sink != nil {
		if stats.LimitReached {
			return parsers.ParseResult{Coverage: c}, evtx.ErrLimitExceeded
		}
		if stats.Partial() {
			if stats.UnflushedTail != nil && stats.ChunksFailed == 0 && stats.RecordsFailed == 1 && stats.RecordsRead > 0 {
				c.TruncatedTail = &model.TruncatedTail{
					Records:     stats.RecordsRead,
					StartOffset: stats.UnflushedTail.StartOffset,
					BytesUnread: stats.UnflushedTail.BytesUnread,
				}
				c.Notes = append(c.Notes, fmt.Sprintf("live-acquired EVTX final active chunk has an unflushed zero-filled tail at offset %d (%d unread bytes); %d complete records retained.", stats.UnflushedTail.StartOffset, stats.UnflushedTail.BytesUnread, stats.RecordsRead))
				if err := flush(); err != nil {
					return parsers.ParseResult{Coverage: c}, err
				}
				return parsers.ParseResult{Coverage: c}, nil
			}
			return parsers.ParseResult{Coverage: c}, fmt.Errorf("%w: incomplete record/chunk coverage", evtx.ErrCorrupt)
		}
		if err := flush(); err != nil {
			return parsers.ParseResult{Coverage: c}, err
		}
	}
	return out, nil
}

// toEvent converts one raw record into a normalized event, or reports
// that Tracefall has no mapping for it.
func toEvent(rec evtx.Record) (model.Event, bool) {
	sys := rec.System

	ev := model.Event{
		Timestamp: sys.TimeCreated.UTC(),
		// System/Computer is the strongest host signal any artifact
		// gives Tracefall -- it is recorded by the machine itself, at the
		// moment of the event. It goes straight onto the event, so no
		// later host backfill is needed (see internal/api/hostenrich.go).
		Host:            normalize.Host(sys.Computer),
		Provider:        sys.Channel,
		EventID:         sys.EventID,
		ArtifactType:    model.ArtifactWindowsEventLog,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: "record:" + strconv.FormatUint(sys.EventRecordID, 10),
		Extra:           map[string]string{},
	}

	// The user is resolved by the shared mapping from the event payload
	// (TargetUserName/SubjectUserName and friends). The Security UserID
	// SID is the account the event was LOGGED under, which is usually
	// SYSTEM and is rarely the subject -- so it is kept in Extra as
	// evidence rather than being presented as the event's user.
	if !winevent.Normalize(&ev, winevent.Input{
		Channel:  sys.Channel,
		Provider: sys.Provider,
		EventID:  sys.EventID,
		Data:     rec.Data,
	}) {
		return model.Event{}, false
	}

	if sys.TimeCreated.IsZero() {
		ev.Extra["timestamp_basis"] = "not_recorded"
		ev.Extra["timestamp_note"] = "record contains no usable timestamp; observation retained undated"
	}
	addSystemExtras(&ev, sys)
	return ev, true
}

// addSystemExtras records the EVTX-specific System fields. They live in
// Extra rather than becoming Event struct fields: they are provenance
// and triage context, they matter to no detection rule, and widening the
// Event model for them would push artifact-specific detail into every
// other artifact's events too.
func addSystemExtras(ev *model.Event, sys evtx.System) {
	set := func(k, v string) {
		if v != "" {
			ev.Extra[k] = v
		}
	}
	setInt := func(k string, v int) {
		if v != 0 {
			ev.Extra[k] = strconv.Itoa(v)
		}
	}

	ev.Extra["evtx_record_id"] = strconv.FormatUint(sys.EventRecordID, 10)
	set("evtx_provider", sys.Provider)
	set("evtx_provider_guid", sys.ProviderGUID)
	set("evtx_channel", sys.Channel)
	set("evtx_computer", sys.Computer)
	setInt("evtx_event_id", sys.EventID)
	setInt("evtx_version", sys.Version)
	setInt("evtx_level", sys.Level)
	setInt("evtx_task", sys.Task)
	setInt("evtx_opcode", sys.Opcode)
	set("evtx_keywords", sys.Keywords)
	setInt("evtx_process_id", sys.ProcessID)
	setInt("evtx_thread_id", sys.ThreadID)
	set("evtx_security_user_id", sys.UserID)
	set("evtx_activity_id", sys.ActivityID)
	set("evtx_related_activity_id", sys.RelatedActivityID)
}
