package msdb

// Stream layer: one pass over the discovered tables, events delivered in
// bounded batches, coverage counted per table. A table that cannot be found is
// a specific error -- "no events" is never the way a missing table is
// reported.

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// batchEvents and batchBytes bound one sink call. They are deliberately
	// small enough that a 250,000-ish-event msdb (a busy production Agent)
	// never has more than a few hundred events in memory at once.
	batchEvents = 256
	batchBytes  = 1 << 20

	// maxEvents bounds one file's contribution. A real msdb in the case
	// yields about 250,000 events; the ceiling is a safety valve, not a
	// target, and reaching it is stated as LimitReached.
	maxEvents = 1_000_000

	maxNotes      = 40
	maxUnreadList = 200
)

// targetTables are the Agent tables this parser interprets, in emission order.
// The order is deliberate: definitions before what they schedule or run.
var targetTables = []string{
	"sysjobs", "sysjobsteps", "sysjobhistory", "sysjobschedules", "sysschedules",
	"sysjobservers", "sysoperators", "sysproxies", "sysssispackages",
	"backupset", "backupmediafamily",
}

func detectMSDBPath(relPath string) bool {
	s := strings.ReplaceAll(relPath, `\`, "/")
	base := s
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	return strings.EqualFold(base, "MSDBData.mdf")
}

func confirmMSDBHeader(header []byte) bool {
	if len(header) < 64 || header[0] != 1 || header[1] != 15 {
		return false
	}
	n := len(header)
	if n > 512 {
		n = 512
	}
	needle := []byte{'M', 0, 'S', 0, 'D', 0, 'B', 0, 'D', 0, 'a', 0, 't', 0, 'a', 0}
	for i := 0; i+len(needle) <= n; i++ {
		match := true
		for j := range needle {
			if header[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// stream is Parse and ParseStream's single implementation.
func (p Parser) stream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	emitted := 0
	cov := &model.ParseCoverage{EmittedEvents: &emitted}
	if err := ctx.Err(); err != nil {
		return cov, err
	}
	d, err := openDatabase(absPath)
	if err != nil {
		return cov, err
	}
	defer d.Close()

	st := &streamState{d: d, sink: sink, cov: cov, emitted: &emitted, evidencePath: pc.EvidencePath, builder: eventBuilder{db: d, evidencePath: pc.EvidencePath}}
	st.note("the .mdf is a checkpoint: transactions still in MSDBLog.ldf after the last checkpoint are not in it, and this reader does not replay the log, so the file may be older than the log")
	st.describePages()
	// The boot page is one physical record of this file and the database
	// event is its event: count both so the pipeline's identity
	// Mapped + Unmapped == RecordsRead holds for this artifact too.
	st.cov.RecordsRead++
	st.emit(st.builder.databaseEvent(), "")

	for _, name := range targetTables {
		if err := ctx.Err(); err != nil {
			return st.finish(), err
		}
		if *st.emitted >= maxEvents {
			cov.LimitReached = true
			st.note(fmt.Sprintf("event ceiling of %d reached; remaining tables were not read", maxEvents))
			break
		}
		td, err := d.table(name)
		if err != nil {
			if ferr := st.flush(); ferr != nil {
				return st.finish(), ferr
			}
			return st.finish(), err
		}
		rows, ghosts, err := st.readTable(ctx, td)
		if err != nil {
			return st.finish(), err
		}
		cov.Tables = append(cov.Tables, model.CoverageTable{
			Table: name, Rows: rows, Interpreted: true, Event: eventNameForTable(name), Deleted: ghosts,
		})
	}
	st.describeCatalogue()
	st.describeUnread()
	if err := st.flush(); err != nil {
		return st.finish(), err
	}
	return st.finish(), nil
}

// eventNameForTable maps a table to the event type it produces, for coverage.
func eventNameForTable(table string) string {
	switch table {
	case "sysjobs":
		return model.EventMSDBJobDefinition
	case "sysjobsteps":
		return model.EventMSDBJobStep
	case "sysjobhistory":
		return model.EventMSDBJobRun
	case "sysjobschedules":
		return model.EventMSDBJobSchedule
	case "sysschedules":
		return model.EventMSDBSchedule
	case "sysjobservers":
		return model.EventMSDBJobTarget
	case "sysoperators":
		return model.EventMSDBOperator
	case "sysproxies":
		return model.EventMSDBProxy
	case "sysssispackages":
		return model.EventMSDBSSISPackage
	case "backupset":
		return model.EventMSDBBackup
	case "backupmediafamily":
		return model.EventMSDBBackupMedia
	}
	return ""
}

// streamState is the batching and coverage accumulator for one parse.
type streamState struct {
	d            *dbReader
	sink         parsers.RecordSink
	cov          *model.ParseCoverage
	emitted      *int
	evidencePath string
	builder      eventBuilder
	batch        parsers.ParseResult
	batchBytes   int
}

func (s *streamState) note(msg string) {
	if len(s.cov.Notes) < maxNotes {
		s.cov.Notes = append(s.cov.Notes, msg)
	} else if len(s.cov.Notes) == maxNotes {
		s.cov.Notes = append(s.cov.Notes, "further notes suppressed")
	}
}

// describePages records the page-integrity facts once per file.
func (s *streamState) describePages() {
	invalid, checksum := 0, 0
	for _, p := range s.d.pages {
		if !p.valid {
			invalid++
			continue
		}
		if p.checksum {
			checksum++
		}
	}
	if invalid > 0 {
		// Most of these are pages the file never allocated (zeroed), and
		// nothing in the page says whether an unreadable header is an
		// unallocated page or damage. Counting them as failed chunks would
		// reject an otherwise complete import, so they are reported as a
		// counted, unattributed population instead. A page that belongs to a
		// target table and fails to decode IS counted in ChunksFailed.
		s.note(fmt.Sprintf("%d pages failed page-header validation (unallocated pages are indistinguishable from damaged ones without GAM); their rows are not represented", invalid))
	}
	if checksum > 0 {
		s.note(fmt.Sprintf("%d pages carry the PAGE_VERIFY CHECKSUM flag; the checksum algorithm is not publicly specified, so it was not recomputed. Page headers, slot bounds and record bounds were checked instead", checksum))
	}
}

// readTable scans one table, emits its events and returns its row census.
func (s *streamState) readTable(ctx context.Context, td *tableData) (rows, ghosts int, err error) {
	if !td.layout.bitsReadable && len(td.layout.bitCols) > 0 {
		s.note(fmt.Sprintf("dbo.%s: the bit block is %d bytes for %d bit columns, which the documented layout does not explain; bit columns in this table are reported as not read", td.name, td.layout.bitBytes, len(td.layout.bitCols)))
	}
	stats, err := s.d.scanTable(td, func(page int64, slot int, r row) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		ev, ok, berr := s.builder.build(td.name, r)
		if berr != nil {
			s.cov.RecordsFailed++
			s.cov.Unmapped++
			if len(s.cov.Notes) < maxNotes {
				s.note(fmt.Sprintf("%s page %d slot %d: %v", td.name, page, slot, berr))
			}
			return nil
		}
		if !ok {
			s.cov.Unmapped++
			return nil
		}
		return s.emit(ev, renderRaw(ev.Extra))
	})
	s.cov.RecordsRead += stats.rows
	s.cov.ChunksRead += stats.pages
	s.cov.ChunksFailed += stats.pagesFailed
	s.cov.RecordsFailed += stats.failed
	if stats.ghosts > 0 {
		s.note(fmt.Sprintf("dbo.%s: %d ghost (deleted, not yet purged) records were counted and not emitted", td.name, stats.ghosts))
	}
	if stats.failed > 0 || stats.pagesFailed > 0 {
		s.note(fmt.Sprintf("dbo.%s: %d records and %d pages could not be decoded; they are counted as failures, not as empty rows", td.name, stats.failed, stats.pagesFailed))
	}
	return stats.rows, stats.ghosts, nil
}

// emit appends one event/raw pair, flushing at the batch bounds.
func (s *streamState) emit(ev model.Event, raw string) error {
	s.batch.Events = append(s.batch.Events, ev)
	s.batch.Raw = append(s.batch.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: raw})
	s.cov.Mapped++
	s.cov.Undated++
	*s.emitted++
	s.batchBytes += len(raw) + len(ev.CommandLine)
	if len(s.batch.Events) >= batchEvents || s.batchBytes >= batchBytes {
		return s.flush()
	}
	return nil
}

func (s *streamState) flush() error {
	if s.sink == nil || len(s.batch.Events) == 0 {
		s.batch = parsers.ParseResult{}
		s.batchBytes = 0
		return nil
	}
	err := s.sink(s.batch)
	s.batch = parsers.ParseResult{}
	s.batchBytes = 0
	return err
}

func (s *streamState) finish() *model.ParseCoverage {
	return s.cov
}

// describeCatalogue adds the four system tables to the census as read but not
// interpreted, so their rows are not silently missing from the table summary.
func (s *streamState) describeCatalogue() {
	names := []string{"sysschobjs", "syscolpars", "sysrowsets", "sysallocunits"}
	sort.Strings(names)
	for _, n := range names {
		rows := s.d.catalogueRows[n]
		if rows == 0 {
			continue
		}
		s.cov.Tables = append(s.cov.Tables, model.CoverageTable{Table: n, Rows: rows, Interpreted: false})
	}
}

// describeUnread lists the user tables this parser does not interpret. The
// row counts of those tables are NOT measured (reading every one would mean
// parsing the whole database), and the note says so; the census is capped and
// the remainder is counted in TablesUnlisted.
func (s *streamState) describeUnread() {
	target := map[string]bool{}
	for _, n := range targetTables {
		target[n] = true
	}
	var names []string
	for _, o := range s.d.byID {
		if o.nsid != 1 || !strings.HasPrefix(o.typ, "U") || target[o.name] {
			continue
		}
		names = append(names, o.name)
	}
	sort.Strings(names)
	for i, n := range names {
		if i >= maxUnreadList {
			s.d.unreadRest = len(names) - i
			break
		}
		s.cov.Tables = append(s.cov.Tables, model.CoverageTable{Table: n, Rows: 0, Interpreted: false})
	}
	if len(names) > 0 {
		s.cov.TablesUnlisted += s.d.unreadRest
		s.note(fmt.Sprintf("%d further user tables are present in this msdb and are not read by this parser; their row counts are not measured, and this list is capped at %d", len(names), maxUnreadList))
	}
	s.note("only the Agent job/step/history/schedule/operator/proxy/SSIS and backup tables are interpreted; every other table is catalogued here as not read")
}

// coverageCount renders one table's numbers for a note.
func coverageCount(rows, deleted int) string {
	return "rows=" + strconv.Itoa(rows) + " deleted=" + strconv.Itoa(deleted)
}
