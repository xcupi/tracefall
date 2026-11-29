package narrative_test

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/narrative"
	"tracefall/internal/store"
)

func prepareReview(t *testing.T, in narrative.ReviewInput) *narrative.ReviewPrepared {
	t.Helper()
	p, err := narrative.PrepareReview(in)
	if err != nil {
		t.Fatalf("PrepareReview: %v", err)
	}
	return p
}

func sourceRow(t *testing.T, user, alias string) string {
	t.Helper()
	for _, line := range strings.Split(user, "\n") {
		if strings.Contains(line, "| source="+alias+" ") {
			return line
		}
	}
	t.Fatalf("source row %s missing:\n%s", alias, user)
	return ""
}

func assertAbsentFromPacketAndDictionary(t *testing.T, p *narrative.ReviewPrepared, secrets ...string) {
	t.Helper()
	dictionary, err := json.Marshal(p.Entities())
	if err != nil {
		t.Fatalf("marshal entities: %v", err)
	}
	haystack := p.User + "\n" + p.System + "\n" + string(dictionary)
	for _, secret := range secrets {
		if strings.Contains(haystack, secret) {
			t.Errorf("private source text entered the packet or dictionary: %q", secret)
		}
	}
}

func boolPtr(v bool) *bool { return &v }

func int64Ptr(v int64) *int64 { return &v }

func TestReview_PartialTruncatedTailSourceIsMarkedAndCaveated(t *testing.T) {
	const secret = "SYNTHETIC-PRIVATE-MARKER"
	cov := &model.ParseCoverage{
		RecordsRead:   1000,
		Mapped:        1000,
		RecordsFailed: 1,
		Notes:         []string{secret + " /server/private/path"},
		Failure:       &model.SourceFailure{Stage: "parse", Category: "truncated", Message: secret},
		TruncatedTail: &model.TruncatedTail{Records: 1000, StartOffset: 4096, BytesUnread: 67},
	}
	p := prepareReview(t, narrative.ReviewInput{
		CaseID: "case",
		Events: []model.Event{{ID: "e1", CaseID: "case", EventType: "process_creation"}},
		Sources: []model.SourceFile{{
			ID:               "log_857.trc",
			CaseID:           "case",
			Path:             "/server/private/path/log_857.trc",
			OriginalFilename: secret + ".trc",
			Parser:           secret,
			ImportStatus:     model.SourceFileImported,
			Supported:        true,
			ParseCoverage:    cov,
		}},
	})

	row := sourceRow(t, p.User, "S1")
	for _, want := range []string{
		"parse_coverage=recorded",
		"records_failed=1",
		"source_completeness=partial_truncated_tail",
		"truncated_tail_records=1000",
		"truncated_tail_start_offset=4096",
		"truncated_tail_bytes_unread=67",
	} {
		if !strings.Contains(row, want) {
			t.Errorf("partial source row is missing %q: %s", want, row)
		}
	}
	for _, want := range []string{"sources_partial=1", "K1 source_completeness_caveat", "partial_sources=1", "read in full", "not evidence of absence"} {
		if !strings.Contains(p.User, want) {
			t.Errorf("partial source packet is missing %q:\n%s", want, p.User)
		}
	}
	if got := strings.Count(p.User, "source_completeness_caveat"); got != 1 {
		t.Errorf("the fixed partial-source caveat must be stated once, got %d:\n%s", got, p.User)
	}
	if strings.Contains(p.User, "source_completeness_scope") {
		t.Errorf("a packet with no no_read_loss_recorded source must not state its scope caveat:\n%s", p.User)
	}
	assertAbsentFromPacketAndDictionary(t, p, secret, "/server/private/path")
}

func TestReview_MeasuredCleanSourceIsNotCalledComplete(t *testing.T) {
	p := prepareReview(t, narrative.ReviewInput{
		CaseID: "case",
		Events: []model.Event{{ID: "e1", CaseID: "case", EventType: "process_creation"}},
		Sources: []model.SourceFile{{
			ID:            "full.trc",
			CaseID:        "case",
			ImportStatus:  model.SourceFileImported,
			Supported:     true,
			ParseCoverage: &model.ParseCoverage{RecordsRead: 10, Mapped: 10},
		}},
	})
	row := sourceRow(t, p.User, "S1")
	if !strings.Contains(row, "source_completeness=no_read_loss_recorded") {
		t.Errorf("a measured source without recorded loss is mislabelled: %s", row)
	}
	if strings.Contains(p.User, "source_completeness=complete") {
		t.Errorf("the packet still claims source_completeness=complete:\n%s", p.User)
	}
	if strings.Contains(p.User, "source_completeness_caveat") {
		t.Errorf("a packet without partial sources must not state the partial-source caveat:\n%s", p.User)
	}
	for _, want := range []string{"sources_partial=0", "source_completeness_scope", "no_read_loss_recorded_sources=1", "does not establish that the source was fully analysed or understood"} {
		if !strings.Contains(p.User, want) {
			t.Errorf("measured packet is missing %q:\n%s", want, p.User)
		}
	}
}

func TestReview_UnrecordedCoverageIsNotDetermined(t *testing.T) {
	p := prepareReview(t, narrative.ReviewInput{
		CaseID: "case",
		Events: []model.Event{{ID: "e1", CaseID: "case", EventType: "process_creation"}},
		Sources: []model.SourceFile{{
			ID:           "unknown.trc",
			CaseID:       "case",
			ImportStatus: model.SourceFileImported,
			Supported:    true,
		}},
	})
	row := sourceRow(t, p.User, "S1")
	if !strings.Contains(row, "parse_coverage=not_recorded source_completeness=not_determined") {
		t.Errorf("unrecorded coverage is not stated as not determined: %s", row)
	}
	if strings.Contains(row, "source_completeness=complete") || strings.Contains(row, "source_completeness=no_read_loss_recorded") {
		t.Errorf("unrecorded coverage was claimed complete or loss-free: %s", row)
	}
	if strings.Contains(p.User, "source_completeness_scope") {
		t.Errorf("unrecorded coverage must not emit the no-read-loss scope caveat:\n%s", p.User)
	}
}

func TestReview_RecordedReadFailuresWithoutTailAreNeverComplete(t *testing.T) {
	for name, cov := range map[string]*model.ParseCoverage{
		"records_failed": {RecordsRead: 10, RecordsFailed: 2},
		"chunks_failed":  {RecordsRead: 10, ChunksFailed: 1},
		"limit_reached":  {RecordsRead: 10, LimitReached: true},
	} {
		t.Run(name, func(t *testing.T) {
			p := prepareReview(t, narrative.ReviewInput{
				CaseID: "case",
				Events: []model.Event{{ID: "e1", CaseID: "case", EventType: "process_creation"}},
				Sources: []model.SourceFile{{
					ID:            "failed.trc",
					CaseID:        "case",
					ImportStatus:  model.SourceFileImported,
					Supported:     true,
					ParseCoverage: cov,
				}},
			})
			row := sourceRow(t, p.User, "S1")
			if strings.Contains(row, "source_completeness=complete") {
				t.Errorf("a source with recorded failures was claimed complete: %s", row)
			}
			if !strings.Contains(row, "source_completeness=incomplete") {
				t.Errorf("a source with recorded failures is not marked incomplete: %s", row)
			}
			if strings.Contains(p.User, "source_completeness_caveat") {
				t.Errorf("a failure that is not an unread tail must not claim the partial-tail caveat:\n%s", p.User)
			}
			if strings.Contains(p.User, "source_completeness_scope") {
				t.Errorf("a packet without no_read_loss_recorded sources must not state its scope caveat:\n%s", p.User)
			}
		})
	}
}

func TestReview_InformationalNotesAndUndatedAreNotReadLoss(t *testing.T) {
	const secret = "SYNTHETIC-NOTES-MARKER"
	cases := map[string]struct {
		cov        *model.ParseCoverage
		notesShown bool
	}{
		// Undated means every default-trace record has a local time without an
		// offset, deliberately not given a UTC timestamp. That is a time-basis
		// limitation, not a failed or unread source.
		"undated": {
			cov: &model.ParseCoverage{RecordsRead: 1000, Mapped: 1000, Undated: 1000},
		},
		// Notes can be informational: an unknown column kept as a raw value, or
		// preallocation slack at the tail. They are not read failures, and the
		// packet must not copy their text.
		"informational_notes": {
			cov: &model.ParseCoverage{RecordsRead: 1000, Mapped: 1000, Notes: []string{
				"record 2949: column 66 is not in the published column table; kept as a raw value",
				"1 trailing zero bytes ignored as preallocation slack " + secret,
			}},
			notesShown: true,
		},
		"notes_and_undated": {
			cov: &model.ParseCoverage{RecordsRead: 1000, Mapped: 1000, Undated: 1000, Notes: []string{
				"record 2949: column 66 is not in the published column table; kept as a raw value " + secret,
			}},
			notesShown: true,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := prepareReview(t, narrative.ReviewInput{
				CaseID: "case",
				Events: []model.Event{{ID: "e1", CaseID: "case", EventType: "process_creation"}},
				Sources: []model.SourceFile{{
					ID:            "log_853.trc",
					CaseID:        "case",
					ImportStatus:  model.SourceFileImported,
					Supported:     true,
					ParseCoverage: tc.cov,
				}},
			})
			row := sourceRow(t, p.User, "S1")
			if !strings.Contains(row, "source_completeness=no_read_loss_recorded") {
				t.Errorf("a complete read with informational notes/undated records is mislabelled: %s", row)
			}
			if strings.Contains(row, "source_completeness=incomplete") {
				t.Errorf("informational notes/undated records were treated as read loss: %s", row)
			}
			if tc.notesShown != strings.Contains(row, "notes_present=true") {
				t.Errorf("notes_present must stay a separate fact (want %t): %s", tc.notesShown, row)
			}
			if !strings.Contains(p.User, "source_completeness_scope") {
				t.Errorf("a loss-free sampled source must carry the scope caveat:\n%s", p.User)
			}
			assertAbsentFromPacketAndDictionary(t, p, secret)
		})
	}
}

func TestReview_EveryRecordedLossFieldIsIncomplete(t *testing.T) {
	cases := map[string]*model.ParseCoverage{
		"failure":                   {RecordsRead: 10, Mapped: 10, Failure: &model.SourceFailure{Stage: "parse", Category: "corrupt", Message: "synthetic"}},
		"failure_without_counters":  {Failure: &model.SourceFailure{Stage: "parse", Category: "corrupt", Message: "synthetic"}},
		"notes_with_unmapped":       {RecordsRead: 10, Mapped: 9, Unmapped: 1, Notes: []string{"synthetic parser caveat"}},
		"undated_with_failure":      {RecordsRead: 10, Mapped: 10, Undated: 10, Failure: &model.SourceFailure{Stage: "parse", Category: "corrupt", Message: "synthetic"}},
		"unmapped":                  {RecordsRead: 10, Mapped: 9, Unmapped: 1},
		"records_failed":            {RecordsRead: 10, Mapped: 10, RecordsFailed: 1},
		"chunks_failed":             {RecordsRead: 10, Mapped: 10, ChunksFailed: 1},
		"limit_reached":             {RecordsRead: 10, Mapped: 10, LimitReached: true},
		"unlisted_records":          {RecordsRead: 10, Mapped: 10, UnlistedRecords: 1},
		"tables_unlisted":           {RecordsRead: 10, Mapped: 10, TablesUnlisted: 1},
		"mapped_below_records_read": {RecordsRead: 10, Mapped: 9},
		"by_event_gap":              {RecordsRead: 10, Mapped: 10, ByEvent: []model.CoverageEvent{{Provider: "p", Channel: "c", EventID: 1, Records: 2, Mapped: 1}}},
		"table_uninterpreted":       {RecordsRead: 10, Mapped: 10, Tables: []model.CoverageTable{{Table: "t", Rows: 2, Interpreted: false}}},
		"table_deleted":             {RecordsRead: 10, Mapped: 10, Tables: []model.CoverageTable{{Table: "t", Rows: 2, Interpreted: true, Deleted: 1}}},
		"dirty_shutdown":            {RecordsRead: 10, Mapped: 10, DatabaseState: "dirty shutdown", CleanShutdown: boolPtr(false)},
		"database_state_only":       {RecordsRead: 10, Mapped: 10, DatabaseState: "dirty shutdown"},
		"hive_replayed_partial":     {RecordsRead: 10, Mapped: 10, HiveReplay: &model.HiveReplay{State: "replayed_partial"}},
		"hive_not_recoverable":      {RecordsRead: 10, Mapped: 10, HiveReplay: &model.HiveReplay{State: "not_recoverable"}},
		"hive_no_logs":              {RecordsRead: 10, Mapped: 10, HiveReplay: &model.HiveReplay{State: "no_logs"}},
		"hive_unknown_state":        {RecordsRead: 10, Mapped: 10, HiveReplay: &model.HiveReplay{State: "future_state"}},
		"hive_reason":               {RecordsRead: 10, Mapped: 10, HiveReplay: &model.HiveReplay{State: "clean", Reason: "synthetic caveat"}},
		"hive_companion_failed":     {RecordsRead: 10, Mapped: 10, HiveReplay: &model.HiveReplay{State: "clean", Companions: []model.HiveCompanion{{Path: "x", Status: model.CompanionFailed}}}},
		"hive_companion_oversize":   {RecordsRead: 10, Mapped: 10, HiveReplay: &model.HiveReplay{State: "clean", Companions: []model.HiveCompanion{{Path: "x", Status: model.CompanionOversize}}}},
		"ntfs_unmapped_non_base":    {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceMFT, UnmappedNonBase: 1}},
		"ntfs_unmapped_no_name":     {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceMFT, UnmappedNoName: 1}},
		"ntfs_unmapped_no_time":     {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceMFT, UnmappedNoTime: 1}},
		"ntfs_attribute_list":       {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceMFT, AttributeListRecords: 1}},
		"ntfs_unmapped_undated":     {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceUSN, UnmappedUndated: 1}},
		"ntfs_unmapped_unsupported": {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceUSN, UnmappedUnsupported: 1}},
		"ntfs_non_record_bytes":     {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceUSN, NonRecordBytes: 9}},
		"ntfs_non_record_offset":    {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceUSN, FirstNonRecordOffset: int64Ptr(100)}},
		"ntfs_log_detail_loss":      {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceLogFile, LogRecords: 2, LogRecordsRetained: 1}},
		"ntfs_failed":               {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceMFT, Failed: true}},
		"ntfs_failure_class":        {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceMFT, FailureClass: model.NtfsFailureCorrupt}},
		"ntfs_failure_offset":       {RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceMFT, FailureOffset: int64Ptr(0)}},
	}
	for name, cov := range cases {
		t.Run(name, func(t *testing.T) {
			p := prepareReview(t, narrative.ReviewInput{
				CaseID: "case",
				Events: []model.Event{{ID: "e1", CaseID: "case", EventType: "process_creation"}},
				Sources: []model.SourceFile{{
					ID:            name + ".trc",
					CaseID:        "case",
					ImportStatus:  model.SourceFileImported,
					Supported:     true,
					ParseCoverage: cov,
				}},
			})
			row := sourceRow(t, p.User, "S1")
			if !strings.Contains(row, "source_completeness=incomplete") {
				t.Errorf("recorded loss %q is not marked incomplete: %s", name, row)
			}
			if strings.Contains(row, "source_completeness=no_read_loss_recorded") {
				t.Errorf("recorded loss %q was claimed loss-free: %s", name, row)
			}
			if strings.Contains(p.User, "source_completeness=complete") {
				t.Errorf("packet still claims source_completeness=complete:\n%s", p.User)
			}
			if strings.Contains(p.User, "source_completeness_scope") {
				t.Errorf("a packet with no no_read_loss_recorded source must not state its scope caveat:\n%s", p.User)
			}
		})
	}
}

func TestReview_NormalNtfsSkipsAreNotLoss(t *testing.T) {
	p := prepareReview(t, narrative.ReviewInput{
		CaseID: "case",
		Events: []model.Event{{ID: "e1", CaseID: "case", EventType: "process_creation"}},
		Sources: []model.SourceFile{{
			ID:            "normal-mft",
			CaseID:        "case",
			ImportStatus:  model.SourceFileImported,
			Supported:     true,
			ParseCoverage: &model.ParseCoverage{RecordsRead: 10, Mapped: 10, Ntfs: &model.NtfsCoverage{Source: model.NtfsSourceMFT, ZeroSlots: 3, FreeMapped: 2}},
		}},
	})
	row := sourceRow(t, p.User, "S1")
	if !strings.Contains(row, "source_completeness=no_read_loss_recorded") {
		t.Errorf("normal empty/free NTFS slots were treated as recorded loss: %s", row)
	}
	if strings.Contains(row, "source_completeness=incomplete") {
		t.Errorf("normal empty/free NTFS slots were marked incomplete: %s", row)
	}
}

func TestReview_PartialSourceCountIncludesSourcesOutsideTheSourceSample(t *testing.T) {
	in := narrative.ReviewInput{
		CaseID: "case",
		Events: []model.Event{{ID: "e1", CaseID: "case", EventType: "process_creation"}},
	}
	for i := 0; i < narrative.ReviewMaxSources; i++ {
		in.Sources = append(in.Sources, model.SourceFile{
			ID:            fmt.Sprintf("s%03d", i),
			CaseID:        "case",
			ImportStatus:  model.SourceFileImported,
			Supported:     true,
			ParseCoverage: &model.ParseCoverage{RecordsRead: 1, Mapped: 1},
		})
	}
	in.Sources = append(in.Sources, model.SourceFile{
		ID:            "z-partial",
		CaseID:        "case",
		ImportStatus:  model.SourceFileImported,
		Supported:     true,
		ParseCoverage: &model.ParseCoverage{RecordsRead: 5, RecordsFailed: 1, TruncatedTail: &model.TruncatedTail{Records: 5, StartOffset: 100, BytesUnread: 7}},
	})
	p := prepareReview(t, in)
	for _, want := range []string{"sources_total=61", "sources_included=60", "sources_omitted=1", "sources_partial=1", "partial_sources=1", "source_completeness_scope", "no_read_loss_recorded_sources=60"} {
		if !strings.Contains(p.User, want) {
			t.Errorf("global partial-source total %q is missing:\n%s", want, p.User)
		}
	}
	if strings.Contains(p.User, "source_completeness=complete") {
		t.Errorf("the packet still claims source_completeness=complete:\n%s", p.User)
	}
	if strings.Contains(p.User, "partial_truncated_tail") {
		t.Errorf("the omitted source's per-row marker must not appear in the bounded sample:\n%s", p.User)
	}
}

func TestAddBatchCatalogCarriesTheGlobalPartialSourceCount(t *testing.T) {
	p := prepareReview(t, narrative.ReviewInput{
		CaseID: "case",
		Events: []model.Event{{ID: "e1", CaseID: "case", EventType: "process_creation"}},
	})
	narrative.AddBatchCatalog(p, narrative.ReviewCoverage{SourcesTotal: 5, SourcesPartial: 2}, 1)
	for _, want := range []string{
		"catalog_sources_total=5",
		"catalog_sources_partial=2",
		"partial_sources=2",
		"not evidence of absence",
	} {
		if !strings.Contains(p.User, want) {
			t.Errorf("batch catalog is missing %q:\n%s", want, p.User)
		}
	}
	if got := strings.Count(p.User, "source_completeness_caveat"); got != 1 {
		t.Errorf("the batch catalog must state the partial-source caveat once, got %d:\n%s", got, p.User)
	}
}

func TestAddBatchCatalogDoesNotDuplicateASampledPacketCaveat(t *testing.T) {
	p := prepareReview(t, narrative.ReviewInput{
		CaseID: "case",
		Events: []model.Event{{ID: "e1", CaseID: "case", EventType: "process_creation"}},
		Sources: []model.SourceFile{{
			ID:            "partial.trc",
			CaseID:        "case",
			ImportStatus:  model.SourceFileImported,
			Supported:     true,
			ParseCoverage: &model.ParseCoverage{RecordsRead: 5, RecordsFailed: 1, TruncatedTail: &model.TruncatedTail{Records: 5, StartOffset: 100, BytesUnread: 7}},
		}},
	})
	if p.Coverage.SourcesPartial != 1 {
		t.Fatalf("packet local partial count = %d, want 1", p.Coverage.SourcesPartial)
	}
	narrative.AddBatchCatalog(p, narrative.ReviewCoverage{SourcesTotal: 3, SourcesPartial: 2}, 1)
	if got := strings.Count(p.User, "source_completeness_caveat"); got != 1 {
		t.Errorf("the fixed caveat must be stated once, got %d:\n%s", got, p.User)
	}
	if !strings.Contains(p.User, "catalog_sources_partial=2") {
		t.Errorf("the catalog's global partial count is missing:\n%s", p.User)
	}
}

func TestReviewSnapshotCountsPartialSourcesForTheWholeCatalog(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "partial.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err = s.CreateCase(model.Case{ID: "case01", Name: "Synthetic", Status: "created"}); err != nil {
		t.Fatal(err)
	}
	files := []model.SourceFile{
		{ID: "full", CaseID: "case01", CollectionID: "collection01", Path: "full.trc", SHA256: "full-hash", ImportStatus: model.SourceFileImported, Supported: true, ParseCoverage: &model.ParseCoverage{RecordsRead: 10, Mapped: 10}},
		{ID: "partial", CaseID: "case01", CollectionID: "collection01", Path: "partial.trc", SHA256: "partial-hash", ImportStatus: model.SourceFileImported, Supported: true, ParseCoverage: &model.ParseCoverage{RecordsRead: 1000, Mapped: 1000, RecordsFailed: 1, TruncatedTail: &model.TruncatedTail{Records: 1000, StartOffset: 4096, BytesUnread: 67}}},
	}
	if err = s.CreateCollectionWithSourceFiles(model.Collection{ID: "collection01", CaseID: "case01"}, files); err != nil {
		t.Fatal(err)
	}
	snap, err := s.FreezeReviewSnapshot(context.Background(), "case01", "plan01")
	if err != nil {
		t.Fatal(err)
	}
	if snap.Coverage.SourcesTotal != 2 {
		t.Errorf("sources_total changed: got %d, want 2", snap.Coverage.SourcesTotal)
	}
	if snap.Coverage.SourcesPartial != 1 {
		t.Errorf("global catalog partial-source count = %d, want 1", snap.Coverage.SourcesPartial)
	}
}
