//go:build linux

package store

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func isolatedSafetyStore(t *testing.T) *Store {
	t.Helper()
	s, e := OpenStatusIsolated(filepath.Join(t.TempDir(), "synthetic.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func assertStatusPendingHidden(t *testing.T, s *Store) {
	t.Helper()
	for reader, n := range visibleOf(t, s, segSrcA) {
		want := 0
		switch reader {
		case "CountEvents", "CountEventsByCollection", "SearchEvents.total", "EventSource.Refs.total":
			want = 1
		} // committed baseline
		if n != want {
			t.Errorf("%s saw %d; want %d with pending source hidden", reader, n, want)
		}
	}
}

func TestStatusIsolationRejectsUnsafeInputsWithoutConversion(t *testing.T) {
	for _, path := range []string{":memory:", "relative.db", "file:/local.db?mode=memory", "/tmp/db?mode=rwc", "/tmp/db#fragment"} {
		if s, e := OpenStatusIsolated(path); e == nil {
			s.Close()
			t.Errorf("accepted unsafe input %q", path)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy.db")
	s, e := Open(path)
	if e != nil {
		t.Fatal(e)
	}
	// Force rollback journal mode to simulate a legacy pre-WAL database.
	if _, e = s.db.Exec("PRAGMA journal_mode=DELETE"); e != nil {
		t.Fatal(e)
	}
	s.Close()
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if s, e = OpenStatusIsolated(path); e == nil {
		s.Close()
		t.Fatal("converted existing rollback DB")
	}
	after, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if string(before) != string(after) {
		t.Error("refused existing DB was modified")
	}
	link := filepath.Join(dir, "link.db")
	if e = os.Symlink(path, link); e != nil {
		t.Fatal(e)
	}
	if s, e = OpenStatusIsolated(link); e == nil {
		s.Close()
		t.Fatal("accepted symlink DB")
	}
	if s, e = OpenStatusIsolated(dir); e == nil {
		s.Close()
		t.Fatal("accepted directory DB")
	}
}

func TestStatusIsolationReaderConnectionsAndDeadline(t *testing.T) {
	s := isolatedSafetyStore(t)
	var held []*sql.Conn
	for i := 0; i < 2; i++ {
		c, e := s.statusReader.Conn(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		held = append(held, c)
		for pragma, want := range map[string]int{"query_only": 1, "foreign_keys": 1, "busy_timeout": 100} {
			var got int
			if e = c.QueryRowContext(context.Background(), "PRAGMA "+pragma).Scan(&got); e != nil || got != want {
				t.Fatalf("conn %d %s=%d want %d: %v", i, pragma, got, want, e)
			}
		}
		if _, e = c.ExecContext(context.Background(), "PRAGMA query_only=OFF"); e != nil {
			t.Fatal(e)
		}
		if _, e = c.ExecContext(context.Background(), "CREATE TABLE reader_must_not_write(x)"); e == nil {
			t.Fatal("mode=ro permits write after disabling query_only")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, e := s.StatusReadView(ctx).ListPipelineJobs("absent")
	if !errors.Is(e, context.DeadlineExceeded) {
		t.Fatalf("pool wait did not honor context: %v", e)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("unbounded pool wait")
	}
	for _, c := range held {
		c.Close()
	}
	// Fresh connections must restore query_only, not inherit the test's OFF.
	s.statusReader.SetMaxIdleConns(0)
	s.statusReader.SetMaxIdleConns(2)
	var queryOnly int
	if e = s.statusReader.QueryRow("PRAGMA query_only").Scan(&queryOnly); e != nil || queryOnly != 1 {
		t.Fatalf("reopened connection query_only=%d: %v", queryOnly, e)
	}
}

func TestStatusIsolationWALSpillAndCheckpointVisibility(t *testing.T) {
	s := isolatedSafetyStore(t)
	seedCase(t, s, "case")
	now := time.Now().UTC()
	if e := s.CreatePipelineJob(newJob("job", "case", now)); e != nil {
		t.Fatal(e)
	}
	before, e := s.GetPipelineJob("job")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.db.Exec("PRAGMA cache_size=8; CREATE TABLE synthetic_spill(data BLOB)"); e != nil {
		t.Fatal(e)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.WithSourceTransaction(context.Background(), func(v *Store) error {
			for i := 0; i < 256; i++ {
				if _, e := v.sourceTx.Exec("INSERT INTO synthetic_spill VALUES(zeroblob(32768))"); e != nil {
					return e
				}
			}
			if _, e := v.sourceTx.Exec("UPDATE pipeline_jobs SET status='succeeded', updated_at=? WHERE id='job'", fmtTime(now.Add(time.Second))); e != nil {
				return e
			}
			close(entered)
			<-release
			return nil
		})
	}()
	select {
	case <-entered:
	case e := <-done:
		t.Fatalf("writer failed: %v", e)
	case <-time.After(10 * time.Second):
		t.Fatal("writer setup stalled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	got, e := s.StatusReadView(ctx).GetPipelineJob("job")
	close(release)
	writeErr := <-done
	if e != nil || got.Status != before.Status || !got.UpdatedAt.Equal(before.UpdatedAt) {
		t.Fatalf("spill leaked/unavailable uncommitted status: %+v %v", got, e)
	}
	if writeErr != nil {
		t.Fatal(writeErr)
	}
	got, e = s.StatusReadView(context.Background()).GetPipelineJob("job")
	if e != nil || got.Status != model.JobSucceeded || !got.UpdatedAt.Equal(now.Add(time.Second)) {
		t.Fatalf("committed checkpoint not visible: %+v %v", got, e)
	}
	t.Log("8 MiB spilled source transaction preserved committed status and original updated_at until COMMIT")
}

func TestStatusIsolationAtomicSourceAdmission(t *testing.T) {
	for _, commit := range []bool{false, true} {
		t.Run(map[bool]string{false: "rollback", true: "commit"}[commit], func(t *testing.T) {
			s := isolatedSafetyStore(t)
			seedSegSources(t, s)
			entered, release := make(chan struct{}), make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- s.WithSourceTransaction(context.Background(), func(v *Store) error {
					p := segPayload(segSrcA, 0, 3)
					if e := v.SaveRawEvidence(p.Raw); e != nil {
						return e
					}
					if e := v.SaveEvents(p.Events); e != nil {
						return e
					}
					if e := v.SaveEventObservations(p.Observations); e != nil {
						return e
					}
					if ok, e := v.MarkSourceFileImported(segSrcA, 3, time.Now().UTC()); e != nil || !ok {
						return errors.New("failed synthetic source transition")
					}
					close(entered)
					<-release
					if !commit {
						return errors.New("injected source failure")
					}
					return nil
				})
			}()
			select {
			case <-entered:
			case e := <-done:
				t.Fatalf("admission setup: %v", e)
			case <-time.After(5 * time.Second):
				t.Fatal("admission stalled")
			}
			reader := s.StatusReadView(context.Background())
			files, e := reader.ListSourceFiles(segCase)
			var state string
			for _, f := range files {
				if f.ID == segSrcA {
					state = f.ImportStatus
				}
			}
			var raw int
			queryErr := reader.db.QueryRow("SELECT COUNT(*) FROM raw_evidence WHERE source_file_id=?", segSrcA).Scan(&raw)
			close(release)
			writeErr := <-done
			if e != nil || queryErr != nil || state != model.SourceFileDiscovered || raw != 0 {
				t.Fatalf("uncommitted source leaked status=%s raw=%d %v %v", state, raw, e, queryErr)
			}
			if commit && writeErr != nil {
				t.Fatal(writeErr)
			}
			if !commit && writeErr == nil {
				t.Fatal("rollback succeeded")
			}
			want := 0
			wantState := model.SourceFileDiscovered
			if commit {
				want = 3
				wantState = model.SourceFileImported
			}
			for _, table := range []string{"raw_evidence", "events", "event_observations"} {
				if got := rowCount(t, s, "SELECT COUNT(*) FROM "+table+" WHERE source_file_id=?", segSrcA); got != want {
					t.Errorf("%s admitted %d want %d", table, got, want)
				}
			}
			if srcStatus(t, s, segSrcA) != wantState {
				t.Error("source state not atomic with evidence")
			}
		})
	}
}

func TestStatusIsolationSegmentedFinalize(t *testing.T) {
	s := isolatedSafetyStore(t)
	seedSegSources(t, s)
	if e := s.BeginSegmentedImport(segSrcA); e != nil {
		t.Fatal(e)
	}
	totals := commitSeg(t, s, segSrcA, 0, 3)
	assertStatusPendingHidden(t, s)
	if e := s.FinalizeSegmentedImport(context.Background(), segSrcA, FinalizeExpectation{SegmentTotals: totals, ImportedAt: time.Now().UTC()}); e != nil {
		t.Fatal(e)
	}
	files, e := s.StatusReadView(context.Background()).ListSourceFiles(segCase)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, f := range files {
		if f.ID == segSrcA {
			found = true
			if f.ImportStatus != model.SourceFileImported || f.EventCount != 3 {
				t.Fatalf("final status %+v", f)
			}
		}
	}
	if !found {
		t.Fatal("missing finalized source")
	}
	if n := visibleOf(t, s, segSrcA)["ListEvents"]; n != 3 {
		t.Fatalf("finalized evidence count=%d", n)
	}
}

func TestStatusIsolationLocalFilesystemFailClosed(t *testing.T) {
	if e := statusLocalFilesystem("/proc"); e == nil {
		t.Fatal("procfs incorrectly allowed")
	}
	if e := statusLocalFilesystem(filepath.Join(t.TempDir(), "nonexistent")); e == nil {
		t.Fatal("unknown filesystem allowed")
	}
}

func TestStatusIsolationCancellationRollsBackSource(t *testing.T) {
	s := isolatedSafetyStore(t)
	seedSegSources(t, s)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := s.WithSourceTransaction(ctx, func(v *Store) error {
		if e := v.SaveRawEvidence([]model.RawEvidence{{ID: "cancelled", CaseID: segCase, SourceFileID: segSrcA, Raw: "synthetic"}}); e != nil {
			return e
		}
		cancel()
		return nil
	})
	if !errors.Is(e, context.Canceled) {
		t.Fatalf("cancel result: %v", e)
	}
	if n := rowCount(t, s, "SELECT COUNT(*) FROM raw_evidence WHERE id='cancelled'"); n != 0 {
		t.Fatal("cancel admitted a partial source")
	}
	if srcStatus(t, s, segSrcA) != model.SourceFileDiscovered {
		t.Fatal("cancel changed source state")
	}
}

func TestStatusIsolationSegmentedVisibilityAndRecovery(t *testing.T) {
	s := isolatedSafetyStore(t)
	seedSegSources(t, s)
	if e := s.BeginSegmentedImport(segSrcA); e != nil {
		t.Fatal(e)
	}
	commitSeg(t, s, segSrcA, 0, 3)
	files, e := s.StatusReadView(context.Background()).ListSourceFiles(segCase)
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, f := range files {
		if f.ID == segSrcA {
			found = true
			if f.ImportStatus != model.SourceFileImporting || f.EventCount != 0 {
				t.Fatalf("false partial completion: %+v", f)
			}
		}
	}
	if !found {
		t.Fatal("missing importing status")
	}
	assertStatusPendingHidden(t, s)
	rec, e := s.RecoverOrphanedImports(context.Background(), func(string) bool { return false })
	if e != nil || len(rec) != 1 {
		t.Fatalf("recovery %v %v", rec, e)
	}
	if n := rowCount(t, s, "SELECT COUNT(*) FROM raw_evidence WHERE source_file_id=?", segSrcA); n != 0 {
		t.Fatal("orphan recovery left raw evidence")
	}
	if srcStatus(t, s, segSrcA) != model.SourceFileFailed {
		t.Fatal("recovery falsely reports success")
	}
}

func TestStatusIsolationCrashRecovery(t *testing.T) {
	if path := os.Getenv("TRACEFALL_SYNTHETIC_STATUS_CRASH_DB"); path != "" {
		// Only this test's child takes this branch; it exits, never signals a server.
		s, e := OpenStatusIsolated(path)
		if e != nil {
			t.Fatal(e)
		}
		seedSegSources(t, s)
		if e = s.BeginSegmentedImport(segSrcA); e != nil {
			t.Fatal(e)
		}
		commitSeg(t, s, segSrcA, 0, 3)
		tx, e := s.db.Begin()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = tx.Exec("INSERT INTO raw_evidence(id,case_id,source_file_id,source_reference,raw) VALUES('uncommitted',?,?,'','x')", segCase, segSrcA); e != nil {
			t.Fatal(e)
		}
		os.Exit(73) // actual abrupt process exit with an open SQLite transaction
	}
	path := filepath.Join(t.TempDir(), "crash.db")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestStatusIsolationCrashRecovery$", "-test.v")
	cmd.Env = append(os.Environ(), "TRACEFALL_SYNTHETIC_STATUS_CRASH_DB="+path)
	out, e := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(e, &exit) || exit.ExitCode() != 73 {
		t.Fatalf("child exit: %v\n%s", e, out)
	}
	s, e := OpenStatusIsolated(path)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if n := rowCount(t, s, "SELECT COUNT(*) FROM raw_evidence WHERE id='uncommitted'"); n != 0 {
		t.Fatal("uncommitted crash row survived")
	}
	p, ok, e := s.SegmentedImportProgress(segSrcA)
	if e != nil || !ok || p.Raw != 3 || p.Segments != 1 {
		t.Fatalf("crash checkpoint %+v %v %v", p, ok, e)
	}
	assertStatusPendingHidden(t, s)
	rec, e := s.RecoverOrphanedImports(context.Background(), func(string) bool { return false })
	if e != nil || len(rec) != 1 {
		t.Fatalf("post-crash recovery %v %v", rec, e)
	}
	var integrity string
	if e = s.db.QueryRow("PRAGMA integrity_check").Scan(&integrity); e != nil || integrity != "ok" {
		t.Fatalf("integrity %s %v", integrity, e)
	}
}

func TestStatusIsolationShortReadsDoNotPinWAL(t *testing.T) {
	s := isolatedSafetyStore(t)
	seedCase(t, s, "case")
	now := time.Now().UTC()
	if e := s.CreatePipelineJob(newJob("job", "case", now)); e != nil {
		t.Fatal(e)
	}
	var path string
	var seq int
	var name string
	if e := s.db.QueryRow("PRAGMA database_list").Scan(&seq, &name, &path); e != nil {
		t.Fatal(e)
	}
	var max int64
	for i := 0; i < 1200; i++ {
		progress := strings.Repeat("x", 2048)
		if e := s.UpdatePipelineJob("job", JobUpdate{Progress: &progress}, now.Add(time.Duration(i)*time.Millisecond)); e != nil {
			t.Fatal(e)
		}
		if _, e := s.StatusReadView(context.Background()).GetPipelineJob("job"); e != nil {
			t.Fatal(e)
		}
		fi, e := os.Stat(path + "-wal")
		if e != nil {
			t.Fatal(e)
		}
		if fi.Size() > max {
			max = fi.Size()
		}
	}
	if max > 12<<20 {
		t.Fatalf("short requests pinned WAL: peak=%d", max)
	}
	var busy, log, checkpoint int
	if e := s.db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &log, &checkpoint); e != nil || busy != 0 {
		t.Fatalf("reader leaked snapshot: busy=%d %v", busy, e)
	}
	fi, e := os.Stat(path + "-wal")
	if e != nil || fi.Size() != 0 {
		t.Fatalf("synthetic WAL did not truncate: %v %v", fi, e)
	}
	t.Logf("1200 sequential status polls: WAL peak %d bytes; idle truncate busy=%d WAL=%d bytes", max, busy, fi.Size())
}
