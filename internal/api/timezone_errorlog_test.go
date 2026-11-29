package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

// importErrorLogFixture builds a local-path collection holding one SQL
// Server ERRORLOG record whose clock reads 2026-10-21 16:05:40.12, with a
// synthetic SYSTEM hive recording UTC+7 when withHive is true. It imports
// only the ERRORLOG, so the hive is evidence the service reads but never
// parses into events.
func importErrorLogFixture(t *testing.T, withHive bool) (svc *Service, caseID, collectionID, eventID string) {
	t.Helper()
	svc = newTestService(t)
	c, err := svc.CreateCase("errorlog timezone "+t.Name(), "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if withHive {
		tzSystemHive(t, filepath.Join(root, "Windows", "System32", "config", "SYSTEM"))
	}
	logPath := filepath.Join(root, "Program Files", "Microsoft SQL Server", "MSSQL14.MSSQLSERVER", "MSSQL", "Log", "ERRORLOG")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		t.Fatal(err)
	}
	text := "2026-10-21 16:05:40.12 Logon       Login failed for user 'alice'. [CLIENT: 203.0.113.5]\r\n"
	if err := os.WriteFile(logPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	disc, err := svc.DiscoverEvidenceFromPath(c.ID, root)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	files, err := svc.store.ListSourceFilesByCollection(disc.Collection.ID)
	if err != nil {
		t.Fatal(err)
	}
	var logID string
	for _, f := range files {
		if filepath.Base(f.Path) == "ERRORLOG" {
			logID = f.ID
		}
	}
	if logID == "" {
		t.Fatalf("ERRORLOG was not catalogued; files = %v", files)
	}
	if _, err := svc.ImportEvidence(c.ID, disc.Collection.ID, []string{logID}); err != nil {
		t.Fatalf("import: %v", err)
	}
	events, err := svc.store.ListEvents(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("events = %d, want exactly the one ERRORLOG record", len(events))
	}
	return svc, c.ID, disc.Collection.ID, events[0].ID
}

func TestImportErrorLog_UsesTheCollectionsSystemHiveZone(t *testing.T) {
	svc, caseID, collectionID, eventID := importErrorLogFixture(t, true)

	col, err := svc.store.GetCollection(collectionID)
	if err != nil {
		t.Fatal(err)
	}
	if !col.TimeZone.Recorded || col.TimeZone.ActiveBiasMinutes != -420 {
		t.Fatalf("collection time zone = %+v; want the UTC+7 basis from this collection's SYSTEM hive", col.TimeZone)
	}

	ev, err := svc.store.GetEvent(eventID)
	if err != nil {
		t.Fatal(err)
	}
	// 16:05:40.12 local in UTC+7 is 09:05:40.12 UTC.
	if got := ev.Timestamp.UTC().Format(time.RFC3339Nano); got != "2026-10-21T09:05:40.12Z" {
		t.Fatalf("stored timestamp = %q, want 2026-10-21T09:05:40.12Z", got)
	}
	if got := ev.Extra["timestamp_local"]; got != "2026-10-21 16:05:40.12" {
		t.Errorf("timestamp_local = %q; the recorded reading must be kept", got)
	}
	basis := ev.Extra["timestamp_basis"]
	for _, want := range []string{"local time converted with host zone from SYSTEM hive", "SE Asia Standard Time", "UTC+07:00"} {
		if !strings.Contains(basis, want) {
			t.Errorf("timestamp_basis = %q; must contain %q", basis, want)
		}
	}
	if got := ev.Extra["timestamp_zone_source"]; !strings.Contains(got, "SYSTEM") {
		t.Errorf("timestamp_zone_source = %q; must name the hive", got)
	}
	if ev.DedupHash != ev.ComputeDedupHash() {
		t.Errorf("stored dedup hash does not match the converted event's identity")
	}
	_ = caseID
}

func TestImportErrorLog_WithoutSystemHiveStaysUndated(t *testing.T) {
	svc, _, _, eventID := importErrorLogFixture(t, false)

	ev, err := svc.store.GetEvent(eventID)
	if err != nil {
		t.Fatal(err)
	}
	if !ev.Timestamp.IsZero() {
		t.Fatalf("stored timestamp = %v; with no SYSTEM hive the local reading must stay undated", ev.Timestamp)
	}
	if ev.Extra["timestamp_basis"] != "local time; offset not recorded" {
		t.Errorf("timestamp_basis = %q; must stay the recorded local-time statement", ev.Extra["timestamp_basis"])
	}
	if _, ok := ev.Extra["timestamp_zone_source"]; ok {
		t.Error("timestamp_zone_source present without a recorded zone")
	}
}

// zeroStoredEvent rewrites an already-imported event as the pre-fix parser
// stored it: zero timestamp, the local reading, and the old basis sentence.
func zeroStoredEvent(t *testing.T, svc *Service, eventID string) {
	t.Helper()
	ev, err := svc.store.GetEvent(eventID)
	if err != nil {
		t.Fatal(err)
	}
	ev.Timestamp = time.Time{}
	ev.Extra["timestamp_basis"] = "local time; offset not recorded"
	delete(ev.Extra, "timestamp_zone_source")
	extraJSON, err := json.Marshal(ev.Extra)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.store.DB().Exec(
		`UPDATE events SET timestamp = ?, extra_json = ?, dedup_hash = ? WHERE id = ?`,
		"0001-01-01T00:00:00.000000000Z", string(extraJSON), "legacy-zero-hash", eventID,
	); err != nil {
		t.Fatal(err)
	}
}

func TestStoredSQLLocalTimes_AreConvertedByTheRerunnableEnrichment(t *testing.T) {
	svc, caseID, _, eventID := importErrorLogFixture(t, true)
	zeroStoredEvent(t, svc, eventID)

	n, err := svc.convertStoredSQLLocalTimes(caseID)
	if err != nil {
		t.Fatalf("enrichment: %v", err)
	}
	if n != 1 {
		t.Fatalf("converted = %d, want 1", n)
	}
	got, err := svc.store.GetEvent(eventID)
	if err != nil {
		t.Fatal(err)
	}
	if ts := got.Timestamp.UTC().Format(time.RFC3339Nano); ts != "2026-10-21T09:05:40.12Z" {
		t.Fatalf("timestamp = %q, want 2026-10-21T09:05:40.12Z", ts)
	}
	if got.Extra["timestamp_local"] != "2026-10-21 16:05:40.12" {
		t.Errorf("timestamp_local = %q", got.Extra["timestamp_local"])
	}
	if !strings.Contains(got.Extra["timestamp_basis"], "SE Asia Standard Time") {
		t.Errorf("basis = %q", got.Extra["timestamp_basis"])
	}
	// The identity has to move with the timestamp, or a later import would
	// fail to deduplicate against this converted row.
	if got.DedupHash != got.ComputeDedupHash() || got.DedupHash == "legacy-zero-hash" {
		t.Errorf("dedup hash = %q; want the recomputed identity", got.DedupHash)
	}
	// Re-running is a no-op: already-converted rows have a real timestamp.
	if again, err := svc.convertStoredSQLLocalTimes(caseID); err != nil || again != 0 {
		t.Fatalf("second run = %d, %v; want 0, nil", again, err)
	}
	// The store's zero-timestamp guard is what makes the rewrite safe even
	// if the page and the update raced: a dated row is never overwritten.
	if n, err := svc.store.UpdateEventTimeZones([]model.Event{got}); err != nil || n != 0 {
		t.Fatalf("re-updating a dated row = %d, %v; want 0, nil", n, err)
	}
}

func TestAnalyzeCase_ConvertsStoredSQLLocalTimesBeforeDetection(t *testing.T) {
	svc, caseID, _, eventID := importErrorLogFixture(t, true)
	zeroStoredEvent(t, svc, eventID)

	if _, err := svc.AnalyzeCase(caseID); err != nil {
		t.Fatalf("AnalyzeCase: %v", err)
	}
	got, err := svc.store.GetEvent(eventID)
	if err != nil {
		t.Fatal(err)
	}
	if ts := got.Timestamp.UTC().Format(time.RFC3339Nano); ts != "2026-10-21T09:05:40.12Z" {
		t.Fatalf("timestamp after analysis = %q, want the converted instant", ts)
	}
}
