package api

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/model"
)

func TestCollectionTimeZoneEnrichment_ConvertsSQLTraceMSDBAndScheduledTasks(t *testing.T) {
	svc := newTestService(t)
	c, err := svc.CreateCase("tz multi-artifact enrichment", "")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	tzSystemHive(t, filepath.Join(root, "Windows", "System32", "config", "SYSTEM"))

	disc, err := svc.DiscoverEvidenceFromPath(c.ID, root)
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	colID := disc.Collection.ID
	files, err := svc.store.ListSourceFilesByCollection(colID)
	if err != nil || len(files) == 0 {
		t.Fatalf("source files: %v (len=%d)", err, len(files))
	}
	sfID := files[0].ID

	seedEvents := []model.Event{
		{
			ID:              uuid.NewString(),
			CaseID:          c.ID,
			CollectionID:    colID,
			SourceFileID:    sfID,
			EventType:       model.EventSQLTraceLoginFailed,
			ArtifactType:    model.ArtifactSQLTrace,
			Parser:          "sqltrace@1",
			SourceReference: "record:1",
			Extra: map[string]string{
				"timestamp_local": "2026-04-10 14:00:00.500",
				"timestamp_basis": "local time; offset not recorded",
				"record_offset":   "128",
			},
		},
		{
			ID:              uuid.NewString(),
			CaseID:          c.ID,
			CollectionID:    colID,
			SourceFileID:    sfID,
			EventType:       model.EventMSDBJobDefinition,
			ArtifactType:    model.ArtifactMSDB,
			Parser:          "msdb@1",
			SourceReference: "msdb:sysjobs:page=200:slot=0",
			Extra: map[string]string{
				"date_created_local":  "2026-04-01 08:00:00.000",
				"date_modified_local": "2026-04-10 15:30:00.000",
				"timestamp_basis":     "local time; offset not recorded",
				"job_id":              "11111111-1111-1111-1111-111111111111",
			},
		},
		{
			ID:              uuid.NewString(),
			CaseID:          c.ID,
			CollectionID:    colID,
			SourceFileID:    sfID,
			EventType:       model.EventMSDBDatabase,
			ArtifactType:    model.ArtifactMSDB,
			Parser:          "msdb@1",
			SourceReference: "msdb:boot:page=9:slot=0",
			Extra: map[string]string{
				"date_created_local": "2026-04-02 09:00:00.000",
				"timestamp_basis":    "local time; offset not recorded",
			},
		},
		{
			ID:              uuid.NewString(),
			CaseID:          c.ID,
			CollectionID:    colID,
			SourceFileID:    sfID,
			EventType:       model.EventScheduledTaskCreate,
			ArtifactType:    model.ArtifactScheduledTask,
			Parser:          "scheduledtasks@1",
			SourceReference: "task:synthetic",
			Extra: map[string]string{
				"task_path":       `\Synthetic\NightlyCheck`,
				"timestamp_local": "2026-04-10T17:15:00",
				"timestamp_basis": "task_registration_local_zone_unknown",
			},
		},
		{
			ID:              uuid.NewString(),
			CaseID:          c.ID,
			CollectionID:    colID,
			SourceFileID:    sfID,
			EventType:       model.EventSQLMessage,
			ArtifactType:    model.ArtifactSQLTrace,
			Parser:          "sqltrace@1",
			SourceReference: "record:2",
			Extra: map[string]string{
				"start_time_local": "2026-04-10 18:00:00",
				"record_offset":    "256",
			},
		},
		// Event with no local timestamp at all (e.g. backupmediafamily) must stay undated.
		{
			ID:              uuid.NewString(),
			CaseID:          c.ID,
			CollectionID:    colID,
			SourceFileID:    sfID,
			EventType:       model.EventMSDBBackupMedia,
			ArtifactType:    model.ArtifactMSDB,
			Parser:          "msdb@1",
			SourceReference: "msdb:backupmediafamily:page=210:slot=0",
			Extra: map[string]string{
				"media_set_id":         "42",
				"physical_device_name": `D:\Backups\synth.bak`,
			},
		},
	}
	for i := range seedEvents {
		seedEvents[i].DedupHash = seedEvents[i].ComputeDedupHash()
	}
	if err := svc.store.SaveEvents(seedEvents); err != nil {
		t.Fatalf("SaveEvents: %v", err)
	}

	converted, err := svc.convertStoredSQLLocalTimes(c.ID)
	if err != nil {
		t.Fatalf("convertStoredSQLLocalTimes: %v", err)
	}
	if converted != 5 {
		t.Fatalf("converted = %d, want 5", converted)
	}

	// Verify UTC conversions (ActiveTimeBias = -420 => UTC+7 => subtract 7h).
	wantUTC := map[string]string{
		seedEvents[0].ID: "2026-04-10T07:00:00.5Z", // 14:00:00.500 UTC+7
		seedEvents[1].ID: "2026-04-10T08:30:00Z",   // date_modified_local 15:30:00 UTC+7
		seedEvents[2].ID: "2026-04-02T02:00:00Z",   // date_created_local 09:00:00 UTC+7
		seedEvents[3].ID: "2026-04-10T10:15:00Z",   // scheduledtasks 17:15:00 UTC+7
		seedEvents[4].ID: "2026-04-10T11:00:00Z",   // start_time_local 18:00:00 UTC+7
	}
	for id, want := range wantUTC {
		got, err := svc.store.GetEvent(id)
		if err != nil {
			t.Fatalf("GetEvent(%s): %v", id, err)
		}
		if ts := got.Timestamp.UTC().Format(time.RFC3339Nano); ts != want {
			t.Errorf("event %s (%s) Timestamp = %q, want %q", id, got.Parser, ts, want)
		}
		if got.Extra["timestamp_basis"] != "local_converted_via_system_tz" {
			t.Errorf("event %s timestamp_basis = %q, want local_converted_via_system_tz", id, got.Extra["timestamp_basis"])
		}
		if got.DedupHash != got.ComputeDedupHash() {
			t.Errorf("event %s DedupHash not recomputed after conversion", id)
		}
	}

	// Unconvertible event stays zero.
	mediaEv, err := svc.store.GetEvent(seedEvents[5].ID)
	if err != nil {
		t.Fatal(err)
	}
	if !mediaEv.Timestamp.IsZero() {
		t.Errorf("backup media event should remain undated, got %v", mediaEv.Timestamp)
	}

	// Second run must be an idempotent no-op.
	again, err := svc.convertStoredSQLLocalTimes(c.ID)
	if err != nil || again != 0 {
		t.Fatalf("second run = %d, %v; want 0, nil", again, err)
	}
}
