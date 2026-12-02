package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWindowsFOR500FOR508Rules_PositiveAndAntiFP(t *testing.T) {
	baseTS := time.Date(2026, 2, 10, 10, 0, 0, 0, time.UTC)

	// 1. VSS deletion vs benign list shadows
	rVSS := winVSSShadowDeletionOrGap{}
	if got := rVSS.Evaluate([]model.Event{
		{ID: "e1", Host: "WKSTN-01", EventType: model.EventProcessCreate, Timestamp: baseTS, CommandLine: "vssadmin.exe list shadows"},
	}); len(got) != 0 {
		t.Fatalf("benign vssadmin list shadows triggered FP: %+v", got)
	}
	if got := rVSS.Evaluate([]model.Event{
		{ID: "e2", Host: "WKSTN-01", EventType: model.EventProcessCreate, Timestamp: baseTS, CommandLine: "vssadmin.exe delete shadows /all /quiet"},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical VSS deletion finding, got %+v", got)
	}

	// 2. BitLocker abuse vs benign status check
	rBDE := winBitLockerRansomwareOrRecoveryAbuse{}
	if got := rBDE.Evaluate([]model.Event{
		{ID: "e3", Host: "WKSTN-01", EventType: model.EventProcessCreate, Timestamp: baseTS, CommandLine: "manage-bde -status C:"},
	}); len(got) != 0 {
		t.Fatalf("benign manage-bde -status triggered FP: %+v", got)
	}
	if got := rBDE.Evaluate([]model.Event{
		{ID: "e4", Host: "WKSTN-01", EventType: model.EventProcessCreate, Timestamp: baseTS, CommandLine: "manage-bde -on C: -UsedSpaceOnly -RecoveryPassword -SkipHardwareTest"},
	}); len(got) != 1 || got[0].Severity != model.SeverityCritical {
		t.Fatalf("expected critical BitLocker abuse finding, got %+v", got)
	}

	// 3. SQLite WAL historical carved record vs benign active record
	rWAL := winSQLiteWALDeletedRecordRecovery{}
	if got := rWAL.Evaluate([]model.Event{
		{ID: "e5", Host: "WKSTN-01", EventType: model.EventSQLiteWALCarved, Extra: map[string]string{
			"parent_database": "History", "wal_historical": "false", "wal_region": "wal_frame", "extracted_text": "https://docs.example.com/guide",
		}},
	}); len(got) != 0 {
		t.Fatalf("benign active WAL frame triggered FP: %+v", got)
	}
	if got := rWAL.Evaluate([]model.Event{
		{ID: "e6", Host: "WKSTN-01", EventType: model.EventSQLiteWALCarved, Extra: map[string]string{
			"parent_database": "History", "wal_historical": "true", "wal_region": "wal_frame", "extracted_text": "https://fast.trycloudflare.com/dropper.ps1",
		}},
	}); len(got) != 1 {
		t.Fatalf("expected historical WAL carved finding, got %+v", got)
	}

	// 4. OneDrive Personal + sensitive archive vs benign Business doc
	rOD := winOneDrivePersonalOrMassExfil{}
	if got := rOD.Evaluate([]model.Event{
		{ID: "e7", Host: "WKSTN-01", User: "alice", EventType: model.EventCloudSyncActivity, Timestamp: baseTS, Extra: map[string]string{
			"account_type": "Business", "filename": "meeting_notes.docx", "shared_item": "false",
		}},
	}); len(got) != 0 {
		t.Fatalf("benign Business doc triggered FP: %+v", got)
	}
	if got := rOD.Evaluate([]model.Event{
		{ID: "e8", Host: "WKSTN-01", User: "alice", EventType: model.EventCloudSyncConfig, Timestamp: baseTS, Extra: map[string]string{
			"account_type": "Personal", "bytes_uploaded": "62914560",
		}},
		{ID: "e9", Host: "WKSTN-01", User: "alice", EventType: model.EventCloudSyncActivity, Timestamp: baseTS.Add(time.Minute), Extra: map[string]string{
			"account_type": "Personal", "filename": "payroll_dump.7z", "shared_item": "true",
		}},
	}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("expected high OneDrive Personal exfil finding, got %+v", got)
	}

	// 5. Collab suspicious download vs benign internal PDF
	rCollabDL := winCollabSuspiciousDownloadOrPhishing{}
	if got := rCollabDL.Evaluate([]model.Event{
		{ID: "e10", Host: "WKSTN-01", User: "bob", EventType: model.EventCollabFileTransfer, Timestamp: baseTS, Extra: map[string]string{
			"app": "slack", "filename": "quarterly_plan.pdf", "url": "https://files.slack.com/files-pri/T01/quarterly_plan.pdf",
		}},
	}); len(got) != 0 {
		t.Fatalf("benign PDF download triggered FP: %+v", got)
	}
	if got := rCollabDL.Evaluate([]model.Event{
		{ID: "e11", Host: "WKSTN-01", User: "bob", EventType: model.EventCollabFileTransfer, Timestamp: baseTS, Extra: map[string]string{
			"app": "msteams", "filename": "QuickSupport.msi", "url": "https://drop.trycloudflare.com/QuickSupport.msi", "external_user": "true",
		}},
	}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("expected high collab delivery finding, got %+v", got)
	}

	// 6. Collab external sensitive data sharing vs internal chat
	rCollabExt := winCollabExternalDataSharing{}
	if got := rCollabExt.Evaluate([]model.Event{
		{ID: "e12", Host: "WKSTN-01", User: "bob", EventType: model.EventCollabFileTransfer, Timestamp: baseTS, Extra: map[string]string{
			"app": "slack", "filename": "customer_dump.7z", "external_user": "false",
		}},
	}); len(got) != 0 {
		t.Fatalf("internal archive share triggered external sharing FP: %+v", got)
	}
	if got := rCollabExt.Evaluate([]model.Event{
		{ID: "e13", Host: "WKSTN-01", User: "bob", EventType: model.EventCollabFileTransfer, Timestamp: baseTS, Extra: map[string]string{
			"app": "slack", "filename": "customer_dump.7z", "external_user": "true",
		}},
	}); len(got) != 1 || got[0].Severity != model.SeverityHigh {
		t.Fatalf("expected high external data sharing finding, got %+v", got)
	}
}
