package detect

import (
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestWindowsPCARules(t *testing.T) {
	ts := time.Date(2026, 4, 8, 11, 32, 0, 0, time.UTC)
	events := []model.Event{
		{
			ID: "p1", CaseID: "c1", Timestamp: ts,
			ArtifactType: model.ArtifactWindowsPCA, EventType: model.EventWindowsPCA,
			ProcessName: "rclone.exe", ProcessPath: `C:\Users\alice\Downloads\rclone.exe`,
			Extra: map[string]string{"pca_source": "app_launch_dic", "pca_file": "PcaAppLaunchDic.txt"},
		},
		{
			ID: "p2", CaseID: "c1", Timestamp: ts,
			ArtifactType: model.ArtifactWindowsPCA, EventType: model.EventWindowsPCA,
			ProcessName: "vuln.exe", ProcessPath: `%userprofile%\downloads\vuln.exe`,
			Extra: map[string]string{"pca_source": "general_db", "pca_file": "PcaGeneralDb0.txt", "record_type": "1", "record_type_label": "driver_blocked", "message": "BlockReasonHvci"},
		},
		// Benign apps must NOT trigger any PCA rule.
		{
			ID: "p3", CaseID: "c1", Timestamp: ts,
			ArtifactType: model.ArtifactWindowsPCA, EventType: model.EventWindowsPCA,
			ProcessName: "Notepad.exe", ProcessPath: `C:\Program Files\WindowsApps\Notepad.exe`,
			Extra: map[string]string{"pca_source": "app_launch_dic", "pca_file": "PcaAppLaunchDic.txt"},
		},
	}

	findings := Run("c1", events)
	got := map[string]int{}
	for _, f := range findings {
		got[f.RuleID]++
	}
	if got["windows-pca-suspicious-tool"] != 1 {
		t.Errorf("expected 1 windows-pca-suspicious-tool finding, got %d", got["windows-pca-suspicious-tool"])
	}
	if got["windows-pca-driver-blocked"] != 1 {
		t.Errorf("expected 1 windows-pca-driver-blocked finding, got %d", got["windows-pca-driver-blocked"])
	}
}
