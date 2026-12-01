package detect

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"tracefall/internal/model"
)

// Derived from a real case event (identifiers redacted); only identity fields
// are redacted. In particular keep the quoted path, key/value, key timestamp,
// missing hive transactions and absent persistence_lead flag.
func caseSemanticsEvent(t *testing.T, name string) model.Event {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var e model.Event
	if err := json.Unmarshal(b, &e); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRegistrySnapshotOriginMetadataDoesNotConvertWriteEvents(t *testing.T) {
	for _, tc := range []struct {
		name, artifact, hive, lastWrite string
		eventID                         int
		snapshot                        bool
	}{
		{"hive metadata", "", "SYSTEM", "2026-01-02T03:04:05Z", 0, true},
		{"write event with key time", model.ArtifactWindowsEventLog, "SYSTEM", "2026-01-02T03:04:05Z", 4657, false},
		{"key time alone", "", "", "2026-01-02T03:04:05Z", 0, false},
		{"no snapshot origin", "", "", "", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := caseSemanticsEvent(t, "registry_snapshot_case_redacted.json")
			// Use a non-Defender ProgramData service (stock WinDefend/MDCoreSvc
			// under Defender\Platform\ are allowlisted by G7 enterprise tuning).
			e.RegistryPath = `HKLM\SYSTEM\ControlSet002\Services\ContosoAgent\ImagePath`
			e.FilePath = `"C:\ProgramData\Contoso\Agent\agent.exe"`
			e.Extra["registry_key"] = `HKLM\SYSTEM\ControlSet002\Services\ContosoAgent`
			e.Extra["registry_value_data"] = e.FilePath
			e.ArtifactType, e.EventID = tc.artifact, tc.eventID
			e.Extra["registry_hive"], e.Extra["registry_last_write"] = tc.hive, tc.lastWrite
			got := (registryPersistenceExtended{}).Evaluate([]model.Event{e})
			if len(got) != 1 {
				t.Fatalf("lost candidate/write alert: %+v", got)
			}
			if tc.snapshot {
				if got[0].Severity != model.SeverityLow || !strings.Contains(got[0].Title, "snapshot") {
					t.Errorf("explicit metadata lost snapshot semantics: %+v", got[0])
				}
			} else if got[0].Severity != model.SeverityHigh || !strings.Contains(got[0].Title, "modification") {
				t.Errorf("non-snapshot write alert changed: %+v", got[0])
			}
		})
	}
}

// A snapshot whose value points at a user-writable location keeps its lead
// weight (medium), but is still worded as configuration, not a write event.
func TestRegistrySnapshotSuspiciousPathStaysALead(t *testing.T) {
	e := caseSemanticsEvent(t, "registry_snapshot_case_redacted.json")
	e.FilePath = `"C:\Users\Public\svc.exe"`
	got := (registryPersistenceExtended{}).Evaluate([]model.Event{e})
	if len(got) != 1 {
		t.Fatalf("want one finding, got %+v", got)
	}
	f := got[0]
	if f.Severity != model.SeverityMedium {
		t.Errorf("suspicious snapshot severity = %s; want medium", f.Severity)
	}
	text := strings.ToLower(f.Title + " " + f.Description)
	if !strings.Contains(text, "snapshot") || strings.Contains(text, "was observed at") {
		t.Errorf("suspicious snapshot lost snapshot wording: %s", text)
	}
	if !strings.Contains(text, "user-writable") {
		t.Errorf("suspicious snapshot does not say why it is a lead: %s", text)
	}
}

func TestRegistrySnapshotActualCaseIsConfigurationNotModification(t *testing.T) {
	e := caseSemanticsEvent(t, "registry_snapshot_case_redacted.json")
	e.RegistryPath = `HKLM\SYSTEM\ControlSet002\Services\ContosoAgent\ImagePath`
	e.FilePath = `"C:\ProgramData\Contoso\Agent\agent.exe"`
	e.Extra["registry_key"] = `HKLM\SYSTEM\ControlSet002\Services\ContosoAgent`
	e.Extra["registry_value_data"] = e.FilePath
	got := (registryPersistenceExtended{}).Evaluate([]model.Event{e})
	if len(got) != 1 {
		t.Fatalf("want one retained configuration candidate, got %+v", got)
	}
	f := got[0]
	if f.Severity != model.SeverityLow || f.Confidence != model.ConfidenceLow {
		t.Errorf("snapshot without command corroboration = %s/%s; want low/low", f.Severity, f.Confidence)
	}
	text := strings.ToLower(f.Title + " " + f.Description)
	for _, bad := range []string{"service imagepath modification", "intentional persistence", "was observed at", "set to"} {
		if strings.Contains(text, bad) {
			t.Errorf("snapshot overclaims %q: %s", bad, text)
		}
	}
	for _, want := range []string{"snapshot", "configuration", "key last-write", "not a value-write event", "does not prove", "execution"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing limitation %q: %s", want, text)
		}
	}
	if len(f.SupportingEvents) != 1 || f.SupportingEvents[0] != e.ID {
		t.Fatal("lost source event citation")
	}
}
