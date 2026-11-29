package detect

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func browserDownloadEvent(id, host, user, filePath, fileName, rawURL string, ts time.Time) model.Event {
	extra := map[string]string{
		"browser": "firefox",
	}
	if fileName != "" {
		extra["file_name"] = fileName
	}
	if rawURL != "" {
		extra["url"] = rawURL
	}
	return model.Event{
		ID:           id,
		CaseID:       "case-1",
		CollectionID: "col-1",
		Host:         host,
		User:         user,
		Timestamp:    ts,
		EventType:    model.EventBrowserDownload,
		ArtifactType: model.ArtifactBrowserDownload,
		ProcessName:  "firefox.exe",
		FilePath:     filePath,
		Extra:        extra,
	}
}

func TestBrowserDownloadOffensiveTool_SeverityAndTechniques(t *testing.T) {
	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		name      string
		filePath  string
		fileName  string
		rawURL    string
		wantTool  string
		wantSev   string
		wantT1003 bool
	}{
		// High-severity credential-dumping / C2 frameworks.
		{
			name:      "windows mimikatz zip",
			filePath:  `C:\Users\alice\Downloads\mimikatz_trunk.zip`,
			wantTool:  "mimikatz",
			wantSev:   model.SeverityHigh,
			wantT1003: true,
		},
		{
			name:      "rubeus via file_name extra",
			fileName:  "Rubeus.exe",
			wantTool:  "rubeus",
			wantSev:   model.SeverityHigh,
			wantT1003: true,
		},
		{
			name:      "lazagne via url basename",
			rawURL:    "https://downloads.example.test/releases/LaZagne_x64.exe?download=1",
			wantTool:  "lazagne",
			wantSev:   model.SeverityHigh,
			wantT1003: true,
		},
		{
			name:      "cobaltstrike archive",
			filePath:  `/var/tmp/downloads/cobaltstrike-dist.tgz`,
			wantTool:  "cobaltstrike",
			wantSev:   model.SeverityHigh,
			wantT1003: false,
		},
		{
			name:      "sliver client linux",
			filePath:  `/opt/downloads/sliver-client_linux`,
			wantTool:  "sliver",
			wantSev:   model.SeverityHigh,
			wantT1003: false,
		},
		{
			name:      "certipy tarball",
			filePath:  `/tmp/downloads/Certipy-4.8.2.tar.gz`,
			wantTool:  "certipy",
			wantSev:   model.SeverityHigh,
			wantT1003: true,
		},
		// Medium-severity dual-use recon / tunneling tools.
		{
			name:      "sharphound zip",
			filePath:  `C:\Users\bob\Downloads\SharpHound-v2.3.0.zip`,
			wantTool:  "sharphound",
			wantSev:   model.SeverityMedium,
			wantT1003: false,
		},
		{
			name:      "bloodhound linux",
			filePath:  `/tmp/downloads/BloodHound-linux-x64.zip`,
			wantTool:  "bloodhound",
			wantSev:   model.SeverityMedium,
			wantT1003: false,
		},
		{
			name:      "chisel binary",
			filePath:  `/tmp/downloads/chisel_1.9.1_linux_amd64.gz`,
			wantTool:  "chisel",
			wantSev:   model.SeverityMedium,
			wantT1003: false,
		},
		{
			name:      "ligolo-ng agent",
			filePath:  `/tmp/downloads/ligolo-ng_agent_0.6.2_linux_amd64.tar.gz`,
			wantTool:  "ligolo",
			wantSev:   model.SeverityMedium,
			wantT1003: false,
		},
		{
			name:      "procdump64 official release",
			filePath:  `C:\Users\bob\Downloads\procdump64.exe`,
			wantTool:  "procdump",
			wantSev:   model.SeverityMedium,
			wantT1003: true,
		},
		{
			name:      "linpeas shell script",
			filePath:  `/tmp/downloads/linpeas.sh`,
			wantTool:  "linpeas",
			wantSev:   model.SeverityMedium,
			wantT1003: false,
		},
		{
			name:      "winpeas x64 exe",
			filePath:  `C:\Users\bob\Downloads\winPEASx64.exe`,
			wantTool:  "winpeas",
			wantSev:   model.SeverityMedium,
			wantT1003: false,
		},
		{
			name:      "pspy64 binary",
			filePath:  `/tmp/downloads/pspy64`,
			wantTool:  "pspy",
			wantSev:   model.SeverityMedium,
			wantT1003: false,
		},
		{
			name:      "impacket archive",
			filePath:  `/tmp/downloads/impacket-0.11.0.tar.gz`,
			wantTool:  "impacket",
			wantSev:   model.SeverityMedium,
			wantT1003: false,
		},
		{
			name:      "responder archive",
			filePath:  `/tmp/downloads/Responder-master.zip`,
			wantTool:  "responder",
			wantSev:   model.SeverityMedium,
			wantT1003: true,
		},
		{
			name:      "krbrelayx archive",
			filePath:  `/tmp/downloads/krbrelayx-master.zip`,
			wantTool:  "krbrelayx",
			wantSev:   model.SeverityMedium,
			wantT1003: true,
		},
	}

	rule := browserDownloadOffensiveTool{}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := browserDownloadEvent(fmt.Sprintf("dl-%02d", i), "WKSTN-01", "alice", tc.filePath, tc.fileName, tc.rawURL, base)
			got := rule.Evaluate([]model.Event{ev})
			if len(got) != 1 {
				t.Fatalf("got %d findings, want 1: %+v", len(got), got)
			}
			f := got[0]
			if f.RuleID != "browser-download-offensive-tool" {
				t.Errorf("RuleID = %q", f.RuleID)
			}
			if f.Severity != tc.wantSev || f.Confidence != model.ConfidenceMedium {
				t.Errorf("level = %s/%s, want %s/medium", f.Severity, f.Confidence, tc.wantSev)
			}
			if !strings.Contains(f.Title, tc.wantTool) {
				t.Errorf("title %q does not mention %q", f.Title, tc.wantTool)
			}
			if !strings.Contains(strings.ToLower(f.Description), "does not by itself prove") {
				t.Errorf("description missing honest non-execution caveat: %s", f.Description)
			}
			hasT1105, hasT1003 := false, false
			for _, tech := range f.Techniques {
				if tech == "T1105" {
					hasT1105 = true
				}
				if tech == "T1003" {
					hasT1003 = true
				}
			}
			if !hasT1105 {
				t.Errorf("missing T1105 in techniques: %v", f.Techniques)
			}
			if hasT1003 != tc.wantT1003 {
				t.Errorf("hasT1003 = %v, want %v (techniques=%v)", hasT1003, tc.wantT1003, f.Techniques)
			}
		})
	}
}

func TestBrowserDownloadOffensiveTool_TokenBoundariesAndBenignFiles(t *testing.T) {
	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	benign := []model.Event{
		browserDownloadEvent("b1", "WKSTN-01", "alice", `C:\Users\alice\Downloads\woodchisel-catalog.pdf`, "woodchisel-catalog.pdf", "https://example.test/woodchisel-catalog.pdf", base),
		browserDownloadEvent("b2", "WKSTN-01", "alice", `C:\Users\alice\Downloads\quicksilver-installer.dmg`, "quicksilver-installer.dmg", "https://example.test/quicksilver-installer.dmg", base),
		browserDownloadEvent("b3", "WKSTN-01", "alice", `C:\Users\alice\Downloads\slivers-of-oak.jpg`, "slivers-of-oak.jpg", "https://example.test/slivers-of-oak.jpg", base),
		browserDownloadEvent("b4", "WKSTN-01", "alice", `C:\Users\alice\Downloads\autoresponder.zip`, "autoresponder.zip", "https://example.test/autoresponder.zip", base),
		// Tool name only in host/directory path, not in filename or URL basename.
		browserDownloadEvent("b5", "WKSTN-01", "alice", `C:\Users\chisel\Downloads\quarterly-report.pdf`, "quarterly-report.pdf", "https://responder.example.test/docs/quarterly-report.pdf", base),
		browserDownloadEvent("b6", "WKSTN-01", "alice", `/tmp/mimikatz/notes/readme.txt`, "readme.txt", "https://example.test/mimikatz/readme.txt", base),
	}
	if got := (browserDownloadOffensiveTool{}).Evaluate(benign); len(got) != 0 {
		t.Fatalf("benign downloads triggered findings: %+v", got)
	}
}

func TestBrowserDownloadOffensiveTool_DeterministicGroupingPerHostAndTool(t *testing.T) {
	base := time.Date(2026, 4, 1, 10, 0, 0, 0, time.UTC)
	events := []model.Event{
		// Three repeated mimikatz downloads on WKSTN-01 (mixed host casing) -> 1 grouped finding.
		browserDownloadEvent("dl-3", "wkstn-01", "alice", `C:\Users\alice\Downloads\mimikatz (2).zip`, "mimikatz (2).zip", "", base.Add(2*time.Minute)),
		browserDownloadEvent("dl-1", "WKSTN-01", "alice", `C:\Users\alice\Downloads\mimikatz.zip`, "mimikatz.zip", "", base),
		browserDownloadEvent("dl-2", "WKSTN-01", "alice", `C:\Users\alice\Downloads\mimikatz (1).zip`, "mimikatz (1).zip", "", base.Add(time.Minute)),
		// Different host with mimikatz -> separate finding.
		browserDownloadEvent("dl-4", "LINUX-02", "bob", `/tmp/downloads/mimikatz.zip`, "mimikatz.zip", "", base.Add(3*time.Minute)),
		// Different tool on WKSTN-01 -> separate finding.
		browserDownloadEvent("dl-5", "WKSTN-01", "alice", `C:\Users\alice\Downloads\chisel.exe`, "chisel.exe", "", base.Add(4*time.Minute)),
	}

	got := (browserDownloadOffensiveTool{}).Evaluate(events)
	if len(got) != 3 {
		t.Fatalf("got %d findings, want 3 (2 hosts x mimikatz + 1 chisel): %+v", len(got), got)
	}

	// Verify WKSTN-01 mimikatz group contains all 3 supporting events in chronological order.
	var foundGrouped bool
	for _, f := range got {
		if strings.Contains(f.Title, "mimikatz") && len(f.SupportingEvents) == 3 {
			foundGrouped = true
			if f.SupportingEvents[0] != "dl-1" || f.SupportingEvents[1] != "dl-2" || f.SupportingEvents[2] != "dl-3" {
				t.Errorf("supporting events not sorted chronologically: %v", f.SupportingEvents)
			}
		}
	}
	if !foundGrouped {
		t.Fatalf("expected 3-event grouped mimikatz finding on WKSTN-01, got: %+v", got)
	}
}
