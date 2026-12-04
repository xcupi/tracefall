package packagelog

import (
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestAPTHistoryDetect(t *testing.T) {
	p := New()
	for _, ok := range []string{
		"var/log/apt/history.log",
		"/var/log/apt/history.log",
		"apt/history.log",
		"var/log/apt/history.log.1",
		"uac-host/var/log/apt/history.log.12",
		`var\log\apt\history.log`,
	} {
		if !p.Detect(ok) {
			t.Errorf("Detect(%q) = false, want true", ok)
		}
	}
	for _, no := range []string{
		"var/log/apt/history.log.1.gz",
		"var/log/apt/term.log",
		"home/alice/history.log",
		"apt.log",
	} {
		if p.Detect(no) {
			t.Errorf("Detect(%q) = true, want false", no)
		}
	}
}

func TestAPTHistoryParseStanzas(t *testing.T) {
	body := "" +
		"Start-Date: 2025-11-10  14:23:05\n" +
		"Commandline: apt-get install -y nmap netcat-openbsd\n" +
		"Requested-By: analyst (1000)\n" +
		"Install: nmap-common:amd64 (7.94+git20230807-1, automatic), nmap:amd64 (7.94+git20230807-1), netcat-openbsd:amd64 (1.226-1)\n" +
		"End-Date: 2025-11-10  14:23:18\n" +
		"\n" +
		"Start-Date: 2025-11-11  09:00:12\n" +
		"Commandline: /usr/bin/apt upgrade -y\n" +
		"Requested-By: root (0)\n" +
		"Upgrade: openssl:amd64 (3.0.13-0ubuntu3.1, 3.0.13-0ubuntu3.4), libssl3t64:amd64 (3.0.13-0ubuntu3.1, 3.0.13-0ubuntu3.4)\n" +
		"End-Date: 2025-11-11  09:00:45\n" +
		"\n" +
		"Start-Date: 2025-11-11  09:15:00\n" +
		"Commandline: apt-get purge -y auditd\n" +
		"Requested-By: admin (1001)\n" +
		"Remove: audispd-plugins:amd64 (1:3.1.2-2.1build1)\n" +
		"Purge: auditd:amd64 (1:3.1.2-2.1build1)\n" +
		"End-Date: 2025-11-11  09:15:04\n"

	fp := write(t, "history.log", body)
	res, err := New().ParseWithContext(fp, parsers.ParseContext{EvidencePath: "var/log/apt/history.log"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("got %d events, want 4: %+v", len(res.Events), res.Events)
	}
	if len(res.Raw) != 4 {
		t.Fatalf("got %d raw records, want 4", len(res.Raw))
	}
	if res.Coverage == nil || res.Coverage.Mapped != 4 || res.Coverage.RecordsRead != 4 || res.Coverage.Undated != 0 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	// 1. Install stanza.
	e0 := res.Events[0]
	wantTS0 := time.Date(2025, 11, 10, 14, 23, 5, 0, time.UTC)
	if e0.EventType != EventPackageInstall || !e0.Timestamp.Equal(wantTS0) {
		t.Errorf("ev[0] type=%q ts=%v, want %q / %v", e0.EventType, e0.Timestamp, EventPackageInstall, wantTS0)
	}
	if e0.User != "analyst" || e0.Extra["requested_by_uid"] != "1000" {
		t.Errorf("ev[0] user=%q uid=%q", e0.User, e0.Extra["requested_by_uid"])
	}
	if e0.ProcessName != "apt-get" || e0.CommandLine != "apt-get install -y nmap netcat-openbsd" {
		t.Errorf("ev[0] proc=%q cmd=%q", e0.ProcessName, e0.CommandLine)
	}
	if e0.Extra["packages"] != "nmap-common,nmap,netcat-openbsd" || e0.Extra["package_count"] != "3" {
		t.Errorf("ev[0] packages=%q count=%q", e0.Extra["packages"], e0.Extra["package_count"])
	}
	if e0.Extra["end_date"] != "2025-11-10 14:23:18" {
		t.Errorf("ev[0] end_date=%q", e0.Extra["end_date"])
	}

	// 2. Upgrade stanza.
	e1 := res.Events[1]
	wantTS1 := time.Date(2025, 11, 11, 9, 0, 12, 0, time.UTC)
	if e1.EventType != EventPackageUpgrade || !e1.Timestamp.Equal(wantTS1) || e1.ProcessName != "apt" {
		t.Errorf("ev[1] unexpected: %+v", e1)
	}
	if e1.Extra["packages"] != "openssl,libssl3t64" || e1.Extra["action"] != "upgrade" {
		t.Errorf("ev[1] extra: %+v", e1.Extra)
	}

	// 3 & 4. Remove + Purge stanza.
	e2, e3 := res.Events[2], res.Events[3]
	if e2.EventType != EventPackageRemove || e2.Extra["action"] != "remove" || e2.Extra["packages"] != "audispd-plugins" {
		t.Errorf("ev[2] unexpected: %+v", e2)
	}
	if e3.EventType != EventPackageRemove || e3.Extra["action"] != "purge" || e3.Extra["packages"] != "auditd" {
		t.Errorf("ev[3] unexpected: %+v", e3)
	}
	if e2.ComputeDedupHash() == e3.ComputeDedupHash() {
		t.Error("remove and purge events from same stanza must have distinct dedup hashes")
	}
	if e0.ArtifactType != model.ArtifactPackageLog {
		t.Errorf("ArtifactType = %q, want %q", e0.ArtifactType, model.ArtifactPackageLog)
	}
}
