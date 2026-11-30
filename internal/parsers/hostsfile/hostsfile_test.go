package hostsfile_test

import (
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/parsers/hostsfile"
)

func TestHostsFile_DetectAndParse(t *testing.T) {
	p := hostsfile.New()

	for _, ok := range []string{
		`C:\Windows\System32\drivers\etc\hosts`,
		`Windows/System32/drivers/etc/hosts`,
		`etc/hosts`,
		`/etc/hosts`,
	} {
		if !p.Detect(ok) {
			t.Errorf("Detect(%q) = false, want true", ok)
		}
	}
	for _, no := range []string{
		`hosts`,
		`Users/alice/Desktop/hosts`,
		`etc/hosts.allow`,
		`etc/hosts.deny`,
	} {
		if p.Detect(no) {
			t.Errorf("Detect(%q) = true, want false", no)
		}
	}

	content := `# Copyright (c) Microsoft Corp.
127.0.0.1       localhost
::1             localhost
127.0.0.1       windowsupdate.microsoft.com update.microsoft.com # block updates
203.0.113.50    login.microsoftonline.com
`
	if !p.ConfirmContent([]byte(content)) {
		t.Fatal("ConfirmContent returned false for valid hosts file")
	}
	if p.ConfirmContent([]byte(`{"json": true}`)) {
		t.Error("ConfirmContent should reject JSON")
	}

	path := filepath.Join(t.TempDir(), "hosts")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := p.ParseWithContext(path, parsers.ParseContext{
		EvidencePath: `C/Windows/System32/drivers/etc/hosts`,
	})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != 4 {
		t.Fatalf("got %d events, want 4", len(res.Events))
	}
	if res.Events[0].EventType != model.EventHostsEntry || res.Events[0].Extra["hosts_baseline"] != "true" {
		t.Errorf("expected baseline localhost entry: %+v", res.Events[0])
	}
	if res.Events[2].NetworkDest != "127.0.0.1" || res.Events[2].Extra["hosts_baseline"] != "false" || res.Events[2].Extra["hostname"] != "windowsupdate.microsoft.com" {
		t.Errorf("unexpected sinkhole entry: %+v", res.Events[2])
	}
	if res.Events[3].NetworkDest != "203.0.113.50" || res.Events[3].Extra["hostname"] != "login.microsoftonline.com" {
		t.Errorf("unexpected hijack entry: %+v", res.Events[3])
	}
}
