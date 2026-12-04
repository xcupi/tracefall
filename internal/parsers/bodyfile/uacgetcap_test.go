package bodyfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestUACGetcapDetectAndParse(t *testing.T) {
	p := NewUACSpecialBitsParser()

	for _, okPath := range []string{
		"system/getcap.txt",
		"live_response/system/getcap.txt",
		"uac-host/live_response/system/getcap.txt",
	} {
		if !p.Detect(okPath) {
			t.Errorf("Detect(%q) = false, want true", okPath)
		}
	}
	if p.Detect("home/alice/getcap.txt") {
		t.Error("Detect(home/alice/getcap.txt) = true, want false")
	}

	if !p.ConfirmContent([]byte("/usr/bin/gdb cap_setgid,cap_setuid=ep\n/usr/bin/ping cap_net_raw=ep\n")) {
		t.Error("ConfirmContent rejected valid getcap.txt")
	}
	if !p.ConfirmContent([]byte("/usr/bin/python3 = cap_setuid+ep\n")) {
		t.Error("ConfirmContent rejected legacy format getcap.txt")
	}

	body := strings.Join([]string{
		"# UAC getcap -r /",
		"/usr/bin/gdb cap_setgid,cap_setuid=ep",
		"/usr/bin/python3.11 = cap_setuid+ep",
		"/usr/bin/perl = cap_dac_read_search+ep cap_sys_ptrace+ep",
		"/usr/bin/ping cap_net_raw=ep",
		"/usr/bin/mtr-packet cap_net_raw=ep",
		"/opt/custom/daemon cap_sys_admin,cap_sys_module=eip",
		"/usr/bin/node =ep",
		"/usr/bin/tar cap_dac_override=ep",
		"Failed to get capabilities of file `/proc/1/exe' (Operation not permitted)",
	}, "\n") + "\n"

	dir := t.TempDir()
	fp := filepath.Join(dir, "getcap.txt")
	if err := os.WriteFile(fp, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := p.ParseWithContext(fp, parsers.ParseContext{EvidencePath: "live_response/system/getcap.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext getcap.txt: %v", err)
	}
	if len(res.Events) != 8 {
		t.Fatalf("got %d events, want 8", len(res.Events))
	}
	if res.Coverage == nil || res.Coverage.Mapped != 8 || res.Coverage.Unmapped != 1 || res.Coverage.Undated != 8 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	byPath := make(map[string]model.Event, len(res.Events))
	for _, ev := range res.Events {
		if ev.EventType != EventLinuxFileCapability {
			t.Errorf("EventType = %q, want %q", ev.EventType, EventLinuxFileCapability)
		}
		if ev.ArtifactType != model.ArtifactLinuxLiveResponse {
			t.Errorf("ArtifactType = %q, want %q", ev.ArtifactType, model.ArtifactLinuxLiveResponse)
		}
		if !ev.Timestamp.IsZero() {
			t.Errorf("getcap event %q must have zero Timestamp", ev.FilePath)
		}
		byPath[ev.FilePath] = ev
	}

	checks := []struct {
		path      string
		wantCaps  string
		dangerous string
		gtfo      string
	}{
		{"/usr/bin/gdb", "cap_setgid,cap_setuid=ep", "true", "true"},
		{"/usr/bin/python3.11", "cap_setuid+ep", "true", "true"},
		{"/usr/bin/perl", "cap_dac_read_search+ep cap_sys_ptrace+ep", "true", "true"},
		{"/usr/bin/ping", "cap_net_raw=ep", "false", "false"},
		{"/usr/bin/mtr-packet", "cap_net_raw=ep", "false", "false"},
		{"/opt/custom/daemon", "cap_sys_admin,cap_sys_module=eip", "true", "false"},
		{"/usr/bin/node", "=ep", "true", "true"},
		{"/usr/bin/tar", "cap_dac_override=ep", "true", "true"},
	}

	for _, tc := range checks {
		ev, ok := byPath[tc.path]
		if !ok {
			t.Fatalf("missing event for %q", tc.path)
		}
		if ev.Extra["file_path"] != tc.path {
			t.Errorf("%q extra.file_path = %q", tc.path, ev.Extra["file_path"])
		}
		if ev.Extra["capabilities"] != tc.wantCaps {
			t.Errorf("%q capabilities = %q, want %q", tc.path, ev.Extra["capabilities"], tc.wantCaps)
		}
		if ev.Extra["has_dangerous_cap"] != tc.dangerous {
			t.Errorf("%q has_dangerous_cap = %q, want %q (extra=%+v)", tc.path, ev.Extra["has_dangerous_cap"], tc.dangerous, ev.Extra)
		}
		if ev.Extra["is_gtfobin"] != tc.gtfo {
			t.Errorf("%q is_gtfobin = %q, want %q", tc.path, ev.Extra["is_gtfobin"], tc.gtfo)
		}
	}
}

func TestUACSpecialBitsExpandedUbuntuAllowlist(t *testing.T) {
	allowlisted := []string{
		"/snap/core20/2318/usr/bin/sudo",
		"/snap/core22/current/usr/bin/passwd",
		"/usr/libexec/polkit-agent-helper-1",
		"/usr/lib/policykit-1/polkit-agent-helper-1",
		"/usr/lib/evolution/camel-lock-helper-1.2",
		"/usr/lib/xorg/Xorg.wrap",
		"/usr/lib/openssh/ssh-keysign",
		"/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
		"/usr/lib/snapd/snap-confine",
		"/usr/bin/vmware-user-suid-wrapper",
		"/usr/sbin/pppd",
		"/usr/sbin/pam_extrausers_chkpwd",
		"/usr/sbin/unix_chkpwd",
		"/sbin/mount.nfs",
		"/usr/bin/fusermount3",
		"/usr/bin/pkexec",
		"/usr/bin/ksu",
	}
	for _, bp := range allowlisted {
		if !isStandardSpecialBitBinary(bp) {
			t.Errorf("expected standard helper %q to be allowlisted", bp)
		}
	}
	for _, suspicious := range []string{
		"/tmp/pkexec",
		"/home/alice/ksu",
		"/usr/bin/find",
		"/usr/bin/custom_suid",
	} {
		if isStandardSpecialBitBinary(suspicious) {
			t.Errorf("expected suspicious binary %q NOT to be allowlisted", suspicious)
		}
	}
}
