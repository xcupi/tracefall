package bodyfile

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func makeBodyfileLine(fp, mode string, atime, mtime int64, inode int) string {
	return fmt.Sprintf("0|%s|%d|%s|1000|1000|4096|%d|%d|%d|%d", fp, inode, mode, atime, mtime, mtime, mtime)
}

func TestBodyfileMassAccessBurstAndNearbyStagingTools(t *testing.T) {
	dir := t.TempDir()
	bfPath := filepath.Join(dir, "bodyfile.txt")

	baseTS := int64(1785490000)
	var lines []string
	inode := 1000

	// 60 regular files under /home/alice/Documents spread across a 3-second window [baseTS, baseTS+2].
	for i := 0; i < 60; i++ {
		ts := baseTS + int64(i%3)
		fp := fmt.Sprintf("/home/alice/Documents/file_%03d.docx", i)
		lines = append(lines, makeBodyfileLine(fp, "-rw-r--r--", ts, baseTS-86400, inode))
		inode++
	}

	// Archive/transfer tools:
	// - /usr/bin/curl accessed 5 minutes BEFORE burst (within +/- 15 min) -> INCLUDED
	// - /usr/bin/zip accessed 2 minutes AFTER burst (within +/- 15 min) -> INCLUDED
	// - /usr/bin/tar accessed 2 hours AFTER burst (outside +/- 15 min) -> EXCLUDED
	lines = append(lines,
		makeBodyfileLine("/usr/bin/curl", "-rwxr-xr-x", baseTS-300, baseTS-90000, inode),
		makeBodyfileLine("/usr/bin/zip", "-rwxr-xr-x", baseTS+120, baseTS-90000, inode+1),
		makeBodyfileLine("/usr/bin/tar", "-rwxr-xr-x", baseTS+7200, baseTS-90000, inode+2),
	)

	if err := os.WriteFile(bfPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var events []model.Event
	cov, err := New().ParseStream(context.Background(), bfPath, parsers.ParseContext{EvidencePath: "bodyfile/bodyfile.txt"}, func(batch parsers.ParseResult) error {
		if len(batch.Events) != len(batch.Raw) {
			t.Fatalf("batch len mismatch: events=%d raw=%d", len(batch.Events), len(batch.Raw))
		}
		events = append(events, batch.Events...)
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}

	var bursts []model.Event
	for _, ev := range events {
		if ev.EventType == EventBodyfileMassAccessBurst {
			bursts = append(bursts, ev)
		}
	}
	if len(bursts) != 1 {
		t.Fatalf("got %d burst events, want 1: %+v", len(bursts), bursts)
	}

	b := bursts[0]
	if !b.Timestamp.Equal(time.Unix(baseTS, 0).UTC()) {
		t.Errorf("burst Timestamp = %v, want %v", b.Timestamp, time.Unix(baseTS, 0).UTC())
	}
	if b.ArtifactType != model.ArtifactBodyfile {
		t.Errorf("burst ArtifactType = %q, want %q", b.ArtifactType, model.ArtifactBodyfile)
	}
	if b.Extra["burst_file_count"] != "60" {
		t.Errorf("burst_file_count = %q, want 60", b.Extra["burst_file_count"])
	}
	if b.Extra["burst_root_prefix"] != "/home/alice" {
		t.Errorf("burst_root_prefix = %q, want /home/alice", b.Extra["burst_root_prefix"])
	}
	if b.Extra["burst_window_seconds"] != "3" {
		t.Errorf("burst_window_seconds = %q, want 3", b.Extra["burst_window_seconds"])
	}
	if b.Extra["nearby_staging_tools"] != "/usr/bin/curl,/usr/bin/zip" {
		t.Errorf("nearby_staging_tools = %q, want /usr/bin/curl,/usr/bin/zip", b.Extra["nearby_staging_tools"])
	}

	// Verify strict streaming coverage invariants still hold with summary event.
	if cov.Mapped+cov.Unmapped != cov.RecordsRead || len(events) != cov.Mapped {
		t.Errorf("coverage invariant broken: cov=%+v emitted=%d", cov, len(events))
	}
}

func TestBodyfileMassAccessBurstNegativesAndMultiBurst(t *testing.T) {
	dir := t.TempDir()
	bfPath := filepath.Join(dir, "bodyfile.txt")

	baseTS := int64(1785500000)
	var lines []string
	inode := 2000

	// 1. 49 user regular files (below threshold 50) -> must NOT trigger.
	for i := 0; i < 49; i++ {
		lines = append(lines, makeBodyfileLine(fmt.Sprintf("/home/bob/f_%02d.txt", i), "-rw-r--r--", baseTS, baseTS-100, inode))
		inode++
	}

	// 2. 70 static OS files under /usr/share/ -> must NOT trigger.
	for i := 0; i < 70; i++ {
		lines = append(lines, makeBodyfileLine(fmt.Sprintf("/usr/share/doc/pkg_%02d.txt", i), "-rw-r--r--", baseTS+1000, baseTS-100, inode))
		inode++
	}

	// 3. 70 directories under /home/bob/ -> must NOT trigger (only regular files count).
	for i := 0; i < 70; i++ {
		lines = append(lines, makeBodyfileLine(fmt.Sprintf("/home/bob/dir_%02d", i), "drwxr-xr-x", baseTS+2000, baseTS-100, inode))
		inode++
	}

	// 4. 1 isolated outlier 3s before a 55-file burst under /var/www/ -> burst starts at core burst time.
	burst1TS := baseTS + 5000
	lines = append(lines, makeBodyfileLine("/var/www/html/early.php", "-rw-r--r--", burst1TS-3, baseTS-100, inode))
	inode++
	for i := 0; i < 55; i++ {
		lines = append(lines, makeBodyfileLine(fmt.Sprintf("/var/www/html/page_%02d.php", i), "-rw-r--r--", burst1TS, baseTS-100, inode))
		inode++
	}

	// 5. Second independent burst 1 hour later under /data/ with nearby /usr/bin/rsync.
	burst2TS := burst1TS + 3600
	for i := 0; i < 52; i++ {
		lines = append(lines, makeBodyfileLine(fmt.Sprintf("/data/records/r_%02d.csv", i), "-rw-r--r--", burst2TS+int64(i%2), baseTS-100, inode))
		inode++
	}
	lines = append(lines, makeBodyfileLine("/usr/bin/rsync", "-rwxr-xr-x", burst2TS+60, baseTS-100, inode))

	if err := os.WriteFile(bfPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(bfPath)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var bursts []model.Event
	for _, ev := range res.Events {
		if ev.EventType == EventBodyfileMassAccessBurst {
			bursts = append(bursts, ev)
		}
	}
	if len(bursts) != 2 {
		t.Fatalf("got %d bursts, want 2: %+v", len(bursts), bursts)
	}

	if !bursts[0].Timestamp.Equal(time.Unix(burst1TS, 0).UTC()) ||
		bursts[0].Extra["burst_root_prefix"] != "/var/www" ||
		bursts[0].Extra["burst_file_count"] != "55" ||
		bursts[0].Extra["nearby_staging_tools"] != "" {
		t.Errorf("unexpected burst[0]: ts=%v extra=%+v", bursts[0].Timestamp, bursts[0].Extra)
	}

	if !bursts[1].Timestamp.Equal(time.Unix(burst2TS, 0).UTC()) ||
		bursts[1].Extra["burst_root_prefix"] != "/data" ||
		bursts[1].Extra["burst_file_count"] != "52" ||
		bursts[1].Extra["nearby_staging_tools"] != "/usr/bin/rsync" {
		t.Errorf("unexpected burst[1]: ts=%v extra=%+v", bursts[1].Timestamp, bursts[1].Extra)
	}

	if bursts[0].ComputeDedupHash() == bursts[1].ComputeDedupHash() {
		t.Error("distinct burst summary events must have distinct dedup hashes")
	}
}

func TestBodyfileBurstObservedPastEventCap(t *testing.T) {
	dir := t.TempDir()
	bfPath := filepath.Join(dir, "bodyfile.txt")

	baseTS := int64(1785600000)
	var lines []string
	for i := 0; i < 60; i++ {
		lines = append(lines, makeBodyfileLine(fmt.Sprintf("/opt/app/data_%02d.bin", i), "-rw-r--r--", baseTS, baseTS-500, 3000+i))
	}
	lines = append(lines, makeBodyfileLine("/usr/bin/7z", "-rwxr-xr-x", baseTS+30, baseTS-500, 4000))

	if err := os.WriteFile(bfPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &Parser{maxEvents: 10, filterThresholdByte: DefaultFilterThresholdBytes}
	res, err := p.Parse(bfPath)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	foundBurst := false
	for _, ev := range res.Events {
		if ev.EventType == EventBodyfileMassAccessBurst {
			foundBurst = true
			if ev.Extra["burst_file_count"] != "60" || ev.Extra["nearby_staging_tools"] != "/usr/bin/7z" {
				t.Errorf("burst past cap had unexpected extra: %+v", ev.Extra)
			}
		}
	}
	if !foundBurst {
		t.Fatal("expected mass-access burst event even when line event cap was reached")
	}
}

func TestUACSpecialBitsDetectConfirmAndParse(t *testing.T) {
	p := NewUACSpecialBitsParser()
	if p.Name() != UACSpecialBitsParserName {
		t.Fatalf("Name() = %q, want %q", p.Name(), UACSpecialBitsParserName)
	}
	if p.ArtifactType() != model.ArtifactLinuxLiveResponse {
		t.Fatalf("ArtifactType() = %q, want %q", p.ArtifactType(), model.ArtifactLinuxLiveResponse)
	}

	for _, okPath := range []string{
		"system/suid.txt",
		"system/sgid.txt",
		"live_response/system/suid.txt",
		"uac-linux-host/live_response/system/sgid.txt",
	} {
		if !p.Detect(okPath) {
			t.Errorf("Detect(%q) = false, want true", okPath)
		}
	}

	for _, badPath := range []string{
		"tmp/suid.txt",
		"home/alice/sgid.txt",
		"system/suid.txt.bak",
		"bodyfile/bodyfile.txt",
	} {
		if p.Detect(badPath) {
			t.Errorf("Detect(%q) = true, want false", badPath)
		}
	}

	if !p.ConfirmContent([]byte("/usr/bin/sudo\n/usr/bin/passwd\n")) {
		t.Error("ConfirmContent rejected valid suid.txt")
	}
	if !p.ConfirmContent([]byte("-rwsr-xr-x 1 root root 232416 Jan 1 00:00 /usr/bin/sudo\n")) {
		t.Error("ConfirmContent rejected valid ls -l suid.txt")
	}
	if p.ConfirmContent([]byte("plain text without paths\n")) {
		t.Error("ConfirmContent accepted plain text without paths")
	}
	if p.ConfirmContent([]byte{0x7f, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00}) {
		t.Error("ConfirmContent accepted ELF binary")
	}

	// Test SUID file parsing.
	suidBody := strings.Join([]string{
		"# UAC SUID scan",
		"/usr/bin/sudo",
		"/usr/bin/su",
		"/usr/bin/passwd",
		"/usr/bin/mount",
		"/usr/bin/umount",
		"/usr/bin/chsh",
		"/usr/bin/chfn",
		"/usr/bin/newgrp",
		"/usr/bin/gpasswd",
		"/usr/bin/pkexec",
		"/usr/bin/fusermount3",
		"/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
		"/usr/lib/openssh/ssh-keysign",
		"/usr/lib/polkit-1/polkit-agent-helper-1",
		"/usr/sbin/unix_chkpwd",
		// Non-standard SUID binaries:
		"/usr/bin/custom_helper",
		"/usr/bin/python3",
		"/tmp/sudo",
		"/home/alice/rootshell",
		// find stderr noise should be unmapped, not crash:
		"find: '/proc/1/fd': Permission denied",
	}, "\n") + "\n"

	dir := t.TempDir()
	suidFile := filepath.Join(dir, "suid.txt")
	if err := os.WriteFile(suidFile, []byte(suidBody), 0o600); err != nil {
		t.Fatal(err)
	}
	resSUID, err := p.ParseWithContext(suidFile, parsers.ParseContext{EvidencePath: "live_response/system/suid.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext suid.txt: %v", err)
	}
	if len(resSUID.Events) != 19 {
		t.Fatalf("got %d SUID events, want 19", len(resSUID.Events))
	}
	if resSUID.Coverage == nil || resSUID.Coverage.Mapped != 19 || resSUID.Coverage.Unmapped != 1 || resSUID.Coverage.Undated != 19 {
		t.Fatalf("unexpected SUID coverage: %+v", resSUID.Coverage)
	}

	suidByPath := make(map[string]model.Event, len(resSUID.Events))
	for _, ev := range resSUID.Events {
		if ev.EventType != EventLinuxSUIDBinary {
			t.Errorf("EventType = %q, want %q", ev.EventType, EventLinuxSUIDBinary)
		}
		if !ev.Timestamp.IsZero() {
			t.Errorf("SUID event %q must have zero Timestamp", ev.FilePath)
		}
		if ev.Extra["is_suid"] != "true" {
			t.Errorf("SUID event %q missing is_suid=true", ev.FilePath)
		}
		suidByPath[ev.FilePath] = ev
	}

	for _, std := range []string{
		"/usr/bin/sudo",
		"/usr/bin/passwd",
		"/usr/bin/pkexec",
		"/usr/bin/fusermount3",
		"/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
		"/usr/lib/openssh/ssh-keysign",
		"/usr/lib/polkit-1/polkit-agent-helper-1",
		"/usr/sbin/unix_chkpwd",
	} {
		if got := suidByPath[std].Extra["non_standard_special_bit"]; got != "" {
			t.Errorf("standard SUID binary %q unexpectedly flagged non-standard: %+v", std, suidByPath[std].Extra)
		}
	}
	for _, nonStd := range []string{
		"/usr/bin/custom_helper",
		"/usr/bin/python3",
		"/tmp/sudo",
		"/home/alice/rootshell",
	} {
		ev := suidByPath[nonStd]
		if ev.Extra["non_standard_special_bit"] != "true" || ev.Extra["suspicious_suid"] != "true" {
			t.Errorf("non-standard SUID binary %q not flagged: %+v", nonStd, ev.Extra)
		}
	}

	// Test SGID file parsing (mixed plain paths and ls -l lines).
	sgidBody := strings.Join([]string{
		"/usr/bin/crontab",
		"/usr/bin/chage",
		"/usr/bin/expiry",
		"/usr/bin/wall",
		"/usr/bin/write",
		"/usr/sbin/pam_extrausers_chkpwd",
		"-rwxr-sr-x 1 root staff 40960 Jan 2 03:04 /opt/tools/runner",
		"/usr/bin/custom_sgid_tool",
	}, "\n") + "\n"

	sgidFile := filepath.Join(dir, "sgid.txt")
	if err := os.WriteFile(sgidFile, []byte(sgidBody), 0o600); err != nil {
		t.Fatal(err)
	}
	resSGID, err := p.ParseWithContext(sgidFile, parsers.ParseContext{EvidencePath: "system/sgid.txt"})
	if err != nil {
		t.Fatalf("ParseWithContext sgid.txt: %v", err)
	}
	if len(resSGID.Events) != 8 {
		t.Fatalf("got %d SGID events, want 8", len(resSGID.Events))
	}

	sgidByPath := make(map[string]model.Event, len(resSGID.Events))
	for _, ev := range resSGID.Events {
		if ev.EventType != EventLinuxSGIDBinary {
			t.Errorf("EventType = %q, want %q", ev.EventType, EventLinuxSGIDBinary)
		}
		if ev.Extra["is_sgid"] != "true" {
			t.Errorf("SGID event %q missing is_sgid=true", ev.FilePath)
		}
		sgidByPath[ev.FilePath] = ev
	}

	for _, std := range []string{
		"/usr/bin/crontab",
		"/usr/bin/chage",
		"/usr/bin/expiry",
		"/usr/bin/wall",
		"/usr/bin/write",
		"/usr/sbin/pam_extrausers_chkpwd",
	} {
		if got := sgidByPath[std].Extra["non_standard_special_bit"]; got != "" {
			t.Errorf("standard SGID binary %q unexpectedly flagged: %+v", std, sgidByPath[std].Extra)
		}
	}
	for _, nonStd := range []string{"/opt/tools/runner", "/usr/bin/custom_sgid_tool"} {
		ev, ok := sgidByPath[nonStd]
		if !ok {
			t.Fatalf("missing SGID event for %q", nonStd)
		}
		if ev.Extra["non_standard_special_bit"] != "true" || ev.Extra["suspicious_sgid"] != "true" {
			t.Errorf("non-standard SGID binary %q not flagged: %+v", nonStd, ev.Extra)
		}
	}
}
