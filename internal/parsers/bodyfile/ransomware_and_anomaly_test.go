package bodyfile

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func makeFullBodyfileLine(fp, mode string, uid, gid, size, atime, mtime, ctime, crtime int64, inode int) string {
	return fmt.Sprintf("0|%s|%d|%s|%d|%d|%d|%d|%d|%d|%d", fp, inode, mode, uid, gid, size, atime, mtime, ctime, crtime)
}

func TestBodyfileRansomwareExtensionBurstAndRansomNotes(t *testing.T) {
	dir := t.TempDir()
	bfPath := filepath.Join(dir, "bodyfile.txt")
	baseTS := int64(1786000000)

	var lines []string
	inode := 5000

	// 1. 25 files encrypted with unusual extension ".cryptx" across 5 directories within 60 seconds.
	dirs := []string{
		"/home/alice/Documents",
		"/home/alice/Finance",
		"/home/alice/Projects",
		"/srv/shared/reports",
		"/var/www/uploads",
	}
	for i := 0; i < 25; i++ {
		d := dirs[i%len(dirs)]
		ts := baseTS + int64(i*2)
		fp := fmt.Sprintf("%s/doc_%02d.pdf.cryptx", d, i)
		lines = append(lines, makeFullBodyfileLine(fp, "-rw-r--r--", 1000, 1000, 8192, ts, ts, ts, ts, inode))
		inode++
	}
	// Correlated ransom notes dropped in 4 of those directories within the same window.
	for i := 0; i < 4; i++ {
		ts := baseTS + 50 + int64(i)
		fp := fmt.Sprintf("%s/README_DECRYPT.txt", dirs[i])
		lines = append(lines, makeFullBodyfileLine(fp, "-rw-r--r--", 1000, 1000, 1024, ts, ts, ts, ts, inode))
		inode++
	}

	// 2. Standalone ransom-note drop burst 2 hours later (no extension rename).
	noteTS := baseTS + 7200
	for i, d := range []string{"/data/hr", "/data/legal", "/data/ops"} {
		fp := fmt.Sprintf("%s/RESTORE_FILES.html", d)
		lines = append(lines, makeFullBodyfileLine(fp, "-rw-r--r--", 1000, 1000, 2048, noteTS+int64(i), noteTS+int64(i), noteTS+int64(i), noteTS+int64(i), inode))
		inode++
	}

	// 3. Negatives:
	// - Only 15 files with unusual extension ".rare15" (below threshold 20).
	for i := 0; i < 15; i++ {
		ts := baseTS + 14400
		lines = append(lines, makeFullBodyfileLine(fmt.Sprintf("/home/bob/item_%02d.rare15", i), "-rw-r--r--", 1000, 1000, 512, ts, ts, ts, ts, inode))
		inode++
	}
	// - 30 benign .docx files created together -> common extension, must NOT trigger.
	for i := 0; i < 30; i++ {
		ts := baseTS + 18000
		lines = append(lines, makeFullBodyfileLine(fmt.Sprintf("/home/bob/report_%02d.docx", i), "-rw-r--r--", 1000, 1000, 4096, ts, ts, ts, ts, inode))
		inode++
	}
	// - README.md inside node_modules across 5 dirs -> must NOT trigger.
	for i := 0; i < 5; i++ {
		ts := baseTS + 21600
		lines = append(lines, makeFullBodyfileLine(fmt.Sprintf("/home/bob/app/node_modules/pkg%d/README.md", i), "-rw-r--r--", 1000, 1000, 256, ts, ts, ts, ts, inode))
		inode++
	}

	if err := os.WriteFile(bfPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(bfPath)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	var bursts []model.Event
	for _, ev := range res.Events {
		if ev.EventType == EventLinuxBodyfileRansomwareBurst {
			bursts = append(bursts, ev)
		}
	}
	if len(bursts) != 2 {
		t.Fatalf("got %d ransomware burst events, want 2: %+v", len(bursts), bursts)
	}

	b0 := bursts[0]
	if b0.Extra["extension"] != ".cryptx" ||
		b0.Extra["file_count"] != "25" ||
		b0.Extra["directories_affected_count"] != "5" ||
		b0.Extra["detection_mode"] != "extension_burst+ransom_notes" ||
		b0.Extra["ransom_note_filename"] != "readme_decrypt.txt" ||
		!b0.Timestamp.Equal(time.Unix(baseTS, 0).UTC()) {
		t.Errorf("unexpected burst[0]: ts=%v extra=%+v", b0.Timestamp, b0.Extra)
	}

	b1 := bursts[1]
	if b1.Extra["detection_mode"] != "ransom_notes" ||
		b1.Extra["ransom_note_filename"] != "restore_files.html" ||
		b1.Extra["directories_affected_count"] != "3" ||
		!b1.Timestamp.Equal(time.Unix(noteTS, 0).UTC()) {
		t.Errorf("unexpected burst[1]: ts=%v extra=%+v", b1.Timestamp, b1.Extra)
	}

	if res.Coverage.Mapped+res.Coverage.Unmapped != res.Coverage.RecordsRead {
		t.Errorf("coverage invariant broken: %+v", res.Coverage)
	}
}

func TestBodyfileSystemBinaryOwnershipAndLesspipeTampering(t *testing.T) {
	dir := t.TempDir()
	bfPath := filepath.Join(dir, "bodyfile.txt")
	installTS := int64(1700000000)
	incidentTS := installTS + 30*86400 // 30 days after OS install

	lines := []string{
		// Stock /usr/bin/ binaries (baseline mtime = installTS, uid=0, gid=0).
		makeFullBodyfileLine("/usr/bin/ls", "-rwxr-xr-x", 0, 0, 140000, installTS, installTS, installTS, installTS, 100),
		makeFullBodyfileLine("/usr/bin/cat", "-rwxr-xr-x", 0, 0, 35000, installTS, installTS, installTS, installTS, 101),
		makeFullBodyfileLine("/usr/bin/grep", "-rwxr-xr-x", 0, 0, 180000, installTS, installTS, installTS, installTS, 102),
		makeFullBodyfileLine("/usr/bin/awk", "-rwxr-xr-x", 0, 0, 150000, installTS, installTS, installTS, installTS, 103),
		// Anomaly 1: root-owned system binary with non-root GID=1000.
		makeFullBodyfileLine("/usr/bin/backdoor_util", "-rwxr-xr-x", 0, 1000, 42000, incidentTS, incidentTS, incidentTS, incidentTS, 104),
		// Anomaly 2: /etc/ config owned by non-root UID=1001.
		makeFullBodyfileLine("/etc/profile.d/custom.sh", "-rw-r--r--", 1001, 0, 512, incidentTS, incidentTS, incidentTS, incidentTS, 105),
		// Anomaly 3: /sbin/ binary owned by 1000:1000.
		makeFullBodyfileLine("/sbin/nethelper", "-rwxr-xr-x", 1000, 1000, 20000, incidentTS, incidentTS, incidentTS, incidentTS, 106),
		// Anomaly 4: /usr/bin/lesspipe modified in-place 30 days after creation (uid=0, gid=0).
		makeFullBodyfileLine("/usr/bin/lesspipe", "-rwxr-xr-x", 0, 0, 9120, incidentTS, incidentTS, incidentTS, installTS, 107),
		// Benign user file with 1000:1000 outside system dirs -> must NOT trigger.
		makeFullBodyfileLine("/home/alice/script.sh", "-rwxr-xr-x", 1000, 1000, 128, incidentTS, incidentTS, incidentTS, incidentTS, 108),
		// Masqueraded file inside /dev/shm/.X11-unix/ -> must get dot_hidden_system_path.
		makeFullBodyfileLine("/dev/shm/.X11-unix/loot.tar.gz", "-rw-r--r--", 1000, 1000, 65536, incidentTS, incidentTS, incidentTS, incidentTS, 109),
	}

	if err := os.WriteFile(bfPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(bfPath)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	anoms := map[string]model.Event{}
	var shmDotEvent *model.Event
	for i := range res.Events {
		ev := res.Events[i]
		if ev.EventType == EventLinuxSystemBinaryAnomaly {
			anoms[ev.FilePath] = ev
		}
		if ev.FilePath == "/dev/shm/.X11-unix/loot.tar.gz" && ev.EventType != EventLinuxSystemBinaryAnomaly {
			shmDotEvent = &res.Events[i]
		}
	}

	if len(anoms) != 4 {
		t.Fatalf("got %d system binary anomalies, want 4: %+v", len(anoms), anoms)
	}
	if !strings.Contains(anoms["/usr/bin/backdoor_util"].Extra["anomaly_reasons"], "non_root_gid") {
		t.Errorf("backdoor_util missing non_root_gid: %+v", anoms["/usr/bin/backdoor_util"].Extra)
	}
	if !strings.Contains(anoms["/etc/profile.d/custom.sh"].Extra["anomaly_reasons"], "non_root_uid") {
		t.Errorf("custom.sh missing non_root_uid: %+v", anoms["/etc/profile.d/custom.sh"].Extra)
	}
	if !strings.Contains(anoms["/sbin/nethelper"].Extra["anomaly_reasons"], "non_root_uid") ||
		!strings.Contains(anoms["/sbin/nethelper"].Extra["anomaly_reasons"], "non_root_gid") {
		t.Errorf("nethelper missing non_root_uid/gid: %+v", anoms["/sbin/nethelper"].Extra)
	}
	lpEv := anoms["/usr/bin/lesspipe"]
	if lpEv.Extra["is_lesspipe"] != "true" ||
		!strings.Contains(lpEv.Extra["anomaly_reasons"], "lesspipe_modified_after_creation") ||
		!strings.Contains(lpEv.Extra["anomaly_reasons"], "lesspipe_mtime_outlier") {
		t.Errorf("lesspipe missing expected tampering reasons: %+v", lpEv.Extra)
	}
	if shmDotEvent == nil || !strings.Contains(shmDotEvent.Extra["anti_forensic_flag"], "dot_hidden_system_path") {
		t.Errorf("expected /dev/shm/.X11-unix/loot.tar.gz to carry dot_hidden_system_path, got: %+v", shmDotEvent)
	}
}

func TestBodyfileStockUnmodifiedLesspipeNoFalsePositive(t *testing.T) {
	dir := t.TempDir()
	bfPath := filepath.Join(dir, "bodyfile.txt")
	installTS := int64(1700000000)

	lines := []string{
		makeFullBodyfileLine("/usr/bin/ls", "-rwxr-xr-x", 0, 0, 140000, installTS, installTS, installTS, installTS, 200),
		makeFullBodyfileLine("/usr/bin/cat", "-rwxr-xr-x", 0, 0, 35000, installTS, installTS, installTS, installTS, 201),
		makeFullBodyfileLine("/usr/bin/grep", "-rwxr-xr-x", 0, 0, 180000, installTS, installTS, installTS, installTS, 202),
		makeFullBodyfileLine("/usr/bin/lesspipe", "-rwxr-xr-x", 0, 0, 8192, installTS, installTS, installTS, installTS, 203),
	}
	if err := os.WriteFile(bfPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(bfPath)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	for _, ev := range res.Events {
		if ev.EventType == EventLinuxSystemBinaryAnomaly {
			t.Fatalf("stock unmodified lesspipe must not trigger anomaly: %+v", ev)
		}
	}
}
