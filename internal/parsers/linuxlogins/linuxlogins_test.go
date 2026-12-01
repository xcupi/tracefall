package linuxlogins

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func mkBtmpRecord(typ int16, pid int32, line, user, host string, sec int32) []byte {
	r := make([]byte, btmpRecordSize)
	binary.LittleEndian.PutUint16(r[0:2], uint16(typ))
	binary.LittleEndian.PutUint32(r[4:8], uint32(pid))
	copy(r[8:40], line)
	copy(r[44:76], user)
	copy(r[76:332], host)
	binary.LittleEndian.PutUint32(r[340:344], uint32(sec))
	return r
}

func mkLastlogRecord(sec int32, line, host string) []byte {
	r := make([]byte, lastlogRecordSize)
	binary.LittleEndian.PutUint32(r[0:4], uint32(sec))
	copy(r[4:36], line)
	copy(r[36:292], host)
	return r
}

func TestDetect_ClaimsBtmpAndLastlog_NeverWtmp(t *testing.T) {
	p := New()

	positives := []string{
		"btmp",
		"var/log/btmp",
		`[root]\var\log\btmp`,
		"var/log/btmp.1",
		"var/log/btmp.12",
		"lastlog",
		"var/log/lastlog",
		`[root]\var\log\lastlog`,
	}
	for _, rel := range positives {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	negatives := []string{
		"wtmp",
		"var/log/wtmp",
		"var/log/wtmp.1",
		"utmp",
		"var/run/utmp",
		"var/log/btmp.gz",
		"var/log/btmp.1.gz",
		"var/log/btmp.bak",
		"var/log/btmp.",
		"var/log/lastlog.gz",
		"var/log/lastlog.1",
		"etc/logrotate.d/btmp",
		"/etc/logrotate.d/btmp",
		`[root]\etc\logrotate.d\btmp`,
		"uac-host/etc/logrotate.d/btmp",
		"etc/logrotate.d/lastlog",
	}
	for _, rel := range negatives {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false (must NEVER claim wtmp, logrotate configs, or compressed archives)", rel)
		}
	}

	if !p.ConfirmContent(mkBtmpRecord(6, 1201, "ssh:notty", "admin", "192.0.2.10", 1735689600)) {
		t.Error("ConfirmContent(valid btmp) = false, want true")
	}
	if !p.ConfirmContent(mkLastlogRecord(1735689600, "tty1", "192.0.2.1")) {
		t.Error("ConfirmContent(valid lastlog) = false, want true")
	}
	if !p.ConfirmContent(make([]byte, 512)) {
		t.Error("ConfirmContent(sparse all-zero lastlog) = false, want true")
	}
	logrotateCfg := []byte("/var/log/btmp {\n    missingok\n    monthly\n    create 0660 root utmp\n    rotate 1\n}\n")
	if p.ConfirmContent(logrotateCfg) {
		t.Error("ConfirmContent(logrotate btmp config) = true, want false")
	}
	longCfg := append([]byte(nil), logrotateCfg...)
	for len(longCfg) < 512 {
		longCfg = append(longCfg, []byte("# weekly rotate 4 create 0660 root utmp\n")...)
	}
	if p.ConfirmContent(longCfg) {
		t.Error("ConfirmContent(long plain ASCII config) = true, want false")
	}
}

func TestParse_Btmp_MultiRecordAndZeroSkip(t *testing.T) {
	const t0 = int32(1735689600) // 2025-01-01T00:00:00Z

	var data []byte
	data = append(data, mkBtmpRecord(6, 1201, "ssh:notty", "admin", "192.0.2.10", t0)...)
	data = append(data, make([]byte, btmpRecordSize)...) // all-zero record must be skipped
	data = append(data, mkBtmpRecord(6, 1205, "ssh:notty", "root", "198.51.100.25", t0+45)...)
	data = append(data, mkBtmpRecord(7, 1300, "tty1", "deploy", "203.0.113.7", t0+120)...)

	p := filepath.Join(t.TempDir(), "btmp.1")
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(p, parsers.ParseContext{EvidencePath: "var/log/btmp.1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 3 || len(res.Raw) != 3 {
		t.Fatalf("events=%d raw=%d, want 3/3", len(res.Events), len(res.Raw))
	}

	ev0 := res.Events[0]
	if ev0.EventType != model.EventLogonFailure || ev0.ArtifactType != model.ArtifactLinuxLoginHistory {
		t.Errorf("ev0 type=%q artifact=%q", ev0.EventType, ev0.ArtifactType)
	}
	if ev0.User != "admin" || ev0.NetworkSource != "192.0.2.10" || ev0.PID != 1201 {
		t.Errorf("ev0 user=%q net=%q pid=%d", ev0.User, ev0.NetworkSource, ev0.PID)
	}
	if want := time.Unix(int64(t0), 0).UTC(); !ev0.Timestamp.Equal(want) {
		t.Errorf("ev0 timestamp=%v, want %v", ev0.Timestamp, want)
	}
	if ev0.Extra["login_source"] != "btmp" || ev0.Extra["tty"] != "ssh:notty" || ev0.Extra["pid"] != "1201" || ev0.Extra["ut_type"] != "LOGIN_PROCESS" {
		t.Errorf("ev0 extra=%v", ev0.Extra)
	}
	if ev0.SourceReference != "record:1" {
		t.Errorf("ev0 ref=%q, want record:1", ev0.SourceReference)
	}

	// Record 2 was all-zero, so second emitted event is record:3.
	ev1 := res.Events[1]
	if ev1.SourceReference != "record:3" || ev1.User != "root" || ev1.NetworkSource != "198.51.100.25" {
		t.Errorf("ev1 ref=%q user=%q net=%q", ev1.SourceReference, ev1.User, ev1.NetworkSource)
	}
}

func TestParse_Btmp_InvalidSize(t *testing.T) {
	p := filepath.Join(t.TempDir(), "btmp")
	if err := os.WriteFile(p, make([]byte, 100), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := New().Parse(p)
	if !errors.Is(err, ErrNotBtmp) {
		t.Fatalf("err = %v, want ErrNotBtmp", err)
	}
}

func TestParse_Lastlog_SparseHighUIDGap(t *testing.T) {
	const t0 = int32(1735689600) // 2025-01-01T00:00:00Z

	p := filepath.Join(t.TempDir(), "lastlog")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	writeUID := func(uid int64, rec []byte) {
		if _, err := f.Seek(uid*lastlogRecordSize, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(rec); err != nil {
			t.Fatal(err)
		}
	}

	// Write UID 0, UID 1000, a non-zero zero-timestamp record at UID 1001 (must be skipped),
	// and a high UID 50000 leaving a ~14.6 MiB sparse zero hole in between.
	writeUID(0, mkLastlogRecord(t0, "tty1", "192.0.2.1"))
	writeUID(1000, mkLastlogRecord(t0+3600, "pts/0", "198.51.100.42"))
	writeUID(1001, mkLastlogRecord(0, "pts/1", "203.0.113.99")) // ll_time == 0 -> skipped
	writeUID(50000, mkLastlogRecord(t0+7200, "pts/2", "203.0.113.55"))
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(p, parsers.ParseContext{EvidencePath: "var/log/lastlog"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 3 || len(res.Raw) != 3 {
		t.Fatalf("events=%d raw=%d, want 3/3", len(res.Events), len(res.Raw))
	}

	checks := []struct {
		uid  string
		tty  string
		host string
		ts   time.Time
	}{
		{"0", "tty1", "192.0.2.1", time.Unix(int64(t0), 0).UTC()},
		{"1000", "pts/0", "198.51.100.42", time.Unix(int64(t0+3600), 0).UTC()},
		{"50000", "pts/2", "203.0.113.55", time.Unix(int64(t0+7200), 0).UTC()},
	}
	for i, want := range checks {
		ev := res.Events[i]
		if ev.EventType != model.EventLinuxLastLog || ev.ArtifactType != model.ArtifactLinuxLoginHistory {
			t.Errorf("ev[%d] type=%q artifact=%q", i, ev.EventType, ev.ArtifactType)
		}
		if !ev.Timestamp.Equal(want.ts) {
			t.Errorf("ev[%d] ts=%v, want %v", i, ev.Timestamp, want.ts)
		}
		if ev.NetworkSource != want.host {
			t.Errorf("ev[%d] net=%q, want %q", i, ev.NetworkSource, want.host)
		}
		if ev.Extra["uid"] != want.uid || ev.Extra["tty"] != want.tty || ev.Extra["remote_host"] != want.host || ev.Extra["source_file"] != "var/log/lastlog" {
			t.Errorf("ev[%d] extra=%v", i, ev.Extra)
		}
		if ev.SourceReference != "uid:"+want.uid {
			t.Errorf("ev[%d] ref=%q, want uid:%s", i, ev.SourceReference, want.uid)
		}
	}
}

func TestParse_Lastlog_EmptyAndTruncated(t *testing.T) {
	emptyPath := filepath.Join(t.TempDir(), "lastlog")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := New().Parse(emptyPath)
	if err != nil {
		t.Fatalf("empty lastlog returned err: %v", err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("empty lastlog events = %d, want 0", len(res.Events))
	}

	shortPath := filepath.Join(t.TempDir(), "lastlog")
	if err := os.WriteFile(shortPath, make([]byte, 128), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New().Parse(shortPath); !errors.Is(err, ErrNotLastlog) {
		t.Fatalf("short lastlog err = %v, want ErrNotLastlog", err)
	}
}
