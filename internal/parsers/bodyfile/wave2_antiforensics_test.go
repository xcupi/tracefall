package bodyfile

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func TestWave2_AntiForensicFlags(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bodyfile.txt")
	lines := []string{
		// 0. log_devnull_symlink
		"0|/var/log/auth.log -> /dev/null|100|lrwxrwxrwx|0|0|9|1785490421|1785490120|1785490120|1785490043",
		// 1. log_devnull_symlink via core basename
		"0|/opt/logs/wtmp -> /dev/null|101|l/lrwxrwxrwx|0|0|9|1785490421|1785490120|1785490120|1785490043",
		// 2. Benign systemd mask symlink -> /dev/null (must NOT be flagged)
		"0|/etc/systemd/system/cups.service -> /dev/null|102|lrwxrwxrwx|0|0|9|1785490421|1785490120|1785490120|1785490043",
		// 3. dev_regular_file (Unix mode)
		"0|/dev/backdoor|103|-rwxr-xr-x|0|0|12345|1785490421|1785490120|1785490120|1785490043",
		// 4. dev_regular_file (TSK r/r mode)
		"0|/dev/payload.elf|104|r/rrwxr-xr-x|0|0|9876|1785490421|1785490120|1785490120|1785490043",
		// 5. Benign /dev/null char device & /dev/shm normal file (must NOT be flagged as dev_regular_file)
		"0|/dev/null|105|crw-rw-rw-|0|0|0|1785490421|1785490120|1785490120|1785490043",
		"0|/dev/shm/session.tmp|106|-rw-r--r--|1000|1000|100|1785490421|1785490120|1785490120|1785490043",
		// 7. dot_hidden_system_path
		"0|/usr/lib/.hidden/implant.so|107|-rwxr-xr-x|0|0|4096|1785490421|1785490120|1785490120|1785490043",
		"0|/dev/shm/.kworker|108|-rwxr-xr-x|0|0|8192|1785490421|1785490120|1785490120|1785490043",
		// 9. Benign dot-hidden paths (must NOT be flagged)
		"0|/usr/lib/.build-id/ab/cdef.debug|109|-rw-r--r--|0|0|2048|1785490421|1785490120|1785490120|1785490043",
		"0|/etc/.pwd.lock|110|-rw-------|0|0|0|1785490421|1785490120|1785490120|1785490043",
		"0|/tmp/.X11-unix/X0|111|srwxrwxrwx|0|0|0|1785490421|1785490120|1785490120|1785490043",
		// 12. suspicious_suid (writable path + interpreter + SGID)
		"0|/tmp/rootshell|112|-rwsr-xr-x|0|0|16384|1785490421|1785490120|1785490120|1785490043",
		"0|/usr/bin/python3|113|-rwsr-xr-x|0|0|500000|1785490421|1785490120|1785490120|1785490043",
		"0|/var/www/html/helper|114|-rwxr-sr-x|0|33|8192|1785490421|1785490120|1785490120|1785490043",
		// 15. Legitimate SUID binary (is_suid=true, NO anti_forensic_flag)
		"0|/usr/bin/sudo|115|-rwsr-xr-x|0|0|232416|1785490421|1785490120|1785490120|1785490043",
		// 16. zeroed_log_file
		"0|/var/log/audit/audit.log|116|-rw-r-----|0|0|0|1785490421|1785490120|1785490120|1785490043",
		"0|/var/log/wtmp|117|r/-rw-rw-r--|0|43|0|1785490421|1785490120|1785490120|1785490043",
		// 18. Non-zero log file (must NOT be flagged)
		"0|/var/log/syslog|118|-rw-r-----|0|4|4096|1785490421|1785490120|1785490120|1785490043",
		// 19. Combined flags: dot_hidden_system_path + suspicious_suid
		"0|/tmp/.hidden_dir/bash|119|-rwSr-Sr-x|0|0|1113504|1785490421|1785490120|1785490120|1785490043",
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != len(lines) {
		t.Fatalf("got %d events, want %d", len(res.Events), len(lines))
	}

	byPath := make(map[string]model.Event, len(res.Events))
	for _, ev := range res.Events {
		byPath[ev.FilePath] = ev
	}

	wantFlag := func(fp, want string) {
		t.Helper()
		ev, ok := byPath[fp]
		if !ok {
			t.Fatalf("missing event for %q", fp)
		}
		if got := ev.Extra["anti_forensic_flag"]; got != want {
			t.Errorf("%q anti_forensic_flag = %q, want %q (extra=%+v)", fp, got, want, ev.Extra)
		}
	}

	wantFlag("/var/log/auth.log", "log_devnull_symlink")
	if byPath["/var/log/auth.log"].Extra["symlink_target"] != "/dev/null" {
		t.Errorf("expected symlink_target=/dev/null, got %+v", byPath["/var/log/auth.log"].Extra)
	}
	wantFlag("/opt/logs/wtmp", "log_devnull_symlink")
	wantFlag("/etc/systemd/system/cups.service", "")
	wantFlag("/dev/backdoor", "dev_regular_file")
	wantFlag("/dev/payload.elf", "dev_regular_file")
	wantFlag("/dev/null", "")
	wantFlag("/dev/shm/session.tmp", "")
	wantFlag("/usr/lib/.hidden/implant.so", "dot_hidden_system_path")
	wantFlag("/dev/shm/.kworker", "dot_hidden_system_path")
	wantFlag("/usr/lib/.build-id/ab/cdef.debug", "")
	wantFlag("/etc/.pwd.lock", "")
	wantFlag("/tmp/.X11-unix/X0", "")
	wantFlag("/tmp/rootshell", "suspicious_suid")
	if byPath["/tmp/rootshell"].Extra["is_suid"] != "true" {
		t.Errorf("expected is_suid=true on /tmp/rootshell")
	}
	wantFlag("/usr/bin/python3", "suspicious_suid")
	wantFlag("/var/www/html/helper", "suspicious_suid")
	if byPath["/var/www/html/helper"].Extra["is_sgid"] != "true" {
		t.Errorf("expected is_sgid=true on /var/www/html/helper")
	}
	wantFlag("/usr/bin/sudo", "")
	if byPath["/usr/bin/sudo"].Extra["is_suid"] != "true" {
		t.Errorf("expected is_suid=true on /usr/bin/sudo")
	}
	wantFlag("/var/log/audit/audit.log", "zeroed_log_file")
	wantFlag("/var/log/wtmp", "zeroed_log_file")
	wantFlag("/var/log/syslog", "")
	wantFlag("/tmp/.hidden_dir/bash", "dot_hidden_system_path,suspicious_suid")
	if byPath["/tmp/.hidden_dir/bash"].Extra["is_suid"] != "true" || byPath["/tmp/.hidden_dir/bash"].Extra["is_sgid"] != "true" {
		t.Errorf("expected both is_suid and is_sgid on /tmp/.hidden_dir/bash: %+v", byPath["/tmp/.hidden_dir/bash"].Extra)
	}
}

func TestWave2_FilterStaticOSNeverSkipsAntiForensicEntries(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bodyfile.txt")
	lines := []string{
		// Routine static OS entries under /usr/lib/ -> MUST be skipped when filterStaticOS is on.
		"0|/usr/lib/libdemo.so.1|200|-rw-r--r--|0|0|65536|1785490421|1785490120|1785490120|1785490043",
		"0|/usr/lib/.build-id/12/3456.debug|201|-rw-r--r--|0|0|1024|1785490421|1785490120|1785490120|1785490043",
		// Anti-forensic entries inside /usr/lib/ -> MUST NEVER be skipped!
		"0|/usr/lib/.hidden/rootkit.so|202|-rwxr-xr-x|0|0|12288|1785490421|1785490120|1785490120|1785490043",
		"0|/usr/lib/python3|203|-rwsr-xr-x|0|0|512000|1785490421|1785490120|1785490120|1785490043",
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	p := &Parser{
		maxEvents:           DefaultMaxEvents,
		filterThresholdByte: 10, // force filterStaticOS = true
	}
	var events []model.Event
	var undated int
	cov, err := p.ParseStream(context.Background(), path, parsers.ParseContext{EvidencePath: "bodyfile/bodyfile.txt"}, func(batch parsers.ParseResult) error {
		if len(batch.Events) != len(batch.Raw) {
			t.Fatalf("batch len mismatch: %d vs %d", len(batch.Events), len(batch.Raw))
		}
		for _, ev := range batch.Events {
			if ev.Timestamp.IsZero() {
				undated++
			}
			events = append(events, ev)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("ParseStream: %v", err)
	}
	if len(events) != 2 {
		t.Fatalf("got %d events, want 2 (anti-forensic entries retained, routine static skipped): %+v", len(events), events)
	}
	if events[0].FilePath != "/usr/lib/.hidden/rootkit.so" || events[0].Extra["anti_forensic_flag"] != "dot_hidden_system_path" {
		t.Errorf("ev[0] = %+v", events[0])
	}
	if events[1].FilePath != "/usr/lib/python3" || events[1].Extra["anti_forensic_flag"] != "suspicious_suid" {
		t.Errorf("ev[1] = %+v", events[1])
	}

	// Verify strict streaming coverage invariants.
	if cov.RecordsRead != 4 || cov.Mapped != 2 || cov.Unmapped != 2 || cov.Mapped+cov.Unmapped != cov.RecordsRead {
		t.Errorf("coverage invariant failed: %+v", cov)
	}
	if len(events) != cov.Mapped || cov.Undated != undated {
		t.Errorf("emitted/undated mismatch: emitted=%d mapped=%d undated=%d cov.Undated=%d", len(events), cov.Mapped, undated, cov.Undated)
	}
}
