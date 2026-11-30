package bodyfile

import (
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
)

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	if !p.Detect("bodyfile/bodyfile.txt") || !p.Detect("timeline.bodyfile") {
		t.Fatal("expected bodyfile Detect to match")
	}
	if p.Detect("var/log/syslog") {
		t.Fatal("syslog should not match Detect")
	}
	sample := "# Sleuth Kit bodyfile\n" +
		"0|/root/config.sql|524306|-rw-r--r--|0|0|1487161|1785490421|1785490120|1785490120|1785490043\n"
	if !p.DetectContent([]byte(sample)) {
		t.Fatal("expected DetectContent to recognize valid bodyfile")
	}
	if p.DetectContent([]byte("plain text line without pipes\n")) {
		t.Fatal("plain text must not match DetectContent")
	}
}

func TestParseBodyfileMACBAndFractional(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bodyfile.txt")
	content := "# comment line\n\n" +
		"0|/root/config.sql|524306|-rw-r--r--|0|0|1487161|1785490421|1785490120|1785490120|1785490043\n" +
		"d41d8cd98f00b204e9800998ecf8427e|/tmp/a%20file.sh|99|-rwxr-xr-x|1000|1000|42|0|1785490120.500|0|0\n" +
		"0|/bin -> usr/bin|12|lrwxrwxrwx|0|0|7|1785576535|1713791283|1769430548|1769430548\n" +
		"0|/zero/timestamps|13|-rw-r--r--|0|0|0|0|0|0|0\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if len(res.Events) != 3 {
		t.Fatalf("got %d events, want 3", len(res.Events))
	}
	ev0 := res.Events[0]
	if ev0.FilePath != "/root/config.sql" || ev0.EventType != model.EventFilesystemModified {
		t.Fatalf("unexpected ev0: %+v", ev0)
	}
	if ev0.Extra["crtime"] == "" || ev0.Extra["mtime"] == "" || ev0.Extra["inode"] != "524306" {
		t.Fatalf("missing MACB metadata: %+v", ev0.Extra)
	}
	if res.Events[1].FilePath != "/tmp/a file.sh" || res.Events[1].Extra["md5"] != "d41d8cd98f00b204e9800998ecf8427e" {
		t.Fatalf("expected percent unescape + md5: %+v", res.Events[1])
	}
	if res.Events[2].FilePath != "/bin" || res.Events[2].Extra["symlink_target"] != "usr/bin" {
		t.Fatalf("expected symlink split: %+v", res.Events[2])
	}
	if res.Coverage == nil || res.Coverage.Unmapped != res.Coverage.RecordsRead-res.Coverage.Mapped {
		t.Fatalf("stream coverage invariant violated: %+v", res.Coverage)
	}
}
