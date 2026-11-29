package imageinspect

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRealFixtureExportSelection(t *testing.T) {
	base := t.TempDir()
	sel := filepath.Join(base, "selection.json")
	if e := os.WriteFile(sel, []byte(`{"records":[99999999],"paths":["/Users/alice/Documents/notes.txt"],"prefixes":["/Windows/Prefetch"]}`), 0600); e != nil {
		t.Fatal(e)
	}
	out := filepath.Join(base, "out")
	err := Run(Config{Image: "../../testdata/images/gpt.E01", Partition: 1, Output: out, Selection: sel, MaxBytes: 64 << 20})
	if err == nil {
		t.Fatal("missing explicit record must make run non-success")
	}
	f, e := os.Open(filepath.Join(out, "manifest.jsonl"))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	notes, missing := false, false
	success := 0
	for s.Scan() {
		var m ExportEntry
		if e = json.Unmarshal(s.Bytes(), &m); e != nil {
			t.Fatal(e)
		}
		if m.Error != "" {
			missing = true
			continue
		}
		success++
		b, e := os.ReadFile(filepath.Join(out, m.Output))
		if e != nil {
			t.Fatal(e)
		}
		h := sha256.Sum256(b)
		if hex.EncodeToString(h[:]) != m.SHA256 || int64(len(b)) != m.Size {
			t.Fatal("bad export hash/size")
		}
		if m.Path == "/Users/alice/Documents/notes.txt" {
			notes = true
			if m.SHA256 != "944ce4ae5adb7dd6be53b470f60fbb13ae68fca0c529548cf4820c934a169091" {
				t.Fatal("fixture hash mismatch")
			}
		}
		if m.Source.Verification != "NOT performed" || m.Seq == 0 {
			t.Fatal("identity missing")
		}
	}
	if s.Err() != nil || !notes || !missing || success != 3 {
		t.Fatalf("notes %t missing %t successes %d err %v", notes, missing, success, s.Err())
	}
	capped := filepath.Join(base, "capped")
	if e := Run(Config{Image: "../../testdata/images/gpt.E01", Partition: 1, Output: capped, Selection: sel, MaxBytes: 1}); e == nil {
		t.Fatal("cap must fail")
	}
	entries, e := os.ReadDir(capped)
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range entries {
		if filepath.Ext(x.Name()) == ".bin" {
			t.Fatal("cap left content")
		}
	}
}
