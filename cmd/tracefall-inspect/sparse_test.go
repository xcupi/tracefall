package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCLISparseManifest(t *testing.T) {
	b := t.TempDir()
	sel := filepath.Join(b, "s.json")
	os.WriteFile(sel, []byte(`{"paths":["/sparse.bin"]}`), 0600)
	out := filepath.Join(b, "out")
	var stderr bytes.Buffer
	if e := run([]string{"-image", "../../testdata/images/gpt.E01", "-output", out, "-selection", sel, "-sparse", "-inventory=false"}, &stderr); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(filepath.Join(out, "manifest.jsonl"))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	var m map[string]any
	if e = json.NewDecoder(f).Decode(&m); e != nil {
		t.Fatal(e)
	}
	if m["logical_stream_sha256"] != "NOT performed (extent-only export)" || m["sha256"] != nil || m["extent_bytes_sha256"] == nil || m["allocated_ranges"] == nil {
		t.Fatal(m)
	}
}
