package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCLI(t *testing.T) {
	var stderr bytes.Buffer
	if e := run(nil, &stderr); e == nil {
		t.Fatal("missing flags")
	}
	out := filepath.Join(t.TempDir(), "out")
	if e := run([]string{"-image", "../../testdata/images/gpt.E01", "-output", out, "-partition", "1", "-inventory=false"}, &stderr); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(out, "metadata.json")); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(out, "inventory.jsonl")); !os.IsNotExist(e) {
		t.Fatal("metadata only wrote inventory")
	}
	if e := run([]string{"-image", "../../testdata/images/gpt.E01", "-output", filepath.Join(t.TempDir(), "bad"), "-max-bytes", "-1"}, &stderr); e == nil {
		t.Fatal("negative cap")
	}
}
