package imageinspect

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRealFixtureInventory(t *testing.T) {
	out := filepath.Join(t.TempDir(), "inspect")
	if err := Run(Config{Image: "../../testdata/images/gpt.E01", Partition: 1, Output: out, Inventory: true}); err != nil {
		t.Fatal(err)
	}
	b, e := os.ReadFile(filepath.Join(out, "metadata.json"))
	if e != nil {
		t.Fatal(e)
	}
	var meta map[string]any
	if e = json.Unmarshal(b, &meta); e != nil {
		t.Fatal(e)
	}
	if meta["whole_image_verification"] != "NOT performed" {
		t.Fatal(meta)
	}
	f, e := os.Open(filepath.Join(out, "inventory.jsonl"))
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	count, deleted := 0, 0
	found := false
	for s.Scan() {
		var x InventoryEntry
		if e = json.Unmarshal(s.Bytes(), &x); e != nil {
			t.Fatal(e)
		}
		count++
		if x.Deleted {
			deleted++
		}
		if x.Path == "/Users/alice/Documents/notes.txt" {
			found = true
		}
		if x.Deleted == x.InUse {
			t.Fatal("flags")
		}
	}
	if s.Err() != nil || count < 1200 || deleted == 0 || !found {
		t.Fatalf("count=%d deleted=%d notes=%t error=%v", count, deleted, found, s.Err())
	}
	var summary Summary
	b, e = os.ReadFile(filepath.Join(out, "summary.json"))
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, &summary); e != nil {
		t.Fatal(e)
	}
	if !summary.Complete || summary.InventoryEntries != count {
		t.Fatalf("%+v", summary)
	}
	if err := Run(Config{Image: "../../testdata/images/gpt.E01", Partition: 999, Output: filepath.Join(t.TempDir(), "bad")}); err == nil {
		t.Fatal("invalid partition")
	}
}
