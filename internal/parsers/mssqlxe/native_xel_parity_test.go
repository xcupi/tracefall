package mssqlxe

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"
)

// TestNativeXELParityWithXELiteOnRealFiles compares the native reader with
// Microsoft's XELite 2024.2.5.1 on real files, event by event and value by
// value. Real evidence is never committed: the manifest (JSONL of
// {"label","bin","gt","sha256"}) is supplied by TRACEFALL_XEL_PARITY_MANIFEST,
// gt being the XELite protocol-v1 output for bin. The manifest must cover the
// validated sample classes, so a partial manifest cannot pass silently.
func TestNativeXELParityWithXELiteOnRealFiles(t *testing.T) {
	manifest := os.Getenv("TRACEFALL_XEL_PARITY_MANIFEST")
	if manifest == "" {
		t.Skip("TRACEFALL_XEL_PARITY_MANIFEST not set")
	}
	f, err := os.Open(manifest)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type item struct{ Label, Bin, GT, SHA256 string }
	var items []item
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var it item
		if err := json.Unmarshal(sc.Bytes(), &it); err != nil {
			t.Fatal(err)
		}
		items = append(items, it)
	}
	required := map[string]bool{"telemetry_xelog": false, "ManagedBackupEvents": false, "setup_bootstrap_system_health": false, "system_health_100mb": false, "sqldiag": false}
	for _, it := range items {
		if _, ok := required[it.Label]; ok {
			required[it.Label] = true
		}
	}
	for k, seen := range required {
		if !seen {
			t.Fatalf("manifest lacks required sample class %s", k)
		}
	}
	var total int64
	for _, it := range items {
		it := it
		t.Run(it.Label+"/"+it.Bin, func(t *testing.T) {
			b, err := os.Open(it.Bin)
			if err != nil {
				t.Fatal(err)
			}
			h := sha256.New()
			io.Copy(h, b)
			b.Close()
			if got := fmt.Sprintf("%x", h.Sum(nil)); got != it.SHA256 {
				t.Fatalf("sample hash %s, manifest %s", got, it.SHA256)
			}
			res := compareNativeWithXELite(t, it.Bin, it.GT)
			total += res.Events
			t.Logf("PARITY %s events=%d mismatches=%d", it.Label, res.Events, res.Mismatches)
			if res.Mismatches != 0 {
				t.Fatalf("%d mismatches; first: %v", res.Mismatches, res.First)
			}
		})
	}
	t.Logf("PARITY TOTAL files=%d events=%d", len(items), total)
}
