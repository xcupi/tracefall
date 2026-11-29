package report

import (
	"testing"
)

func TestVerifyDigests_ValidTamperedMissingExtraAndErrors(t *testing.T) {
	d := sampleData()
	html := []byte("<html>report</html>")
	att := []File{{Name: "cited-events.json", Data: []byte(`[{"id":"e1"}]`)}}
	mj, err := NewManifest(d, "report.html", html, att).JSON()
	if err != nil {
		t.Fatal(err)
	}

	goodDigests := map[string]string{
		"report.html":       SHA256Hex(html),
		"cited-events.json": SHA256Hex(att[0].Data),
	}
	if mm, err := VerifyDigests(mj, goodDigests); err != nil || len(mm) != 0 {
		t.Fatalf("valid digests failed: err=%v mismatches=%+v", err, mm)
	}

	// Passing manifest.json inside digests must be ignored, matching Verify().
	withManifest := map[string]string{
		"report.html":       SHA256Hex(html),
		"cited-events.json": SHA256Hex(att[0].Data),
		ManifestName:        SHA256Hex(mj),
	}
	if mm, err := VerifyDigests(mj, withManifest); err != nil || len(mm) != 0 {
		t.Fatalf("manifest entry in digests should be ignored: err=%v mismatches=%+v", err, mm)
	}

	tampered := map[string]string{
		"report.html":       SHA256Hex(html),
		"cited-events.json": SHA256Hex([]byte(`[{"id":"tampered"}]`)),
	}
	if mm, err := VerifyDigests(mj, tampered); err != nil || len(mm) != 1 || mm[0].Name != "cited-events.json" {
		t.Fatalf("tampered digest not detected: err=%v mismatches=%+v", err, mm)
	}

	missing := map[string]string{
		"report.html": SHA256Hex(html),
	}
	if mm, err := VerifyDigests(mj, missing); err != nil || len(mm) != 1 || mm[0].Name != "cited-events.json" {
		t.Fatalf("missing attachment not detected: err=%v mismatches=%+v", err, mm)
	}

	extra := map[string]string{
		"report.html":       SHA256Hex(html),
		"cited-events.json": SHA256Hex(att[0].Data),
		"extra.txt":         SHA256Hex([]byte("unlisted")),
	}
	if mm, err := VerifyDigests(mj, extra); err != nil || len(mm) != 1 || mm[0].Name != "extra.txt" {
		t.Fatalf("extra file not detected: err=%v mismatches=%+v", err, mm)
	}

	if _, err := VerifyDigests([]byte("{"), goodDigests); err == nil {
		t.Error("invalid JSON manifest must return an error")
	}
	if _, err := VerifyDigests([]byte(`{"schema":"wrong/1","report":{"name":"r.html","sha256":"abc"}}`), goodDigests); err == nil {
		t.Error("unsupported schema must return an error")
	}
	if _, err := VerifyDigests([]byte(`{"schema":"`+ManifestSchema+`"}`), goodDigests); err == nil {
		t.Error("manifest without report entry must return an error")
	}
}
