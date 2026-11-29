package main

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/report"
)

func writeBundle(t *testing.T, tamper bool) string {
	t.Helper()
	html := []byte("<html>report</html>")
	att := []report.File{{Name: "timeline.csv", Data: []byte("a,b\n")}}
	d := report.Data{Meta: report.Meta{CaseID: "c1", CaseName: "n", GeneratedAt: "2026-10-02T10:00:00Z"}}
	mj, err := report.NewManifest(d, "report.html", html, att).JSON()
	if err != nil {
		t.Fatal(err)
	}
	if tamper {
		html = []byte("<html>REPORT</html>")
	}
	z, err := report.Bundle(time.Now(), []report.File{
		{Name: "report.html", Data: html}, {Name: report.ManifestName, Data: mj}, att[0],
	})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "bundle.zip")
	if err := os.WriteFile(p, z, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVerifyReport_AcceptsAnUntouchedBundle(t *testing.T) {
	var out bytes.Buffer
	if code := verifyReportCmd([]string{writeBundle(t, false)}, &out); code != 0 {
		t.Fatalf("exit %d, output: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "OK") {
		t.Errorf("output does not say OK: %s", out.String())
	}
}

func TestVerifyReport_RejectsATamperedBundleAndNamesTheFile(t *testing.T) {
	var out bytes.Buffer
	if code := verifyReportCmd([]string{writeBundle(t, true)}, &out); code != 1 {
		t.Fatalf("exit %d, want 1; output: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "report.html") || !strings.Contains(out.String(), "MISMATCH") {
		t.Errorf("the altered file is not named: %s", out.String())
	}
}

func TestVerifyReport_UsageAndUnreadableInputAreErrorsNotPasses(t *testing.T) {
	var out bytes.Buffer
	if code := verifyReportCmd(nil, &out); code != 2 {
		t.Errorf("no argument: exit %d, want 2", code)
	}
	if code := verifyReportCmd([]string{filepath.Join(t.TempDir(), "missing.zip")}, &out); code != 2 {
		t.Errorf("missing file: exit %d, want 2", code)
	}
	bad := filepath.Join(t.TempDir(), "x.zip")
	_ = os.WriteFile(bad, []byte("not a zip"), 0o600)
	if code := verifyReportCmd([]string{bad}, &out); code != 2 {
		t.Errorf("corrupt zip: exit %d, want 2", code)
	}
}

func TestVerifyReport_StreamingHandlesMultiMiBAndDetectsMissingOrExtra(t *testing.T) {
	html := []byte("<html>report</html>")
	large := bytes.Repeat([]byte("{\"event\":\"line\"}\n"), 128*1024) // ~2.1 MiB attachment
	att := []report.File{{Name: "cited-events.json", Data: large}}
	d := report.Data{Meta: report.Meta{CaseID: "c1", CaseName: "large-case", GeneratedAt: "2026-10-02T10:00:00Z"}}
	mj, err := report.NewManifest(d, "report.html", html, att).JSON()
	if err != nil {
		t.Fatal(err)
	}

	writeZip := func(files []report.File) string {
		z, err := report.Bundle(time.Now(), files)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "bundle.zip")
		if err := os.WriteFile(p, z, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Valid multi-MiB bundle verifies cleanly via streaming SHA-256.
	var out bytes.Buffer
	validPath := writeZip([]report.File{{Name: "report.html", Data: html}, {Name: report.ManifestName, Data: mj}, att[0]})
	if code := verifyReportCmd([]string{validPath}, &out); code != 0 {
		t.Fatalf("valid streaming bundle: exit %d, output: %s", code, out.String())
	}
	if !strings.Contains(out.String(), "OK  2 file(s)") {
		t.Errorf("unexpected output: %s", out.String())
	}

	// Missing listed attachment -> exit 1.
	out.Reset()
	missingPath := writeZip([]report.File{{Name: "report.html", Data: html}, {Name: report.ManifestName, Data: mj}})
	if code := verifyReportCmd([]string{missingPath}, &out); code != 1 || !strings.Contains(out.String(), "cited-events.json") {
		t.Fatalf("missing attachment: exit %d, output: %s", code, out.String())
	}

	// Extra unlisted file -> exit 1.
	out.Reset()
	extraPath := writeZip([]report.File{
		{Name: "report.html", Data: html},
		{Name: report.ManifestName, Data: mj},
		att[0],
		{Name: "extra.txt", Data: []byte("unlisted")},
	})
	if code := verifyReportCmd([]string{extraPath}, &out); code != 1 || !strings.Contains(out.String(), "extra.txt") {
		t.Fatalf("extra attachment: exit %d, output: %s", code, out.String())
	}
}

func TestVerifyReport_RejectsOversizedManifestAndStreamBomb(t *testing.T) {
	p := writeBundle(t, false)

	oldManifestCap := maxVerifyManifestBytes
	maxVerifyManifestBytes = 32
	t.Cleanup(func() { maxVerifyManifestBytes = oldManifestCap })
	var out bytes.Buffer
	if code := verifyReportCmd([]string{p}, &out); code != 2 || !strings.Contains(out.String(), "larger than the verifier will read") {
		t.Fatalf("oversized manifest: exit %d, output: %s", code, out.String())
	}
	maxVerifyManifestBytes = oldManifestCap

	oldStreamCap := maxVerifyStreamEntryBytes
	maxVerifyStreamEntryBytes = 4
	t.Cleanup(func() { maxVerifyStreamEntryBytes = oldStreamCap })
	out.Reset()
	if code := verifyReportCmd([]string{p}, &out); code != 2 || !strings.Contains(out.String(), "larger than the verifier will read") {
		t.Fatalf("oversized streamed entry: exit %d, output: %s", code, out.String())
	}
}

func TestVerifyReport_RejectsDuplicateAndUnsafeZipMembers(t *testing.T) {
	writeRawZip := func(entries []struct{ name, body string }) string {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for _, e := range entries {
			w, err := zw.Create(e.name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := w.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "raw.zip")
		if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	cases := []struct {
		name    string
		entries []struct{ name, body string }
		wantSub string
	}{
		{
			name: "duplicate member",
			entries: []struct{ name, body string }{
				{"manifest.json", "{}"},
				{"report.html", "a"},
				{"report.html", "b"},
			},
			wantSub: "duplicate bundle member",
		},
		{
			name: "duplicate manifest",
			entries: []struct{ name, body string }{
				{"manifest.json", "{}"},
				{"manifest.json", "{}"},
			},
			wantSub: "duplicate bundle member",
		},
		{
			name: "unsafe traversal path",
			entries: []struct{ name, body string }{
				{"manifest.json", "{}"},
				{"../escape.txt", "x"},
			},
			wantSub: "unsafe bundle member name",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeRawZip(tc.entries)
			var out bytes.Buffer
			if code := verifyReportCmd([]string{p}, &out); code != 2 || !strings.Contains(out.String(), tc.wantSub) {
				t.Fatalf("exit %d, output: %s (want exit 2 containing %q)", code, out.String(), tc.wantSub)
			}
		})
	}
}
