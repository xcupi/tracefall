package ingest_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/ingest"
)

// TestDiscoverSkipsHashOnHugeSparseUnsupportedFile verifies that Discover does
// not stall reading multi-gigabyte sparse unsupported files (such as AD/SSSD
// Linux /var/log/lastlog files) while still hashing ordinary files.
func TestDiscoverSkipsHashOnHugeSparseUnsupportedFile(t *testing.T) {
	root := t.TempDir()
	logDir := filepath.Join(root, "var", "log")
	if err := os.MkdirAll(logDir, 0o755); err != nil {
		t.Fatal(err)
	}
	sparsePath := filepath.Join(logDir, "lastlog")
	f, err := os.Create(sparsePath)
	if err != nil {
		t.Fatal(err)
	}
	// 1 GiB apparent size, zero allocated blocks on sparse filesystems.
	if err := f.Truncate(1 << 30); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	smallPath := filepath.Join(logDir, "note.bin")
	if err := os.WriteFile(smallPath, []byte("small unsupported"), 0o644); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	files, err := ingest.Discover(root, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("Discover took %v on a 1 GiB sparse unsupported file", elapsed)
	}

	var sawSparse, sawSmall bool
	for _, df := range files {
		switch df.OriginalName {
		case "lastlog":
			sawSparse = true
			if df.Supported {
				t.Fatalf("lastlog unexpectedly supported")
			}
			if df.SHA256 != "" {
				t.Fatalf("expected empty SHA256 for huge unsupported sparse file, got %q", df.SHA256)
			}
		case "note.bin":
			sawSmall = true
			if len(df.SHA256) != 64 {
				t.Fatalf("expected SHA256 for small file, got %q", df.SHA256)
			}
		}
	}
	if !sawSparse || !sawSmall {
		t.Fatalf("missing expected files: sawSparse=%t sawSmall=%t", sawSparse, sawSmall)
	}
}
