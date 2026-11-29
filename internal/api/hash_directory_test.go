package api

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestHashDirectoryBoundsHugeSparseFiles proves that hashDirectory produces a
// deterministic digest immediately even when a Linux triage tree contains a
// multi-hundred-GiB sparse file (such as an AD/SSSD /var/log/lastlog).
func TestHashDirectoryBoundsHugeSparseFiles(t *testing.T) {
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
	// 512 GiB apparent size, zero allocated blocks on sparse filesystems.
	if err := f.Truncate(512 << 30); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()

	if err := os.WriteFile(filepath.Join(logDir, "auth.log"), []byte("sample\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	s256a, s512a, err := hashDirectory(root)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("hashDirectory failed: %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("hashDirectory took %v on a 512 GiB sparse file", elapsed)
	}
	if len(s256a) != 64 || len(s512a) != 128 {
		t.Fatalf("unexpected digest lengths: sha256=%d sha512=%d", len(s256a), len(s512a))
	}

	s256b, s512b, err := hashDirectory(root)
	if err != nil {
		t.Fatalf("second hashDirectory failed: %v", err)
	}
	if s256a != s256b || s512a != s512b {
		t.Fatalf("hashDirectory not deterministic: %s/%s vs %s/%s", s256a, s512a, s256b, s512b)
	}
}
