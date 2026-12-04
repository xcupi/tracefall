package archive

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func buildTarGz(t *testing.T, path string, entries []struct {
	hdr  tar.Header
	body string
}) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestExtractTarGzSkipsSymlinksSafely(t *testing.T) {
	dir := t.TempDir()
	tgz := filepath.Join(dir, "uac-host.tar.gz")
	buildTarGz(t, tgz, []struct {
		hdr  tar.Header
		body string
	}{
		{tar.Header{Name: "[root]/etc/alternatives/awk", Typeflag: tar.TypeSymlink, Linkname: "/usr/bin/gawk"}, ""},
		{tar.Header{Name: "./[root]/var/log/access.log", Typeflag: tar.TypeReg, Mode: 0o755}, "hello\n"},
		{tar.Header{Name: "bodyfile/bodyfile.txt", Typeflag: tar.TypeReg, Mode: 0o644}, "0|/etc/hosts|1|-rw-r--r--|0|0|10|1700000000|1700000000|1700000000|1700000000\n"},
	})

	if !SniffTarGzFile(tgz, "uac-host.tar.gz") {
		t.Fatal("expected SniffTarGzFile == true")
	}

	dest := filepath.Join(dir, "out")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := ExtractTarGzFile(tgz, dest, DefaultLimits)
	if err != nil {
		t.Fatalf("ExtractTarGzFile failed: %v", err)
	}
	if res.FilesExtracted != 2 {
		t.Fatalf("FilesExtracted=%d, want 2", res.FilesExtracted)
	}
	if res.SkippedSymlinks != 1 {
		t.Fatalf("SkippedSymlinks=%d, want 1", res.SkippedSymlinks)
	}
	if _, err := os.Lstat(filepath.Join(dest, "[root]/etc/alternatives/awk")); !os.IsNotExist(err) {
		t.Fatal("symlink entry must not be written to disk")
	}
	st, err := os.Stat(filepath.Join(dest, "[root]/var/log/access.log"))
	if err != nil {
		t.Fatalf("expected extracted file: %v", err)
	}
	if st.Mode().Perm()&0o111 != 0 {
		t.Fatalf("extracted file must not be executable: %o", st.Mode().Perm())
	}
}

func TestExtractTarGzRejectsTraversal(t *testing.T) {
	dir := t.TempDir()
	tgz := filepath.Join(dir, "evil.tar.gz")
	buildTarGz(t, tgz, []struct {
		hdr  tar.Header
		body string
	}{
		{tar.Header{Name: "../escape.txt", Typeflag: tar.TypeReg, Mode: 0o644}, "bad"},
	})
	dest := filepath.Join(dir, "out")
	_ = os.MkdirAll(dest, 0o755)
	_, err := ExtractTarGzFile(tgz, dest, DefaultLimits)
	if !errors.Is(err, ErrUnsafeEntry) {
		t.Fatalf("expected ErrUnsafeEntry, got %v", err)
	}
}

func buildTar(t *testing.T, path string, entries []struct {
	hdr  tar.Header
	body string
}) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	tw := tar.NewWriter(f)
	for _, e := range entries {
		h := e.hdr
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestExtractTarUncompressedSkipsSymlinksSafely(t *testing.T) {
	dir := t.TempDir()
	tarPath := filepath.Join(dir, "uac-linux-host.tar")
	buildTar(t, tarPath, []struct {
		hdr  tar.Header
		body string
	}{
		{tar.Header{Name: "[root]/etc/alternatives/editor", Typeflag: tar.TypeSymlink, Linkname: "/usr/bin/vim.basic"}, ""},
		{tar.Header{Name: "[root]/system/framework/base.jar", Typeflag: tar.TypeSymlink, Linkname: "/system/framework/core.jar"}, ""},
		{tar.Header{Name: "./[root]/var/log/auth.log", Typeflag: tar.TypeReg, Mode: 0o755}, "Jan  1 00:00:01 host sshd[12]: Accepted key\n"},
		{tar.Header{Name: "bodyfile/bodyfile.txt", Typeflag: tar.TypeReg, Mode: 0o644}, "0|/etc/hosts|1|-rw-r--r--|0|0|10|1700000000|1700000000|1700000000|1700000000\n"},
	})

	if !IsTarName("uac-linux-host.tar") {
		t.Fatal("expected IsTarName == true")
	}
	if IsTarName("uac-linux-host.tar.gz") {
		t.Fatal("expected IsTarName(.tar.gz) == false")
	}
	if !SniffTarFile(tarPath, "uac-linux-host.tar") {
		t.Fatal("expected SniffTarFile == true")
	}
	if SniffTarGzFile(tarPath, "uac-linux-host.tar") {
		t.Fatal("uncompressed .tar must not sniff as .tar.gz")
	}

	dest := filepath.Join(dir, "out")
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := ExtractTarFile(tarPath, dest, DefaultLimits)
	if err != nil {
		t.Fatalf("ExtractTarFile failed: %v", err)
	}
	if res.FilesExtracted != 2 {
		t.Fatalf("FilesExtracted=%d, want 2", res.FilesExtracted)
	}
	if res.SkippedSymlinks != 2 {
		t.Fatalf("SkippedSymlinks=%d, want 2", res.SkippedSymlinks)
	}
	if _, err := os.Lstat(filepath.Join(dest, "[root]/etc/alternatives/editor")); !os.IsNotExist(err) {
		t.Fatal("symlink entry must not be written to disk")
	}
	st, err := os.Stat(filepath.Join(dest, "[root]/var/log/auth.log"))
	if err != nil {
		t.Fatalf("expected extracted file: %v", err)
	}
	if st.Mode().Perm()&0o111 != 0 {
		t.Fatalf("extracted file must not be executable: %o", st.Mode().Perm())
	}
}

func TestExtractTarRejectsTraversalAndMisnamedGzip(t *testing.T) {
	dir := t.TempDir()
	evilTar := filepath.Join(dir, "evil.tar")
	buildTar(t, evilTar, []struct {
		hdr  tar.Header
		body string
	}{
		{tar.Header{Name: "../../etc/escape.txt", Typeflag: tar.TypeReg, Mode: 0o644}, "bad"},
	})
	dest := filepath.Join(dir, "out")
	_ = os.MkdirAll(dest, 0o755)
	if _, err := ExtractTarFile(evilTar, dest, DefaultLimits); !errors.Is(err, ErrUnsafeEntry) {
		t.Fatalf("expected ErrUnsafeEntry, got %v", err)
	}

	// A gzip stream misnamed with a .tar extension must not sniff as raw .tar.
	gzAsTar := filepath.Join(dir, "compressed.tar")
	buildTarGz(t, gzAsTar, []struct {
		hdr  tar.Header
		body string
	}{
		{tar.Header{Name: "a.txt", Typeflag: tar.TypeReg, Mode: 0o644}, "hello"},
	})
	if SniffTarFile(gzAsTar, "compressed.tar") {
		t.Fatal("gzip file named .tar must not sniff as uncompressed tar")
	}
}
