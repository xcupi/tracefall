package sevenzip_test

// These tests drive the Python shim (vol7z/tracefall_vol7z.py) that
// Volatility uses to open an archive location. They are what ties the two
// implementations together: the Python reader must list the same entries
// and return the same bytes as the Go one, and it must refuse a corrupted
// entry. Python is not a build dependency of Tracefall, so they skip when no
// interpreter is installed.

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tracefall/internal/memory/sevenzip/sevenziptest"
)

func python(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Skip("no python interpreter is installed")
	return ""
}

func shimPath(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "vol7z", "tracefall_vol7z.py"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func runPython(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python(t), append([]string{shimPath(t)}, args...)...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	return out.String(), errb.String(), err
}

func shimArchive(t *testing.T) (first string, raw []byte) {
	t.Helper()
	data := make([]byte, 200*1024)
	r := rand.New(rand.NewSource(20261127))
	if _, err := r.Read(data); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	first, err := sevenziptest.WriteSplit(dir, "TEST-Memory.7z", []sevenziptest.File{
		{Name: "TEST-Memory.raw", Data: data},
	}, 64*1024)
	if err != nil {
		t.Fatal(err)
	}
	return first, data
}

func TestShimListsTheSameEntriesAsGo(t *testing.T) {
	first, _ := shimArchive(t)
	out, stderr, err := runPython(t, "--tracefall-info", first)
	if err != nil {
		t.Fatalf("shim failed: %v\n%s", err, stderr)
	}
	var got struct {
		Method  string `json:"method"`
		Volumes []string
		Total   int64
		Entries []struct {
			Name   string
			Offset int64
			Size   int64
			CRC32  string
			Stream bool
		}
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("shim output is not JSON: %v\n%s", err, out)
	}
	goArch := open(t, first)
	goEntry := goArch.Entries()[0]
	if len(got.Entries) != 1 || got.Entries[0].Name != goEntry.Name ||
		got.Entries[0].Offset != goEntry.Offset || got.Entries[0].Size != goEntry.Size {
		t.Fatalf("python entry %+v != go entry %+v", got.Entries, goEntry)
	}
	if got.Entries[0].CRC32 != fmt.Sprintf("%08x", goEntry.CRC32) {
		t.Fatalf("python crc %q != go %08x", got.Entries[0].CRC32, goEntry.CRC32)
	}
	if got.Total != goArch.TotalBytes() || len(got.Volumes) != len(goArch.Volumes()) {
		t.Fatalf("python volumes %+v total %d != go %+v %d", got.Volumes, got.Total, goArch.Volumes(), goArch.TotalBytes())
	}
	if got.Method != "Copy" {
		t.Fatalf("method = %q", got.Method)
	}
}

func TestShimReadsTheSameBytesAsTheRaw(t *testing.T) {
	first, raw := shimArchive(t)
	r := rand.New(rand.NewSource(7))
	var args []string
	var want []string
	args = append(args, "--tracefall-read", first, "0")
	for i := 0; i < 60; i++ {
		off := r.Intn(len(raw))
		n := 1 + r.Intn(8192)
		if off+n > len(raw) {
			n = len(raw) - off
		}
		args = append(args, strconv.Itoa(off), strconv.Itoa(n))
		want = append(want, fmt.Sprintf("%x", raw[off:off+n]))
	}
	// Every volume boundary, read from both sides.
	for _, b := range []int{64 * 1024, 128 * 1024, 192 * 1024} {
		for _, o := range []int{b - 1, b, b + 1} {
			args = append(args, strconv.Itoa(o), "17")
			want = append(want, fmt.Sprintf("%x", raw[o:o+17]))
		}
	}
	out, stderr, err := runPython(t, args...)
	if err != nil {
		t.Fatalf("shim failed: %v\n%s", err, stderr)
	}
	got := strings.Fields(out)
	if len(got) != len(want) {
		t.Fatalf("shim returned %d ranges, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("range %d differs (offset %s)", i, args[3+2*i])
		}
	}
}

func TestShimRefusesACorruptEntry(t *testing.T) {
	dir := t.TempDir()
	data := make([]byte, 8192)
	if _, err := rand.New(rand.NewSource(3)).Read(data); err != nil {
		t.Fatal(err)
	}
	p, err := sevenziptest.Write(dir, "mem.7z", []sevenziptest.File{{Name: "mem.raw", Data: data}})
	if err != nil {
		t.Fatal(err)
	}
	// Corrupt the stored bytes; the header still carries the original CRC.
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b[32+100] ^= 0xff
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	out, stderr, err := runPython(t, "--tracefall-read", p, "0", "0", "16")
	if err == nil {
		t.Fatalf("shim served bytes from a corrupt entry: %q", out)
	}
	if !strings.Contains(stderr, "CRC32") {
		t.Fatalf("shim failed for the wrong reason: %s", stderr)
	}
}

func TestShimOpensThroughVolatilitysResourceAccessor(t *testing.T) {
	// The interpreter's location is machine-specific, so it is never hard-coded:
	// point TRACEFALL_TEST_VOL3 at the directory holding volatility3/.
	vol3 := envOr("TRACEFALL_TEST_VOL3")
	if vol3 == "" || !fileExists(filepath.Join(vol3, "volatility3", "__init__.py")) {
		t.Skip("volatility3 is not installed; set TRACEFALL_TEST_VOL3 to its directory")
	}
	py := python(t)
	first, raw := shimArchive(t)

	// Use the shim as a library: install() defines the handler, and
	// ResourceAccessor.open is exactly what FileLayer calls. The driver is
	// inline so the shim's public surface stays the URL, not a test API.
	driver := fmt.Sprintf(`
import importlib.util, sys, urllib.parse, os
spec = importlib.util.spec_from_file_location("tf7z", %q)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
m.install()
import gc
gc.collect()  # a handler registered only weakly would vanish here
from volatility3.framework.layers.resources import ResourceAccessor
url = "tf7z://" + urllib.parse.quote(%q) + "?entry=0"
fp = ResourceAccessor().open(url, "rb")
fp.seek(%d)
sys.stdout.write(fp.read(%d).hex())
fp.close()
`, shimPath(t), first, 70000, 4096)
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, py, "-c", driver)
	cmd.Env = append(cmd.Environ(), "PYTHONPATH="+vol3, "PYTHONDONTWRITEBYTECODE=1")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("ResourceAccessor.open over tf7z failed: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	if got, want := strings.TrimSpace(string(out)), fmt.Sprintf("%x", raw[70000:70000+4096]); got != want {
		t.Fatalf("bytes through ResourceAccessor differ: got %d chars", len(got))
	}
}

func envOr(k string) string {
	v, _ := os.LookupEnv(k)
	return v
}

func fileExists(p string) bool {
	st, err := os.Stat(p)
	return err == nil && !st.IsDir()
}
