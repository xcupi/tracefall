package imageinspect

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"tracefall/internal/fsvol"
)

type testVolume struct {
	reader fsvol.Reader
	opened int
}

func (v *testVolume) Info() fsvol.Info { return fsvol.Info{} }
func (v *testVolume) Walk(fn func(fsvol.File) error) (fsvol.WalkStats, error) {
	return fsvol.WalkStats{}, nil
}
func (v *testVolume) OpenStream(record uint64, stream string) (fsvol.Reader, error) {
	v.opened++
	return v.reader, nil
}

type testReader struct {
	broken
	size int64
}

func (r testReader) Size() int64                 { return r.size }
func (r testReader) AllocatedRanges() [][2]int64 { return nil }
func TestWOFRejectedWithoutOpeningContent(t *testing.T) {
	base := t.TempDir()
	sel := filepath.Join(base, "s.json")
	if e := os.WriteFile(sel, []byte(`{"records":[42]}`), 0600); e != nil {
		t.Fatal(e)
	}
	out, e := NewOutput(filepath.Join(base, "out"))
	if e != nil {
		t.Fatal(e)
	}
	defer out.Close()
	vol := &testVolume{reader: testReader{broken{3, nil}, 3}}
	x, e := newExporter(Config{Selection: sel, MaxBytes: 64}, out, Metadata{}, vol)
	if e != nil {
		t.Fatal(e)
	}
	defer x.file.Close()
	if e = x.visit(fsvol.File{Record: 42, Seq: 2, InUse: true, Path: "/wof.dll", Streams: []fsvol.Stream{{Size: 3}, {Name: "WofCompressedData", Size: 3}}}); e != nil {
		t.Fatal(e)
	}
	if e = x.finish(); e == nil {
		t.Fatal("WOF must be explicit unsupported, not successful content")
	}
	if vol.opened != 0 {
		t.Fatalf("opened WOF %d times", vol.opened)
	}
}
func TestExportPartialCleanupAndManifest(t *testing.T) {
	base := t.TempDir()
	sel := filepath.Join(base, "s.json")
	os.WriteFile(sel, []byte(`{"records":[42]}`), 0600)
	target := filepath.Join(base, "out")
	out, e := NewOutput(target)
	if e != nil {
		t.Fatal(e)
	}
	defer out.Close()
	x, e := newExporter(Config{Selection: sel, MaxBytes: 64}, out, Metadata{}, &testVolume{reader: testReader{broken{1, nil}, 3}})
	if e != nil {
		t.Fatal(e)
	}
	defer x.file.Close()
	if e = x.visit(fsvol.File{Record: 42, Seq: 2, InUse: true, Path: "/../host-path", Streams: []fsvol.Stream{{Size: 3}}}); e != nil {
		t.Fatal(e)
	}
	if e = x.finish(); e == nil {
		t.Fatal("partial read succeeded")
	}
	b, e := os.ReadFile(filepath.Join(target, "manifest.jsonl"))
	if e != nil {
		t.Fatal(e)
	}
	var m ExportEntry
	if e = json.NewDecoder(bytes.NewReader(b)).Decode(&m); e != nil {
		t.Fatal(e)
	}
	if m.Error == "" || m.SHA256 != "" || m.Output != "" {
		t.Fatalf("%+v", m)
	}
	es, e := os.ReadDir(target)
	if e != nil || len(es) != 1 {
		t.Fatalf("partial remains %v %v", es, e)
	}
}
