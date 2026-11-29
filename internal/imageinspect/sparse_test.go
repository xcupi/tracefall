package imageinspect

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

type extentReader struct{ calls int }

func (r *extentReader) Size() int64 { return 1 << 30 }
func (r *extentReader) AllocatedRanges() [][2]int64 {
	return [][2]int64{{100, 103}, {(1 << 30) - 3, 1 << 30}}
}
func (r *extentReader) ReadAt(p []byte, off int64) (int, error) {
	r.calls++
	if len(p) != 3 || (off != 100 && off != (1<<30)-3) {
		panic("hole read")
	}
	return copy(p, []byte("abc")), nil
}
func TestSparsePreservesOffsetsWithoutReadingHoles(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sparse")
	f, e := os.Create(p)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	r := &extentReader{}
	n, h, e := CopySparse(f, r, 6)
	if e != nil || n != 6 || h == "" || r.calls != 2 {
		t.Fatalf("%d %s %v calls %d", n, h, e, r.calls)
	}
	st, e := f.Stat()
	if e != nil || st.Size() != 1<<30 {
		t.Fatal(st, e)
	}
	b := make([]byte, 3)
	f.ReadAt(b, 100)
	if !bytes.Equal(b, []byte("abc")) {
		t.Fatal(string(b))
	}
	f.ReadAt(b, (1<<30)-3)
	if string(b) != "abc" {
		t.Fatal(string(b))
	}
	f.ReadAt(b, 10000)
	if !bytes.Equal(b, make([]byte, 3)) {
		t.Fatal("hole not zero")
	}
	other, e := os.Create(filepath.Join(t.TempDir(), "cap"))
	if e != nil {
		t.Fatal(e)
	}
	defer other.Close()
	r.calls = 0
	if _, _, e = CopySparse(other, r, 5); e == nil || r.calls != 0 {
		t.Fatal("cap read data")
	}
}
