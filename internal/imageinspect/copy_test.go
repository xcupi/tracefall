package imageinspect

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

type broken struct {
	n   int
	err error
}

func (b broken) ReadAt(p []byte, off int64) (int, error) {
	n := b.n
	if n > len(p) {
		n = len(p)
	}
	copy(p, strings.Repeat("x", n))
	return n, b.err
}
func TestBoundedCopy(t *testing.T) {
	var dst bytes.Buffer
	n, h, err := CopyStream(&dst, bytes.NewReader([]byte("abc")), 3, 3)
	if err != nil || n != 3 || h != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" || dst.String() != "abc" {
		t.Fatalf("%d %s %v %q", n, h, err, dst.String())
	}
	for _, tc := range []struct {
		name      string
		r         io.ReaderAt
		size, cap int64
	}{
		{"cap", bytes.NewReader([]byte("abc")), 3, 2},
		{"negative", bytes.NewReader(nil), -1, 3},
		{"short-nil", broken{1, nil}, 3, 3},
		{"short-eof", broken{1, io.EOF}, 3, 3},
		{"error-full", broken{3, errors.New("read failed")}, 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var d bytes.Buffer
			_, h, e := CopyStream(&d, tc.r, tc.size, tc.cap)
			if e == nil || h != "" {
				t.Fatalf("hash/error %q %v", h, e)
			}
			if tc.name == "cap" && d.Len() != 0 {
				t.Fatal("cap wrote bytes")
			}
		})
	}
	var empty bytes.Buffer
	_, h, e := CopyStream(&empty, bytes.NewReader(nil), 0, 3)
	if e != nil || h != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatal(h, e)
	}
}
