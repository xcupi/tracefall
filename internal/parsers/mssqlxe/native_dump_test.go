package mssqlxe

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
)

type failingDumpWriter struct{ err error }

func (w failingDumpWriter) Write([]byte) (int, error) { return 0, w.err }

func TestDumpNativeXELReportsBufferedOutputFailure(t *testing.T) {
	want := errors.New("destination write failed")
	path, err := filepath.Abs("testdata/native_synthetic.xel")
	if err != nil {
		t.Fatal(err)
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	err = DumpNativeXEL(context.Background(), path, failingDumpWriter{want})
	if !errors.Is(err, want) {
		t.Fatalf("DumpNativeXEL returned %v, want destination write failure", err)
	}
}
