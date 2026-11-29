//go:build !linux

package store

import (
	"path/filepath"
	"testing"
)

func TestStatusIsolationUnsupportedPlatformRefusesOptIn(t *testing.T) {
	if s, err := OpenStatusIsolated(filepath.Join(t.TempDir(), "synthetic.db")); err == nil {
		s.Close()
		t.Fatal("unsupported platform accepted status isolation")
	}
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
}
