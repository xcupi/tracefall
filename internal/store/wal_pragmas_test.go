package store

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestOpen_FileBackedEnablesWALAndPerformancePragmas(t *testing.T) {
	path := filepath.Join(t.TempDir(), "perf.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var journalMode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(journalMode, "wal") {
		t.Errorf("journal_mode = %q, want wal", journalMode)
	}

	var syncMode int
	if err := s.db.QueryRow(`PRAGMA synchronous`).Scan(&syncMode); err != nil {
		t.Fatal(err)
	}
	if syncMode != 1 { // NORMAL = 1
		t.Errorf("synchronous = %d, want 1 (NORMAL)", syncMode)
	}

	var cacheSize int
	if err := s.db.QueryRow(`PRAGMA cache_size`).Scan(&cacheSize); err != nil {
		t.Fatal(err)
	}
	if cacheSize != -65536 {
		t.Errorf("cache_size = %d, want -65536", cacheSize)
	}

	var tempStore int
	if err := s.db.QueryRow(`PRAGMA temp_store`).Scan(&tempStore); err != nil {
		t.Fatal(err)
	}
	if tempStore != 2 { // MEMORY = 2
		t.Errorf("temp_store = %d, want 2 (MEMORY)", tempStore)
	}
}

func TestOpen_MemoryDBStaysInMemoryMode(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	var journalMode string
	if err := s.db.QueryRow(`PRAGMA journal_mode`).Scan(&journalMode); err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(journalMode, "memory") {
		t.Errorf("in-memory journal_mode = %q, want memory", journalMode)
	}
}
