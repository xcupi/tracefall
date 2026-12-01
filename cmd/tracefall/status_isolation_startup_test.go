//go:build linux

package main

import (
	"database/sql"
	"path/filepath"
	"testing"
	"tracefall/internal/config"
)

func TestStatusIsolationPreparedStartupNewDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "new.db")
	cfg := config.Config{DBPath: path, DataDir: t.TempDir(), StatusReadIsolation: true}
	// Exercise the same preparation/open entry point main calls.
	s, e := prepareConfiguredStore(cfg)
	if e != nil {
		t.Fatalf("brand-new opt-in startup rejected its own prepared file: %v", e)
	}
	defer s.Close()
	if !s.StatusIsolationEnabled() {
		t.Fatal("startup silently disabled isolation")
	}
}

func TestStatusIsolationStartupSelection(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "synthetic.db")
		s, e := openConfiguredStore(config.Config{DBPath: path, StatusReadIsolation: enabled})
		if e != nil {
			t.Fatal(e)
		}
		if s.StatusIsolationEnabled() != enabled {
			t.Errorf("isolation selection=%v want %v", s.StatusIsolationEnabled(), enabled)
		}
		if e := s.Close(); e != nil {
			t.Fatal(e)
		}
	}
	path := filepath.Join(t.TempDir(), "legacy.db")
	s, e := openConfiguredStore(config.Config{DBPath: path})
	if e != nil {
		t.Fatal(e)
	}
	s.Close()
	// Force rollback journal mode to simulate a legacy pre-WAL database.
	rawDB, e := sql.Open("sqlite", path)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = rawDB.Exec("PRAGMA journal_mode=DELETE"); e != nil {
		rawDB.Close()
		t.Fatal(e)
	}
	rawDB.Close()
	if s, e = openConfiguredStore(config.Config{DBPath: path, StatusReadIsolation: true}); e == nil {
		s.Close()
		t.Fatal("startup converted existing rollback DB")
	}
	if _, e = openConfiguredStore(config.Config{DBPath: ":memory:", StatusReadIsolation: true}); e == nil {
		t.Fatal("opt-in accepted memory")
	}
	s, e = openConfiguredStore(config.Config{DBPath: ":memory:"})
	if e != nil {
		t.Fatal(e)
	}
	s.Close()
}
