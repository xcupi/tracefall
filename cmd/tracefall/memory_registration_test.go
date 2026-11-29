package main

import (
	"path/filepath"
	"testing"

	"tracefall/internal/api"
	"tracefall/internal/casefiles"
	"tracefall/internal/memscan"
	"tracefall/internal/store"
)

// serverServiceForTest builds the Service exactly the way the server does,
// through newServerService, with a given environment. Every test here goes
// through that function rather than assembling a Service itself: the thing
// under test is the production wiring, not the API package.
func serverServiceForTest(t *testing.T, env map[string]string) (*api.Service, *store.Store) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "server.db"))
	if err != nil {
		t.Fatalf("opening server store: %v", err)
	}
	t.Cleanup(func() { db.Close() })
	getenv := func(k string) string { return env[k] }
	svc := newServerService(db, casefiles.NewStore(t.TempDir()), getenv)
	// The scanner is process-wide state in internal/api (see
	// memoryimage.go); leaving one registered would change what later
	// tests in this package see.
	t.Cleanup(func() { svc.SetNativeScanner(nil) })
	return svc, db
}

// A memory image is only scanned natively when a scanner is registered, and
// nothing in the server used to register one. The production construction
// path must do it, or every memory image in a real deployment is catalogued
// and imported with no native pass at all.
func TestServerServiceRegistersTheNativeMemoryScannerByDefault(t *testing.T) {
	svc, _ := serverServiceForTest(t, nil)
	if got := svc.NativeScannerName(); got != memscan.Name {
		t.Fatalf("native scanner on the server's Service = %q, want %q", got, memscan.Name)
	}
}

// TRACEFALL_MEMORY_NATIVE=0 is the documented way to turn the native pass off
// (an operator who wants Volatility only). It must leave the service with no
// scanner, not with a disabled-looking one.
func TestServerServiceHonoursTheNativeScannerOffSwitch(t *testing.T) {
	svc, _ := serverServiceForTest(t, map[string]string{"TRACEFALL_MEMORY_NATIVE": "0"})
	if got := svc.NativeScannerName(); got != "" {
		t.Fatalf("TRACEFALL_MEMORY_NATIVE=0 still registered %q", got)
	}
}
