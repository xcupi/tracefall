package winevent_test

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"

	"tracefall/internal/model"
	native "tracefall/internal/parsers/evtx"
)

// TRACEFALL_REAL_RDPCLIENT_EVTX is the path of a real
// Microsoft-Windows-TerminalServices-RDPClient/Operational log;
// TRACEFALL_REAL_RDPCLIENT_EVTX_EXPECT lists the per-EventID mapped counts from
// an independent reader (e.g. "1024=107,1026=216"), and the optional
// TRACEFALL_REAL_RDPCLIENT_EVTX_SHA256 pins the exact file. None of the case
// values are part of this code.
func TestRealRDPClientOperationalLog(t *testing.T) {
	path := os.Getenv("TRACEFALL_REAL_RDPCLIENT_EVTX")
	if path == "" {
		t.Skip("TRACEFALL_REAL_RDPCLIENT_EVTX not set")
	}
	if wantSHA := os.Getenv("TRACEFALL_REAL_RDPCLIENT_EVTX_SHA256"); wantSHA != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(b)
		if got := hex.EncodeToString(sum[:]); got != strings.ToLower(wantSHA) {
			t.Fatalf("source sha256 = %s, want %s", got, wantSHA)
		}
	}
	want := expectCounts(t, "TRACEFALL_REAL_RDPCLIENT_EVTX_EXPECT")
	res, err := native.New().Parse(path)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, e := range res.Events {
		if e.Provider != rdpClientChannel || e.Extra["evtx_provider"] != rdpClientProvider {
			continue
		}
		id := strconv.Itoa(e.EventID)
		got[id]++
		if e.EventType != model.EventRDPClientActivity {
			t.Errorf("record %s type = %q", e.Extra["evtx_record_id"], e.EventType)
		}
		if e.User != "" {
			t.Errorf("record %s puts the emitting identity on User", e.Extra["evtx_record_id"])
		}
		switch e.EventID {
		case 1024:
			if e.Extra["target_server"] == "" || e.Extra["disconnect_reason"] != "" {
				t.Errorf("record %s does not carry exactly a connection target", e.Extra["evtx_record_id"])
			}
		case 1026:
			if e.Extra["disconnect_reason"] == "" || e.Extra["target_server"] != "" {
				t.Errorf("record %s does not carry exactly a disconnect reason", e.Extra["evtx_record_id"])
			}
		}
		// The emitting process and the account it ran under are System
		// fields, preserved as provenance; they are never inferred into the
		// target user or a session identity.
		for _, k := range []string{"evtx_process_id", "evtx_activity_id", "evtx_security_user_id", "evtx_record_id"} {
			if e.Extra[k] == "" {
				t.Errorf("record %s lacks %s", e.Extra["evtx_record_id"], k)
			}
		}
	}
	for id, n := range want {
		if got[id] != n {
			t.Errorf("eventid %s mapped %d, want %d", id, got[id], n)
		}
	}
	for id, n := range got {
		if _, expected := want[id]; !expected {
			t.Errorf("eventid %s mapped %d but was not expected", id, n)
		}
	}
}
