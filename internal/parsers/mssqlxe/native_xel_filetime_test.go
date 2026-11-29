package mssqlxe

import (
	"encoding/hex"
	"testing"
)

// Expected strings are the verbatim System.DateTimeOffset "O" values emitted
// by the checksum-enabled XELite reader for the five CDC exports (cdc_session
// start_time/end_time/last_commit_time/last_commit_cdc_time, 8-byte filetime).
func filetimeCatalog() (*xelCatalog, xelRef) {
	ref := xelRef{Pkg: 0, ID: 0x70, Kind: xelKindType}
	return &xelCatalog{types: map[xelRef]*xelType{ref: {name: "filetime", size: 8}}, maps: map[xelRef]*xelMap{}}, ref
}

func TestRenderFiletimeMatchesXELite(t *testing.T) {
	c, ref := filetimeCatalog()
	for _, tc := range []struct{ hexLE, want string }{
		{"0000000000000000", "1601-01-01T00:00:00.0000000+00:00"}, // zero seen in last_commit_time/last_commit_cdc_time
		{"3569b4316892dc01", "2026-01-31T04:15:12.2433333+00:00"}, // lowest non-zero value across the 5 exports
		{"aa3f85228192dc01", "2026-01-31T07:13:44.1866666+00:00"},
		{"b52ba07cd592dc01", "2026-01-31T17:17:33.0833333+00:00"}, // highest value across the 5 exports
	} {
		raw, _ := hex.DecodeString(tc.hexLE)
		var st xelStats
		got, err := c.render(ref, raw, &st)
		if err != nil {
			t.Fatalf("%s: %v", tc.hexLE, err)
		}
		if got.Type != "System.DateTimeOffset" || got.Text != tc.want || string(got.JSON) != `"`+tc.want+`"` {
			t.Fatalf("%s: got %q %q %s, want System.DateTimeOffset %q", tc.hexLE, got.Type, got.Text, got.JSON, tc.want)
		}
	}
}

func TestRenderFiletimeRefusesUnprovenValues(t *testing.T) {
	c, ref := filetimeCatalog()
	for name, raw := range map[string]string{
		"below proven window": "3469b4316892dc01",
		"above proven window": "b62ba07cd592dc01",
		"max uint64 sentinel": "ffffffffffffffff",
		"one tick":            "0100000000000000",
		"beyond DateTime.Max": "00000000000000f0",
		"short value":         "3569b4316892dc",
		"long value":          "3569b4316892dc0100",
	} {
		b, _ := hex.DecodeString(raw)
		var st xelStats
		if got, err := c.render(ref, b, &st); err == nil {
			t.Errorf("%s: accepted as %q", name, got.Text)
		}
	}
}
