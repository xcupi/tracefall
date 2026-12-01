package volatility

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestParse_Wave3Certificates(t *testing.T) {
	a := withPlugins(ok("certificates", "windows.registry.certificates.Certificates",
		row{
			"Certificate path":    `Microsoft\SystemCertificates\Root\Certificates\AABBCC112233`,
			"Certificate section": "Root",
			"Certificate ID":      "AABBCC11223344556677889900AABBCC11223344",
			"Certificate name":    "CN=Synthetic Root CA",
			"Issuer":              "CN=Synthetic Root CA",
			"Self-signed":         true,
		},
		row{
			"Key path":   `Microsoft\SystemCertificates\CA\Certificates\DDEEFF00`,
			"Store":      "CA",
			"Thumbprint": "DDEEFF00112233445566778899AABBCCDDEEFF00",
			"Subject":    "CN=Synthetic Intermediate",
			"Issuer":     "CN=Synthetic Root CA",
		},
		// Empty row — skipped.
		row{},
	))

	evs := only(parseAll(t, a), model.EventMemoryCertificate)
	if len(evs) != 2 {
		t.Fatalf("got %d certificate events, want 2: %+v", len(evs), evs)
	}
	if evs[0].Extra["store"] != "Root" ||
		evs[0].Extra["subject"] != "CN=Synthetic Root CA" ||
		evs[0].Extra["issuer"] != "CN=Synthetic Root CA" ||
		evs[0].Extra["thumbprint"] != "AABBCC11223344556677889900AABBCC11223344" ||
		evs[0].Extra["self_signed"] != "true" ||
		evs[0].Extra["memory_source"] != "windows.registry.certificates" ||
		evs[0].Extra["claim_note"] == "" {
		t.Errorf("cert[0] extras = %+v", evs[0].Extra)
	}
	if evs[1].Extra["store"] != "CA" ||
		evs[1].Extra["subject"] != "CN=Synthetic Intermediate" ||
		evs[1].Extra["thumbprint"] != "DDEEFF00112233445566778899AABBCCDDEEFF00" {
		t.Errorf("cert[1] extras = %+v", evs[1].Extra)
	}
}

func TestParse_Wave3MFTScanNoiseFilterAndCap(t *testing.T) {
	createdTS := "2026-04-01T10:15:30Z"
	rows := []row{
		// Benign active system binary — MUST be filtered out.
		{"Record Number": 100, "Filename": `C:\Windows\System32\notepad.exe`, "Record Type": "FILE", "Attribute Type": "FILE_NAME", "InUse": true},
		// Benign active document — MUST be filtered out.
		{"Record Number": 101, "Filename": `C:\Users\alice\Documents\notes.txt`, "Record Type": "FILE", "Attribute Type": "FILE_NAME", "InUse": true},
		// High-value deleted entry with Created timestamp — MUST be emitted.
		{"Record Number": 200, "Filename": `C:\Users\Public\Temp\deleted_stage.exe`, "Record Type": "FILE (Deleted)", "Attribute Type": "FILE_NAME", "InUse": false, "Created": createdTS, "File Size": 4096},
		// High-value active suspicious-path archive — MUST be emitted.
		{"Record Number": 201, "Filename": `C:\ProgramData\staging\exfil.7z`, "Record Type": "FILE", "Attribute Type": "FILE_NAME", "InUse": true, "File Size": 99123},
		// High-value active temp dump — MUST be emitted.
		{"Record Number": 202, "Filename": `C:\Windows\Temp\lsass_copy.dmp`, "Record Type": "FILE", "Attribute Type": "FILE_NAME", "InUse": true},
	}

	a := withPlugins(ok("mftscan", "windows.mftscan.MFTScan", rows...))
	evs := only(parseAll(t, a), model.EventMemoryMFTEntry)
	if len(evs) != 3 {
		t.Fatalf("got %d MFTScan events, want 3: %+v", len(evs), evs)
	}

	wantTime, _ := time.Parse(time.RFC3339, createdTS)
	if !evs[0].Timestamp.Equal(wantTime) || evs[0].Extra["in_use"] != "false" || evs[0].Extra["is_ads"] != "false" || evs[0].Extra["memory_source"] != "windows.mftscan" {
		t.Errorf("mft[0] = ts=%v extra=%+v", evs[0].Timestamp, evs[0].Extra)
	}
	if evs[1].Extra["file_name"] != `C:\ProgramData\staging\exfil.7z` || evs[1].Extra["in_use"] != "true" {
		t.Errorf("mft[1] extra=%+v", evs[1].Extra)
	}

	// Verify 500-row cap on large high-value MFTScan output.
	many := make([]row, 0, 620)
	for i := 0; i < 620; i++ {
		many = append(many, row{
			"Record Number":  1000 + i,
			"Filename":       fmt.Sprintf(`C:\Users\Public\Temp\payload_%03d.exe`, i),
			"Record Type":    "FILE (Deleted)",
			"Attribute Type": "FILE_NAME",
			"InUse":          false,
		})
	}
	aBig := withPlugins(ok("mftscan", "windows.mftscan.MFTScan", many...))
	evsBig := only(parseAll(t, aBig), model.EventMemoryMFTEntry)
	if len(evsBig) != maxMFTEventsPerPlugin {
		t.Fatalf("capped MFTScan events = %d, want %d", len(evsBig), maxMFTEventsPerPlugin)
	}
}

func TestParse_Wave3MFTScanADS(t *testing.T) {
	rows := make([]row, 0, 520)
	// Add 510 Zone.Identifier rows first, then 5 non-Zone.Identifier ADS rows.
	// Non-Zone.Identifier ADS MUST be prioritized ahead of the 500-event cap!
	for i := 0; i < 510; i++ {
		rows = append(rows, row{
			"Record Number": 2000 + i,
			"Filename":      fmt.Sprintf(`C:\Users\alice\Downloads\file_%03d.pdf`, i),
			"Stream Name":   "Zone.Identifier",
			"Record Type":   "FILE",
			"InUse":         true,
		})
	}
	for i := 0; i < 5; i++ {
		rows = append(rows, row{
			"Record Number": 9000 + i,
			"Filename":      fmt.Sprintf(`C:\ProgramData\app_%d.txt:hidden_stream_%d`, i, i),
			"Record Type":   "FILE",
			"InUse":         true,
		})
	}

	a := withPlugins(ok("mftscan_ads", "windows.mftscan.ADS", rows...))
	evs := only(parseAll(t, a), model.EventMemoryMFTEntry)
	if len(evs) != maxMFTEventsPerPlugin {
		t.Fatalf("got %d ADS events, want cap %d", len(evs), maxMFTEventsPerPlugin)
	}
	nonZoneCount := 0
	for _, ev := range evs {
		if ev.Extra["is_ads"] != "true" || ev.Extra["memory_source"] != "windows.mftscan.ads" {
			t.Errorf("unexpected ADS metadata: %+v", ev.Extra)
		}
		if strings.HasPrefix(ev.Extra["ads_name"], "hidden_stream_") {
			nonZoneCount++
		}
	}
	if nonZoneCount != 5 {
		t.Errorf("prioritized non-Zone.Identifier ADS count = %d, want 5", nonZoneCount)
	}
}

func TestParse_Wave3HashdumpPosture_ZeroHashLeakage(t *testing.T) {
	// Strictly synthetic 32-hex test values (never real hashes).
	sharedNT := "aaaaaaaaaaaaaaaa1111111111111111"
	uniqueNT := "bbbbbbbbbbbbbbbb2222222222222222"
	activeLM := "cccccccccccccccc3333333333333333"

	a := withPlugins(ok("hashdump", "windows.registry.hashdump.Hashdump",
		// Disabled/empty-password account (standard empty NT & LM sentinels)
		row{"User": "Guest", "rid": 501, "lmhash": emptyLMHashHex, "nthash": emptyNTHashHex},
		// Two accounts sharing the same NT hash -> 1 duplicate group (2 accounts)
		row{"User": "Administrator", "rid": 500, "lmhash": emptyLMHashHex, "nthash": sharedNT},
		row{"User": "backup_admin", "rid": 1001, "lmhash": emptyLMHashHex, "nthash": strings.ToUpper(sharedNT)},
		// Hidden dollar-suffixed local account with active LM + unique NT hash
		row{"User": "support$", "rid": 1002, "lmhash": activeLM, "nthash": uniqueNT},
		// Empty row — skipped
		row{},
	))

	res, err := New().Parse(writeAnalysis(t, a))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}

	evs := only(res.Events, model.EventMemoryCredPosture)
	if len(evs) != 1 {
		t.Fatalf("got %d cred posture events, want exactly 1 aggregated summary", len(evs))
	}
	ev := evs[0]
	wantExtra := map[string]string{
		"cred_source":                "hashdump",
		"account_count":              "4",
		"active_nt_hash_count":       "3",
		"lm_hash_count":              "1",
		"duplicate_nt_hash_groups":   "1",
		"duplicate_nt_hash_accounts": "2",
		"hidden_dollar_accounts":     "1",
		"hashes_redacted":            "true",
		"memory_source":              "windows.registry.hashdump",
	}
	for k, want := range wantExtra {
		if got := ev.Extra[k]; got != want {
			t.Errorf("Extra[%q] = %q, want %q", k, got, want)
		}
	}

	// STRICT ZERO-HASH-LEAKAGE CHECK across ALL events AND ALL raw records.
	forbidden := []string{
		sharedNT,
		strings.ToUpper(sharedNT),
		uniqueNT,
		activeLM,
		emptyNTHashHex,
		emptyLMHashHex,
	}
	for i, e := range res.Events {
		for k, v := range e.Extra {
			for _, f := range forbidden {
				if strings.Contains(strings.ToLower(v), strings.ToLower(f)) {
					t.Errorf("HASH LEAK in Event[%d].Extra[%q]: %q", i, k, v)
				}
			}
		}
	}
	for i, r := range res.Raw {
		for _, f := range forbidden {
			if strings.Contains(strings.ToLower(r.Raw), strings.ToLower(f)) {
				t.Errorf("HASH LEAK in Raw[%d]: %q", i, r.Raw)
			}
		}
	}
}

func TestParse_Wave3CachedumpPosture_ZeroHashLeakage(t *testing.T) {
	dcc1 := "11112222333344445555666677778888"
	dcc2 := "9999aaaabbbbccccddddeeeeffff0000"
	dcc3 := "0123456789abcdef0123456789abcdef"

	a := withPlugins(ok("cachedump", "windows.registry.cachedump.Cachedump",
		row{"Username": "alice", "Domain": "EXAMPLE", "Hash": dcc1},
		row{"Username": "bob", "Domain": "example", "Hash": dcc2},
		row{"Username": "svc_hidden$", "Domain": "CORP", "Hash": dcc3},
	))

	res, err := New().Parse(writeAnalysis(t, a))
	if err != nil {
		t.Fatalf("Parse error: %v", err)
	}
	evs := only(res.Events, model.EventMemoryCredPosture)
	if len(evs) != 1 {
		t.Fatalf("got %d cachedump posture events, want 1", len(evs))
	}
	ev := evs[0]
	if ev.Extra["cred_source"] != "cachedump" ||
		ev.Extra["account_count"] != "3" ||
		ev.Extra["active_nt_hash_count"] != "3" ||
		ev.Extra["distinct_domain_count"] != "2" ||
		ev.Extra["hidden_dollar_accounts"] != "1" ||
		ev.Extra["hashes_redacted"] != "true" ||
		ev.Extra["memory_source"] != "windows.registry.cachedump" {
		t.Errorf("cachedump posture extras = %+v", ev.Extra)
	}

	// STRICT ZERO-HASH-LEAKAGE CHECK across ALL events AND ALL raw records.
	for _, h := range []string{dcc1, dcc2, dcc3} {
		for i, e := range res.Events {
			for k, v := range e.Extra {
				if strings.Contains(strings.ToLower(v), h) {
					t.Errorf("DCC2 HASH LEAK in Event[%d].Extra[%q]: %q", i, k, v)
				}
			}
		}
		for i, r := range res.Raw {
			if strings.Contains(strings.ToLower(r.Raw), h) {
				t.Errorf("DCC2 HASH LEAK in Raw[%d]: %q", i, r.Raw)
			}
		}
	}
}

func TestWave3_ArtifactRowCountIncludesNewPlugins(t *testing.T) {
	rowsOf := map[string][]map[string]any{
		"certificates": {{"Certificate ID": "1"}},
		"mftscan":      {{"Record Number": 1}, {"Record Number": 2}},
		"mftscan_ads":  {{"Record Number": 3}},
		"hashdump":     {{"User": "a"}},
		"cachedump":    {{"Username": "b"}},
	}
	if got := artifactRowCount(rowsOf); got != 6 {
		t.Errorf("artifactRowCount = %d, want 6", got)
	}
}
