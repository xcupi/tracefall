package registry

// Real-evidence validation for BAM/DAM. This file is an internal test so
// it can compare the primary hive with the in-memory replay through the
// same decoder. It never writes to the evidence: regf.Open is O_RDONLY.
//
// Case-specific paths, hashes and expected counts are supplied through
// the environment, so no case identifier is embedded in the repository.
// The test skips when the variables are absent; a run that claims real
// validation must have executed it (see the saved GREEN log).

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/regf"
)

func realBAMCount(h *regf.Hive, cs string) (events int, records int, sids int, skipped int) {
	read := Parser{limits: regf.DefaultLimits()}.bamEventsInControlSet(h, cs, "selected", `SYSTEM\Select\Current`, "")
	return len(read.Events), len(read.Raw), read.SIDs, read.SkippedValues + read.SkippedNames
}

func countTree(h *regf.Hive, cs, service, layout string) (sids int, values int, records int) {
	key := cs + `\Services\` + service + `\` + layout
	children, err := h.ChildKeys(key)
	if err != nil {
		return 0, 0, 0
	}
	for _, child := range children {
		if !validBAMSID(child.Name) {
			continue
		}
		sids++
		for _, v := range child.Values {
			values++
			if _, ok := decodeBAMRecord(v); ok {
				records++
			}
		}
	}
	return sids, values, records
}

func envOrSkip(t *testing.T, name string) string {
	t.Helper()
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		t.Skipf("%s not set; real-evidence validation not requested", name)
	}
	return v
}

func envInt(t *testing.T, name string) int {
	t.Helper()
	v := envOrSkip(t, name)
	n := 0
	for _, r := range v {
		if r < '0' || r > '9' {
			t.Fatalf("%s=%q is not a number", name, v)
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func TestRealBAM_CaseHives(t *testing.T) {
	for _, host := range []string{"BK", "NC"} {
		host := host
		t.Run(host, func(t *testing.T) {
			path := envOrSkip(t, "TRACEFALL_BAM_SYSTEM_"+host)
			wantSHA := strings.TrimSpace(os.Getenv("TRACEFALL_BAM_SHA256_" + host))
			wantPrimary := envInt(t, "TRACEFALL_BAM_PRIMARY_"+host)
			wantReplayed := envInt(t, "TRACEFALL_BAM_REPLAYED_"+host)
			wantOther := -1
			if v := strings.TrimSpace(os.Getenv("TRACEFALL_BAM_OTHER_" + host)); v != "" {
				wantOther = envInt(t, "TRACEFALL_BAM_OTHER_"+host)
			}

			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("reading hive: %v", err)
			}
			sum := sha256.Sum256(raw)
			gotSHA := hex.EncodeToString(sum[:])
			t.Logf("%s SYSTEM sha256=%s bytes=%d", host, gotSHA, len(raw))
			if wantSHA != "" && !strings.EqualFold(wantSHA, gotSHA) {
				t.Fatalf("sha256 = %s, want %s", gotSHA, wantSHA)
			}

			primary, err := regf.Open(path, regf.DefaultLimits())
			if err != nil {
				t.Fatalf("opening primary: %v", err)
			}
			defer primary.Close()
			replayed, err := regf.OpenReplayed(path, regf.DefaultLimits())
			if err != nil {
				t.Fatalf("opening replayed: %v", err)
			}
			defer replayed.Close()

			// The current set is only named when Select\Current is valid;
			// these two real hives both select ControlSet001.
			cs, reason := selectedControlSet(primary)
			if cs == "" {
				t.Fatalf("Select\\Current unresolved: %s", reason)
			}
			t.Logf("%s recovery=%+v", host, replayed.Recovery())

			pEvents, pRaw, pSIDs, pSkipped := realBAMCount(primary, cs)
			rEvents, rRaw, rSIDs, rSkipped := realBAMCount(replayed, cs)
			t.Logf("%s selected=%s primary: events=%d raw=%d sids=%d skipped=%d", host, cs, pEvents, pRaw, pSIDs, pSkipped)
			t.Logf("%s selected=%s replayed: events=%d raw=%d sids=%d skipped=%d", host, cs, rEvents, rRaw, rSIDs, rSkipped)
			if pEvents != pRaw || rEvents != rRaw {
				t.Errorf("event/raw pairing broken: primary %d/%d replayed %d/%d", pEvents, pRaw, rEvents, rRaw)
			}
			if pEvents != wantPrimary {
				t.Errorf("%s primary active-set events = %d, want %d", host, pEvents, wantPrimary)
			}
			if rEvents != wantReplayed {
				t.Errorf("%s replayed active-set events = %d, want %d", host, rEvents, wantReplayed)
			}

			// Raw-key census for every key form under every control set,
			// so "active vs other" is an explicit measurement, not a guess.
			for _, set := range controlSetNames(primary) {
				for _, form := range []struct{ service, layout string }{
					{"bam", bamStateLayout}, {"bam", bamLegacyLayout}, {"dam", bamStateLayout},
				} {
					sids, values, records := countTree(primary, set, form.service, form.layout)
					if sids == 0 {
						continue
					}
					t.Logf("%s %s %s/%s: sids=%d values=%d validated_records=%d", host, set, form.service, form.layout, sids, values, records)
					if set != cs {
						if wantOther >= 0 && form.service == "bam" && form.layout == bamStateLayout && records != wantOther {
							t.Errorf("%s other-set %s records = %d, want %d", host, set, records, wantOther)
						}
					}
				}
			}

			// DAM was absent from both case hives. This is a coverage gap,
			// not evidence that DAM never ran.
			_, _, damRecords := countTree(primary, cs, "dam", bamStateLayout)
			if damRecords != 0 {
				t.Errorf("%s DAM validated records = %d, want 0 (no DAM key in these hives)", host, damRecords)
			}

			// The manual primary-tool table recorded this exact NC row.
			// Expected values come from the environment, not the source;
			// TRACEFALL_BAM_MSTSC_HOST scopes the assertion to one host.
			if spec := strings.TrimSpace(os.Getenv("TRACEFALL_BAM_MSTSC")); spec != "" {
				if wantHost := strings.TrimSpace(os.Getenv("TRACEFALL_BAM_MSTSC_HOST")); wantHost != "" && wantHost != host {
					return
				}
				parts := strings.Split(spec, "|")
				if len(parts) != 3 {
					t.Fatalf("TRACEFALL_BAM_MSTSC must be sid|path|RFC3339, got %q", spec)
				}
				wantTime, err := time.Parse(time.RFC3339, parts[2])
				if err != nil {
					t.Fatalf("TRACEFALL_BAM_MSTSC time: %v", err)
				}
				found := false
				for _, ev := range replayedEvents(t, replayed, cs) {
					// The manual table records whole seconds; the event
					// keeps the FILETIME's full 100 ns precision.
					if ev.Extra["bam_sid"] == parts[0] && ev.FilePath == parts[1] && ev.Timestamp.Truncate(time.Second).Equal(wantTime) {
						found = true
						break
					}
					if ev.Extra["bam_sid"] == parts[0] && strings.Contains(strings.ToLower(ev.FilePath), "mstsc") {
						t.Logf("mstsc candidate: path=%q time=%s", ev.FilePath, ev.Timestamp.Format(time.RFC3339Nano))
					}
				}
				if !found {
					t.Errorf("manual BAM row not reproduced: sid=%s path=%s time=%s", parts[0], parts[1], wantTime)
				}
			}
		})
	}
}

func replayedEvents(t *testing.T, h *regf.Hive, cs string) []model.Event {
	t.Helper()
	read := Parser{limits: regf.DefaultLimits()}.bamEventsInControlSet(h, cs, "selected", `SYSTEM\Select\Current`, "")
	for _, ev := range read.Events {
		if ev.User != "" {
			t.Errorf("event %q resolved the SID to User %q", ev.RegistryPath, ev.User)
		}
		if !strings.HasPrefix(ev.Extra["bam_sid"], "S-1-") {
			t.Errorf("event %q has non-SID bam_sid %q", ev.RegistryPath, ev.Extra["bam_sid"])
		}
		if ev.Extra["registry_value_sha256"] == "" || ev.Extra["registry_value_type"] != "REG_BINARY" {
			t.Errorf("event %q lacks raw-value identity: %+v", ev.RegistryPath, ev.Extra)
		}
	}
	return read.Events
}
