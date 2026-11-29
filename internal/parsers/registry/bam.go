package registry

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/regf"
)

// BAM/DAM extraction from a SYSTEM hive.
//
// BAM (Background Activity Moderator) keeps one value per executable path
// per user SID under Services\bam\State\UserSettings\<SID> (Windows 10
// 1809+; earlier builds used Services\bam\UserSettings). DAM has the same
// value format under Services\dam\State\UserSettings. The value NAME is
// the path as recorded, in kernel device form or as a packaged-app family
// name; the value DATA is a 24-byte record whose first 8 bytes are a
// little-endian FILETIME.
//
// The record layout validated against the case hives and public BAM
// references is:
//
//	offset 0  uint64  FILETIME (100 ns ticks since 1601-01-01 UTC)
//	offset 8  8 bytes zero
//	offset 16 uint32  flag: 0 = Win32 path, 1 = packaged app
//	offset 20 uint32  constant 2
//
// Values that do not match that shape are NOT decoded. Version and
// SequenceNumber are REG_DWORD bookkeeping values, not programs, and the
// shape gate rejects them structurally rather than by name alone.

const (
	bamServiceBAM = "bam"
	bamServiceDAM = "dam"

	bamStateLayout  = `State\UserSettings`
	bamLegacyLayout = `UserSettings`

	bamRecordSize = 24
	bamFlagOffset = 16
	bamTailOffset = 20
	bamTailValue  = 2

	// bamMaxNameBytes is far beyond any legitimate executable path or
	// packaged-app family name, so a value that exceeds it is not a BAM
	// entry and is not admitted.
	bamMaxNameBytes = 4096
	// bamMaxSIDs and bamMaxEvents bound one hive's output. A real SYSTEM
	// hive holds tens of users and thousands of entries, not these caps.
	bamMaxSIDs   = 256
	bamMaxEvents = 20000

	// filetimeEpochOffset is the number of seconds between the FILETIME
	// epoch (1601-01-01) and the Unix epoch (1970-01-01).
	filetimeEpochOffset = 11644473600
	// maxFiletime is the last representable FILETIME before year 10000.
	maxFiletime = uint64(2650467743999999999)
)

// bamRead is the bounded result of reading BAM/DAM structures, with the
// rejection counts that make partial admission visible in coverage.
type bamRead struct {
	Events        []model.Event
	Raw           []model.RawEvidence
	SkippedKeys   int // child key names that are not SID-shaped
	SkippedValues int // values whose binary shape/layout was not validated
	SkippedNames  int // value names empty or beyond bamMaxNameBytes
	SIDs          int // SID keys examined, whether or not they emitted
	LimitReached  bool
	Notes         []string
}

// annotate records rejection counts in parse coverage. Silent dropping is
// not allowed: if a value under a BAM tree was not admitted, the source
// says how many and why.
func (r bamRead) annotate(out *parsers.ParseResult) {
	if r.SkippedKeys == 0 && r.SkippedValues == 0 && r.SkippedNames == 0 && !r.LimitReached && len(r.Notes) == 0 {
		return
	}
	if out.Coverage == nil {
		out.Coverage = &model.ParseCoverage{}
	}
	for _, n := range r.Notes {
		out.Coverage.Notes = append(out.Coverage.Notes, truncate(n, 600))
	}
	if r.SkippedKeys == 0 && r.SkippedValues == 0 && r.SkippedNames == 0 && !r.LimitReached {
		return
	}
	var parts []string
	if r.SkippedKeys > 0 {
		parts = append(parts, fmt.Sprintf("%d non-SID key(s)", r.SkippedKeys))
	}
	if r.SkippedNames > 0 {
		parts = append(parts, fmt.Sprintf("%d value name(s) empty or over %d bytes", r.SkippedNames, bamMaxNameBytes))
	}
	if r.SkippedValues > 0 {
		parts = append(parts, fmt.Sprintf("%d value(s) not matching the validated 24-byte record", r.SkippedValues))
	}
	note := "bam: skipped " + strings.Join(parts, ", ")
	if r.LimitReached {
		note += fmt.Sprintf("; output stopped at the bounded limit (%d SIDs / %d events)", bamMaxSIDs, bamMaxEvents)
		out.Coverage.LimitReached = true
	}
	out.Coverage.Notes = append(out.Coverage.Notes, truncate(note, 600))
}

// bamActivityEvents extracts BAM and DAM entries from a SYSTEM hive.
//
// A hive without the structures returns no events and no error: a valid
// SYSTEM hive with no BAM state is not a failure, and its absence must
// never be read as evidence that no program ran.
func (p Parser) bamActivityEvents(h *regf.Hive, hiveType HiveType, host string) bamRead {
	if hiveType != HiveSystem {
		return bamRead{}
	}
	cs, reason := selectedControlSet(h)
	if cs != "" {
		return p.bamEventsInControlSet(h, cs, "selected", `SYSTEM\Select\Current`, host)
	}

	// Select\Current is missing or unusable. The records still exist and
	// may be real, but there is no defensible basis for calling any set
	// active. Read the sets that actually hold BAM state and qualify every
	// event as unresolved rather than promoting one to "current".
	var combined bamRead
	sets := controlSetNames(h)
	for _, set := range sets {
		read := p.bamEventsInControlSet(h, set, "unresolved", reason, host)
		combined.Events = append(combined.Events, read.Events...)
		combined.Raw = append(combined.Raw, read.Raw...)
		combined.SkippedKeys += read.SkippedKeys
		combined.SkippedValues += read.SkippedValues
		combined.SkippedNames += read.SkippedNames
		combined.SIDs += read.SIDs
		combined.Notes = append(combined.Notes, read.Notes...)
		if read.LimitReached {
			combined.LimitReached = true
		}
		if len(combined.Events) >= bamMaxEvents {
			combined.Events = combined.Events[:bamMaxEvents]
			combined.Raw = combined.Raw[:bamMaxEvents]
			combined.LimitReached = true
			break
		}
	}
	if len(combined.Events) > 0 {
		combined.Notes = append(combined.Notes, fmt.Sprintf(
			"bam: Select\\Current is unresolved (%s); records were read from the control sets present (%d scanned) and are qualified as unresolved, not as the active set",
			reason, len(sets)))
	}
	return combined
}

// controlSetNames returns the ControlSetNNN keys actually present at the
// hive root, sorted for deterministic output.
func controlSetNames(h *regf.Hive) []string {
	subs, err := h.Subkeys("")
	if err != nil {
		return nil
	}
	var out []string
	for _, s := range subs {
		lower := strings.ToLower(s)
		if !strings.HasPrefix(lower, "controlset") || len(s) != len("ControlSet")+3 {
			continue
		}
		numeric := true
		for _, r := range s[len("ControlSet"):] {
			if r < '0' || r > '9' {
				numeric = false
				break
			}
		}
		if numeric {
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// bamEventsInControlSet reads every verified key form under one control
// set. They are different registry keys and may both hold records (the
// legacy key stops being updated on 1809+ but can retain stale entries),
// so each event says which service and layout it came from and their
// source references cannot collide.
func (p Parser) bamEventsInControlSet(h *regf.Hive, cs, csStatus, csBasis, host string) bamRead {
	var read bamRead
	forms := []struct {
		service string
		layouts []string
	}{
		// BAM modern and verified legacy form.
		{bamServiceBAM, []string{bamStateLayout, bamLegacyLayout}},
		// DAM has only the modern form in the validated references. It
		// shares the value layout, but no real DAM key exists in the case
		// hives, so its real-evidence validation is reported as a gap.
		{bamServiceDAM, []string{bamStateLayout}},
	}
	for _, form := range forms {
		for _, layout := range form.layouts {
			part := p.bamTreeEvents(h, cs, form.service, layout, csStatus, csBasis, host,
				bamMaxSIDs-read.SIDs, bamMaxEvents-len(read.Events))
			read.Events = append(read.Events, part.Events...)
			read.Raw = append(read.Raw, part.Raw...)
			read.SkippedKeys += part.SkippedKeys
			read.SkippedValues += part.SkippedValues
			read.SkippedNames += part.SkippedNames
			read.SIDs += part.SIDs
			read.Notes = append(read.Notes, part.Notes...)
			if part.LimitReached {
				read.LimitReached = true
			}
			if read.LimitReached {
				return read
			}
		}
	}
	return read
}

// bamTreeEvents reads one service/layout tree within the caller's budget.
func (p Parser) bamTreeEvents(h *regf.Hive, cs, service, layout, csStatus, csBasis, host string, sidBudget, eventBudget int) bamRead {
	var read bamRead
	if sidBudget <= 0 || eventBudget <= 0 {
		read.LimitReached = true
		return read
	}
	keyPath := cs + `\Services\` + service + `\` + layout
	children, err := h.ChildKeys(keyPath)
	if err != nil {
		return read
	}
	sort.Slice(children, func(i, j int) bool { return children[i].Name < children[j].Name })
	rootedKey := rootedPath(HiveSystem, keyPath)

	for _, sidKey := range children {
		if read.SIDs >= sidBudget {
			read.LimitReached = true
			break
		}
		read.SIDs++
		sid := sidKey.Name
		if !validBAMSID(sid) {
			read.SkippedKeys++
			continue
		}
		values := append([]regf.Value(nil), sidKey.Values...)
		sort.Slice(values, func(i, j int) bool { return values[i].Name < values[j].Name })
		for _, v := range values {
			if len(read.Events) >= eventBudget {
				read.LimitReached = true
				break
			}
			if v.Name == "" || len(v.Name) > bamMaxNameBytes {
				read.SkippedNames++
				continue
			}
			// Version and SequenceNumber are per-SID bookkeeping. Real
			// hives store them as REG_DWORD and they are expected, not
			// malformed: they are ignored without being counted as a
			// skipped record.
			if isBAMMetadataName(v.Name) {
				continue
			}
			when, ok := decodeBAMRecord(v)
			if !ok {
				read.SkippedValues++
				continue
			}
			ev, raw := bamActivityEvent(sid, v, when, sidKey.LastWrite, rootedKey, layout, cs, csStatus, csBasis, service, host)
			read.Events = append(read.Events, ev)
			read.Raw = append(read.Raw, raw)
		}
		if read.LimitReached {
			break
		}
	}
	if len(read.Events) == 0 && read.SkippedKeys == 0 && read.SkippedValues == 0 && read.SkippedNames == 0 {
		read.Notes = append(read.Notes, "bam: the "+service+`\`+layout+" tree is present but contains no validated activity record; absence of a BAM entry is not evidence that no program ran")
	}
	return read
}

// isBAMMetadataName reports whether name is reserved per-SID bookkeeping
// rather than an executable path or package family name.
func isBAMMetadataName(name string) bool {
	return strings.EqualFold(name, "Version") || strings.EqualFold(name, "SequenceNumber")
}

// validBAMSID reports whether name is a syntactically plausible SID. It
// deliberately does not resolve the SID to an account: a SID is evidence
// of a security identifier, not of a named human operator.
func validBAMSID(name string) bool {
	if len(name) < 4 || len(name) > 184 || !strings.HasPrefix(name, "S-1-") {
		return false
	}
	parts := strings.Split(name, "-")
	if len(parts) < 3 || len(parts) > 18 { // S-1-authority + up to 15 subauthorities
		return false
	}
	for _, part := range parts[2:] {
		if part == "" || len(part) > 15 {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

// decodeBAMRecord validates the binary layout and returns the recorded
// activity time. Anything that is not exactly the validated record shape
// is rejected: a truncated, oversized or unrelated binary value is not a
// BAM entry.
func decodeBAMRecord(v regf.Value) (time.Time, bool) {
	if v.Type != regf.RegBinary || len(v.Data) != bamRecordSize {
		return time.Time{}, false
	}
	d := v.Data
	for _, b := range d[8:16] {
		if b != 0 {
			return time.Time{}, false
		}
	}
	if flag := binary.LittleEndian.Uint32(d[bamFlagOffset : bamFlagOffset+4]); flag != 0 && flag != 1 {
		return time.Time{}, false
	}
	if tail := binary.LittleEndian.Uint32(d[bamTailOffset : bamTailOffset+4]); tail != bamTailValue {
		return time.Time{}, false
	}
	return filetimeUTC(binary.LittleEndian.Uint64(d[0:8]))
}

// filetimeUTC converts a FILETIME without overflowing int64. Zero and
// values beyond the representable calendar are rejected as impossible.
func filetimeUTC(ft uint64) (time.Time, bool) {
	if ft == 0 || ft > maxFiletime {
		return time.Time{}, false
	}
	sec := int64(ft / 10000000)
	nsec := int64(ft%10000000) * 100
	return time.Unix(sec-filetimeEpochOffset, nsec).UTC(), true
}

func bamActivityEvent(sid string, v regf.Value, when time.Time, keyLastWrite time.Time, keyPath, layout, cs, csStatus, csBasis, service, host string) (model.Event, model.RawEvidence) {
	registryPath := keyPath + `\` + sid + `\` + v.Name
	sum := sha256.Sum256(v.Data)
	eventType := model.EventBAMActivity
	subtype := "bam_activity"
	if service == bamServiceDAM {
		eventType = model.EventDAMActivity
		subtype = "dam_activity"
	}
	rawHex := hex.EncodeToString(v.Data)
	extra := map[string]string{
		"registry_hive":          string(HiveSystem),
		"registry_hive_type":     string(HiveSystem),
		"registry_key":           keyPath + `\` + sid,
		"registry_value_name":    v.Name,
		"registry_value_type":    v.TypeName(),
		"registry_value_size":    strconv.Itoa(len(v.Data)),
		"registry_value_data":    rawHex,
		"registry_value_sha256":  hex.EncodeToString(sum[:]),
		"registry_last_write":    keyLastWrite.UTC().Format("2006-01-02T15:04:05Z"),
		"registry_subtype":       subtype,
		"bam_sid":                sid,
		"bam_service":            service,
		"bam_layout":             layout,
		"bam_control_set":        cs,
		"bam_control_set_status": csStatus,
		"bam_control_set_basis":  csBasis,
		"bam_time_basis":         "FILETIME at value data offset 0 (UTC)",
		"observation":            "BAM/DAM recorded activity for this executable path under this SID; one timestamp per path, no PID, parent, command line, outcome or process duration",
	}
	ev := model.Event{
		Timestamp:       when,
		Host:            host,
		EventType:       eventType,
		RegistryPath:    registryPath,
		FilePath:        v.Name,
		ArtifactType:    model.ArtifactRegistryHive,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: "value:" + registryPath,
		Extra:           extra,
	}
	rawJSON, _ := json.Marshal(map[string]any{
		"hive_type":         string(HiveSystem),
		"key_path":          keyPath,
		"sid":               sid,
		"value_name":        v.Name,
		"value_type":        v.TypeName(),
		"value_size":        len(v.Data),
		"value_data_hex":    rawHex,
		"value_sha256":      hex.EncodeToString(sum[:]),
		"filetime_raw":      strconv.FormatUint(binary.LittleEndian.Uint64(v.Data[0:8]), 10),
		"last_write":        keyLastWrite.UTC(),
		"control_set":       cs,
		"control_set_basis": csBasis,
		"layout":            layout,
		"service":           service,
	})
	return ev, model.RawEvidence{SourceReference: ev.SourceReference, Raw: string(rawJSON)}
}
