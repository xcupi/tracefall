// Package usnjrnl turns NTFS USN change journal records into normalized
// timeline events.
//
// # One event per record
//
// A USN record carries a reason MASK, not a single reason: a file that
// was extended and then closed produces one record with two bits set.
// This emits ONE event per record, typed by the most significant reason
// present, and carries the complete decoded mask on the event. Emitting
// one event per bit would multiply a single observed change into several
// timeline entries that the journal never recorded.
//
// The raw mask travels too, as both hex and flag names, so an examiner
// can always check the translation against what the journal said.
//
// # Distinct from $MFT events
//
// The $MFT says what a file's metadata is NOW. The journal says the
// volume observed a change THEN -- including for files since deleted.
// They are different claims from different sources, so they use
// different event types and every event records which source it came
// from. Nothing here deduplicates against $MFT events: two sources
// independently attesting to the same file is evidence, not duplication.
//
// # No actor
//
// A USN record names no user, process or executable. None is inferred.
package usnjrnl

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/ntfs"
	"tracefall/internal/parsers"
)

const parserName = "ntfs_usnjrnl@1"

// DefaultMaxEvents bounds how many regular change events one journal may
// contribute via legacy Parse. Beyond this ceiling the parser marks the result
// truncated and performs a bounded priority overflow scan for high-value
// forensic records across the remainder of the journal.
const DefaultMaxEvents = 20_000

// DefaultMaxOverflowEvents bounds how many additional high-value forensic
// priority events Parse (and ParseStream after DefaultStreamPriorityThreshold)
// may emit so late-journal executables, scripts, archives, credential targets,
// and high-signal deletes/renames are retained without unbounded churn bloat.
const DefaultMaxOverflowEvents = 15_000

// DefaultStreamPriorityThreshold bounds how many baseline events ParseStream
// emits unconditionally before switching into forensic-priority-only overflow
// mode (strictly above DefaultMaxEvents+100 so streaming exceeds legacy Parse).
const DefaultStreamPriorityThreshold = 25_000

// Parser implements parsers.ArtifactParser and parsers.ContentDetector.
type Parser struct {
	// EnableSparse opts ParseStream into filesystem-verified sparse ranges.
	// It does not change legacy Parse or the default parser configuration.
	EnableSparse            bool
	limits                  ntfs.Limits
	maxEvents               int
	maxOverflowEvents       int
	streamPriorityThreshold int
	cancelled               func() bool
}

func New() *Parser {
	return &Parser{
		limits:                  ntfs.DefaultLimits(),
		maxEvents:               DefaultMaxEvents,
		maxOverflowEvents:       DefaultMaxOverflowEvents,
		streamPriorityThreshold: DefaultStreamPriorityThreshold,
	}
}

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactUsnJournal }

// Detect matches the journal's reserved NTFS names.
//
// The $J data stream is extracted under a handful of conventional names
// depending on the acquisition tool: "$UsnJrnl:$J", "$UsnJrnl_$J",
// "$J" alone, or "$Extend/$UsnJrnl". Matching those and nothing broader
// is what stops an arbitrary file being claimed as a change journal.
func (Parser) Detect(relPath string) bool {
	lower := strings.ToLower(filepath.ToSlash(relPath))
	base := strings.ToLower(filepath.Base(lower))
	switch base {
	case "$usnjrnl:$j", "$usnjrnl_$j", "$usnjrnl.$j", "$j", "usnjrnl_$j", "$usnjrnl":
		return true
	}
	// "$Extend/$UsnJrnl..." in any casing.
	return strings.Contains(lower, "$extend/$usnjrnl")
}

// DetectContent identifies a journal by the structure of its records, so
// one collected under an unrecognized name is still found.
func (Parser) DetectContent(header []byte) bool { return ntfs.SniffUsnJournal(header) }

// Parse reads one $UsnJrnl:$J and emits change events.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	maxEvents := p.maxEvents
	if maxEvents <= 0 {
		maxEvents = DefaultMaxEvents
	}
	maxOverflow := p.maxOverflowEvents
	if maxOverflow <= 0 {
		maxOverflow = DefaultMaxOverflowEvents
	}

	source := filepath.Base(absPath)
	var out parsers.ParseResult
	var (
		records, skipped int
		regularEmitted   int
		overflowFiltered int
		truncated        bool
		warnings         []string
	)
	reservoir := newUsnOverflowReservoir(maxOverflow)

	err := ntfs.ScanUsnJournal(absPath, ntfs.UsnScanOptions{
		Limits: p.limits, Cancelled: p.cancelled,
	}, func(r ntfs.UsnRecord) error {
		records++
		if len(r.Warnings) > 0 && len(warnings) < 25 {
			warnings = append(warnings, fmt.Sprintf("record at offset %d (USN %d): %s",
				r.Offset, r.Usn, strings.Join(r.Warnings, "; ")))
		}
		// A record with no usable time cannot be placed on a timeline,
		// and inventing one is not an option.
		if r.Timestamp.IsZero() {
			skipped++
			return nil
		}
		// A record this build cannot decode contributes nothing; it is
		// counted and reported instead.
		if r.MajorVersion != 2 && r.MajorVersion != 3 {
			skipped++
			return nil
		}
		if regularEmitted >= maxEvents {
			truncated = true
			if !isPriorityUsnRecord(r) {
				overflowFiltered++
				return nil
			}
			if reservoir.add(uint64(records), r) {
				overflowFiltered++
			}
			return nil
		}
		ev, raw := p.eventFor(r, source)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, raw)
		regularEmitted++
		return nil
	})
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("usnjrnl: %w", err)
	}

	overflowRecs := reservoir.drain()
	overflowEmitted := len(overflowRecs)
	for _, r := range overflowRecs {
		ev, raw := p.eventFor(r, source)
		ev.Extra["usn_overflow_priority"] = "true"
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, raw)
	}

	if truncated {
		warnings = append(warnings, fmt.Sprintf(
			"the event ceiling of %d was reached after %d records; the timeline covers regular records before that point plus %d most-recent high-priority overflow events (%d lower-priority or superseded records filtered)",
			maxEvents, records, overflowEmitted, overflowFiltered))
	}
	if len(warnings) > 0 || skipped > 0 {
		blob, _ := json.Marshal(map[string]any{
			"parser":                    parserName,
			"source_file":               source,
			"records_read":              records,
			"records_without_event":     skipped,
			"truncated":                 truncated,
			"overflow_priority_events":  overflowEmitted,
			"overflow_filtered_records": overflowFiltered,
			"warnings":                  warnings,
		})
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: "usnjrnl:parse-report",
			Raw:             string(blob),
		})
	}
	return out, nil
}

// eventTypeFor maps a reason mask to one event type.
//
// Ordered by forensic significance, most decisive first: a record that
// both creates and closes a file is a creation. CLOSE and the various
// *_CHANGE bits are modifiers rather than operations, so they only
// decide the type when nothing stronger is present.
func eventTypeFor(reason uint32) (string, string) {
	switch {
	case reason&ntfs.UsnReasonFileDelete != 0:
		return model.EventUsnDelete, "FILE_DELETE"
	case reason&ntfs.UsnReasonFileCreate != 0:
		return model.EventUsnCreate, "FILE_CREATE"
	case reason&(ntfs.UsnReasonRenameOldName|ntfs.UsnReasonRenameNewName) != 0:
		return model.EventUsnRename, "RENAME"
	case reason&(ntfs.UsnReasonDataOverwrite|ntfs.UsnReasonDataExtend|ntfs.UsnReasonDataTruncation|
		ntfs.UsnReasonNamedDataOverwrite|ntfs.UsnReasonNamedDataExtend|ntfs.UsnReasonNamedDataTruncation) != 0:
		return model.EventUsnModify, "DATA_CHANGE"
	}
	// Everything else -- security, EA, basic info, hard link, reparse,
	// stream, compression, or a bare CLOSE -- is a metadata change.
	return model.EventUsnMetadataChange, "METADATA_CHANGE"
}

func (p Parser) eventFor(r ntfs.UsnRecord, source string) (model.Event, model.RawEvidence) {
	eventType, classification := eventTypeFor(r.Reason)
	reasons := r.ReasonNames()

	extra := map[string]string{
		"usn":                   strconv.FormatUint(r.Usn, 10),
		"usn_reason_flags":      strings.Join(reasons, "|"),
		"usn_reason_hex":        fmt.Sprintf("0x%08X", r.Reason),
		"usn_classification":    classification,
		"usn_record_version":    fmt.Sprintf("%d.%d", r.MajorVersion, r.MinorVersion),
		"usn_record_offset":     strconv.FormatInt(r.Offset, 10),
		"mft_file_reference":    fmt.Sprintf("%d-%d", r.FileReference, r.FileSequence),
		"mft_record_number":     strconv.FormatUint(r.FileReference, 10),
		"parent_mft_record":     strconv.FormatUint(r.ParentReference, 10),
		"parent_file_reference": fmt.Sprintf("%d-%d", r.ParentReference, r.ParentSequence),
		"raw_file_reference":    r.RawFileReference,
		"raw_parent_reference":  r.RawParentReference,
		"file_name":             r.FileName,
		"filesystem":            "NTFS",
		// The SOURCE is stated on every event. An examiner comparing a
		// journal entry with an $MFT entry for the same file must be
		// able to tell them apart at a glance.
		"event_source":    "NTFS USN change journal ($UsnJrnl:$J)",
		"usn_source_file": source,
		"record_type":     recordKind(r.FileAttributes),
		// What this row does and does not show.
		"evidence_caveat": "A USN record states that the volume recorded a change to this file name and which reasons it recorded; it does not state who or what made the change, and it does not describe what the content became.",
	}
	if names := ntfs.UsnSourceNames(r.SourceInfo); len(names) > 0 {
		extra["usn_source_info"] = strings.Join(names, "|")
		extra["usn_source_info_hex"] = fmt.Sprintf("0x%08X", r.SourceInfo)
	}
	if r.SecurityID != 0 {
		extra["security_id"] = strconv.FormatUint(uint64(r.SecurityID), 10)
	}
	if attrs := ntfs.FileAttributeNames(r.FileAttributes); len(attrs) > 0 {
		extra["file_attributes"] = strings.Join(attrs, "|")
	}
	extra["file_attributes_hex"] = fmt.Sprintf("0x%08X", r.FileAttributes)
	if len(r.Warnings) > 0 {
		extra["parse_warnings"] = strings.Join(r.Warnings, "; ")
	}
	// A rename is only half a story on its own; say which half.
	switch {
	case r.Reason&ntfs.UsnReasonRenameOldName != 0:
		extra["rename_role"] = "old name (the name the file had before the rename)"
	case r.Reason&ntfs.UsnReasonRenameNewName != 0:
		extra["rename_role"] = "new name (the name the file was given)"
	}

	ref := fmt.Sprintf("usn:%d:%d", r.Usn, r.Offset)
	ev := model.Event{
		Timestamp:    r.Timestamp.UTC(),
		EventType:    eventType,
		ArtifactType: model.ArtifactUsnJournal,
		Parser:       parserName,
		// The journal records a name, not a path: resolving it needs the
		// $MFT's directory tree, which this artifact does not contain.
		// The parent reference is preserved so an examiner can make that
		// join deliberately rather than having it guessed here.
		FilePath: r.FileName,
		// No Host, User, ProcessName or CommandLine: the journal records
		// none of them.
		//
		// 0.85: a journal entry is a direct filesystem observation with a
		// reliable time, but it names a change without naming a cause.
		Confidence:      0.85,
		SourceReference: ref,
		Extra:           extra,
	}

	blob, _ := json.Marshal(map[string]any{
		"usn":                  r.Usn,
		"record_offset":        r.Offset,
		"record_length":        r.Length,
		"version":              fmt.Sprintf("%d.%d", r.MajorVersion, r.MinorVersion),
		"timestamp":            r.Timestamp.UTC().Format("2006-01-02T15:04:05.9999999Z"),
		"reason_hex":           fmt.Sprintf("0x%08X", r.Reason),
		"reason_flags":         reasons,
		"source_info_hex":      fmt.Sprintf("0x%08X", r.SourceInfo),
		"source_info_flags":    ntfs.UsnSourceNames(r.SourceInfo),
		"security_id":          r.SecurityID,
		"file_attributes_hex":  fmt.Sprintf("0x%08X", r.FileAttributes),
		"file_attributes":      ntfs.FileAttributeNames(r.FileAttributes),
		"file_name":            r.FileName,
		"file_reference":       r.RawFileReference,
		"parent_reference":     r.RawParentReference,
		"mft_record_number":    r.FileReference,
		"mft_sequence_number":  r.FileSequence,
		"parent_record_number": r.ParentReference,
		"warnings":             r.Warnings,
	})
	return ev, model.RawEvidence{SourceReference: ref, Raw: string(blob)}
}

func recordKind(attr uint32) string {
	if ntfs.IsDirectoryAttr(attr) {
		return "directory"
	}
	return "file"
}

var (
	usnPriorityExactNames = map[string]bool{
		"ntds.dit":        true,
		"sam":             true,
		"system":          true,
		"security":        true,
		"software":        true,
		"ntuser.dat":      true,
		"usrclass.dat":    true,
		"authorized_keys": true,
		"id_rsa":          true,
		"id_ed25519":      true,
		"web.config":      true,
	}
	usnPriorityNameTokens = []string{
		"lsass",
		"mimikatz",
		"procdump",
		"rubeus",
		"sharphound",
		"bloodhound",
		"psexec",
		"bitsadmin",
		"certutil",
		"vssadmin",
		"wevtutil",
	}
	usnPriorityExts = map[string]bool{
		// Executables, loaders, installers, and scripts.
		".exe": true, ".dll": true, ".sys": true, ".scr": true, ".cpl": true,
		".ocx": true, ".msi": true, ".msp": true, ".ps1": true, ".psm1": true,
		".bat": true, ".cmd": true, ".vbs": true, ".vbe": true, ".js": true,
		".jse": true, ".wsf": true, ".hta": true, ".py": true, ".sh": true,
		".jar": true, ".war": true, ".jsp": true, ".aspx": true, ".asp": true,
		".php": true, ".lnk": true, ".url": true, ".scf": true, ".iso": true,
		".img": true, ".vhd": true, ".vhdx": true, ".chm": true, ".one": true,
		".docm": true, ".xlsm": true, ".pptm": true,
		// Archives, dumps, credentials, and exfiltration staging.
		".zip": true, ".7z": true, ".rar": true, ".tar": true, ".gz": true,
		".bz2": true, ".xz": true, ".cab": true, ".sql": true, ".csv": true,
		".dmp": true, ".mdmp": true, ".kdbx": true, ".ovpn": true, ".pem": true,
		".ppk": true, ".key": true, ".pfx": true, ".p12": true, ".kirbi": true,
		".ccache": true, ".dit": true,
		// Forensic logs, execution artifacts, and remote-access configs.
		".evtx": true, ".pf": true, ".rdp": true,
	}
	usnJunkExts = map[string]bool{
		".etl": true, ".log1": true, ".log2": true, ".tmp": true, ".temp": true,
		".cache": true, ".blf": true, ".regtrans-ms": true, ".db-wal": true,
		".db-shm": true, ".db-journal": true, ".mui": true, ".cat": true,
		".manifest": true, ".cdf-ms": true, ".mum": true, ".chk": true,
		".jrs": true, ".edb": true,
	}
	usnJunkNameTokens = []string{
		"cryptneturlcache",
		"~rf",
		"~$",
		".tmp.",
	}
)

const usnHighSignalReasons = ntfs.UsnReasonFileDelete |
	ntfs.UsnReasonRenameOldName |
	ntfs.UsnReasonRenameNewName |
	ntfs.UsnReasonDataTruncation |
	ntfs.UsnReasonSecurityChange

// isPriorityUsnRecord reports whether a USN record represents a high-value
// forensic artifact or high-signal mutation that should be retained during
// priority overflow scanning once baseline volume is exceeded.
func isPriorityUsnRecord(r ntfs.UsnRecord) bool {
	lower := strings.ToLower(strings.TrimSpace(r.FileName))
	if lower == "" {
		return false
	}
	if usnPriorityExactNames[lower] {
		return true
	}
	ext := strings.ToLower(filepath.Ext(lower))
	if usnPriorityExts[ext] {
		return true
	}
	for _, tok := range usnPriorityNameTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	if r.Reason&usnHighSignalReasons == 0 {
		return false
	}
	if usnJunkExts[ext] {
		return false
	}
	for _, tok := range usnJunkNameTokens {
		if strings.Contains(lower, tok) {
			return false
		}
	}
	return true
}

var usnTier1Exts = map[string]bool{
	".exe": true, ".ps1": true, ".psm1": true, ".bat": true, ".cmd": true,
	".vbs": true, ".vbe": true, ".hta": true, ".sh": true, ".py": true,
	".dmp": true, ".mdmp": true, ".zip": true, ".7z": true, ".rar": true,
	".sql": true, ".pf": true, ".rdp": true, ".kdbx": true, ".pem": true,
	".key": true, ".dit": true, ".kirbi": true, ".lnk": true, ".scr": true,
	".msi": true, ".nupkg": true, ".ost": true, ".pst": true,
}

const usnTier1LifecycleReasons = ntfs.UsnReasonFileCreate |
	ntfs.UsnReasonFileDelete |
	ntfs.UsnReasonRenameOldName |
	ntfs.UsnReasonRenameNewName

// isHighSignalUsnRecord identifies the highest-value forensic journal entries
// (anti-forensics renames, credential/dump targets, and executable/script/archive
// lifecycle events) so they get a dedicated protected tail ring that routine
// DLL/OS-update overflow churn cannot evict.
func isHighSignalUsnRecord(r ntfs.UsnRecord) bool {
	lower := strings.ToLower(strings.TrimSpace(r.FileName))
	if lower == "" {
		return false
	}
	if usnPriorityExactNames[lower] {
		return true
	}
	for _, tok := range usnPriorityNameTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	ext := strings.ToLower(filepath.Ext(lower))
	if r.Reason&(ntfs.UsnReasonRenameOldName|ntfs.UsnReasonRenameNewName) != 0 {
		if usnJunkExts[ext] {
			return false
		}
		for _, tok := range usnJunkNameTokens {
			if strings.Contains(lower, tok) {
				return false
			}
		}
		return true
	}
	if usnTier1Exts[ext] && r.Reason&usnTier1LifecycleReasons != 0 {
		return true
	}
	return false
}

type usnOverflowItem struct {
	seq uint64
	rec ntfs.UsnRecord
}

type usnTailRing struct {
	buf   []usnOverflowItem
	cap   int
	next  int
	count int
}

func newUsnTailRing(cap int) usnTailRing {
	if cap <= 0 {
		return usnTailRing{}
	}
	return usnTailRing{buf: make([]usnOverflowItem, cap), cap: cap}
}

func (r *usnTailRing) push(item usnOverflowItem) (evictedItem usnOverflowItem, evicted bool) {
	if r.cap <= 0 {
		return item, true
	}
	if r.count < r.cap {
		r.buf[r.next] = item
		r.next = (r.next + 1) % r.cap
		r.count++
		return usnOverflowItem{}, false
	}
	evictedItem = r.buf[r.next]
	r.buf[r.next] = item
	r.next = (r.next + 1) % r.cap
	return evictedItem, true
}

func (r *usnTailRing) appendItems(dst []usnOverflowItem) []usnOverflowItem {
	if r.count == 0 {
		return dst
	}
	start := 0
	if r.count == r.cap {
		start = r.next
	}
	for i := 0; i < r.count; i++ {
		dst = append(dst, r.buf[(start+i)%r.cap])
	}
	return dst
}

// usnOverflowReservoir retains the most recent high-priority USN records across
// arbitrarily large enterprise journals in O(maxOverflow) memory. High-signal
// renames and executable/dump/archive lifecycle events enter tier1 (protected
// from routine DLL/OS-update churn in tier2); evicted tier1 items spill into
// tier2 so zero capacity is wasted when tier1 dominates.
type usnOverflowReservoir struct {
	tier1 usnTailRing
	tier2 usnTailRing
}

func newUsnOverflowReservoir(maxOverflow int) *usnOverflowReservoir {
	if maxOverflow <= 0 {
		return &usnOverflowReservoir{}
	}
	tier1Cap := maxOverflow / 3
	if tier1Cap == 0 && maxOverflow >= 3 {
		tier1Cap = 1
	}
	tier2Cap := maxOverflow - tier1Cap
	return &usnOverflowReservoir{
		tier1: newUsnTailRing(tier1Cap),
		tier2: newUsnTailRing(tier2Cap),
	}
}

// add inserts r into the bounded reservoir and reports whether an earlier
// overflow item had to be dropped to maintain the hard memory/event cap.
func (r *usnOverflowReservoir) add(seq uint64, rec ntfs.UsnRecord) bool {
	item := usnOverflowItem{seq: seq, rec: rec}
	if r.tier1.cap > 0 && isHighSignalUsnRecord(rec) {
		old, evicted := r.tier1.push(item)
		if !evicted {
			return false
		}
		if r.tier2.cap > 0 {
			_, evicted2 := r.tier2.push(old)
			return evicted2
		}
		return true
	}
	if r.tier2.cap > 0 {
		_, evicted := r.tier2.push(item)
		return evicted
	}
	_, evicted := r.tier1.push(item)
	return evicted
}

// drain returns all retained overflow records sorted back into original scan
// order so downstream timeline ingestion sees monotonically ordered USNs.
func (r *usnOverflowReservoir) drain() []ntfs.UsnRecord {
	total := r.tier1.count + r.tier2.count
	if total == 0 {
		return nil
	}
	items := make([]usnOverflowItem, 0, total)
	items = r.tier1.appendItems(items)
	items = r.tier2.appendItems(items)
	sort.Slice(items, func(i, j int) bool { return items[i].seq < items[j].seq })
	out := make([]ntfs.UsnRecord, len(items))
	for i, it := range items {
		out[i] = it.rec
	}
	return out
}
