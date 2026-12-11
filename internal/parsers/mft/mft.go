// Package mft turns NTFS $MFT records into normalized filesystem events.
//
// It reads the table via internal/ntfs and emits one event per RECORDED
// TIMESTAMP, not one per file: NTFS keeps four independent times per
// record and each is a separate observation about the file. A single
// "filesystem" event carrying four time fields would be unfilterable and
// unplottable, which is the opposite of what a timeline is for.
//
// # What is asserted, and what is not
//
// These events are statements about the FILESYSTEM's record of a file.
// NTFS records no user, no process and no parent process, so those
// fields are left empty -- inventing them from a path (guessing a user
// from \Users\jdoe\, say) would fabricate forensic facts that the
// evidence does not contain.
//
// Nothing here is a finding. A file existing in the MFT is not
// suspicious; it is the normal state of every file on the volume.
// Detection and correlation consume these events downstream and reach
// their own conclusions.
//
// # Volume
//
// A real $MFT holds hundreds of thousands of records, and four events
// each would overwhelm both the database and the analyst. The parser is
// therefore bounded by an explicit event ceiling and reports, as a
// parser warning, exactly how much of the table it covered. Truncating
// loudly is the honest option; silently emitting a partial timeline
// dressed as a complete one is not.
package mft

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/ntfs"
	"tracefall/internal/parsers"
)

const parserName = "ntfs_mft@1"

// DefaultMaxEvents bounds how many regular filesystem events one $MFT may
// contribute via legacy Parse. At four events per record this covers 5,000
// files; beyond it the parser marks the result truncated and performs a
// bounded priority overflow scan for high-value forensic files across the
// remainder of the table.
const DefaultMaxEvents = 20_000

// DefaultMaxOverflowEvents bounds how many additional high-value security
// priority events legacy Parse (and ParseStream after
// DefaultStreamPriorityThreshold) may emit so late-table credential dumps,
// timestomped entries, and staging artifacts are never silently lost.
const DefaultMaxOverflowEvents = 15_000

// DefaultStreamPriorityThreshold bounds how many baseline events ParseStream
// emits unconditionally before switching into forensic-priority-only overflow
// mode (strictly above DefaultMaxEvents+100 so streaming exceeds legacy Parse).
const DefaultStreamPriorityThreshold = 25_000

// Parser implements parsers.ArtifactParser, parsers.ContentDetector, and
// parsers.StreamingParser.
type Parser struct {
	limits                  ntfs.Limits
	maxEvents               int
	maxOverflowEvents       int
	streamPriorityThreshold int
	// cancelled is consulted between records so a long table can be
	// stopped. Set by WithCancellation; nil means never cancelled.
	cancelled func() bool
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
func (Parser) ArtifactType() string { return model.ArtifactMFT }

// Detect matches the $MFT by name.
//
// Deliberately narrow. "$MFT" is a reserved NTFS metafile name, so a
// file called that is one; matching anything broader -- every file under
// a volume root, say -- would classify ordinary files as the master file
// table and put invented filesystem events on a timeline. Content
// detection catches a table collected under another name.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	return base == "$mft" || base == "$mft.copy0" || base == "mft" ||
		strings.HasSuffix(base, ".mft")
}

// DetectContent identifies an $MFT by the structure of its first record,
// so a table renamed during collection is still found. ntfs.Sniff is
// strict about self-consistency for exactly this reason.
func (Parser) DetectContent(header []byte) bool { return ntfs.Sniff(header) }

// Parse reads one $MFT and emits filesystem events.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	// Pass one: index directories so paths can be reconstructed.
	//
	// Two passes, because a file's parent directory record may appear
	// anywhere in the table -- including after the file itself -- and
	// only directories are retained, which is what keeps the index
	// bounded on a large volume.
	index, err := ntfs.BuildDirectoryIndex(absPath, ntfs.ScanOptions{
		Limits: p.limits, Cancelled: p.cancelled,
	})
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("ntfs: indexing directories: %w", err)
	}

	maxEvents := p.maxEvents
	if maxEvents <= 0 {
		maxEvents = DefaultMaxEvents
	}
	maxOverflow := p.maxOverflowEvents
	if maxOverflow <= 0 {
		maxOverflow = DefaultMaxOverflowEvents
	}

	source := filepath.Base(absPath)
	rr := openResidentReader(absPath, p.limits)
	defer rr.close()
	var out parsers.ParseResult
	var (
		records, skippedSlack, withWarnings int
		regularEmitted, overflowEmitted     int
		truncated                           bool
		warnings                            []string
	)
	reservoir := newOverflowReservoir(maxOverflow)

	serr := ntfs.Scan(absPath, ntfs.ScanOptions{Limits: p.limits, Cancelled: p.cancelled}, func(r ntfs.Record) error {
		records++
		if len(r.Warnings) > 0 {
			withWarnings++
			// Keep a bounded sample: an examiner needs to know warnings
			// occurred and see examples, not read a hundred thousand.
			if len(warnings) < 25 {
				name := "<unnamed>"
				if n, ok := r.BestName(); ok {
					name = n.Name
				}
				warnings = append(warnings,
					fmt.Sprintf("record %d (%s): %s", r.RecordNumber, name, strings.Join(r.Warnings, "; ")))
			}
		}
		// An extension record has no independent identity; its
		// timestamps belong to its base record and emitting them again
		// would double-count the same file.
		if !r.IsBaseRecord() {
			return nil
		}
		name, ok := r.BestName()
		if !ok {
			skippedSlack++
			return nil
		}
		if !r.HasSI || !r.SI.Any() {
			// No usable time means no point on a timeline. The record is
			// counted, not invented.
			skippedSlack++
			return nil
		}
		if regularEmitted >= maxEvents {
			truncated = true
			if r.IsDirectory {
				return nil
			}
			timestomped := isTimestompedMFTRecord(r, name)
			hasMotWURL := r.HostURL != ""
			// Fast prefilter before walking parent directories: only reconstruct
			// full paths for candidate filenames (or timestomped / MotW records)
			// that can match a priority rule.
			if !timestomped && !hasMotWURL && !isPriorityMFTNameCandidate(name.Name) {
				return nil
			}
			fullPath, complete := index.Path(name.ParentRef, name.Name)
			tier := classifyMFTOverflowTier(fullPath, name.Name, timestomped, hasMotWURL, r.DataResident)
			if tier == mftOverflowTierNone {
				return nil
			}
			evCount := countSIEvents(r)
			if evCount == 0 {
				return nil
			}
			reservoir.Offer(overflowItem{
				rec:        r,
				name:       name,
				fullPath:   fullPath,
				complete:   complete,
				tier:       tier,
				recency:    mftRecordRecency(r, name),
				eventCount: evCount,
			})
			return nil
		}

		fullPath, complete := index.Path(name.ParentRef, name.Name)
		preview := rr.extractPreview(r, name.Name)
		events, raw := p.eventsFor(r, name, fullPath, complete, source, preview)
		out.Events = append(out.Events, events...)
		out.Raw = append(out.Raw, raw...)
		regularEmitted += len(events)
		return nil
	})
	if serr != nil {
		return parsers.ParseResult{}, fmt.Errorf("ntfs: %w", serr)
	}

	if survivors, _ := reservoir.Drain(); len(survivors) > 0 {
		for _, item := range survivors {
			preview := rr.extractPreview(item.rec, item.name.Name)
			events, raw := p.eventsFor(item.rec, item.name, item.fullPath, item.complete, source, preview)
			if item.keepEvents < len(events) {
				events = events[:item.keepEvents]
				raw = raw[:item.keepEvents]
			}
			for i := range events {
				events[i].Extra["mft_overflow_priority"] = "true"
			}
			out.Events = append(out.Events, events...)
			out.Raw = append(out.Raw, raw...)
			overflowEmitted += len(events)
		}
	}

	if truncated {
		warnings = append(warnings, fmt.Sprintf(
			"the event ceiling of %d was reached; %d records were read and the timeline covers regular records before that point plus %d high-priority overflow events",
			maxEvents, records, overflowEmitted))
	}
	_ = withWarnings
	if len(warnings) > 0 {
		// Warnings ride on the raw evidence record so they are stored
		// with the collection rather than only logged.
		blob, _ := json.Marshal(map[string]any{
			"parser":                              parserName,
			"source_file":                         source,
			"records_read":                        records,
			"records_with_warnings":               withWarnings,
			"records_without_usable_time_or_name": skippedSlack,
			"truncated":                           truncated,
			"overflow_priority_events":            overflowEmitted,
			"warnings":                            warnings,
		})
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: "mft:parse-report",
			Raw:             string(blob),
		})
	}
	return out, nil
}

// timestampKind pairs an NTFS timestamp with the event type that says
// what it means. Ordered so a file's own history reads chronologically
// in the common case.
type timestampKind struct {
	at        time.Time
	eventType string
	label     string
}

// eventsFor turns one record into up to four events.
func (p Parser) eventsFor(r ntfs.Record, name ntfs.FileName, fullPath string, pathComplete bool, source, residentPreview string) ([]model.Event, []model.RawEvidence) {
	kinds := []timestampKind{
		{r.SI.Created, model.EventFilesystemCreated, "created"},
		{r.SI.Modified, model.EventFilesystemModified, "modified"},
		{r.SI.Changed, model.EventFilesystemChanged, "changed"},
		{r.SI.Accessed, model.EventFilesystemAccessed, "accessed"},
	}

	base := map[string]string{
		"mft_record_number":   strconv.FormatUint(r.RecordNumber, 10),
		"mft_sequence_number": strconv.FormatUint(uint64(r.SequenceNumber), 10),
		// The full file reference, which is what uniquely identifies a
		// file over time -- a record number alone is reused.
		"mft_file_reference":  fmt.Sprintf("%d-%d", r.RecordNumber, r.SequenceNumber),
		"filesystem":          "NTFS",
		"timestamp_source":    "$STANDARD_INFORMATION",
		"file_name":           name.Name,
		"file_name_namespace": ntfs.NamespaceLabel(name.Namespace),
		"parent_mft_record":   strconv.FormatUint(name.ParentRef, 10),
		"allocation_state":    allocationState(r),
		"record_type":         recordType(r),
		"mft_source_file":     source,
	}
	// What this row does and does not show. $STANDARD_INFORMATION times are
	// writable by ordinary software, so they are an observation of what the
	// table says, not proof of when something happened.
	caveat := "These times are the filesystem's own record: $STANDARD_INFORMATION times can be set by software (timestomping), so they are what the table says, not proof of when the event happened; $FILE_NAME times are context for comparison, not separate events."
	if !r.InUse {
		caveat += " This record is marked free (not in use): a free record is not a deletion instant and is not a statement that, or when, the file was removed."
	}
	base["evidence_caveat"] = caveat
	if !pathComplete {
		base["path_resolution"] = "incomplete: the parent directory chain could not be walked to the volume root"
	}
	if r.HardLinkCount > 0 {
		base["hard_link_count"] = strconv.FormatUint(uint64(r.HardLinkCount), 10)
	}
	if r.SizeKnown {
		base["file_size_bytes"] = strconv.FormatUint(r.LogicalSize, 10)
		base["allocated_size_bytes"] = strconv.FormatUint(r.PhysicalSize, 10)
		if r.DataResident {
			base["data_residency"] = "resident (content stored inside the MFT record)"
		} else {
			base["data_residency"] = "non-resident"
		}
	}
	if r.HasAttributeList {
		base["attribute_list"] = "present: this record's attributes overflow into extension records, so its size and name set may be incomplete"
	}
	// $FILE_NAME's own timestamps, carried as CONTEXT rather than as
	// separate events. They are what a $SI comparison is made against;
	// emitting them as four more timeline points would double every
	// file, while dropping them would discard the comparison entirely.
	if name.Times.Any() {
		base["fn_created"] = fmtTime(name.Times.Created)
		base["fn_modified"] = fmtTime(name.Times.Modified)
		base["fn_changed"] = fmtTime(name.Times.Changed)
		base["fn_accessed"] = fmtTime(name.Times.Accessed)
	}
	if len(r.Names) > 1 {
		var others []string
		for _, n := range r.Names {
			if n.Name != name.Name {
				others = append(others, fmt.Sprintf("%s [%s]", n.Name, ntfs.NamespaceLabel(n.Namespace)))
			}
		}
		sort.Strings(others)
		base["other_file_names"] = strings.Join(others, "; ")
	}
	if len(r.ADSNames) > 0 {
		base["ads_streams"] = strings.Join(r.ADSNames, ", ")
	}
	if r.ZoneID != "" {
		base["motw_zone_id"] = r.ZoneID
	}
	if r.HostURL != "" {
		base["motw_host_url"] = r.HostURL
	}
	if r.ReferrerURL != "" {
		base["motw_referrer_url"] = r.ReferrerURL
	}
	if r.HasFileAttributes {
		base["file_attributes_hex"] = fmt.Sprintf("0x%08x", r.FileAttributes)
		if attrs := ntfs.FormatFileAttributes(r.FileAttributes); len(attrs) > 0 {
			base["file_attributes"] = strings.Join(attrs, ", ")
		}
	}
	if rp := r.ReparsePoint; rp != nil {
		base["reparse_attr_offset"] = fmt.Sprintf("0x%x", rp.AttrAbsOffset)
		if !rp.NonResident {
			base["reparse_tag"] = fmt.Sprintf("0x%08x", rp.Tag)
			if rp.TagName != "" {
				base["reparse_tag_name"] = rp.TagName
			}
			if rp.TargetPath != "" {
				base["reparse_target"] = rp.TargetPath
			}
			if d := rp.Dedup; d != nil {
				base["dedup_major_version"] = strconv.Itoa(int(d.MajorVersion))
				base["dedup_minor_version"] = strconv.Itoa(int(d.MinorVersion))
				if d.ChunkStoreGUID != "" {
					base["dedup_chunk_store_guid"] = d.ChunkStoreGUID
				}
				base["dedup_stream_map_container_id"] = fmt.Sprintf("0x%08x", d.StreamMapContainerID)
				base["dedup_stream_map_offset"] = fmt.Sprintf("0x%x", d.StreamMapOffset)
				if d.StreamMapLength > 0 {
					base["dedup_stream_map_length"] = strconv.FormatUint(uint64(d.StreamMapLength), 10)
				}
			}
		}
	}
	if len(r.Warnings) > 0 {
		base["parse_warnings"] = strings.Join(r.Warnings, "; ")
	}

	rawTmpl := buildRecordRaw(r, name, fullPath, pathComplete)
	events := make([]model.Event, 0, 4)
	raws := make([]model.RawEvidence, 0, 4)
	for _, k := range kinds {
		if k.at.IsZero() {
			continue
		}
		extra := make(map[string]string, len(base)+2)
		for key, v := range base {
			extra[key] = v
		}
		extra["timestamp_meaning"] = timestampMeaning(k.label)
		if residentPreview != "" && (k.eventType == model.EventFilesystemCreated || k.eventType == model.EventFilesystemModified) {
			extra["resident_data_preview"] = residentPreview
		}

		ref := fmt.Sprintf("mft:%d-%d:%s", r.RecordNumber, r.SequenceNumber, k.label)
		// ONE raw record per event, keyed by the SAME source reference.
		//
		// The import pairs an event to its raw evidence by this string
		// (see Service.EventProvenance, which resolves through
		// Event.RawEvidenceID). Emitting a single record-level raw and
		// four events pointing at a reference it does not carry left
		// every filesystem event with unresolvable provenance -- the
		// detail panel reported an internal error. The record JSON is
		// therefore repeated per timestamp, exactly as the Prefetch
		// parser repeats a file's detail across its retained runs.
		rawTmpl.EventTimestampField = k.label
		blob, _ := json.Marshal(&rawTmpl)
		raws = append(raws, model.RawEvidence{
			SourceReference: ref,
			Raw:             string(blob),
		})
		ev := model.Event{
			Timestamp:    k.at.UTC(),
			EventType:    k.eventType,
			ArtifactType: model.ArtifactMFT,
			Parser:       parserName,
			// FilePath carries the reconstructed path, matching how the
			// other parsers use the field.
			FilePath: fullPath,
			// Host, User, ProcessName and the rest are deliberately
			// EMPTY. NTFS records none of them, and deriving a user from
			// a path would be a guess presented as evidence.
			//
			// $MFT timestamps are reliable filesystem metadata, but they
			// are also the most commonly forged artifact on a volume --
			// hence 0.8 rather than the 0.9 an execution artifact gets.
			Confidence:      0.8,
			SourceReference: ref,
			Extra:           extra,
		}
		events = append(events, ev)
	}
	return events, raws
}

type mftRawTimes struct {
	Created  string `json:"created,omitempty"`
	Modified string `json:"modified,omitempty"`
	Changed  string `json:"changed,omitempty"`
	Accessed string `json:"accessed,omitempty"`
}

type mftRawFileName struct {
	Name         string `json:"name"`
	Namespace    string `json:"namespace"`
	ParentRecord uint64 `json:"parent_record"`
	Created      string `json:"created,omitempty"`
	Modified     string `json:"modified,omitempty"`
	Changed      string `json:"changed,omitempty"`
	Accessed     string `json:"accessed,omitempty"`
}

type mftRawSize struct {
	Known     bool   `json:"known"`
	Logical   uint64 `json:"logical,omitempty"`
	Allocated uint64 `json:"allocated,omitempty"`
	Resident  bool   `json:"resident,omitempty"`
}

type mftRawReparsePoint struct {
	AttrAbsOffset        string `json:"attr_abs_offset"`
	Tag                  string `json:"tag,omitempty"`
	TagName              string `json:"tag_name,omitempty"`
	TargetPath           string `json:"target_path,omitempty"`
	DedupMajorVersion    uint8  `json:"dedup_major_version,omitempty"`
	DedupMinorVersion    uint8  `json:"dedup_minor_version,omitempty"`
	DedupChunkStoreGUID  string `json:"dedup_chunk_store_guid,omitempty"`
	DedupStreamContainer string `json:"dedup_stream_map_container_id,omitempty"`
	DedupStreamOffset    string `json:"dedup_stream_map_offset,omitempty"`
	DedupStreamLength    uint32 `json:"dedup_stream_map_length,omitempty"`
}

type mftRawRecord struct {
	MFTRecordNumber     uint64              `json:"mft_record_number"`
	MFTSequenceNumber   uint16              `json:"mft_sequence_number"`
	EventTimestampField string              `json:"event_timestamp_field"`
	Path                string              `json:"path"`
	PathComplete        bool                `json:"path_complete"`
	InUse               bool                `json:"in_use"`
	IsDirectory         bool                `json:"is_directory"`
	HardLinkCount       uint16              `json:"hard_link_count"`
	BestName            string              `json:"best_name"`
	StandardInformation mftRawTimes         `json:"standard_information"`
	FileAttributesHex   string              `json:"file_attributes_hex,omitempty"`
	FileAttributes      []string            `json:"file_attributes,omitempty"`
	ReparsePoint        *mftRawReparsePoint `json:"reparse_point,omitempty"`
	FileNames           []mftRawFileName    `json:"file_names"`
	Size                mftRawSize          `json:"size"`
	ADSStreams          []string            `json:"ads_streams,omitempty"`
	MotWZoneID          string              `json:"motw_zone_id,omitempty"`
	MotWHostURL         string              `json:"motw_host_url,omitempty"`
	MotWReferrerURL     string              `json:"motw_referrer_url,omitempty"`
	Warnings            []string            `json:"warnings,omitempty"`
}

// buildRecordRaw constructs the reusable structured raw-evidence record once
// per MFT record; callers set EventTimestampField per emitted timestamp.
func buildRecordRaw(r ntfs.Record, name ntfs.FileName, fullPath string, pathComplete bool) mftRawRecord {
	fns := make([]mftRawFileName, 0, len(r.Names))
	for _, n := range r.Names {
		fns = append(fns, mftRawFileName{
			Name:         n.Name,
			Namespace:    ntfs.NamespaceLabel(n.Namespace),
			ParentRecord: n.ParentRef,
			Created:      fmtTime(n.Times.Created),
			Modified:     fmtTime(n.Times.Modified),
			Changed:      fmtTime(n.Times.Changed),
			Accessed:     fmtTime(n.Times.Accessed),
		})
	}
	var sz mftRawSize
	if r.SizeKnown {
		sz = mftRawSize{
			Known:     true,
			Logical:   r.LogicalSize,
			Allocated: r.PhysicalSize,
			Resident:  r.DataResident,
		}
	}
	var rawRP *mftRawReparsePoint
	if rp := r.ReparsePoint; rp != nil {
		rawRP = &mftRawReparsePoint{
			AttrAbsOffset: fmt.Sprintf("0x%x", rp.AttrAbsOffset),
		}
		if !rp.NonResident {
			rawRP.Tag = fmt.Sprintf("0x%08x", rp.Tag)
			rawRP.TagName = rp.TagName
			rawRP.TargetPath = rp.TargetPath
			if d := rp.Dedup; d != nil {
				rawRP.DedupMajorVersion = d.MajorVersion
				rawRP.DedupMinorVersion = d.MinorVersion
				rawRP.DedupChunkStoreGUID = d.ChunkStoreGUID
				rawRP.DedupStreamContainer = fmt.Sprintf("0x%08x", d.StreamMapContainerID)
				rawRP.DedupStreamOffset = fmt.Sprintf("0x%x", d.StreamMapOffset)
				rawRP.DedupStreamLength = d.StreamMapLength
			}
		}
	}
	var fileAttrsHex string
	var fileAttrs []string
	if r.HasFileAttributes {
		fileAttrsHex = fmt.Sprintf("0x%08x", r.FileAttributes)
		fileAttrs = ntfs.FormatFileAttributes(r.FileAttributes)
	}
	return mftRawRecord{
		MFTRecordNumber:   r.RecordNumber,
		MFTSequenceNumber: r.SequenceNumber,
		Path:              fullPath,
		PathComplete:      pathComplete,
		InUse:             r.InUse,
		IsDirectory:       r.IsDirectory,
		HardLinkCount:     r.HardLinkCount,
		BestName:          name.Name,
		StandardInformation: mftRawTimes{
			Created:  fmtTime(r.SI.Created),
			Modified: fmtTime(r.SI.Modified),
			Changed:  fmtTime(r.SI.Changed),
			Accessed: fmtTime(r.SI.Accessed),
		},
		FileAttributesHex: fileAttrsHex,
		FileAttributes:    fileAttrs,
		ReparsePoint:      rawRP,
		FileNames:         fns,
		Size:              sz,
		ADSStreams:        r.ADSNames,
		MotWZoneID:        r.ZoneID,
		MotWHostURL:       r.HostURL,
		MotWReferrerURL:   r.ReferrerURL,
		Warnings:          r.Warnings,
	}
}

var (
	mftPriorityExactNames = map[string]bool{
		"ntds.dit":        true,
		"sam":             true,
		"system":          true,
		"security":        true,
		"software":        true,
		"ntuser.dat":      true,
		"usrclass.dat":    true,
		"web.config":      true,
		"authorized_keys": true,
		"id_rsa":          true,
		"id_ed25519":      true,
	}
	mftPriorityGlobalExts = map[string]bool{
		".dit":    true,
		".dmp":    true,
		".mdmp":   true,
		".kdbx":   true,
		".pfx":    true,
		".p12":    true,
		".kirbi":  true,
		".ccache": true,
		".evtx":   true,
	}
	mftPriorityStagingExts = map[string]bool{
		".exe":  true,
		".dll":  true,
		".sys":  true,
		".ps1":  true,
		".psm1": true,
		".bat":  true,
		".cmd":  true,
		".vbs":  true,
		".vbe":  true,
		".js":   true,
		".jse":  true,
		".wsf":  true,
		".hta":  true,
		".msi":  true,
		".zip":  true,
		".7z":   true,
		".rar":  true,
		".tar":  true,
		".gz":   true,
		".dit":  true,
		".dmp":  true,
		".lnk":  true,
		".pf":   true,
		".py":   true,
		".sh":   true,
		".jar":  true,
		".war":  true,
		".jsp":  true,
		".aspx": true,
		".asp":  true,
		".php":  true,
		".rdp":  true,
		".ovpn": true,
		".pem":  true,
		".ppk":  true,
		".key":  true,
		".sql":  true,
		".csv":  true,
	}
	mftPriorityStagingDirs = []string{
		`\users\`,
		`\programdata\`,
		`\temp\`,
		`\windows\temp\`,
		`\perflogs\`,
		`\inetpub\`,
		`\$recycle.bin\`,
		`\windows\system32\tasks\`,
		`\windows\tasks\`,
		`\startup\`,
		`\downloads\`,
		`\desktop\`,
		`\tasks\`,
	}
)

// isTimestompedMFTRecord reports whether a non-directory MFT record's
// $STANDARD_INFORMATION creation timestamp is backdated more than 24 hours
// earlier than its $FILE_NAME creation timestamp, a strong timestomping signal.
func isTimestompedMFTRecord(r ntfs.Record, name ntfs.FileName) bool {
	if r.IsDirectory || !r.HasSI || r.SI.Created.IsZero() || name.Times.Created.IsZero() {
		return false
	}
	return r.SI.Created.Before(name.Times.Created.Add(-24 * time.Hour))
}

// isPriorityMFTNameCandidate is a cheap filename-only prefilter run before
// walking parent directories during overflow scanning.
func isPriorityMFTNameCandidate(fileName string) bool {
	lower := strings.ToLower(strings.TrimSpace(fileName))
	if lower == "" {
		return false
	}
	if mftPriorityExactNames[lower] {
		return true
	}
	ext := strings.ToLower(filepath.Ext(lower))
	return mftPriorityGlobalExts[ext] || mftPriorityStagingExts[ext]
}

// isPriorityMFTFile reports whether a non-directory MFT entry should still be
// emitted during a bounded priority overflow scan after maxEvents is reached.
func isPriorityMFTFile(fullPath, fileName string) bool {
	normPath := strings.ToLower(strings.ReplaceAll(fullPath, "/", `\`))
	if strings.Contains(normPath, `\windows\winsxs\`) {
		return false
	}
	lowerName := strings.ToLower(strings.TrimSpace(fileName))
	if lowerName == "" {
		return false
	}
	if mftPriorityExactNames[lowerName] {
		return true
	}
	ext := strings.ToLower(filepath.Ext(lowerName))
	if mftPriorityGlobalExts[ext] {
		return true
	}
	if !mftPriorityStagingExts[ext] {
		return false
	}
	for _, dir := range mftPriorityStagingDirs {
		if strings.Contains(normPath, dir) {
			return true
		}
	}
	return false
}

func allocationState(r ntfs.Record) string {
	if r.InUse {
		return "in use"
	}
	// "Not in use" is what the filesystem records. Whether the file was
	// deleted, or the record was simply never committed, is not
	// something the MFT states -- so neither does this.
	return "not in use (record marked free)"
}

func recordType(r ntfs.Record) string {
	if r.IsDirectory {
		return "directory"
	}
	return "file"
}

func timestampMeaning(label string) string {
	switch label {
	case "created":
		return "$STANDARD_INFORMATION creation time as recorded (the attribute user-level tools can change; not proof of when the file first existed)"
	case "modified":
		return "$STANDARD_INFORMATION modification time as recorded (the attribute user-level tools can change; not proof of when content was last written)"
	case "changed":
		return "$STANDARD_INFORMATION MFT change time (record metadata last changed)"
	case "accessed":
		return "$STANDARD_INFORMATION access time (may be disabled by policy on the volume)"
	}
	return label
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.9999999Z")
}
