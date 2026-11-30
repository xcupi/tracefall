// Package bitsqmgr parses Windows Background Intelligent Transfer Service
// (BITS) persistent queue databases:
//
//   - Windows 10/11 qmgr.db (ESE database containing Jobs and Files tables with
//     serialized binary blobs carrying job metadata, owner SID, NotifyCmdLine,
//     remote URLs, and local destination paths, including defunct unreclaimed
//     ESE records).
//   - Legacy Windows 7/8/Server 2012 qmgr0.dat and qmgr1.dat queue files
//     (bounded UTF-16LE URL/path/SID/command metadata recovery).
//
// Everything is read-only via internal/ese (zero external dependencies).
package bitsqmgr

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/ese"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName     = "bitsqmgr@1"
	maxESEBytes    = 512 << 20 // 512 MiB
	maxLegacyBytes = 32 << 20  // 32 MiB
	maxEmittedJobs = 10_000
	filetimeEpoch  = 116444736000000000
)

var (
	// ErrNotBITSQueue indicates a file lacks a recognizable qmgr.db ESE header
	// or legacy qmgr*.dat structure.
	ErrNotBITSQueue = errors.New("bitsqmgr: unrecognized BITS queue database format")
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactWindowsBITSQmgr }

// Detect matches qmgr.db (Win10/11) and legacy qmgr0.dat / qmgr1.dat by name.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	return base == "qmgr.db" || base == "qmgr0.dat" || base == "qmgr1.dat"
}

// ConfirmContent checks for an ESE signature (qmgr.db) or a binary legacy BITS
// queue file (qmgr0.dat / qmgr1.dat).
func (Parser) ConfirmContent(header []byte) bool {
	if isESEHeader(header) {
		return true
	}
	return looksLikeLegacyQMGR(header)
}

func isESEHeader(h []byte) bool {
	return len(h) >= 8 && bytes.Equal(h[4:8], []byte{0xef, 0xcd, 0xab, 0x89})
}

// Legacy qmgr0.dat/qmgr1.dat files begin with a 16-byte BITS queue header GUID
// (e.g. {9B063547-6A6E-475E-8B84-F3F2E8D86A50} or {84A8182C-18C4-4A43-9072-7C834F0B7C59})
// or binary serialized job records containing UTF-16LE markers.
var legacyQueueHeaderPrefixes = [][]byte{
	// {9B063547-6A6E-475E-8B84-F3F2E8D86A50}
	{0x47, 0x35, 0x06, 0x9b, 0x6e, 0x6a, 0x5e, 0x47, 0x8b, 0x84, 0xf3, 0xf2, 0xe8, 0xd8, 0x6a, 0x50},
	// {84A8182C-18C4-4A43-9072-7C834F0B7C59}
	{0x2c, 0x18, 0xa8, 0x84, 0xc4, 0x18, 0x43, 0x4a, 0x90, 0x72, 0x7c, 0x83, 0x4f, 0x0b, 0x7c, 0x59},
	// Job delimiter {35449438-B102-4069-B096-14F47F84E8A7}
	{0x38, 0x94, 0x44, 0x35, 0x02, 0xb1, 0x69, 0x40, 0xb0, 0x96, 0x14, 0xf4, 0x7f, 0x84, 0xe8, 0xa7},
}

func looksLikeLegacyQMGR(h []byte) bool {
	if len(h) < 32 {
		return false
	}
	for _, pfx := range legacyQueueHeaderPrefixes {
		if bytes.HasPrefix(h, pfx) || bytes.Contains(h, pfx) {
			return true
		}
	}
	// Fallback: binary data with UTF-16LE http(s):// or S-1-5- string.
	if bytes.Contains(h, []byte("h\x00t\x00t\x00p\x00")) || bytes.Contains(h, []byte("S\x00-\x001\x00-\x005\x00-\x00")) {
		return true
	}
	return false
}

// Parse reads a BITS queue database without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses Win10/11 ESE qmgr.db or legacy qmgr0.dat/qmgr1.dat.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	hdr := make([]byte, 512)
	n, _ := io.ReadFull(f, hdr)
	hdr = hdr[:n]

	if isESEHeader(hdr) {
		if st.Size() > maxESEBytes {
			return parsers.ParseResult{}, fmt.Errorf("bitsqmgr: qmgr.db exceeds %d bytes", maxESEBytes)
		}
		return parseESEQmgr(f, st.Size(), filepath.Base(absPath))
	}
	if looksLikeLegacyQMGR(hdr) {
		if st.Size() > maxLegacyBytes {
			return parsers.ParseResult{}, fmt.Errorf("bitsqmgr: legacy qmgr.dat exceeds %d bytes", maxLegacyBytes)
		}
		return parseLegacyQMGR(absPath, filepath.Base(absPath))
	}
	return parsers.ParseResult{}, ErrNotBITSQueue
}

type parsedJob struct {
	id            string
	rawGUID       []byte
	jobName       string
	jobDesc       string
	notifyCmdLine string
	notifyParams  string
	ownerSID      string
	created       time.Time
	modified      time.Time
	defunct       bool
	blob          []byte
}

type parsedFile struct {
	id         string
	rawGUID    []byte
	remoteURL  string
	localPath  string
	tempPath   string
	bytesTotal uint64
	bytesXfer  uint64
	defunct    bool
}

func parseESEQmgr(f *os.File, size int64, sourceName string) (parsers.ParseResult, error) {
	db, err := ese.Open(f, size)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("bitsqmgr: opening ESE database: %w", err)
	}

	jobsTbl := findTable(db, "Jobs")
	filesTbl := findTable(db, "Files")
	if jobsTbl == nil && filesTbl == nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: ESE database lacks Jobs and Files tables", ErrNotBITSQueue)
	}

	filesByID := map[string]*parsedFile{}
	var allFiles []*parsedFile
	if filesTbl != nil {
		_, _ = filesTbl.Scan(func(row ese.Row) error {
			if len(allFiles) >= maxEmittedJobs {
				return nil
			}
			pf := decodeFileRow(row)
			if pf == nil {
				return nil
			}
			allFiles = append(allFiles, pf)
			if pf.id != "" {
				filesByID[pf.id] = pf
			}
			return nil
		})
	}

	var allJobs []*parsedJob
	if jobsTbl != nil {
		_, _ = jobsTbl.Scan(func(row ese.Row) error {
			if len(allJobs) >= maxEmittedJobs {
				return nil
			}
			pj := decodeJobRow(row)
			if pj == nil {
				return nil
			}
			allJobs = append(allJobs, pj)
			return nil
		})
	}

	var out parsers.ParseResult
	matchedFileIDs := map[string]bool{}
	seq := 0

	for _, j := range allJobs {
		if len(out.Events) >= maxEmittedJobs {
			break
		}
		// Match associated Files rows: either identical Id GUID, or file's raw
		// 16-byte GUID embedded inside the job blob.
		var linked []*parsedFile
		if pf, ok := filesByID[j.id]; ok && j.id != "" {
			linked = append(linked, pf)
			matchedFileIDs[pf.id] = true
		} else {
			for _, pf := range allFiles {
				if len(pf.rawGUID) == 16 && bytes.Contains(j.blob, pf.rawGUID) {
					linked = append(linked, pf)
					matchedFileIDs[pf.id] = true
				}
			}
		}

		if len(linked) == 0 {
			seq++
			ev, raw := buildQMGREvent(j, nil, sourceName, seq)
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, raw)
			continue
		}
		for _, pf := range linked {
			if len(out.Events) >= maxEmittedJobs {
				break
			}
			seq++
			ev, raw := buildQMGREvent(j, pf, sourceName, seq)
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, raw)
		}
	}

	// Emit any orphaned Files entries (e.g. when a Job row was overwritten but
	// its Files row survived in the ESE B+tree).
	for _, pf := range allFiles {
		if len(out.Events) >= maxEmittedJobs {
			break
		}
		if matchedFileIDs[pf.id] {
			continue
		}
		seq++
		ev, raw := buildQMGREvent(nil, pf, sourceName, seq)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, raw)
	}

	return out, nil
}

func decodeJobRow(row ese.Row) *parsedJob {
	idVal, _ := row.Get("Id")
	blobVal, hasBlob := row.Get("Blob")
	if !hasBlob || blobVal.Null || len(blobVal.Raw) < 16 {
		return nil
	}
	pj := &parsedJob{
		id:      formatGUID(idVal.Raw),
		rawGUID: append([]byte(nil), idVal.Raw...),
		defunct: row.Defunct,
		blob:    blobVal.Raw,
	}

	// Extract length-prefixed UTF-16LE strings from Jobs.Blob.
	// Standard Win10/11 Jobs.Blob encodes JobName, JobDesc, NotifyCmdLine,
	// NotifyParams, OwnerSID as uint32-char-count-prefixed UTF-16LE strings.
	strs := extractLengthPrefixedUTF16(blobVal.Raw, 24)
	classifyJobStrings(pj, strs)

	// Fallback scan for S-1-5-* SID if not captured via length-prefixed walk.
	if pj.ownerSID == "" {
		pj.ownerSID = findUTF16SID(blobVal.Raw)
	}
	// Extract plausible Windows FILETIME timestamps (CreationTime / ModTime).
	times := findPlausibleFiletimes(blobVal.Raw, 6)
	if len(times) >= 1 {
		pj.created = times[0]
	}
	if len(times) >= 2 {
		pj.modified = times[1]
	}
	return pj
}

func decodeFileRow(row ese.Row) *parsedFile {
	idVal, _ := row.Get("Id")
	blobVal, hasBlob := row.Get("Blob")
	if !hasBlob || blobVal.Null || len(blobVal.Raw) < 16 {
		return nil
	}
	pf := &parsedFile{
		id:      formatGUID(idVal.Raw),
		rawGUID: append([]byte(nil), idVal.Raw...),
		defunct: row.Defunct,
	}
	strs := extractLengthPrefixedUTF16(blobVal.Raw, 16)
	if len(strs) == 0 {
		strs = scanUTF16Strings(blobVal.Raw, 16)
	}
	for _, s := range strs {
		lower := strings.ToLower(s)
		switch {
		case pf.remoteURL == "" && (strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "ftp://")):
			pf.remoteURL = clip(s, 1024)
		case pf.tempPath == "" && (strings.Contains(lower, `\bit`) && strings.HasSuffix(lower, ".tmp")):
			pf.tempPath = clip(s, 1024)
		case pf.localPath == "" && isWindowsPath(s):
			pf.localPath = clip(s, 1024)
		}
	}
	if pf.remoteURL == "" && pf.localPath == "" && pf.tempPath == "" {
		return nil
	}
	return pf
}

func classifyJobStrings(pj *parsedJob, strs []string) {
	// First pick out explicit SIDs and executable/command-line strings.
	var remaining []string
	for _, s := range strs {
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "S-1-5-") || strings.HasPrefix(trimmed, "S-1-1-") {
			if pj.ownerSID == "" {
				pj.ownerSID = clip(trimmed, 128)
			}
			continue
		}
		remaining = append(remaining, trimmed)
	}
	// Positional heuristic matching Windows BITS Jobs.Blob order:
	// [0] JobName, [1] JobDescription (optional), [2] NotifyCmdLine (exe/path), [3] NotifyParams.
	for i, s := range remaining {
		if pj.notifyCmdLine == "" && looksLikeNotifyCmdLine(s) {
			pj.notifyCmdLine = clip(s, 1024)
			if i+1 < len(remaining) && !looksLikeNotifyCmdLine(remaining[i+1]) && !strings.HasPrefix(remaining[i+1], "S-1-") {
				pj.notifyParams = clip(remaining[i+1], 1024)
			}
			continue
		}
		if pj.jobName == "" {
			pj.jobName = clip(s, 256)
		} else if pj.jobDesc == "" && s != pj.notifyParams {
			pj.jobDesc = clip(s, 512)
		}
	}
}

func looksLikeNotifyCmdLine(s string) bool {
	lower := strings.ToLower(strings.Trim(strings.TrimSpace(s), `"`))
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return false
	}
	if isWindowsPath(lower) {
		for _, ext := range []string{".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".com", ".scr", ".msc", ".dll"} {
			if strings.Contains(lower, ext) {
				return true
			}
		}
	}
	for _, bin := range []string{"cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "certutil.exe"} {
		if strings.Contains(lower, bin) {
			return true
		}
	}
	return false
}

func buildQMGREvent(j *parsedJob, pf *parsedFile, sourceName string, seq int) (model.Event, model.RawEvidence) {
	var ts time.Time
	extra := map[string]string{
		"bits_source":      "qmgr_db",
		"qmgr_source_file": sourceName,
		"evidence_meaning": "Persistent Windows BITS queue record recovered from qmgr.db; records configured transfer URLs, local destination paths, owner SID, and NotifyCmdLine persistence commands.",
	}

	var jobID, jobName, ownerSID, notifyCmd, notifyParams, remoteURL, localPath, tempPath string
	defunct := false
	if j != nil {
		jobID = j.id
		jobName = j.jobName
		ownerSID = j.ownerSID
		notifyCmd = j.notifyCmdLine
		notifyParams = j.notifyParams
		defunct = j.defunct
		if !j.created.IsZero() {
			ts = j.created
			extra["creation_time"] = j.created.UTC().Format(time.RFC3339)
		}
		if !j.modified.IsZero() {
			if ts.IsZero() {
				ts = j.modified
			}
			extra["modification_time"] = j.modified.UTC().Format(time.RFC3339)
		}
	}
	if pf != nil {
		if jobID == "" {
			jobID = pf.id
		}
		remoteURL = pf.remoteURL
		localPath = pf.localPath
		tempPath = pf.tempPath
		if pf.defunct {
			defunct = true
		}
	}

	setIf := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			extra[k] = v
		}
	}
	setIf("job_id", jobID)
	setIf("job_name", jobName)
	setIf("owner_sid", ownerSID)
	setIf("notify_cmdline", notifyCmd)
	setIf("notify_params", notifyParams)
	setIf("remote_url", remoteURL)
	setIf("local_path", localPath)
	setIf("temp_path", tempPath)
	if defunct {
		extra["ese_record_state"] = "deleted_unreclaimed"
	}
	extra["timestamp_known"] = strconv.FormatBool(!ts.IsZero())

	cmdLine := notifyCmd
	if cmdLine != "" && notifyParams != "" {
		cmdLine = cmdLine + " " + notifyParams
	}

	ref := fmt.Sprintf("bitsqmgr:%s:%d", sourceName, seq)
	ev := model.Event{
		Timestamp:       ts,
		EventType:       model.EventBITSTransfer,
		CommandLine:     cmdLine,
		FilePath:        firstNonEmpty(localPath, tempPath, remoteURL),
		NetworkDest:     remoteURL,
		ArtifactType:    model.ArtifactWindowsBITSQmgr,
		Parser:          parserName,
		Confidence:      0.9,
		SourceReference: ref,
		Extra:           extra,
	}

	rawBlob, _ := json.Marshal(map[string]any{
		"source_file":    sourceName,
		"bits_source":    "qmgr_db",
		"job_id":         jobID,
		"job_name":       jobName,
		"owner_sid":      ownerSID,
		"notify_cmdline": notifyCmd,
		"notify_params":  notifyParams,
		"remote_url":     remoteURL,
		"local_path":     localPath,
		"temp_path":      tempPath,
		"defunct":        defunct,
	})
	return ev, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)}
}

// parseLegacyQMGR recovers UTF-16LE URLs, local destination paths, owner SIDs,
// and NotifyCmdLine values from legacy Windows 7/8 qmgr0.dat / qmgr1.dat files.
func parseLegacyQMGR(absPath, sourceName string) (parsers.ParseResult, error) {
	data, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	strs := scanUTF16Strings(data, 4096)
	var out parsers.ParseResult
	var curURL, curLocal, curSID, curNotify string
	seq := 0

	flush := func() {
		if curURL == "" && curLocal == "" && curNotify == "" {
			return
		}
		if len(out.Events) >= maxEmittedJobs {
			return
		}
		seq++
		extra := map[string]string{
			"bits_source":      "qmgr_dat",
			"qmgr_source_file": sourceName,
			"timestamp_known":  "false",
			"evidence_meaning": "Legacy Windows BITS queue record (qmgr0.dat/qmgr1.dat) recovered from serialized UTF-16LE metadata.",
		}
		if curURL != "" {
			extra["remote_url"] = curURL
		}
		if curLocal != "" {
			extra["local_path"] = curLocal
		}
		if curSID != "" {
			extra["owner_sid"] = curSID
		}
		if curNotify != "" {
			extra["notify_cmdline"] = curNotify
		}
		ref := fmt.Sprintf("bitsqmgr:%s:%d", sourceName, seq)
		ev := model.Event{
			EventType:       model.EventBITSTransfer,
			CommandLine:     curNotify,
			FilePath:        firstNonEmpty(curLocal, curURL),
			NetworkDest:     curURL,
			ArtifactType:    model.ArtifactWindowsBITSQmgr,
			Parser:          parserName,
			Confidence:      0.8,
			SourceReference: ref,
			Extra:           extra,
		}
		rawBlob, _ := json.Marshal(extra)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawBlob)})
		curURL, curLocal, curSID, curNotify = "", "", "", ""
	}

	for _, s := range strs {
		lower := strings.ToLower(s)
		switch {
		case strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://"):
			if curURL != "" {
				flush()
			}
			curURL = clip(s, 1024)
		case strings.HasPrefix(s, "S-1-5-"):
			curSID = clip(s, 128)
		case looksLikeNotifyCmdLine(s):
			if curNotify == "" && curLocal != "" {
				curNotify = clip(s, 1024)
			} else if curLocal == "" {
				curLocal = clip(s, 1024)
			} else {
				curNotify = clip(s, 1024)
			}
		case isWindowsPath(s):
			if curLocal == "" {
				curLocal = clip(s, 1024)
			}
		}
	}
	flush()
	return out, nil
}

func findTable(db *ese.DB, name string) *ese.Table {
	for _, t := range db.Tables() {
		if strings.EqualFold(t.Name, name) {
			return t
		}
	}
	return nil
}

func formatGUID(b []byte) string {
	if len(b) < 16 {
		if len(b) == 0 {
			return ""
		}
		return hex.EncodeToString(b)
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15])
}

// extractLengthPrefixedUTF16 walks a serialized BITS blob looking for
// uint32(charCount) followed by charCount UTF-16LE code units ending in NUL.
func extractLengthPrefixedUTF16(blob []byte, maxCount int) []string {
	var out []string
	seen := map[string]bool{}
	for off := 0; off+8 <= len(blob) && len(out) < maxCount; off++ {
		charCount := binary.LittleEndian.Uint32(blob[off : off+4])
		if charCount < 3 || charCount > 1024 {
			continue
		}
		byteLen := int(charCount) * 2
		start := off + 4
		end := start + byteLen
		if end > len(blob) {
			continue
		}
		// Must terminate with UTF-16LE NUL (0x0000).
		if blob[end-2] != 0 || blob[end-1] != 0 {
			continue
		}
		s, ok := decodePrintableUTF16LE(blob[start : end-2])
		if !ok || len(s) < 2 {
			continue
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
		off = end - 1
	}
	return out
}

func scanUTF16Strings(data []byte, maxCount int) []string {
	var out []string
	seen := map[string]bool{}
	for i := 0; i+8 <= len(data) && len(out) < maxCount; i++ {
		if data[i] < 0x20 || data[i] > 0x7E || data[i+1] != 0 {
			continue
		}
		j := i
		for j+1 < len(data) && data[j] >= 0x20 && data[j] <= 0x7E && data[j+1] == 0 && (j-i) < 2048 {
			j += 2
		}
		charLen := (j - i) / 2
		if charLen >= 6 {
			s, ok := decodePrintableUTF16LE(data[i:j])
			if ok && !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
			i = j
		}
	}
	return out
}

func decodePrintableUTF16LE(b []byte) (string, bool) {
	if len(b) == 0 || len(b)%2 != 0 {
		return "", false
	}
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.LittleEndian.Uint16(b[i : i+2])
		if c == 0 {
			return "", false
		}
		if c < 0x20 || (c >= 0x7F && c < 0xA0) {
			return "", false
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u)), true
}

func findUTF16SID(blob []byte) string {
	marker := []byte("S\x00-\x001\x00-\x005\x00-\x00")
	idx := bytes.Index(blob, marker)
	if idx < 0 {
		return ""
	}
	end := idx
	for end+1 < len(blob) && (end-idx) < 256 {
		c := binary.LittleEndian.Uint16(blob[end : end+2])
		if !((c >= '0' && c <= '9') || c == '-' || c == 'S') {
			break
		}
		end += 2
	}
	s, ok := decodePrintableUTF16LE(blob[idx:end])
	if !ok {
		return ""
	}
	return s
}

func findPlausibleFiletimes(blob []byte, maxCount int) []time.Time {
	// 2005-01-01 to 2040-01-01 in Windows FILETIME ticks.
	const (
		minFT uint64 = 127490112000000000
		maxFT uint64 = 138534624000000000
	)
	var out []time.Time
	for off := 0; off+8 <= len(blob) && len(out) < maxCount; off += 4 {
		ft := binary.LittleEndian.Uint64(blob[off : off+8])
		if ft >= minFT && ft <= maxFT {
			if t, ok := ese.FileTime(int64(ft)); ok {
				out = append(out, t)
				off += 4 // skip overlapping second half
			}
		}
	}
	return out
}

func isWindowsPath(s string) bool {
	if len(s) >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' && s[2] == '\\' {
		return true
	}
	return strings.HasPrefix(s, `\\`) && len(s) > 4
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}
