// Package notepadpp parses Notepad++ session state (session.xml), user
// configuration history (config.xml), and unsaved backup buffer files under
// Notepad++\backup\.
//
// # Forensic value
//
// Analysts and threat actors routinely paste scripts, credentials, notes, or
// command snippets into Notepad++ tabs without saving them to disk. Notepad++
// automatically snapshots unsaved buffers under
// Users\<user>\AppData\Roaming\Notepad++\backup\<name>@YYYY-MM-DD_HHMMSS and
// tracks open tabs in session.xml alongside recent files and Find/Replace
// history in config.xml.
//
// # Timestamp semantics
//
//   - session.xml: originalFileLastModifTimestamp (+ optional
//     originalFileLastModifTimestampHigh) records the underlying file's UTC
//     modification time (Windows FILETIME split into low/high 32-bit unsigned
//     values, or Unix epoch seconds on legacy builds).
//   - config.xml: records no per-entry timestamps; events are undated.
//   - backup/*: filename suffix @YYYY-MM-DD_HHMMSS records the host's local
//     wall-clock time with no zone offset. When ParseContext.TimeBasis is
//     supplied (from a collection's SYSTEM hive), it is converted to UTC using
//     that single fixed offset; otherwise the event stays undated with the
//     exact local wall-clock reading preserved in Extra["local_time_recorded"]
//     and Extra["backup_timestamp"].
package notepadpp

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName          = "notepadpp@1"
	maxXMLBytes         = 16 << 20 // 16 MiB cap for session.xml / config.xml
	maxBackupReadBytes  = 4 << 20  // read up to 4 MiB of a backup file for hashing & preview
	maxPreviewChars     = 2048     // bounded UTF-8 text preview stored in Extra["content_preview"]
	maxEntriesPerConfig = 10000
)

var (
	// ErrNotNotepadPP means an XML file lacks the <NotepadPlus> root element.
	ErrNotNotepadPP = errors.New("notepadpp: XML file is not a Notepad++ configuration/session file")
	// ErrTooLarge means the file exceeds the configured safety limit.
	ErrTooLarge = errors.New("notepadpp: file exceeds maximum supported size")
)

var backupTimestampRe = regexp.MustCompile(`^(.*)@(\d{4})-(\d{2})-(\d{2})_(\d{2})(\d{2})(\d{2})$`)

// Parser implements parsers.ArtifactParser and parsers.ContextualParser.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactNotepadPP }

// Detect matches session.xml, config.xml, and backup files under a Notepad++
// directory (case-insensitive).
func (Parser) Detect(relPath string) bool {
	kind := classifyPath(relPath)
	return kind != fileKindNone
}

type fileKind int

const (
	fileKindNone fileKind = iota
	fileKindSessionXML
	fileKindConfigXML
	fileKindBackup
)

func classifyPath(p string) fileKind {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	parts := strings.Split(norm, "/")
	nppIdx := -1
	for i, seg := range parts {
		if seg == "notepad++" {
			nppIdx = i
			break
		}
	}
	if nppIdx < 0 || nppIdx >= len(parts)-1 {
		return fileKindNone
	}
	rest := parts[nppIdx+1:]
	base := rest[len(rest)-1]
	if base == "" {
		return fileKindNone
	}
	// Ignore OS folder metadata files.
	switch base {
	case "desktop.ini", "thumbs.db", ".ds_store":
		return fileKindNone
	}
	if len(rest) == 1 {
		switch base {
		case "session.xml":
			return fileKindSessionXML
		case "config.xml":
			return fileKindConfigXML
		}
		return fileKindNone
	}
	if rest[0] == "backup" && len(rest) >= 2 {
		return fileKindBackup
	}
	return fileKindNone
}

// Parse parses a Notepad++ artifact file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses session.xml, config.xml, or a backup buffer file
// using the evidence-relative path for classification and user attribution.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	kind := classifyPath(ctx.EvidencePath)
	if kind == fileKindNone {
		kind = classifyPath(absPath)
	}
	if kind == fileKindNone {
		base := strings.ToLower(filepath.Base(absPath))
		switch base {
		case "session.xml":
			kind = fileKindSessionXML
		case "config.xml":
			kind = fileKindConfigXML
		default:
			kind = fileKindBackup
		}
	}

	user := normalize.UserFromEvidencePath(ctx.EvidencePath)
	if user == "" {
		user = normalize.UserFromEvidencePath(absPath)
	}

	switch kind {
	case fileKindSessionXML:
		return p.parseSessionXML(absPath, user)
	case fileKindConfigXML:
		return p.parseConfigXML(absPath, user)
	default:
		return p.parseBackupFile(absPath, ctx, user)
	}
}

// ---------- session.xml ----------

type nppSessionDoc struct {
	XMLName xml.Name       `xml:"NotepadPlus"`
	Session nppSessionNode `xml:"Session"`
}

type nppSessionNode struct {
	ActiveView string          `xml:"activeView,attr"`
	MainView   nppSessionView  `xml:"mainView"`
	SubView    nppSessionView  `xml:"subView"`
	DirectFile []nppSessionTab `xml:"File"`
}

type nppSessionView struct {
	ActiveIndex string          `xml:"activeIndex,attr"`
	Files       []nppSessionTab `xml:"File"`
}

type nppSessionTab struct {
	Filename        string `xml:"filename,attr"`
	BackupFilePath  string `xml:"backupFilePath,attr"`
	Lang            string `xml:"lang,attr"`
	Encoding        string `xml:"encoding,attr"`
	OrigModLow      string `xml:"originalFileLastModifTimestamp,attr"`
	OrigModHigh     string `xml:"originalFileLastModifTimestampHigh,attr"`
	FirstVisible    string `xml:"firstVisibleLine,attr"`
	UserReadOnly    string `xml:"userReadOnly,attr"`
	MapFirstVisible string `xml:"mapFirstVisibleDisplayLine,attr"`
}

func (p Parser) parseSessionXML(absPath, user string) (parsers.ParseResult, error) {
	data, err := readBoundedFile(absPath, maxXMLBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	var doc nppSessionDoc
	if err := xml.Unmarshal(data, &doc); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("notepadpp: parsing session.xml: %w", err)
	}
	if !strings.EqualFold(doc.XMLName.Local, "NotepadPlus") {
		return parsers.ParseResult{}, ErrNotNotepadPP
	}

	sourceName := filepath.Base(absPath)
	cov := &model.ParseCoverage{}
	out := parsers.ParseResult{Coverage: cov}

	addTabs := func(viewName string, tabs []nppSessionTab) {
		for i, tab := range tabs {
			if cov.RecordsRead >= maxEntriesPerConfig {
				cov.LimitReached = true
				return
			}
			fname := strings.TrimSpace(tab.Filename)
			bpath := strings.TrimSpace(tab.BackupFilePath)
			if fname == "" && bpath == "" {
				continue
			}
			cov.RecordsRead++
			ts, basis := decodeSessionTimestamp(tab.OrigModLow, tab.OrigModHigh)
			if ts.IsZero() {
				cov.Undated++
			}
			ref := fmt.Sprintf("session:%s:%d", viewName, i)
			extra := map[string]string{
				"source_file":     sourceName,
				"entry_kind":      "session_tab",
				"view":            viewName,
				"timestamp_basis": basis,
				"evidence_meaning": "Notepad++ session.xml recorded this open editor tab at the time the session was last saved. " +
					"The timestamp, when present, is originalFileLastModifTimestamp of the file on disk rather than when the user edited the tab.",
				"limitations": "Session state snapshot only; tabs closed before the last Notepad++ exit do not appear.",
			}
			if bpath != "" {
				extra["backup_path"] = bpath
			}
			if lang := strings.TrimSpace(tab.Lang); lang != "" {
				extra["language"] = lang
			}
			if enc := strings.TrimSpace(tab.Encoding); enc != "" {
				extra["encoding"] = enc
			}
			if tab.OrigModLow != "" {
				extra["original_file_mtime_raw"] = tab.OrigModLow
			}
			if tab.OrigModHigh != "" {
				extra["original_file_mtime_high_raw"] = tab.OrigModHigh
			}

			ev := model.Event{
				Timestamp:       ts,
				User:            user,
				EventType:       model.EventEditorSession,
				Provider:        "Notepad++",
				FilePath:        firstNonEmpty(fname, bpath),
				ArtifactType:    model.ArtifactNotepadPP,
				Parser:          parserName,
				Confidence:      1.0,
				SourceReference: ref,
				Extra:           extra,
			}
			rawJSON, _ := json.Marshal(map[string]any{
				"source_file":                         sourceName,
				"entry_kind":                          "session_tab",
				"view":                                viewName,
				"filename":                            fname,
				"backup_file_path":                    bpath,
				"lang":                                tab.Lang,
				"encoding":                            tab.Encoding,
				"original_file_last_modif_timestamp":  tab.OrigModLow,
				"original_file_last_modif_ts_high":    tab.OrigModHigh,
				"decoded_original_file_mtime_utc_iso": formatTimeOrEmpty(ts),
			})
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
			cov.Mapped++
		}
	}

	addTabs("mainView", doc.Session.MainView.Files)
	addTabs("subView", doc.Session.SubView.Files)
	addTabs("session", doc.Session.DirectFile)

	if len(out.Events) == 0 {
		rawJSON, _ := json.Marshal(map[string]any{
			"source_file": sourceName,
			"entry_kind":  "session_empty",
			"tabs":        0,
		})
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: "session:empty", Raw: string(rawJSON)})
	}
	return out, nil
}

func decodeSessionTimestamp(lowStr, highStr string) (time.Time, string) {
	lowStr = strings.TrimSpace(lowStr)
	highStr = strings.TrimSpace(highStr)
	if highStr != "" && highStr != "0" {
		high, herr := strconv.ParseUint(highStr, 10, 32)
		if herr == nil && high > 0 {
			if low32, ok := parseFiletimeLow32(lowStr); ok {
				ft := (high << 32) | uint64(low32)
				if t := filetimeToUTC(ft); !t.IsZero() {
					return t, "Windows FILETIME (UTC) originalFileLastModifTimestamp"
				}
			}
		}
	}
	if lowStr == "" || lowStr == "0" {
		return time.Time{}, "not_recorded"
	}
	// Legacy Notepad++ builds store Unix epoch seconds directly in originalFileLastModifTimestamp.
	if low, err := strconv.ParseUint(lowStr, 10, 64); err == nil && low >= 946684800 && low <= 4102444800 {
		return time.Unix(int64(low), 0).UTC(), "Unix epoch seconds (UTC) originalFileLastModifTimestamp"
	}
	return time.Time{}, "not_recorded"
}

// parseFiletimeLow32 parses the low 32-bit FILETIME word from Notepad++
// session.xml. Notepad++ serializes dwLowDateTime as a signed 32-bit decimal
// integer (so bit-31 values appear negative, e.g. -1354503710), while other
// exports emit unsigned 32-bit decimals. Both are validated against 32-bit
// bounds and converted to their exact uint32 bit pattern.
func parseFiletimeLow32(s string) (uint32, bool) {
	if s == "" {
		return 0, false
	}
	if strings.HasPrefix(s, "-") {
		v, err := strconv.ParseInt(s, 10, 32)
		if err != nil {
			return 0, false
		}
		return uint32(int32(v)), true
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func filetimeToUTC(ft uint64) time.Time {
	const ticksPerSecond = 10_000_000
	const epochDeltaTicks = 116_444_736_000_000_000
	if ft <= epochDeltaTicks {
		return time.Time{}
	}
	unixTicks := ft - epochDeltaTicks
	sec := int64(unixTicks / ticksPerSecond)
	nsec := int64((unixTicks % ticksPerSecond) * 100)
	t := time.Unix(sec, nsec).UTC()
	if t.Year() < 1970 || t.Year() > 2200 {
		return time.Time{}
	}
	return t
}

// ---------- config.xml ----------

type nppConfigDoc struct {
	XMLName     xml.Name       `xml:"NotepadPlus"`
	FindHistory nppFindHistory `xml:"FindHistory"`
	History     nppRecentFiles `xml:"History"`
}

type nppFindHistory struct {
	Finds    []nppNamedAttr `xml:"Find"`
	Replaces []nppNamedAttr `xml:"Replace"`
	Paths    []nppNamedAttr `xml:"Path"`
}

type nppNamedAttr struct {
	Name string `xml:"name,attr"`
}

type nppRecentFiles struct {
	Files []nppHistoryFile `xml:"File"`
}

type nppHistoryFile struct {
	Filename string `xml:"filename,attr"`
}

func (p Parser) parseConfigXML(absPath, user string) (parsers.ParseResult, error) {
	data, err := readBoundedFile(absPath, maxXMLBytes)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	var doc nppConfigDoc
	if err := xml.Unmarshal(data, &doc); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("notepadpp: parsing config.xml: %w", err)
	}
	if !strings.EqualFold(doc.XMLName.Local, "NotepadPlus") {
		return parsers.ParseResult{}, ErrNotNotepadPP
	}

	sourceName := filepath.Base(absPath)
	cov := &model.ParseCoverage{}
	out := parsers.ParseResult{Coverage: cov}

	emit := func(ref, entryKind, filePath, searchTerm, meaning string) {
		if cov.RecordsRead >= maxEntriesPerConfig {
			cov.LimitReached = true
			return
		}
		cov.RecordsRead++
		cov.Undated++
		extra := map[string]string{
			"source_file":      sourceName,
			"entry_kind":       entryKind,
			"timestamp_basis":  "not_recorded",
			"evidence_meaning": meaning,
			"limitations":      "Notepad++ config.xml records history entries without per-entry timestamps.",
		}
		if searchTerm != "" {
			extra["search_term"] = truncateRunes(searchTerm, 512)
		}
		ev := model.Event{
			User:            user,
			EventType:       model.EventEditorSession,
			Provider:        "Notepad++",
			FilePath:        filePath,
			ArtifactType:    model.ArtifactNotepadPP,
			Parser:          parserName,
			Confidence:      1.0,
			SourceReference: ref,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"source_file": sourceName,
			"entry_kind":  entryKind,
			"file_path":   filePath,
			"search_term": searchTerm,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
		cov.Mapped++
	}

	for i, f := range doc.History.Files {
		fname := strings.TrimSpace(f.Filename)
		if fname == "" {
			continue
		}
		emit(
			fmt.Sprintf("config:history:%d", i),
			"recent_file",
			fname,
			"",
			"Notepad++ config.xml <History> recorded this recently opened file path.",
		)
	}
	for i, f := range doc.FindHistory.Finds {
		term := strings.TrimSpace(f.Name)
		if term == "" {
			continue
		}
		emit(
			fmt.Sprintf("config:find:%d", i),
			"find_history",
			"",
			term,
			"Notepad++ config.xml <FindHistory> recorded this user search query.",
		)
	}
	for i, r := range doc.FindHistory.Replaces {
		term := strings.TrimSpace(r.Name)
		if term == "" {
			continue
		}
		emit(
			fmt.Sprintf("config:replace:%d", i),
			"replace_history",
			"",
			term,
			"Notepad++ config.xml <FindHistory> recorded this user find-and-replace string.",
		)
	}
	for i, d := range doc.FindHistory.Paths {
		dir := strings.TrimSpace(d.Name)
		if dir == "" {
			continue
		}
		emit(
			fmt.Sprintf("config:find_path:%d", i),
			"find_path",
			dir,
			"",
			"Notepad++ config.xml <FindHistory> recorded this directory searched via Find in Files.",
		)
	}

	if len(out.Events) == 0 {
		rawJSON, _ := json.Marshal(map[string]any{
			"source_file": sourceName,
			"entry_kind":  "config_empty",
		})
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: "config:empty", Raw: string(rawJSON)})
	}
	return out, nil
}

// ---------- backup/* ----------

func (p Parser) parseBackupFile(absPath string, ctx parsers.ParseContext, user string) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	base := filepath.Base(absPath)
	origName, localTimeStr, localWallTime, hasBackupTS := parseBackupFilename(base)

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	// Read bounded prefix for preview + SHA-256 of bounded read.
	buf, err := io.ReadAll(io.LimitReader(f, maxBackupReadBytes))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	sum := sha256.Sum256(buf)
	contentSHA256 := hex.EncodeToString(sum[:])

	preview, previewTruncated, isBinary := decodeBoundedTextPreview(buf, maxPreviewChars)
	if info.Size() > int64(len(buf)) {
		previewTruncated = true
	}

	cov := &model.ParseCoverage{RecordsRead: 1, Mapped: 1}
	var ts time.Time
	extra := map[string]string{
		"source_file":     base,
		"entry_kind":      "unsaved_backup",
		"file_name":       origName,
		"file_size_bytes": strconv.FormatInt(info.Size(), 10),
		"content_sha256":  contentSHA256,
		"evidence_meaning": "Notepad++ automatic backup buffer file capturing unsaved or periodically snapshotted editor content. " +
			"The preview holds up to 2048 characters of UTF-8 text from the backup buffer.",
		"limitations": "Backup filename timestamps reflect host local wall-clock time without a time zone offset unless converted via a collection SYSTEM hive TimeBasis.",
	}
	if ctx.EvidencePath != "" {
		extra["backup_path"] = ctx.EvidencePath
	} else {
		extra["backup_path"] = base
	}
	if preview != "" {
		extra["content_preview"] = preview
	}
	if previewTruncated {
		extra["content_preview_truncated"] = "true"
	}
	if isBinary {
		extra["content_binary"] = "true"
	}

	if hasBackupTS {
		extra["backup_timestamp"] = localTimeStr
		extra["local_time_recorded"] = localTimeStr
		if ctx.TimeBasis != nil {
			ts = localWallTime.Add(time.Duration(ctx.TimeBasis.ActiveBiasMinutes) * time.Minute).UTC()
			extra["timestamp_basis"] = fmt.Sprintf("SYSTEM hive TimeZoneInformation fixed offset (%d min applied to local backup filename timestamp)", ctx.TimeBasis.ActiveBiasMinutes)
		} else {
			cov.Undated = 1
			extra["timestamp_basis"] = "local_wall_clock_no_zone"
		}
	} else {
		cov.Undated = 1
		extra["timestamp_basis"] = "not_recorded"
	}

	ref := "backup:" + base
	ev := model.Event{
		Timestamp:       ts,
		User:            user,
		EventType:       model.EventEditorSession,
		Provider:        "Notepad++",
		FilePath:        origName,
		ArtifactType:    model.ArtifactNotepadPP,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: ref,
		Extra:           extra,
	}

	rawJSON, _ := json.Marshal(map[string]any{
		"source_file":       base,
		"entry_kind":        "unsaved_backup",
		"original_name":     origName,
		"backup_timestamp":  localTimeStr,
		"file_size_bytes":   info.Size(),
		"content_sha256":    contentSHA256,
		"content_binary":    isBinary,
		"content_preview":   preview,
		"preview_truncated": previewTruncated,
	})

	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw:      []model.RawEvidence{{SourceReference: ref, Raw: string(rawJSON)}},
	}, nil
}

func parseBackupFilename(base string) (origName, localStr string, wallUTC time.Time, ok bool) {
	m := backupTimestampRe.FindStringSubmatch(base)
	if len(m) != 8 {
		return base, "", time.Time{}, false
	}
	orig := strings.TrimSpace(m[1])
	if orig == "" {
		orig = base
	}
	year, _ := strconv.Atoi(m[2])
	month, _ := strconv.Atoi(m[3])
	day, _ := strconv.Atoi(m[4])
	hour, _ := strconv.Atoi(m[5])
	min, _ := strconv.Atoi(m[6])
	sec, _ := strconv.Atoi(m[7])
	t := time.Date(year, time.Month(month), day, hour, min, sec, 0, time.UTC)
	if t.Year() != year || int(t.Month()) != month || t.Day() != day || t.Hour() != hour || t.Minute() != min || t.Second() != sec {
		return orig, "", time.Time{}, false
	}
	return orig, t.Format("2006-01-02 15:04:05"), t, true
}

func decodeBoundedTextPreview(raw []byte, maxRunes int) (preview string, truncated, isBinary bool) {
	if len(raw) == 0 {
		return "", false, false
	}
	text, ok := decodeUTF8OrUTF16(raw)
	if !ok {
		return "", false, true
	}
	// Strip NULs and non-printable control characters (preserving tabs/newlines).
	var b strings.Builder
	runes := 0
	for _, r := range text {
		if r == '\r' {
			continue
		}
		if r == '\u0000' || (unicode.IsControl(r) && r != '\t' && r != '\n') {
			continue
		}
		if runes >= maxRunes {
			truncated = true
			break
		}
		b.WriteRune(r)
		runes++
	}
	return strings.TrimSpace(b.String()), truncated, false
}

func decodeUTF8OrUTF16(raw []byte) (string, bool) {
	// UTF-8 BOM
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		raw = raw[3:]
	}
	// UTF-16LE BOM
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		return decodeUTF16Bytes(raw[2:], true), true
	}
	// UTF-16BE BOM
	if len(raw) >= 2 && raw[0] == 0xFE && raw[1] == 0xFF {
		return decodeUTF16Bytes(raw[2:], false), true
	}
	// Check for binary content (NUL bytes in non-UTF16 data).
	sample := raw
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return "", false
	}
	if utf8.Valid(raw) {
		return string(raw), true
	}
	// Best-effort valid UTF-8 prefix if truncated mid-rune or mixed encoding.
	return strings.ToValidUTF8(string(raw), ""), true
}

func decodeUTF16Bytes(b []byte, littleEndian bool) string {
	n := len(b) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		if littleEndian {
			u16[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		} else {
			u16[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		}
	}
	return string(utf16.Decode(u16))
}

func readBoundedFile(path string, maxBytes int64) ([]byte, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrTooLarge, st.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrTooLarge
	}
	return data, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func formatTimeOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == max {
			return s[:i]
		}
		count++
	}
	return s
}
