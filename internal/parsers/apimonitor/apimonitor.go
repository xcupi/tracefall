// Package apimonitor parses Rohitab API Monitor (.apmx64 / .apmx86) capture
// archives in pure Go without external tools.
//
// An APMX capture consists of a short text banner ("API Monitor ...") followed
// by a standard ZIP archive containing capture metadata ("info"), monitoring
// logs ("log/monitoring.txt"), and per-process directories ("process/<n>/info",
// "process/<n>/calls", "process/<n>/data"). All emitted events remain undated
// unless an explicit UTC timestamp is recorded.
package apimonitor

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName         = "apimonitor@1"
	maxBannerScan      = 2048
	maxArchiveBytes    = 512 << 20 // 512 MiB container bound
	maxEntryReadBytes  = 32 << 20  // 32 MiB per inner ZIP member
	maxIndicatorsProc  = 200
	maxTotalEvents     = 5_000
	maxIndicatorLength = 512
)

// ErrInvalidAPMX indicates a file is not a valid Rohitab API Monitor capture.
var ErrInvalidAPMX = errors.New("apimonitor: invalid APMX capture archive")

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer for Rohitab API Monitor .apmx64/.apmx86 files.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new apimonitor@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactAPIMonitor }

// Detect matches .apmx64 and .apmx86 capture files by extension.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := path.Base(norm)
	if strings.HasPrefix(base, "._") {
		return false
	}
	ext := path.Ext(base)
	return ext == ".apmx64" || ext == ".apmx86"
}

// ConfirmContent checks for the Rohitab API Monitor banner and embedded ZIP
// local file header ("PK\x03\x04") within the leading header bytes.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) < 32 {
		return false
	}
	sample := header
	if len(sample) > maxBannerScan {
		sample = sample[:maxBannerScan]
	}
	hasBanner := bytes.Contains(sample, []byte("API Monitor")) || bytes.Contains(bytes.ToLower(sample), []byte("rohitab"))
	hasZip := bytes.Index(sample, []byte("PK\x03\x04")) >= 0
	return hasBanner && hasZip
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

type procInfo struct {
	slot        string
	pid         int64
	imageBase   uint64
	imagePath   string
	processName string
	commandLine string
	description string
	moduleCount int
}

// ParseWithContext opens the embedded ZIP inside an APMX capture and extracts
// monitored process definitions and bounded high-signal call-data indicators.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if !st.Mode().IsRegular() || st.Size() < 64 {
		return parsers.ParseResult{}, fmt.Errorf("%w: file too small", ErrInvalidAPMX)
	}
	if st.Size() > maxArchiveBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: file exceeds %d byte cap", ErrInvalidAPMX, maxArchiveBytes)
	}

	bannerLen := int64(maxBannerScan)
	if st.Size() < bannerLen {
		bannerLen = st.Size()
	}
	banner := make([]byte, bannerLen)
	if _, err := f.ReadAt(banner, 0); err != nil && !errors.Is(err, io.EOF) {
		return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrInvalidAPMX, err)
	}
	zipOff := bytes.Index(banner, []byte("PK\x03\x04"))
	if zipOff < 0 {
		return parsers.ParseResult{}, fmt.Errorf("%w: embedded ZIP signature not found", ErrInvalidAPMX)
	}

	zipSize := st.Size() - int64(zipOff)
	sr := io.NewSectionReader(f, int64(zipOff), zipSize)
	zr, err := zip.NewReader(sr, zipSize)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: open embedded zip: %v", ErrInvalidAPMX, err)
	}

	logicalPath := ctx.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}

	byName := make(map[string]*zip.File, len(zr.File))
	procSlotsSet := make(map[string]bool)
	for _, zf := range zr.File {
		name := strings.TrimPrefix(strings.ReplaceAll(zf.Name, `\`, "/"), "/")
		byName[name] = zf
		if strings.HasPrefix(name, "process/") {
			parts := strings.Split(name, "/")
			if len(parts) >= 3 && parts[1] != "" {
				if _, nerr := strconv.Atoi(parts[1]); nerr == nil {
					procSlotsSet[parts[1]] = true
				}
			}
		}
	}

	var captureVersion string
	if infoFile, ok := byName["info"]; ok {
		if b, rerr := readZipEntryBounded(infoFile, 64<<10); rerr == nil {
			u16 := extractUTF16Strings(b, 6, 8)
			if len(u16) > 0 {
				captureVersion = strings.TrimRight(u16[0], "@ \t\r\n")
			}
		}
	}

	monModules := map[string][]string{}
	if monFile, ok := byName["log/monitoring.txt"]; ok {
		if b, rerr := readZipEntryBounded(monFile, 4<<20); rerr == nil {
			monModules = parseMonitoringLog(b)
		}
	}

	slots := make([]string, 0, len(procSlotsSet))
	for s := range procSlotsSet {
		slots = append(slots, s)
	}
	sort.Slice(slots, func(i, j int) bool {
		ai, _ := strconv.Atoi(slots[i])
		aj, _ := strconv.Atoi(slots[j])
		return ai < aj
	})

	cov := model.ParseCoverage{}
	var events []model.Event
	var raws []model.RawEvidence
	var procCount int

	for _, slot := range slots {
		info := procInfo{slot: slot}
		if zf, ok := byName["process/"+slot+"/info"]; ok {
			cov.RecordsRead++
			if b, rerr := readZipEntryBounded(zf, 2<<20); rerr == nil {
				info = parseProcessInfo(slot, b)
			} else {
				cov.RecordsFailed++
			}
		}
		if info.imagePath != "" || info.commandLine != "" {
			procCount++
			if len(events) < maxTotalEvents {
				ref := fmt.Sprintf("apmx:process:%s:info", slot)
				extra := map[string]string{
					"category":             "monitored_process",
					"process_slot":         slot,
					"loaded_modules_count": strconv.Itoa(info.moduleCount),
					"source_file":          logicalPath,
					"evidence_meaning":     "Process monitored inside a Rohitab API Monitor capture archive.",
					"limitations":          "Capture-level process metadata carries no independent UTC execution timestamp.",
				}
				if captureVersion != "" {
					extra["api_monitor_version"] = captureVersion
				}
				if info.description != "" {
					extra["description"] = info.description
				}
				if info.imageBase > 0 {
					extra["image_base"] = fmt.Sprintf("0x%x", info.imageBase)
				}
				if mods := monModules[strings.ToLower(info.processName)]; len(mods) > 0 {
					extra["monitored_modules_count"] = strconv.Itoa(len(mods))
					if nonSys := filterNonSystemModules(mods, 10); len(nonSys) > 0 {
						extra["non_system_modules"] = strings.Join(nonSys, "; ")
					}
				}
				ev := model.Event{
					EventType:       model.EventAPIMonitorCall,
					Provider:        "Rohitab-APIMonitor",
					ProcessName:     info.processName,
					ProcessPath:     info.imagePath,
					PID:             info.pid,
					CommandLine:     info.commandLine,
					ArtifactType:    model.ArtifactAPIMonitor,
					SourceReference: ref,
					Parser:          parserName,
					Confidence:      0.95,
					Extra:           extra,
				}
				events = append(events, ev)
				cov.Mapped++
				cov.Undated++
				rawJSON, _ := json.Marshal(map[string]any{
					"slot":         slot,
					"pid":          info.pid,
					"image_base":   extra["image_base"],
					"image_path":   info.imagePath,
					"command_line": info.commandLine,
					"description":  info.description,
					"modules":      info.moduleCount,
				})
				raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
			} else {
				cov.LimitReached = true
				cov.Unmapped++
			}
		}

		// Scan process/<slot>/data for high-signal URLs and command buffers.
		if dataZF, ok := byName["process/"+slot+"/data"]; ok {
			cov.RecordsRead++
			dataBytes, rerr := readZipEntryBounded(dataZF, maxEntryReadBytes)
			if rerr != nil {
				cov.RecordsFailed++
				continue
			}
			indicators := extractCallDataIndicators(dataBytes, maxIndicatorsProc)
			for idx, ind := range indicators {
				if len(events) >= maxTotalEvents {
					cov.LimitReached = true
					cov.Unmapped++
					break
				}
				ref := fmt.Sprintf("apmx:process:%s:data:%d", slot, idx)
				extra := map[string]string{
					"category":         "api_buffer_indicator",
					"indicator_kind":   ind.kind,
					"indicator":        ind.value,
					"process_slot":     slot,
					"source_file":      logicalPath,
					"evidence_meaning": "String indicator recovered from Rohitab API Monitor captured API call buffer.",
					"limitations":      "Extracted from captured API parameter/buffer stream; carries no independent UTC timestamp.",
				}
				if captureVersion != "" {
					extra["api_monitor_version"] = captureVersion
				}
				ev := model.Event{
					EventType:       model.EventAPIMonitorCall,
					Provider:        "Rohitab-APIMonitor",
					ProcessName:     info.processName,
					ProcessPath:     info.imagePath,
					CommandLine:     ind.value,
					ArtifactType:    model.ArtifactAPIMonitor,
					SourceReference: ref,
					Parser:          parserName,
					Confidence:      0.85,
					Extra:           extra,
				}
				events = append(events, ev)
				cov.Mapped++
				cov.Undated++
				rawJSON, _ := json.Marshal(map[string]any{
					"slot":           slot,
					"process":        info.processName,
					"indicator_kind": ind.kind,
					"indicator":      ind.value,
				})
				raws = append(raws, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
			}
		}
	}

	note := fmt.Sprintf("APMX capture (%s): %d ZIP entries, %d monitored process(es)",
		firstNonEmpty(captureVersion, "API Monitor"), len(zr.File), procCount)
	cov.Notes = append(cov.Notes, note)
	if cov.LimitReached {
		cov.Notes = append(cov.Notes, fmt.Sprintf("event emission capped at %d records", maxTotalEvents))
	}

	return parsers.ParseResult{
		Events:   events,
		Raw:      raws,
		Coverage: &cov,
	}, nil
}

func readZipEntryBounded(zf *zip.File, maxBytes int64) ([]byte, error) {
	rc, err := zf.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(io.LimitReader(rc, maxBytes))
}

func parseProcessInfo(slot string, b []byte) procInfo {
	if structured, ok := tryParseStructuredProcessInfo(slot, b); ok {
		return structured
	}
	info := procInfo{slot: slot}
	strs := extractUTF16Strings(b, 4, 256)
	seenMod := map[string]bool{}
	for _, s := range strs {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		lo := strings.ToLower(s)
		if info.imagePath == "" && (strings.HasSuffix(lo, ".exe") || strings.Contains(lo, `:\`)) {
			if !strings.HasPrefix(s, `"`) && strings.HasSuffix(lo, ".exe") {
				info.imagePath = s
				info.processName = normalize.ProcessName(s)
				continue
			}
		}
		if info.commandLine == "" && info.imagePath != "" && (strings.HasPrefix(s, `"`) || strings.Contains(lo, ".exe ")) {
			info.commandLine = truncateText(s, maxIndicatorLength)
			continue
		}
		if strings.HasSuffix(lo, ".dll") || strings.HasSuffix(lo, ".exe") {
			seenMod[lo] = true
		} else if info.description == "" && info.imagePath != "" && !strings.Contains(s, `\`) && len(s) <= 128 {
			info.description = s
		}
	}
	if info.commandLine == "" && info.imagePath != "" {
		info.commandLine = info.imagePath
	}
	info.moduleCount = len(seenMod)
	return info
}

// tryParseStructuredProcessInfo decodes the Rohitab API Monitor v2 binary
// process/<slot>/info header:
//   - offset  0: uint32 version (1..4)
//   - offset  4: uint32 slotID
//   - offset  8: uint32 processID (PID)
//   - offset 12: uint64 imageBase
//   - offset 20: three consecutive length-prefixed UTF-16LE strings:
//     (uint32 charCount + UTF-16LE chars) for imagePath, commandLine, description.
func tryParseStructuredProcessInfo(slot string, b []byte) (procInfo, bool) {
	if len(b) < 32 {
		return procInfo{}, false
	}
	ver := binary.LittleEndian.Uint32(b[0:4])
	slotID := binary.LittleEndian.Uint32(b[4:8])
	pid := binary.LittleEndian.Uint32(b[8:12])
	imageBase := binary.LittleEndian.Uint64(b[12:20])
	if ver == 0 || ver > 4 || pid == 0 {
		return procInfo{}, false
	}
	if wantSlot, err := strconv.Atoi(slot); err == nil && uint32(wantSlot) != slotID {
		return procInfo{}, false
	}

	readLenPrefixedUTF16 := func(off int) (string, int, bool) {
		if off+4 > len(b) {
			return "", off, false
		}
		n := int(binary.LittleEndian.Uint32(b[off : off+4]))
		off += 4
		if n < 0 || n > 4096 || off+n*2 > len(b) {
			return "", off, false
		}
		if n == 0 {
			return "", off, true
		}
		u := make([]uint16, n)
		for i := 0; i < n; i++ {
			u[i] = binary.LittleEndian.Uint16(b[off+i*2 : off+i*2+2])
		}
		return strings.TrimRight(string(utf16.Decode(u)), "\x00"), off + n*2, true
	}

	off := 20
	imgPath, off, ok := readLenPrefixedUTF16(off)
	if !ok || imgPath == "" {
		return procInfo{}, false
	}
	loImg := strings.ToLower(strings.TrimSpace(imgPath))
	if !strings.Contains(loImg, `\`) && !strings.Contains(loImg, "/") && !strings.HasSuffix(loImg, ".exe") {
		return procInfo{}, false
	}
	cmdLine, off, ok := readLenPrefixedUTF16(off)
	if !ok {
		return procInfo{}, false
	}
	desc, off, ok := readLenPrefixedUTF16(off)
	if !ok {
		return procInfo{}, false
	}

	seenMod := map[string]bool{}
	if off < len(b) {
		for _, s := range extractUTF16Strings(b[off:], 4, 512) {
			lo := strings.ToLower(strings.TrimSpace(s))
			if strings.HasSuffix(lo, ".dll") || strings.HasSuffix(lo, ".exe") {
				seenMod[lo] = true
			}
		}
	}

	imgPath = strings.TrimSpace(imgPath)
	cmdLine = truncateText(strings.TrimSpace(cmdLine), maxIndicatorLength)
	if cmdLine == "" {
		cmdLine = imgPath
	}
	return procInfo{
		slot:        slot,
		pid:         int64(pid),
		imageBase:   imageBase,
		imagePath:   imgPath,
		processName: normalize.ProcessName(imgPath),
		commandLine: cmdLine,
		description: truncateText(strings.TrimSpace(desc), 128),
		moduleCount: len(seenMod),
	}, true
}

var reMonitoringModuleLine = regexp.MustCompile(`(?i)^([^:\r\n]+?):\s*Monitoring Module\s+0x[0-9a-f]+\s*->\s*(.+?)\.?\s*$`)

// parseMonitoringLog parses Rohitab API Monitor's log/monitoring.txt (UTF-16LE
// or UTF-8) and maps lowercase process names to deduplicated loaded module paths.
func parseMonitoringLog(b []byte) map[string][]string {
	text := decodeMonitoringText(b)
	if text == "" {
		return nil
	}
	out := map[string][]string{}
	seen := map[string]map[string]bool{}
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimPrefix(rawLine, "\ufeff"))
		if line == "" {
			continue
		}
		m := reMonitoringModuleLine.FindStringSubmatch(line)
		if len(m) != 3 {
			continue
		}
		proc := strings.ToLower(strings.TrimSpace(m[1]))
		modPath := strings.TrimSpace(m[2])
		if proc == "" || modPath == "" {
			continue
		}
		if seen[proc] == nil {
			seen[proc] = map[string]bool{}
		}
		loMod := strings.ToLower(modPath)
		if seen[proc][loMod] {
			continue
		}
		seen[proc][loMod] = true
		out[proc] = append(out[proc], modPath)
	}
	return out
}

func decodeMonitoringText(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	isUTF16LE := len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe
	if !isUTF16LE && len(b) >= 8 {
		zeros := 0
		sample := b
		if len(sample) > 64 {
			sample = sample[:64]
		}
		for i := 1; i < len(sample); i += 2 {
			if sample[i] == 0 {
				zeros++
			}
		}
		isUTF16LE = zeros >= len(sample)/4
	}
	if isUTF16LE {
		start := 0
		if len(b) >= 2 && b[0] == 0xff && b[1] == 0xfe {
			start = 2
		}
		n := (len(b) - start) / 2
		u := make([]uint16, n)
		for i := 0; i < n; i++ {
			u[i] = binary.LittleEndian.Uint16(b[start+i*2 : start+i*2+2])
		}
		return string(utf16.Decode(u))
	}
	return string(b)
}

func filterNonSystemModules(mods []string, limit int) []string {
	var out []string
	for _, m := range mods {
		lo := strings.ToLower(strings.ReplaceAll(m, "/", `\`))
		if strings.Contains(lo, `\windows\system32\`) ||
			strings.Contains(lo, `\windows\syswow64\`) ||
			strings.Contains(lo, `\windows\winsxs\`) ||
			strings.Contains(lo, `\windows\microsoft.net\`) {
			continue
		}
		out = append(out, m)
		if len(out) >= limit {
			break
		}
	}
	return out
}

type bufferIndicator struct {
	kind  string
	value string
}

var (
	reBufferURL = regexp.MustCompile(`(?i)\b(?:https?|ftp|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{6,256}`)
	reBufferCmd = regexp.MustCompile(`(?i)(?:\b(?:powershell|pwsh|cmd\.exe|wscript|cscript|mshta|certutil|bitsadmin|rundll32|regsvr32|curl|wget|bash|sh|python3?|perl|nc|ncat|ssh|scp|chmod|whoami|net\s+user|nltest|vssadmin)\b[^\r\n]{4,240})`)
)

func extractCallDataIndicators(b []byte, limit int) []bufferIndicator {
	var out []bufferIndicator
	seen := make(map[string]bool)
	add := func(kind, val string) {
		if len(out) >= limit {
			return
		}
		val = strings.TrimSpace(val)
		val = strings.TrimRight(val, ".,;\"'<>)]}")
		if len(val) < 6 {
			return
		}
		val = truncateText(val, maxIndicatorLength)
		key := kind + "\x00" + strings.ToLower(val)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, bufferIndicator{kind: kind, value: val})
	}

	scanChunk := func(text string) {
		for _, u := range reBufferURL.FindAllString(text, 64) {
			lo := strings.ToLower(u)
			if isBenignDocURL(lo) {
				continue
			}
			add("url", u)
		}
		for _, c := range reBufferCmd.FindAllString(text, 64) {
			if !isPlausibleCommand(c) {
				continue
			}
			add("command", c)
		}
	}

	// Scan printable ASCII runs and UTF-16LE runs.
	asciiRuns := extractASCIIStrings(b, 8, 4000)
	for _, s := range asciiRuns {
		if len(out) >= limit {
			break
		}
		scanChunk(s)
	}
	u16Runs := extractUTF16Strings(b, 8, 4000)
	for _, s := range u16Runs {
		if len(out) >= limit {
			break
		}
		scanChunk(s)
	}
	return out
}

func isBenignDocURL(lo string) bool {
	for _, d := range []string{
		"schemas.microsoft.com",
		"schemas.openxmlformats.org",
		"www.w3.org/",
		"crl.microsoft.com",
		"ocsp.digicert.com",
		"crl.digicert.com",
		"rohitab.com",
	} {
		if strings.Contains(lo, d) {
			return true
		}
	}
	return false
}

func isPlausibleCommand(s string) bool {
	// Require a switch, pipe, redirection, URL, or path separator so random
	// prose mentioning "curl" or "sh" is never emitted as a command indicator.
	return strings.ContainsAny(s, `-/\>|&;:$'"`)
}

func extractASCIIStrings(b []byte, minLen, maxCount int) []string {
	var out []string
	start := -1
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= 0x20 && c <= 0x7e {
			if start < 0 {
				start = i
			}
		} else {
			if start >= 0 && i-start >= minLen {
				out = append(out, string(b[start:i]))
				if len(out) >= maxCount {
					return out
				}
			}
			start = -1
		}
	}
	if start >= 0 && len(b)-start >= minLen && len(out) < maxCount {
		out = append(out, string(b[start:]))
	}
	return out
}

func extractUTF16Strings(b []byte, minChars, maxCount int) []string {
	var out []string
	var cur []uint16
	flush := func() {
		if len(cur) >= minChars && len(out) < maxCount {
			out = append(out, string(utf16.Decode(cur)))
		}
		cur = cur[:0]
	}
	for i := 0; i+1 < len(b); i += 2 {
		u := binary.LittleEndian.Uint16(b[i : i+2])
		if u >= 0x20 && u <= 0x7e {
			cur = append(cur, u)
		} else {
			flush()
			if len(out) >= maxCount {
				return out
			}
		}
	}
	flush()
	return out
}

func truncateText(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen]
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
