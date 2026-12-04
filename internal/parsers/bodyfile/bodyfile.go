// Package bodyfile parses Sleuth Kit 3.x 11-column pipe-delimited bodyfiles
// (MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime), as
// produced by fls -m, UAC (bodyfile/bodyfile.txt), and Plaso/log2timeline.
//
// Per the Sleuth Kit 3.x Bodyfile specification and mactime.base:
//   - Comment lines starting with '#' and whitespace-only lines are ignored.
//   - Hex-encoded %XX sequences in filenames are unescaped.
//   - atime, mtime, ctime, and crtime are Unix epoch UTC timestamps (integer
//     seconds or fractional seconds.nanoseconds); 0 indicates unset. At least
//     one non-zero timestamp is required to place an entry on the timeline.
//
// Large host bodyfiles (such as full-filesystem UAC collections) can hold
// hundreds of thousands of static OS package entries (/usr/src, /usr/lib,
// /usr/share, /snap). To stay fast and bounded without losing forensic signal,
// files exceeding DefaultFilterThresholdBytes skip routine static OS package
// trees while keeping every entry under user, web, log, config, temp, opt,
// srv, and custom paths, up to DefaultMaxEvents, with exact ParseCoverage
// reported.
package bodyfile

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "bodyfile@1"
	maxFileBytes = 512 << 20 // 512 MiB
	maxFieldLen  = 4096

	// DefaultMaxEvents bounds how many filesystem timeline events one bodyfile
	// may emit.
	DefaultMaxEvents = 50_000

	// DefaultFilterThresholdBytes is the file size above which routine static
	// OS package subtrees (/usr/src, /usr/lib, /usr/share, /snap, etc.) are
	// skipped so high-value forensic paths remain within DefaultMaxEvents.
	DefaultFilterThresholdBytes = 2 << 20 // 2 MiB

	streamBatchSize = 1000
)

// Parser implements parsers.ArtifactParser, parsers.ContentDetector,
// parsers.ContentConfirmer, and parsers.StreamingParser.
type Parser struct {
	maxEvents           int
	filterThresholdByte int64
}

func New() *Parser {
	return &Parser{
		maxEvents:           DefaultMaxEvents,
		filterThresholdByte: DefaultFilterThresholdBytes,
	}
}

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactBodyfile }

func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	return base == "bodyfile.txt" || base == "bodyfile" || base == "mactime.body" ||
		strings.HasSuffix(base, ".bodyfile")
}

func (Parser) DetectContent(header []byte) bool {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	rest := strings.TrimPrefix(string(header), "\uFEFF")
	checked := 0
	matched := 0
	for checked < 8 {
		idx := strings.IndexByte(rest, '\n')
		if idx < 0 {
			break
		}
		line := strings.TrimSpace(strings.TrimRight(rest[:idx], "\r"))
		rest = rest[idx+1:]
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		checked++
		if looksLikeBodyfileLine(line) {
			matched++
		} else {
			return false
		}
	}
	return matched >= 1
}

func (p Parser) ConfirmContent(header []byte) bool { return p.DetectContent(header) }

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, ctx, func(batch parsers.ParseResult) error {
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	out.Coverage = cov
	if err != nil {
		return out, err
	}
	return out, nil
}

func (p Parser) ParseStream(ctx context.Context, absPath string, pctx parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxFileBytes {
		return nil, fmt.Errorf("bodyfile: file exceeds %d bytes", maxFileBytes)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	filterStaticOS := st.Size() > p.filterThresholdByte
	maxEv := p.maxEvents
	if maxEv <= 0 {
		maxEv = DefaultMaxEvents
	}

	cov := &model.ParseCoverage{}

	br := bufio.NewReaderSize(f, 128<<10)
	var batch parsers.ParseResult
	batch.Events = make([]model.Event, 0, streamBatchSize)
	batch.Raw = make([]model.RawEvidence, 0, streamBatchSize)

	flush := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		err := sink(batch)
		batch.Events = batch.Events[:0]
		batch.Raw = batch.Raw[:0]
		return err
	}

	lineNo := 0
	emitted := 0
	skippedStatic := 0
	capped := 0
	bursts := newBurstTracker()
	ransomware := newRansomwareTracker()
	sysAnomalies := newSystemAnomalyTracker()

	for {
		if ctx.Err() != nil {
			return cov, ctx.Err()
		}
		rawLine, readErr := br.ReadString('\n')
		if readErr != nil && readErr != io.EOF {
			return cov, readErr
		}
		if rawLine == "" && readErr == io.EOF {
			break
		}
		lineNo++
		line := strings.TrimRight(rawLine, "\r\n")
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\uFEFF")
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if readErr == io.EOF {
				break
			}
			continue
		}
		cov.RecordsRead++
		bursts.observe(line)
		ransomware.observe(line)
		sysAnomalies.observe(line, lineNo)

		if emitted >= maxEv {
			capped++
			cov.Unmapped++
			cov.UnlistedRecords++
			if readErr == io.EOF {
				break
			}
			continue
		}

		ev, ok, staticSkip := parseBodyfileLine(line, lineNo, filterStaticOS)
		if staticSkip {
			skippedStatic++
			cov.Unmapped++
			cov.UnlistedRecords++
			if readErr == io.EOF {
				break
			}
			continue
		}
		if !ok {
			cov.Unmapped++
			if readErr == io.EOF {
				break
			}
			continue
		}

		batch.Events = append(batch.Events, ev)
		batch.Raw = append(batch.Raw, model.RawEvidence{SourceReference: ev.SourceReference, Raw: clip(line, 8192)})
		emitted++
		cov.Mapped++

		if len(batch.Events) >= streamBatchSize {
			if err := flush(); err != nil {
				return cov, err
			}
		}
		if readErr == io.EOF {
			break
		}
	}

	emitSummaries := func(evs []model.Event, raws []model.RawEvidence) error {
		for idx := range evs {
			batch.Events = append(batch.Events, evs[idx])
			batch.Raw = append(batch.Raw, raws[idx])
			cov.RecordsRead++
			cov.Mapped++
			if evs[idx].Timestamp.IsZero() {
				cov.Undated++
			}
			if len(batch.Events) >= streamBatchSize {
				if err := flush(); err != nil {
					return err
				}
			}
		}
		return nil
	}

	burstEvents, burstRaws := bursts.buildSummaryEvents()
	if err := emitSummaries(burstEvents, burstRaws); err != nil {
		return cov, err
	}
	ransomEvents, ransomRaws := ransomware.buildSummaryEvents()
	if err := emitSummaries(ransomEvents, ransomRaws); err != nil {
		return cov, err
	}
	sysAnomEvents, sysAnomRaws := sysAnomalies.buildSummaryEvents()
	if err := emitSummaries(sysAnomEvents, sysAnomRaws); err != nil {
		return cov, err
	}

	if err := flush(); err != nil {
		return cov, err
	}

	if capped > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("bodyfile event cap %d reached (%d additional lines omitted)", maxEv, capped))
	}
	if skippedStatic > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("skipped %d static OS package lines (/usr/src, /usr/lib, /usr/share, /snap, /proc, /sys) to keep timeline focused", skippedStatic))
	}
	return cov, nil
}

// looksLikeBodyfileLine checks the Sleuth Kit 3.x 11-column structure:
// MD5|name|inode|mode_as_string|UID|GID|size|atime|mtime|ctime|crtime
func looksLikeBodyfileLine(line string) bool {
	fields := splitBodyfileFields(line)
	if len(fields) != 11 {
		return false
	}
	// Field 3 (mode_as_string) looks like Unix rwx permissions or TSK r/r... mode.
	mode := fields[3]
	if len(mode) < 9 || len(mode) > 20 {
		return false
	}
	if !strings.ContainsAny(mode, "rwx-") {
		return false
	}
	// Fields 4, 5, 6 (UID, GID, size) must be non-negative integers.
	for _, idx := range []int{4, 5, 6} {
		if _, err := strconv.ParseInt(fields[idx], 10, 64); err != nil {
			return false
		}
	}
	// Fields 7..10 (atime, mtime, ctime, crtime) must be valid epoch numbers.
	for _, idx := range []int{7, 8, 9, 10} {
		if !isEpochNumber(fields[idx]) {
			return false
		}
	}
	return true
}

// splitBodyfileFields splits an 11-column bodyfile line. Per TSK spec the
// last 9 fields (inode through crtime) never contain '|', so splitting from
// the right preserves filenames that might contain a literal pipe.
func splitBodyfileFields(line string) []string {
	parts := strings.Split(line, "|")
	if len(parts) == 11 {
		return parts
	}
	if len(parts) < 11 {
		return nil
	}
	// Rejoin extra pipes into field 1 (name).
	out := make([]string, 11)
	out[0] = parts[0]
	out[1] = strings.Join(parts[1:len(parts)-9], "|")
	copy(out[2:], parts[len(parts)-9:])
	return out
}

func parseBodyfileLine(line string, lineNo int, filterStaticOS bool) (ev model.Event, ok bool, staticSkip bool) {
	fields := splitBodyfileFields(line)
	if len(fields) != 11 {
		return model.Event{}, false, false
	}
	md5Field := strings.TrimSpace(fields[0])
	rawName := unescapePercentHex(fields[1])
	inode := strings.TrimSpace(fields[2])
	mode := strings.TrimSpace(fields[3])
	uid := strings.TrimSpace(fields[4])
	gid := strings.TrimSpace(fields[5])
	sizeStr := strings.TrimSpace(fields[6])

	if rawName == "" || mode == "" {
		return model.Event{}, false, false
	}

	// Separate symlink display suffix ("/bin -> usr/bin") from file path.
	filePath := rawName
	symlinkTarget := ""
	if idx := strings.Index(rawName, " -> "); idx > 0 {
		filePath = rawName[:idx]
		symlinkTarget = rawName[idx+4:]
	}

	pm := parseModeString(mode)
	sizeBytes, sizeErr := strconv.ParseInt(sizeStr, 10, 64)
	afFlags := computeAntiForensicFlags(filePath, symlinkTarget, pm, sizeBytes, sizeErr == nil)

	if filterStaticOS && len(afFlags) == 0 && isStaticOSNoisePath(filePath) {
		return model.Event{}, false, true
	}

	atime, hasA := parseEpoch(fields[7])
	mtime, hasM := parseEpoch(fields[8])
	ctime, hasC := parseEpoch(fields[9])
	crtime, hasB := parseEpoch(fields[10])

	var primaryTS time.Time
	var basis string
	evType := model.EventFilesystemModified
	switch {
	case hasM:
		primaryTS, basis = mtime, "bodyfile_mtime"
		evType = model.EventFilesystemModified
	case hasB:
		primaryTS, basis = crtime, "bodyfile_crtime"
		evType = model.EventFilesystemCreated
	case hasC:
		primaryTS, basis = ctime, "bodyfile_ctime"
		evType = model.EventFilesystemChanged
	case hasA:
		primaryTS, basis = atime, "bodyfile_atime"
		evType = model.EventFilesystemAccessed
	default:
		// Per Sleuth Kit mactime.base, entries with all four timestamps == 0
		// have no timeline position.
		return model.Event{}, false, false
	}

	extra := map[string]string{
		"timestamp_basis": basis,
		"inode":           clip(inode, 64),
		"mode":            clip(mode, 32),
		"uid":             clip(uid, 32),
		"gid":             clip(gid, 32),
		"size_bytes":      clip(sizeStr, 32),
		"line_number":     strconv.Itoa(lineNo),
	}
	if md5Field != "" && md5Field != "0" {
		extra["md5"] = clip(md5Field, 64)
	}
	if symlinkTarget != "" {
		extra["symlink_target"] = clip(symlinkTarget, maxFieldLen)
	}
	if pm.isSUID {
		extra["is_suid"] = "true"
	}
	if pm.isSGID {
		extra["is_sgid"] = "true"
	}
	if len(afFlags) > 0 {
		extra["anti_forensic_flag"] = strings.Join(afFlags, ",")
	}
	if hasA {
		extra["atime"] = atime.Format(time.RFC3339Nano)
	}
	if hasM {
		extra["mtime"] = mtime.Format(time.RFC3339Nano)
	}
	if hasC {
		extra["ctime"] = ctime.Format(time.RFC3339Nano)
	}
	if hasB {
		extra["crtime"] = crtime.Format(time.RFC3339Nano)
	}

	return model.Event{
		Timestamp:       primaryTS,
		EventType:       evType,
		FilePath:        clip(filePath, maxFieldLen),
		ArtifactType:    model.ArtifactBodyfile,
		Parser:          parserName,
		SourceReference: "line:" + strconv.Itoa(lineNo),
		Confidence:      0.95,
		Extra:           extra,
	}, true, false
}

type parsedMode struct {
	isRegular bool
	isSymlink bool
	isSUID    bool
	isSGID    bool
}

// parseModeString extracts file type (regular vs symlink) and SUID/SGID bits
// from standard Unix modes (-rwsr-xr-x, lrwxrwxrwx) and Sleuth Kit fls modes
// (r/rrwsr-xr-x, r/-rwsr-xr-x, l/lrwxrwxrwx, rrw-r--r--).
func parseModeString(mode string) parsedMode {
	m := strings.TrimRight(strings.TrimSpace(mode), ".+")
	if m == "" {
		return parsedMode{}
	}
	var pm parsedMode
	var perm string

	if slash := strings.IndexByte(m, '/'); slash >= 0 {
		left := m[:slash]
		right := m[slash+1:]
		nonReg := func(c byte) bool {
			return c == 'l' || c == 'd' || c == 'c' || c == 'b' || c == 'p' || c == 's'
		}
		if len(right) >= 10 {
			typeChar := right[0]
			perm = right[1:10]
			pm.isSymlink = left == "l" || typeChar == 'l'
			leftNonReg := len(left) == 1 && nonReg(left[0])
			pm.isRegular = !leftNonReg && !nonReg(typeChar) && (left == "r" || typeChar == '-' || typeChar == 'r')
		} else if len(right) == 9 {
			perm = right
			pm.isSymlink = left == "l"
			pm.isRegular = left == "r" || left == "-"
		}
	} else if len(m) >= 10 {
		typeChar := m[0]
		perm = m[1:10]
		pm.isSymlink = typeChar == 'l'
		pm.isRegular = typeChar == '-' || (typeChar == 'r' && (m[1] == 'r' || m[1] == '-'))
	} else if len(m) == 9 {
		perm = m
	}

	if len(perm) == 9 {
		pm.isSUID = perm[2] == 's' || perm[2] == 'S'
		pm.isSGID = perm[5] == 's' || perm[5] == 'S'
	}
	return pm
}

var (
	coreLogBasenames = map[string]bool{
		"wtmp":      true,
		"btmp":      true,
		"lastlog":   true,
		"auth.log":  true,
		"syslog":    true,
		"secure":    true,
		"messages":  true,
		"audit.log": true,
	}

	coreZeroLogPaths = map[string]bool{
		"/var/log/wtmp":            true,
		"/var/log/btmp":            true,
		"/var/log/lastlog":         true,
		"/var/log/auth.log":        true,
		"/var/log/secure":          true,
		"/var/log/audit/audit.log": true,
		"/var/log/syslog":          true,
		"/var/log/messages":        true,
	}

	dotHiddenSystemPrefixes = []string{
		"/lib/",
		"/lib64/",
		"/usr/lib/",
		"/dev/shm/",
		"/var/tmp/",
		"/tmp/",
		"/etc/",
		"/var/log/",
	}

	benignDotComponents = map[string]bool{
		".build-id":    true,
		".pwd.lock":    true,
		".updated":     true,
		".gitkeep":     true,
		".trash":       true,
		".placeholder": true,
		".keep":        true,
	}

	// Standard X11/ICE UNIX socket directories are only benign directly under /tmp/.
	// Under /dev/shm/ or other paths they are a classic masquerade hiding spot.
	benignTmpUnixSocketDotComponents = map[string]bool{
		".x11-unix":  true,
		".ice-unix":  true,
		".font-unix": true,
		".test-unix": true,
		".xim-unix":  true,
	}

	suspiciousSUIDPrefixes = []string{
		"/tmp/",
		"/var/tmp/",
		"/dev/shm/",
		"/home/",
		"/root/",
		"/opt/",
		"/var/www/",
	}

	suspiciousSUIDInterpreters = map[string]bool{
		"bash":    true,
		"sh":      true,
		"dash":    true,
		"zsh":     true,
		"python":  true,
		"python3": true,
		"perl":    true,
		"ruby":    true,
		"php":     true,
		"node":    true,
		"vim":     true,
		"find":    true,
		"awk":     true,
		"tar":     true,
		"nc":      true,
		"ncat":    true,
		"socat":   true,
		"env":     true,
		"cp":      true,
		"chmod":   true,
	}
)

func computeAntiForensicFlags(filePath, symlinkTarget string, pm parsedMode, sizeBytes int64, hasSize bool) []string {
	norm := strings.ReplaceAll(filePath, `\`, "/")
	if !strings.HasPrefix(norm, "/") {
		norm = "/" + norm
	}
	lp := strings.ToLower(norm)
	base := strings.ToLower(path.Base(norm))

	var flags []string

	// 1. log_devnull_symlink: log symlink redirected to /dev/null.
	if (pm.isSymlink || symlinkTarget != "") && strings.EqualFold(strings.TrimSpace(symlinkTarget), "/dev/null") {
		if strings.HasPrefix(lp, "/var/log/") || coreLogBasenames[base] {
			flags = append(flags, "log_devnull_symlink")
		}
	}

	// 2. dev_regular_file: regular file directly under /dev/ (excluding tmpfs mounts).
	if pm.isRegular && !pm.isSymlink && strings.HasPrefix(lp, "/dev/") {
		if !strings.HasPrefix(lp, "/dev/shm/") && lp != "/dev/shm" &&
			!strings.HasPrefix(lp, "/dev/mqueue/") && lp != "/dev/mqueue" &&
			!strings.HasPrefix(lp, "/dev/hugepages/") && lp != "/dev/hugepages" {
			flags = append(flags, "dev_regular_file")
		}
	}

	// 3. dot_hidden_system_path: dot-hidden component under watched system trees.
	if hasSuspiciousDotComponent(lp) {
		flags = append(flags, "dot_hidden_system_path")
	}

	// 4. suspicious_suid: SUID/SGID in writable/user paths or on shells/interpreters.
	if pm.isSUID || pm.isSGID {
		if hasAnyPrefix(lp, suspiciousSUIDPrefixes) || isSuspiciousSUIDBinary(base) {
			flags = append(flags, "suspicious_suid")
		}
	}

	// 5. zeroed_log_file: zero-byte regular file at a core Linux log path.
	if pm.isRegular && !pm.isSymlink && hasSize && sizeBytes == 0 && coreZeroLogPaths[lp] {
		flags = append(flags, "zeroed_log_file")
	}

	return flags
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func hasSuspiciousDotComponent(lp string) bool {
	if !hasAnyPrefix(lp, dotHiddenSystemPrefixes) {
		return false
	}
	inTmp := strings.HasPrefix(lp, "/tmp/")
	for _, comp := range strings.Split(lp, "/") {
		if len(comp) < 2 || comp[0] != '.' || comp == ".." {
			continue
		}
		if benignDotComponents[comp] || strings.HasPrefix(comp, ".trash-") {
			continue
		}
		if inTmp && benignTmpUnixSocketDotComponents[comp] {
			continue
		}
		return true
	}
	return false
}

func isSuspiciousSUIDBinary(base string) bool {
	if suspiciousSUIDInterpreters[base] {
		return true
	}
	if strings.HasPrefix(base, "python3.") || strings.HasPrefix(base, "python2.") {
		return true
	}
	return false
}

// isStaticOSNoisePath skips high-volume read-only OS package/kernel-header
// subtrees on large full-filesystem UAC bodyfiles while keeping all user,
// webroot, log, temp, config, opt, srv, and custom binary locations.
func isStaticOSNoisePath(p string) bool {
	lower := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	for _, prefix := range []string{
		"/usr/src/",
		"/usr/lib/",
		"/usr/lib32/",
		"/usr/lib64/",
		"/usr/libexec/",
		"/usr/share/",
		"/usr/include/",
		"/snap/",
		"/proc/",
		"/sys/",
		"/dev/char/",
		"/dev/block/",
		"/var/lib/dpkg/",
		"/var/lib/apt/",
		"/var/cache/apt/",
		"/run/udev/",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

func isEpochNumber(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if s == "0" {
		return true
	}
	_, err := strconv.ParseFloat(s, 64)
	return err == nil
}

func parseEpoch(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "0" || s == "0.0" {
		return time.Time{}, false
	}
	if !strings.Contains(s, ".") {
		sec, err := strconv.ParseInt(s, 10, 64)
		if err != nil || sec <= 0 {
			return time.Time{}, false
		}
		t := time.Unix(sec, 0).UTC()
		if t.Year() < 1980 || t.Year() > 2100 {
			return time.Time{}, false
		}
		return t, true
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return time.Time{}, false
	}
	sec := int64(f)
	nsec := int64(math.Round((f - float64(sec)) * 1e9))
	t := time.Unix(sec, nsec).UTC()
	if t.Year() < 1980 || t.Year() > 2100 {
		return time.Time{}, false
	}
	return t, true
}

func unescapePercentHex(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			out = append(out, unhex(s[i+1])<<4|unhex(s[i+2]))
			i += 2
			continue
		}
		out = append(out, s[i])
	}
	return string(out)
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}
