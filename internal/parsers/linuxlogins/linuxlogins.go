// Package linuxlogins parses binary Linux login history files outside wtmp:
//
//  1. /var/log/btmp and numbered rotations (btmp.<N>) -> model.EventLogonFailure
//  2. /var/log/lastlog (sparse-aware streaming)       -> model.EventLinuxLastLog
//
// # Scope boundary
//
// This parser deliberately NEVER claims wtmp (owned by internal/parsers/wtmp)
// or compressed rotations (.gz, .xz, .bz2).
//
// # Sparse lastlog handling
//
// /var/log/lastlog is indexed directly by UID (offset = UID * 292). On AD/SSSD
// hosts with high UIDs, lastlog can report a multi-hundred-GiB logical size
// composed almost entirely of sparse zero holes. parseLastlog streams fixed
// ~1 MiB chunks (an exact multiple of 292 bytes) with fast uint64 all-zero
// skipping and bounded scan/entry ceilings so large sparse files never OOM or
// stall ingestion.
package linuxlogins

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const parserName = "linuxlogins@1"

const (
	btmpRecordSize = 384
	maxBtmpBytes   = 256 << 20 // 256 MiB ceiling for btmp
	maxBtmpRecords = 500_000
	btmpChunkRecs  = 2730 // 2730 * 384 = 1,048,320 bytes (~1 MiB)

	lastlogRecordSize      = 292
	lastlogChunkRecs       = 3584      // 3584 * 292 = 1,046,528 bytes (~1 MiB)
	maxLastlogScanBytes    = 512 << 20 // 512 MiB logical scan ceiling
	maxLastlogNonZeroBytes = 64 << 20  // 64 MiB non-zero record budget
	maxLastlogEvents       = 50_000
)

// ErrTooLarge indicates a btmp file exceeded the bounded size ceiling.
var ErrTooLarge = errors.New("linuxlogins: file exceeds maximum supported size")

// ErrNotBtmp indicates a btmp file is not a valid multiple of 384-byte utmp records.
var ErrNotBtmp = errors.New("linuxlogins: btmp size is not a multiple of the 384-byte utmp record")

// ErrNotLastlog indicates a non-empty lastlog file is smaller than one 292-byte record.
var ErrNotLastlog = errors.New("linuxlogins: lastlog file is smaller than one 292-byte record")

type loginKind int

const (
	kindUnknown loginKind = iota
	kindBtmp
	kindLastlog
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

// New returns a new linuxlogins@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactLinuxLoginHistory }

// Detect matches btmp, plain numbered btmp.<N> rotations, and lastlog.
// It deliberately never claims wtmp, compressed archives, or files under
// /logrotate.d/ (e.g. etc/logrotate.d/btmp).
func (Parser) Detect(relPath string) bool {
	return classifyPath(relPath) != kindUnknown
}

// ConfirmContent rejects plain ASCII text config files (such as logrotate
// configs containing monthly/weekly/rotate/create directives) and files too
// small to contain even a single binary lastlog/btmp record.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) < lastlogRecordSize {
		return false
	}
	if looksLikePlainASCIIText(header) {
		return false
	}
	// Binary btmp (384B utmp) and lastlog (292B lastlog) structs always contain
	// NUL padding bytes within the first record window.
	if bytes.IndexByte(header[:lastlogRecordSize], 0) < 0 {
		return false
	}
	// Reject well-known non-login binary/script signatures defensively.
	for _, magic := range [][]byte{
		[]byte("\x7fELF"),
		[]byte("PK\x03\x04"),
		[]byte{0x1f, 0x8b},
		[]byte("%PDF"),
		[]byte("#!"),
	} {
		if bytes.HasPrefix(header, magic) {
			return false
		}
	}
	return true
}

func looksLikePlainASCIIText(b []byte) bool {
	if len(b) == 0 || bytes.IndexByte(b, 0) >= 0 {
		return false
	}
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c <= 0x7e) {
			continue
		}
		return false
	}
	return true
}

func classifyPath(relPath string) loginKind {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	if strings.Contains("/"+strings.TrimLeft(norm, "/")+"/", "/logrotate.d/") {
		return kindUnknown
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" {
		return kindUnknown
	}
	if base == "btmp" {
		return kindBtmp
	}
	if strings.HasPrefix(base, "btmp.") {
		suffix := base[len("btmp."):]
		if isAllDigits(suffix) {
			return kindBtmp
		}
		return kindUnknown
	}
	if base == "lastlog" {
		return kindLastlog
	}
	return kindUnknown
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// Parse parses a btmp or lastlog file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a btmp or lastlog file using EvidencePath (when
// supplied) for classification and provenance.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	sourcePath := ctx.EvidencePath
	if sourcePath == "" {
		sourcePath = filepath.ToSlash(absPath)
	}
	kind := classifyPath(sourcePath)
	if kind == kindUnknown {
		kind = classifyPath(absPath)
	}
	if kind == kindUnknown {
		return parsers.ParseResult{}, fmt.Errorf("linuxlogins: unrecognized login history path %q", sourcePath)
	}

	switch kind {
	case kindBtmp:
		return parseBtmp(absPath, sourcePath)
	case kindLastlog:
		return parseLastlog(absPath, sourcePath)
	default:
		return parsers.ParseResult{}, fmt.Errorf("linuxlogins: unsupported kind for %q", sourcePath)
	}
}

// ---------- 1. btmp / btmp.<N> ----------

type utmpRecord struct {
	typ  int32
	pid  int32
	line string
	user string
	host string
	sec  int64
}

func decodeBtmpRecord(r []byte) utmpRecord {
	// glibc x86_64 struct utmp: ut_type is int16 at offset 0 followed by 2
	// padding bytes; read int16 to match glibc layout cleanly.
	typ := int32(int16(binary.LittleEndian.Uint16(r[0:2])))
	return utmpRecord{
		typ:  typ,
		pid:  int32(binary.LittleEndian.Uint32(r[4:8])),
		line: cstr(r[8:40]),
		user: cstr(r[44:76]),
		host: cstr(r[76:332]),
		sec:  int64(int32(binary.LittleEndian.Uint32(r[340:344]))),
	}
}

func parseBtmp(absPath, sourcePath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if info.Size() > maxBtmpBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, info.Size())
	}
	if info.Size()%btmpRecordSize != 0 {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrNotBtmp, info.Size())
	}

	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	if info.Size() == 0 {
		out.Coverage = cov
		return out, nil
	}

	buf := make([]byte, btmpChunkRecs*btmpRecordSize)
	recNum := 0
	for {
		n, readErr := io.ReadFull(f, buf)
		if readErr == io.EOF {
			break
		}
		if readErr != nil && readErr != io.ErrUnexpectedEOF {
			return out, readErr
		}

		complete := (n / btmpRecordSize) * btmpRecordSize
		for off := 0; off < complete; off += btmpRecordSize {
			recNum++
			rec := buf[off : off+btmpRecordSize]
			if isAllZeroFast(rec) {
				continue
			}

			ut := decodeBtmpRecord(rec)
			if ut.typ == 0 && ut.user == "" && ut.host == "" && ut.line == "" && ut.sec == 0 {
				continue
			}

			if len(out.Events) >= maxBtmpRecords {
				cov.LimitReached = true
				cov.Notes = append(cov.Notes, fmt.Sprintf("btmp record limit (%d) reached; remaining records were not emitted", maxBtmpRecords))
				out.Coverage = cov
				return out, nil
			}

			ts := time.Time{}
			if ut.sec > 0 {
				ts = time.Unix(ut.sec, 0).UTC()
			}
			ref := "record:" + strconv.Itoa(recNum)
			extra := map[string]string{
				"login_source":    "btmp",
				"tty":             ut.line,
				"pid":             strconv.FormatInt(int64(ut.pid), 10),
				"ut_type":         utmpTypeName(ut.typ),
				"ut_type_code":    strconv.FormatInt(int64(ut.typ), 10),
				"source_file":     sourcePath,
				"timestamp_known": strconv.FormatBool(!ts.IsZero()),
				"claim_note":      "Binary btmp failed-authentication record written by PAM/login/sshd; independent of text syslog.",
			}
			if ut.host != "" {
				extra["remote_host"] = ut.host
			}

			ev := model.Event{
				Timestamp:       ts,
				EventType:       model.EventLogonFailure,
				User:            ut.user,
				PID:             int64(ut.pid),
				FilePath:        sourcePath,
				NetworkSource:   ut.host,
				ArtifactType:    model.ArtifactLinuxLoginHistory,
				Parser:          parserName,
				Confidence:      0.9,
				SourceReference: ref,
				Extra:           extra,
			}
			rawStr := fmt.Sprintf("type=%d pid=%d user=%q line=%q host=%q tv_sec=%d",
				ut.typ, ut.pid, ut.user, ut.line, ut.host, ut.sec)

			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: rawStr})
			cov.RecordsRead++
			cov.Mapped++
			if ts.IsZero() {
				cov.Undated++
			}
		}

		if readErr == io.ErrUnexpectedEOF {
			break
		}
	}

	out.Coverage = cov
	return out, nil
}

// ---------- 2. lastlog (sparse-aware streaming reader) ----------

func parseLastlog(absPath, sourcePath string) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}

	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	logicalSize := info.Size()
	if logicalSize == 0 {
		out.Coverage = cov
		return out, nil
	}
	if logicalSize < lastlogRecordSize {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrNotLastlog, logicalSize)
	}

	scanLimit := logicalSize
	if scanLimit > maxLastlogScanBytes {
		scanLimit = maxLastlogScanBytes
		cov.LimitReached = true
		maxUID := (scanLimit / lastlogRecordSize) - 1
		cov.Notes = append(cov.Notes, fmt.Sprintf("lastlog logical size (%d bytes) exceeds bounded 512 MiB scan ceiling; UIDs above %d were not scanned", logicalSize, maxUID))
	}

	reader := io.LimitReader(f, scanLimit)
	buf := make([]byte, lastlogChunkRecs*lastlogRecordSize)
	var uid int64
	var nonZeroBytes int64
	var trailingPartial int

	for {
		n, readErr := io.ReadFull(reader, buf)
		if readErr == io.EOF {
			break
		}
		if readErr != nil && readErr != io.ErrUnexpectedEOF {
			return out, readErr
		}

		completeRecs := n / lastlogRecordSize
		trailingPartial = n % lastlogRecordSize
		chunk := buf[:completeRecs*lastlogRecordSize]

		// Fast path: skip an entire ~1 MiB sparse zero hole in one uint64 sweep.
		if isAllZeroFast(chunk) {
			uid += int64(completeRecs)
			if readErr == io.ErrUnexpectedEOF {
				break
			}
			continue
		}

		for rIdx := 0; rIdx < completeRecs; rIdx++ {
			rec := chunk[rIdx*lastlogRecordSize : (rIdx+1)*lastlogRecordSize]
			curUID := uid
			uid++

			if isAllZeroFast(rec) {
				continue
			}

			nonZeroBytes += lastlogRecordSize
			if nonZeroBytes > maxLastlogNonZeroBytes {
				cov.LimitReached = true
				cov.Notes = append(cov.Notes, fmt.Sprintf("lastlog non-zero data ceiling (%d bytes) reached at UID %d", maxLastlogNonZeroBytes, curUID))
				out.Coverage = cov
				return out, nil
			}

			llTime := int64(int32(binary.LittleEndian.Uint32(rec[0:4])))
			if llTime <= 0 {
				continue
			}

			if len(out.Events) >= maxLastlogEvents {
				cov.LimitReached = true
				cov.Notes = append(cov.Notes, fmt.Sprintf("lastlog entry limit (%d) reached at UID %d", maxLastlogEvents, curUID))
				out.Coverage = cov
				return out, nil
			}

			llLine := cstr(rec[4:36])
			llHost := cstr(rec[36:292])
			ts := time.Unix(llTime, 0).UTC()
			uidStr := strconv.FormatInt(curUID, 10)
			ref := "uid:" + uidStr

			ev := model.Event{
				Timestamp:       ts,
				EventType:       model.EventLinuxLastLog,
				FilePath:        sourcePath,
				NetworkSource:   llHost,
				ArtifactType:    model.ArtifactLinuxLoginHistory,
				Parser:          parserName,
				Confidence:      0.9,
				SourceReference: ref,
				Extra: map[string]string{
					"uid":             uidStr,
					"tty":             llLine,
					"remote_host":     llHost,
					"source_file":     sourcePath,
					"timestamp_known": "true",
					"claim_note":      "Binary lastlog per-UID most recent login record; records last login timestamp, terminal, and remote host independent of text syslog.",
				},
			}
			rawStr := fmt.Sprintf("uid=%d ll_time=%d ll_line=%q ll_host=%q", curUID, llTime, llLine, llHost)

			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: rawStr})
			cov.RecordsRead++
			cov.Mapped++
		}

		if readErr == io.ErrUnexpectedEOF {
			break
		}
	}

	if trailingPartial > 0 && logicalSize <= maxLastlogScanBytes {
		cov.Notes = append(cov.Notes, fmt.Sprintf("ignored %d trailing partial bytes at end of lastlog (record size is %d bytes)", trailingPartial, lastlogRecordSize))
	}

	out.Coverage = cov
	return out, nil
}

// ---------- Binary decoding helpers ----------

func isAllZeroFast(b []byte) bool {
	i := 0
	for ; i+8 <= len(b); i += 8 {
		if binary.LittleEndian.Uint64(b[i:i+8]) != 0 {
			return false
		}
	}
	for ; i < len(b); i++ {
		if b[i] != 0 {
			return false
		}
	}
	return true
}

func cstr(b []byte) string {
	for i, c := range b {
		if c == 0 {
			b = b[:i]
			break
		}
	}
	return strings.ToValidUTF8(string(b), "\uFFFD")
}

func utmpTypeName(t int32) string {
	switch t {
	case 0:
		return "EMPTY"
	case 1:
		return "RUN_LVL"
	case 2:
		return "BOOT_TIME"
	case 3:
		return "NEW_TIME"
	case 4:
		return "OLD_TIME"
	case 5:
		return "INIT_PROCESS"
	case 6:
		return "LOGIN_PROCESS"
	case 7:
		return "USER_PROCESS"
	case 8:
		return "DEAD_PROCESS"
	case 9:
		return "ACCOUNTING"
	default:
		return "UNKNOWN(" + strconv.FormatInt(int64(t), 10) + ")"
	}
}
