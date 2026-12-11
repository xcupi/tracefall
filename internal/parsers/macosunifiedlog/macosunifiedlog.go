// Package macosunifiedlog parses macOS Unified Logs in Apple `log show --style
// ndjson` / `--style json` format, Mandiant `macos-UnifiedLogs` JSONL format
// (including gzip-compressed streams), and binary `.tracev3` header/chunk
// catalog metadata with bounded O(1)-memory streaming and strict secret
// redaction.
package macosunifiedlog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName                = "macosunifiedlog@1"
	artifactMacOSUnifiedLog   = "macos_unified_log"
	eventMacOSUnifiedLogEntry = "macos_unified_log_entry"
	providerMacOSUnifiedLog   = "macOS Unified Log"

	maxDecompressedBytes = 512 << 20 // 512 MiB decompressed cap
	maxTraceV3ScanBytes  = 64 << 20  // 64 MiB bounded scan for .tracev3 chunk headers
	maxEvents            = 1_000_000
	maxSniffDecompressed = 8 << 10 // 8 KiB gzip header inspection window
	maxFieldLen          = 2048
	maxMessageLen        = 4096
	maxRawBytes          = 64 << 10
	batchEvents          = 256
	batchByteLimit       = 1 << 20

	traceV3TagHeader       uint32 = 0x00001000
	traceV3SubtagHeader    uint32 = 0x00000011
	traceV3MinHeaderData   uint64 = 0x40
	traceV3MaxHeaderData   uint64 = 65536
	traceV3TagSimpleDump   uint32 = 0x00006001
	traceV3TagStateDump    uint32 = 0x00006002
	traceV3TagTimeSync     uint32 = 0x00006003
	traceV3TagCatalog      uint32 = 0x0000600b
	traceV3TagChunkData    uint32 = 0x0000600d
	traceV3SubchunkSysInfo uint32 = 0x00006101
	traceV3SubchunkTZPath  uint32 = 0x00006103

	redactedPlaceholder = "[REDACTED]"

	traceV3ClaimNote = "Binary .tracev3 header and chunk catalog metadata only; raw .tracev3 binary decompression and individual log record extraction require exporting via Apple 'log show --style ndjson' or Mandiant macos-UnifiedLogs."
)

var (
	errDecompressedLimitExceeded = errors.New("macosunifiedlog: decompressed size exceeds 512 MiB limit")
	errEventLimitExceeded        = errors.New("macosunifiedlog: event count exceeds 1000000 limit")

	// Explicit rejection patterns for other JSON log schemas (zero-collision).
	reKeyEventVersion = regexp.MustCompile(`"eventVersion"\s*:`)
	reKeyAWSRegion    = regexp.MustCompile(`"awsRegion"\s*:`)
	reKeyProtoPayload = regexp.MustCompile(`"protoPayload"\s*:`)
	reKeyLogName      = regexp.MustCompile(`"logName"\s*:`)
	reKeyEventType    = regexp.MustCompile(`"event_type"\s*:`)
	reKeyFlowID       = regexp.MustCompile(`"flow_id"\s*:`)
	reKeySrcIP        = regexp.MustCompile(`"src_ip"\s*:`)
	reKeyAuditData    = regexp.MustCompile(`"AuditData"\s*:`)
	reKeyStream       = regexp.MustCompile(`"stream"\s*:`)
	reKeyLog          = regexp.MustCompile(`"log"\s*:`)
	reKeyClientID     = regexp.MustCompile(`"ClientId"\s*:`)

	// Strict Apple Unified Log JSON / NDJSON schema fingerprint keys.
	reKeyEventMessage     = regexp.MustCompile(`"eventMessage"\s*:`)
	reKeyMessage          = regexp.MustCompile(`"message"\s*:`)
	reKeyMachTimestamp    = regexp.MustCompile(`"machTimestamp"\s*:`)
	reKeyProcessImagePath = regexp.MustCompile(`"processImagePath"\s*:`)
	reKeyTimezoneName     = regexp.MustCompile(`"timezone_name"\s*:`)
	reKeyLibraryUUID      = regexp.MustCompile(`"library_uuid"\s*:`)
	reKeySubsystem        = regexp.MustCompile(`"subsystem"\s*:`)
	reKeyCategory         = regexp.MustCompile(`"category"\s*:`)
	reKeyProcess          = regexp.MustCompile(`"process"\s*:`)
	reKeyPID              = regexp.MustCompile(`"pid"\s*:`)

	// Remote IP extraction patterns (validated with netip.ParseAddr).
	reRemoteIPPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bfrom\s+(\[[0-9a-f:.]+\]|[0-9a-f:.]+)`),
		regexp.MustCompile(`(?i)\bclient\s*[=:]\s*(\[[0-9a-f:.]+\]|[0-9a-f:.]+)`),
		regexp.MustCompile(`(?i)\bremote[\s_-]+address\s*[=:]?\s*(\[[0-9a-f:.]+\]|[0-9a-f:.]+)`),
		regexp.MustCompile(`(?i)\b(?:rhost|peer)\s*[=:]\s*(\[[0-9a-f:.]+\]|[0-9a-f:.]+)`),
	}

	// Username extraction patterns for sudo, sshd, auth, and ScreenSharing messages.
	reUserSudoPrefix  = regexp.MustCompile(`(?i)\bsudo:\s*([A-Za-z0-9._@-]{1,64})\b`)
	reUserSudoTTY     = regexp.MustCompile(`^\s*([A-Za-z0-9._@-]{1,64})\s*:\s*TTY=`)
	reUserSSHAuth     = regexp.MustCompile(`(?i)\b(?:Accepted|Failed|Postponed)\s+\S+\s+for\s+(?:invalid\s+user\s+)?([A-Za-z0-9._@-]{1,64})\b`)
	reUserInvalidSSH  = regexp.MustCompile(`(?i)\bInvalid\s+user\s+([A-Za-z0-9._@-]{1,64})\b`)
	reUserForUser     = regexp.MustCompile(`(?i)\bfor\s+user\s+([A-Za-z0-9._@-]{1,64})\b`)
	reUserKeyValue    = regexp.MustCompile(`(?i)\buser\s*[=:]\s*([A-Za-z0-9._@-]{1,64})\b`)
	reValidUser       = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	reAppleBuildToken = regexp.MustCompile(`^[0-9]{2}[A-Z][0-9]{2,4}[a-z]?$`)

	// Inline secret redaction patterns applied to messages and raw evidence.
	rePEMBlock         = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	reTruncatedPrivPEM = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----[^"]*`)
	reBearerToken      = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"';,\\]+)`)
	reBasicAuth        = regexp.MustCompile(`(?i)\b(Basic\s+)([A-Za-z0-9+/=]{8,})`)
	reJWT              = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b`)
	reInlineSecretEq   = regexp.MustCompile(`(?i)\b([a-z0-9_]*(?:password|passwd|pwd|secret|token|private_key|api_key|apikey|access_key|signing_key|encryption_key)\s*=\s*)("[^"]*"|'[^']*'|[^\s&"';,\\]+)`)
	reInlineSecretHd   = regexp.MustCompile(`(?i)\b((?:x-api-key|api-key|api_key|apikey|access_token|refresh_token|id_token|client_secret|secret_key|private_key|auth_token|password|passwd|secret|token|authorization)\s*:\s*(?:(?:Bearer|Basic)\s+)?)("[^"]*"|'[^']*'|[^\s&"';,\\]+)`)
	reSecretCLIFlag    = regexp.MustCompile(`(?i)((?:^|[\s"'(\[;,])--?(?:api[-_]?key|access[-_]?token|auth[-_]?token|client[-_]?secret|secret[-_]?key|private[-_]?key|token|secret)[ =])\s*("[^"]*"|'[^']*'|[^\s"';,\\]+)`)
)

// secretKeyNames holds normalized JSON key names whose values are always
// replaced with "[REDACTED]" before serialization into RawEvidence.
var secretKeyNames = map[string]struct{}{
	"password":         {},
	"passwd":           {},
	"passphrase":       {},
	"token":            {},
	"accesstoken":      {},
	"refreshtoken":     {},
	"idtoken":          {},
	"sessiontoken":     {},
	"bearertoken":      {},
	"authtoken":        {},
	"secret":           {},
	"secretkey":        {},
	"secretaccesskey":  {},
	"clientsecret":     {},
	"privatekey":       {},
	"sshprivatekey":    {},
	"apikey":           {},
	"authorization":    {},
	"cookie":           {},
	"credentials":      {},
	"encryptionkey":    {},
	"signingkey":       {},
	"masterkey":        {},
	"awssecretkey":     {},
	"awssecuritytoken": {},
}

// ignoredExtractedUsers filters out common English/log tokens that cannot be
// real usernames when heuristically scanning messages.
var ignoredExtractedUsers = map[string]struct{}{
	"invalid": {},
	"user":    {},
	"unknown": {},
	"none":    {},
	"null":    {},
	"port":    {},
	"from":    {},
	"with":    {},
	"failed":  {},
	"error":   {},
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, parsers.ContentConfirmer, and parsers.StreamingParser.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.StreamingParser  = Parser{}
)

// New returns a new macOS Unified Log parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactMacOSUnifiedLog }

// Detect matches binary .tracev3 files and JSON/NDJSON/log exports carrying an
// explicit macOS Unified Log filename marker or living inside a *.logarchive/
// bundle, while rejecting AppleDouble (._*) sidecar files.
func (Parser) Detect(relPath string) bool {
	norm := normalizeLowerPath(relPath)
	if norm == "" {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" || strings.HasPrefix(base, "._") {
		return false
	}
	if strings.HasSuffix(base, ".tracev3") {
		return true
	}
	if !hasUnifiedLogTextExtension(base) {
		return false
	}
	if isInsideLogArchive(norm) {
		return true
	}
	for _, marker := range []string{
		"unifiedlog",
		"unified_log",
		"unified-log",
		"macos_unified",
		"macos-unified",
		"logshow",
		"log_show",
		"log-show",
		"apple_unified",
	} {
		if strings.Contains(base, marker) {
			return true
		}
	}
	return false
}

func hasUnifiedLogTextExtension(base string) bool {
	for _, ext := range []string{
		".json",
		".jsonl",
		".ndjson",
		".log",
		".json.gz",
		".jsonl.gz",
		".ndjson.gz",
		".log.gz",
	} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

func isInsideLogArchive(normLower string) bool {
	parts := strings.Split(normLower, "/")
	if len(parts) < 2 {
		return false
	}
	for _, seg := range parts[:len(parts)-1] {
		if strings.HasSuffix(seg, ".logarchive") && len(seg) > len(".logarchive") {
			return true
		}
	}
	return false
}

// DetectContent recognizes binary .tracev3 header chunks or Apple Unified Log
// JSON/NDJSON exports (including gzip-compressed streams up to 8 KiB) while
// strictly rejecting CloudTrail, GCP, Kubernetes, Suricata, M365, Docker, and
// Velociraptor logs.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeMacOSUnifiedLog(header)
}

// ConfirmContent verifies that a filename-matched file carries either a binary
// .tracev3 header chunk or a valid macOS Unified Log JSON/NDJSON schema.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeMacOSUnifiedLog(header)
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func looksLikeTraceV3(header []byte) bool {
	if len(header) < 16 {
		return false
	}
	tag := binary.LittleEndian.Uint32(header[0:4])
	subtag := binary.LittleEndian.Uint32(header[4:8])
	dataSize := binary.LittleEndian.Uint64(header[8:16])
	return tag == traceV3TagHeader &&
		subtag == traceV3SubtagHeader &&
		dataSize >= traceV3MinHeaderData &&
		dataSize <= traceV3MaxHeaderData
}

func looksLikeMacOSUnifiedLog(header []byte) bool {
	if looksLikeTraceV3(header) {
		return true
	}
	if len(header) < 20 {
		return false
	}
	sample := header
	if isGzipMagic(header) {
		decompressed, ok := gunzipPrefix(header, maxSniffDecompressed)
		if !ok || len(decompressed) < 20 {
			return false
		}
		sample = decompressed
	}
	if bytes.IndexByte(sample, 0x00) >= 0 {
		return false
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(sample), "\xef\xbb\xbf"))
	if !strings.HasPrefix(text, "{") && !strings.HasPrefix(text, "[") {
		return false
	}

	// Explicit rejection of other JSON log formats to guarantee zero collision.
	if reKeyEventVersion.MatchString(text) || reKeyAWSRegion.MatchString(text) {
		return false
	}
	if reKeyProtoPayload.MatchString(text) || reKeyLogName.MatchString(text) {
		return false
	}
	if strings.Contains(text, "audit.k8s.io") {
		return false
	}
	if reKeyEventType.MatchString(text) && (reKeyFlowID.MatchString(text) || reKeySrcIP.MatchString(text)) {
		return false
	}
	if reKeyAuditData.MatchString(text) {
		return false
	}
	if reKeyStream.MatchString(text) && reKeyLog.MatchString(text) {
		return false
	}
	if reKeyClientID.MatchString(text) {
		return false
	}

	// Positive Apple Unified Log schema match.
	if reKeyEventMessage.MatchString(text) {
		return true
	}
	if reKeyMessage.MatchString(text) {
		if reKeyMachTimestamp.MatchString(text) ||
			reKeyProcessImagePath.MatchString(text) ||
			reKeyTimezoneName.MatchString(text) ||
			reKeyLibraryUUID.MatchString(text) {
			return true
		}
		if reKeySubsystem.MatchString(text) &&
			reKeyCategory.MatchString(text) &&
			(reKeyProcess.MatchString(text) || reKeyPID.MatchString(text)) {
			return true
		}
	}
	return false
}

// gunzipPrefix safely decompresses up to maxBytes from a possibly truncated
// gzip header buffer, tolerating io.ErrUnexpectedEOF on truncated sniff headers.
func gunzipPrefix(header []byte, maxBytes int) ([]byte, bool) {
	zr, err := gzip.NewReader(bytes.NewReader(header))
	if err != nil {
		return nil, false
	}
	defer zr.Close()

	var out bytes.Buffer
	buf := make([]byte, 1024)
	for out.Len() < maxBytes {
		want := maxBytes - out.Len()
		if want > len(buf) {
			want = len(buf)
		}
		n, rerr := zr.Read(buf[:want])
		if n > 0 {
			out.Write(buf[:n])
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
				break
			}
			if out.Len() == 0 {
				return nil, false
			}
			break
		}
	}
	return out.Bytes(), out.Len() > 0
}

// Parse reads a macOS Unified Log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a macOS Unified Log file and collects all normalized events.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		if len(out.Events)+len(batch.Events) > maxEvents {
			return errEventLimitExceeded
		}
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	out.Coverage = cov
	if err != nil {
		return parsers.ParseResult{Coverage: cov}, err
	}
	return out, nil
}

// limitCheckReader bounds decompressed bytes strictly to limit and flags overflow.
type limitCheckReader struct {
	r        io.Reader
	read     int64
	limit    int64
	exceeded bool
}

func (l *limitCheckReader) Read(p []byte) (int, error) {
	if l.exceeded {
		return 0, errDecompressedLimitExceeded
	}
	rem := l.limit - l.read + 1
	if int64(len(p)) > rem {
		p = p[:rem]
	}
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		l.exceeded = true
		return 0, errDecompressedLimitExceeded
	}
	return n, err
}

// ParseStream streams macOS Unified Log events from Apple `log show` JSON/NDJSON,
// Mandiant `macos-UnifiedLogs` JSONL (optionally gzip-compressed), or binary
// `.tracev3` header/chunk metadata in bounded memory while maintaining strict
// ParseCoverage invariants and redacting all secrets before serialization.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, emit parsers.RecordSink) (*model.ParseCoverage, error) {
	if emit == nil {
		return &model.ParseCoverage{}, errors.New("macosunifiedlog: nil record sink")
	}
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	emittedCount := 0
	cov := &model.ParseCoverage{EmittedEvents: &emittedCount}
	if st.Size() == 0 {
		return cov, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	normRelPath := resolveEvidencePath(absPath, pc.EvidencePath)

	brFile := bufio.NewReaderSize(f, 64*1024)
	peek16, peekErr := brFile.Peek(16)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, bufio.ErrBufferFull) {
		return cov, peekErr
	}
	if looksLikeTraceV3(peek16) {
		return parseTraceV3Stream(ctx, brFile, st.Size(), normRelPath, cov, &emittedCount, emit)
	}

	var src io.Reader = brFile
	var gz *gzip.Reader
	if isGzipMagic(peek16) {
		gz, err = gzip.NewReader(brFile)
		if err != nil {
			cov.RecordsFailed++
			return cov, fmt.Errorf("macosunifiedlog: gzip open: %w", err)
		}
		defer gz.Close()
		src = gz
	}

	lr := &limitCheckReader{r: src, limit: maxDecompressedBytes}
	br := bufio.NewReaderSize(lr, 128*1024)

	// Strip optional UTF-8 BOM.
	if bom, berr := br.Peek(3); berr == nil && len(bom) == 3 && bom[0] == 0xef && bom[1] == 0xbb && bom[2] == 0xbf {
		_, _ = br.Discard(3)
	}

	dec := json.NewDecoder(br)
	dec.UseNumber()

	var batch parsers.ParseResult
	batchBytes := 0
	flush := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		if err := emit(batch); err != nil {
			return err
		}
		batch = parsers.ParseResult{}
		batchBytes = 0
		return nil
	}

	recordSeq := 0
	handleRecord := func(rawMap map[string]any) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if emittedCount >= maxEvents {
			if err := flush(); err != nil {
				return err
			}
			cov.LimitReached = true
			return errEventLimitExceeded
		}
		recordSeq++
		cov.RecordsRead++

		if len(rawMap) == 0 {
			cov.Unmapped++
			return nil
		}

		// Recursively redact sensitive keys and inline secrets BEFORE extracting
		// Event fields or serializing RawEvidence.
		sanitized := sanitizeRecord(rawMap)
		ev, ok := mapUnifiedLogRecord(sanitized, normRelPath, recordSeq)
		if !ok {
			cov.Unmapped++
			return nil
		}

		rawBytes, merr := json.Marshal(sanitized)
		if merr != nil {
			cov.Unmapped++
			return nil
		}
		rawStr := clipUTF8(redactStringSecrets(string(rawBytes)), maxRawBytes)

		batch.Events = append(batch.Events, ev)
		batch.Raw = append(batch.Raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             rawStr,
		})
		cov.Mapped++
		emittedCount++
		if ev.Timestamp.IsZero() {
			cov.Undated++
		}
		batchBytes += len(rawStr) + 256
		if len(batch.Events) >= batchEvents || batchBytes >= batchByteLimit {
			return flush()
		}
		return nil
	}

	handleReadErr := func(op string, rerr error) (*model.ParseCoverage, error) {
		if lr.exceeded || errors.Is(rerr, errDecompressedLimitExceeded) {
			cov.LimitReached = true
			return cov, errDecompressedLimitExceeded
		}
		cov.RecordsFailed++
		return cov, fmt.Errorf("macosunifiedlog: %s: %w", op, rerr)
	}

	// Stream top-level JSON values: supports JSON array [...] and NDJSON/JSONL objects.
	for {
		if err := ctx.Err(); err != nil {
			return cov, err
		}
		tok, terr := dec.Token()
		if errors.Is(terr, io.EOF) {
			break
		}
		if terr != nil {
			return handleReadErr("reading token", terr)
		}

		delim, ok := tok.(json.Delim)
		if !ok {
			return handleReadErr("unexpected top-level token", fmt.Errorf("got %T", tok))
		}

		switch delim {
		case '[':
			for dec.More() {
				var rec map[string]any
				if derr := dec.Decode(&rec); derr != nil {
					return handleReadErr("decoding array record", derr)
				}
				if herr := handleRecord(rec); herr != nil {
					return cov, herr
				}
			}
			if _, cerr := dec.Token(); cerr != nil {
				return handleReadErr("closing array", cerr)
			}

		case '{':
			rec, derr := decodeRemainingObject(dec)
			if derr != nil {
				return handleReadErr("decoding object record", derr)
			}
			if herr := handleRecord(rec); herr != nil {
				return cov, herr
			}

		default:
			return handleReadErr("unexpected delimiter", fmt.Errorf("got %q", delim))
		}
	}

	if err := flush(); err != nil {
		return cov, err
	}
	if gz != nil {
		if err := gz.Close(); err != nil {
			cov.RecordsFailed++
			return cov, fmt.Errorf("macosunifiedlog: gzip close: %w", err)
		}
	}
	return cov, nil
}

func decodeRemainingObject(dec *json.Decoder) (map[string]any, error) {
	out := make(map[string]any)
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return nil, fmt.Errorf("invalid object key %T", keyTok)
		}
		var val any
		if err := dec.Decode(&val); err != nil {
			return nil, err
		}
		out[key] = val
	}
	if _, err := dec.Token(); err != nil {
		return nil, err
	}
	return out, nil
}

// ---------- Binary .tracev3 Header & Chunk Catalog Parsing ----------

type traceV3HeaderMeta struct {
	TimebaseNumer    uint32
	TimebaseDenom    uint32
	ContinuousTime   uint64
	WallClockUTC     time.Time
	TZOffsetMinutes  int32
	DSTFlag          int32
	HeaderDataSize   uint64
	OSBuild          string
	HardwareModel    string
	TimezonePath     string
	ChunkCounts      map[string]int
	ScannedChunks    int
	BytesScanned     int64
	ScanBudgetCapped bool
}

func parseTraceV3Stream(
	ctx context.Context,
	br *bufio.Reader,
	fileSize int64,
	normRelPath string,
	cov *model.ParseCoverage,
	emittedCount *int,
	emit parsers.RecordSink,
) (*model.ParseCoverage, error) {
	if err := ctx.Err(); err != nil {
		return cov, err
	}

	var hdr16 [16]byte
	if _, err := io.ReadFull(br, hdr16[:]); err != nil {
		cov.RecordsFailed++
		return cov, fmt.Errorf("macosunifiedlog: tracev3 header read: %w", err)
	}
	if !looksLikeTraceV3(hdr16[:]) {
		cov.RecordsFailed++
		return cov, errors.New("macosunifiedlog: invalid tracev3 header chunk")
	}
	dataSize := binary.LittleEndian.Uint64(hdr16[8:16])

	payload := make([]byte, dataSize)
	if _, err := io.ReadFull(br, payload); err != nil {
		cov.RecordsFailed++
		return cov, fmt.Errorf("macosunifiedlog: tracev3 header payload truncated: %w", err)
	}

	fullHdr := make([]byte, 16+len(payload))
	copy(fullHdr[0:16], hdr16[:])
	copy(fullHdr[16:], payload)

	meta := traceV3HeaderMeta{
		TimebaseNumer:   binary.LittleEndian.Uint32(fullHdr[16:20]),
		TimebaseDenom:   binary.LittleEndian.Uint32(fullHdr[20:24]),
		ContinuousTime:  binary.LittleEndian.Uint64(fullHdr[24:32]),
		TZOffsetMinutes: int32(binary.LittleEndian.Uint32(fullHdr[44:48])),
		DSTFlag:         int32(binary.LittleEndian.Uint32(fullHdr[48:52])),
		HeaderDataSize:  dataSize,
		ChunkCounts:     make(map[string]int),
	}

	wallSec := binary.LittleEndian.Uint64(fullHdr[32:40])
	wallUsec := binary.LittleEndian.Uint32(fullHdr[40:44])
	if wallSec > 0 && wallSec <= 4_102_444_800 {
		nsec := int64(0)
		if wallUsec < 1_000_000 {
			nsec = int64(wallUsec) * 1000
		}
		meta.WallClockUTC = time.Unix(int64(wallSec), nsec).UTC()
	}

	// Scan subchunks inside the header chunk (beginning at offset 56) for OS
	// build, hardware model, and timezone path strings.
	if len(fullHdr) > 56 {
		parseTraceV3HeaderSubchunks(fullHdr[56:], &meta)
	}

	bytesScanned := int64(16) + int64(dataSize)
	bytesScanned += skipOptionalZeroPadding(br, dataSize)

	var (
		extractedEvents []model.Event
		extractedRaw    []model.RawEvidence
		seenDedup       = make(map[string]struct{})
		recordSeq       int
	)

	// Bounded scan of subsequent chunk headers up to maxTraceV3ScanBytes (64 MiB).
	for bytesScanned < maxTraceV3ScanBytes {
		if err := ctx.Err(); err != nil {
			return cov, err
		}
		var chdr [16]byte
		n, rerr := io.ReadFull(br, chdr[:])
		if errors.Is(rerr, io.EOF) && n == 0 {
			break
		}
		if rerr != nil {
			// Trailing partial bytes at EOF; stop scanning without losing header metadata.
			break
		}
		bytesScanned += 16

		cTag := binary.LittleEndian.Uint32(chdr[0:4])
		cSize := binary.LittleEndian.Uint64(chdr[8:16])

		// Reject implausibly huge chunk sizes that indicate corrupt/unaligned tail bytes.
		if cSize > 256<<20 {
			break
		}

		bucket := traceV3ChunkTagName(cTag)
		meta.ChunkCounts[bucket]++
		meta.ScannedChunks++

		remainingBudget := maxTraceV3ScanBytes - bytesScanned
		if int64(cSize) > remainingBudget {
			meta.ScanBudgetCapped = true
			bytesScanned = maxTraceV3ScanBytes
			break
		}

		if cSize > 0 {
			if cTag == traceV3TagChunkData && cSize <= maxTraceV3ChunkBytes && len(extractedEvents) < maxTraceV3ExtractedEvents {
				chunkBuf := make([]byte, int(cSize))
				rn, cerr := io.ReadFull(br, chunkBuf)
				bytesScanned += int64(rn)
				if cerr != nil {
					break
				}
				bytesScanned += skipOptionalZeroPadding(br, cSize)
				if decomp, ok := decompressTraceV3BV41(chunkBuf); ok {
					evs, raws := extractTraceV3ChunkRecords(
						decomp, meta, normRelPath, meta.ScannedChunks,
						maxTraceV3ExtractedEvents-len(extractedEvents),
						seenDedup, &recordSeq,
					)
					extractedEvents = append(extractedEvents, evs...)
					extractedRaw = append(extractedRaw, raws...)
				}
			} else {
				copied, cerr := io.CopyN(io.Discard, br, int64(cSize))
				bytesScanned += copied
				if cerr != nil {
					break
				}
				bytesScanned += skipOptionalZeroPadding(br, cSize)
			}
		}
	}
	meta.BytesScanned = bytesScanned

	chunkCountsStr := formatChunkCounts(meta.ChunkCounts)
	summaryMsg := fmt.Sprintf(
		"macOS .tracev3 header metadata (scanned_chunks=%d, chunk_counts=%s, tz_offset_min=%d)",
		meta.ScannedChunks, chunkCountsStr, meta.TZOffsetMinutes,
	)
	if meta.OSBuild != "" {
		summaryMsg += " os_build=" + meta.OSBuild
	}

	extra := map[string]string{
		"log_format":              "tracev3_header",
		"timezone_offset_minutes": strconv.Itoa(int(meta.TZOffsetMinutes)),
		"dst_flag":                strconv.Itoa(int(meta.DSTFlag)),
		"timebase_numer":          strconv.FormatUint(uint64(meta.TimebaseNumer), 10),
		"timebase_denom":          strconv.FormatUint(uint64(meta.TimebaseDenom), 10),
		"chunk_counts":            chunkCountsStr,
		"scanned_chunks":          strconv.Itoa(meta.ScannedChunks),
		"message":                 summaryMsg,
		"claim_note":              traceV3ClaimNote,
	}
	if len(extractedEvents) > 0 {
		extra["extracted_security_records"] = strconv.Itoa(len(extractedEvents))
	}
	setExtra(extra, "os_build", meta.OSBuild)
	setExtra(extra, "hardware_model", meta.HardwareModel)
	setExtra(extra, "timezone_path", meta.TimezonePath)
	if meta.ScanBudgetCapped {
		extra["scan_capped"] = "true"
	}

	ref := "tracev3:header"
	ev := model.Event{
		Timestamp:       meta.WallClockUTC,
		EventType:       eventMacOSUnifiedLogEntry,
		Provider:        providerMacOSUnifiedLog,
		FilePath:        normRelPath,
		ArtifactType:    artifactMacOSUnifiedLog,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"log_format":                 "tracev3_header",
		"file_path":                  normRelPath,
		"file_size":                  fileSize,
		"bytes_scanned":              meta.BytesScanned,
		"header_data_size":           meta.HeaderDataSize,
		"timebase_numer":             meta.TimebaseNumer,
		"timebase_denom":             meta.TimebaseDenom,
		"continuous_time":            meta.ContinuousTime,
		"timezone_offset_minutes":    meta.TZOffsetMinutes,
		"dst_flag":                   meta.DSTFlag,
		"os_build":                   meta.OSBuild,
		"hardware_model":             meta.HardwareModel,
		"timezone_path":              meta.TimezonePath,
		"chunk_counts":               meta.ChunkCounts,
		"scanned_chunks":             meta.ScannedChunks,
		"extracted_security_records": len(extractedEvents),
		"scan_capped":                meta.ScanBudgetCapped,
		"claim_note":                 traceV3ClaimNote,
	}
	if !meta.WallClockUTC.IsZero() {
		rawObj["wall_clock_utc"] = meta.WallClockUTC.Format(time.RFC3339Nano)
	}
	rawBytes, _ := json.Marshal(rawObj)

	allEvents := make([]model.Event, 0, 1+len(extractedEvents))
	allRaw := make([]model.RawEvidence, 0, 1+len(extractedRaw))
	allEvents = append(allEvents, ev)
	allRaw = append(allRaw, model.RawEvidence{
		SourceReference: ref,
		Raw:             clipUTF8(string(rawBytes), maxRawBytes),
	})
	allEvents = append(allEvents, extractedEvents...)
	allRaw = append(allRaw, extractedRaw...)

	for start := 0; start < len(allEvents); start += batchEvents {
		end := start + batchEvents
		if end > len(allEvents) {
			end = len(allEvents)
		}
		batch := parsers.ParseResult{
			Events: allEvents[start:end],
			Raw:    allRaw[start:end],
		}
		if err := emit(batch); err != nil {
			return cov, err
		}
	}

	cov.RecordsRead = len(allEvents)
	cov.Mapped = len(allEvents)
	*emittedCount = len(allEvents)
	for _, e := range allEvents {
		if e.Timestamp.IsZero() {
			cov.Undated++
		}
	}
	return cov, nil
}

func skipOptionalZeroPadding(br *bufio.Reader, size uint64) int64 {
	rem := size % 8
	if rem == 0 {
		return 0
	}
	pad := int(8 - rem)
	peek, err := br.Peek(pad)
	if err != nil || len(peek) < pad {
		return 0
	}
	for _, b := range peek {
		if b != 0 {
			return 0
		}
	}
	n, _ := br.Discard(pad)
	return int64(n)
}

func traceV3ChunkTagName(tag uint32) string {
	switch tag {
	case traceV3TagCatalog:
		return "catalog"
	case traceV3TagChunkData:
		return "chunk_data"
	case traceV3TagSimpleDump:
		return "simpledump"
	case traceV3TagStateDump:
		return "statedump"
	case traceV3TagTimeSync:
		return "timesync"
	case traceV3TagHeader:
		return "header"
	default:
		return "other"
	}
}

func formatChunkCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(counts))
	for k, v := range counts {
		if v > 0 {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return "none"
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, k+"="+strconv.Itoa(counts[k]))
	}
	return strings.Join(parts, ",")
}

func parseTraceV3HeaderSubchunks(sub []byte, meta *traceV3HeaderMeta) {
	pos := 0
	for pos+8 <= len(sub) {
		subTag := binary.LittleEndian.Uint32(sub[pos : pos+4])
		subSize := binary.LittleEndian.Uint32(sub[pos+4 : pos+8])
		if subTag == 0 || subSize == 0 || pos+8+int(subSize) > len(sub) {
			break
		}
		body := sub[pos+8 : pos+8+int(subSize)]
		switch subTag {
		case traceV3SubchunkSysInfo:
			// Standard Apple 0x6101 subchunk layout:
			// [0:4] unknown1, [4:8] unknown2, [8:24] build_version (16 bytes),
			// [24:56] hardware_model (32 bytes).
			if len(body) >= 24 {
				if build := extractPrintableCString(body[8:24]); build != "" {
					meta.OSBuild = build
				}
			}
			if meta.OSBuild == "" && len(body) >= 4 {
				if build := extractPrintableCString(body[:minInt(16, len(body))]); build != "" {
					meta.OSBuild = build
				}
			}
			if len(body) >= 56 {
				if modelStr := extractPrintableCString(body[24:56]); modelStr != "" {
					meta.HardwareModel = modelStr
				}
			} else if len(body) > 24 && meta.HardwareModel == "" {
				if modelStr := extractPrintableCString(body[24:]); modelStr != "" {
					meta.HardwareModel = modelStr
				}
			}
		case traceV3SubchunkTZPath:
			if tz := extractPrintableCString(body); tz != "" {
				meta.TimezonePath = tz
			}
		}
		nextPos := pos + 8 + int(subSize)
		if rem := nextPos % 8; rem != 0 && nextPos+(8-rem) <= len(sub) {
			allZero := true
			for _, b := range sub[nextPos : nextPos+(8-rem)] {
				if b != 0 {
					allZero = false
					break
				}
			}
			if allZero {
				nextPos += 8 - rem
			}
		}
		pos = nextPos
	}

	// Fallback scan for printable Apple OS build strings in header subchunk area.
	if meta.OSBuild == "" {
		for _, tok := range extractPrintableASCIIRuns(sub) {
			if reAppleBuildToken.MatchString(tok) {
				meta.OSBuild = tok
				break
			}
		}
	}
}

func extractPrintableCString(b []byte) string {
	end := bytes.IndexByte(b, 0)
	if end >= 0 {
		b = b[:end]
	}
	s := strings.TrimSpace(string(b))
	if s == "" {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return ""
		}
	}
	return s
}

func extractPrintableASCIIRuns(b []byte) []string {
	var runs []string
	start := -1
	for i, c := range b {
		if c >= 0x20 && c <= 0x7e {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			if i-start >= 4 {
				runs = append(runs, strings.TrimSpace(string(b[start:i])))
			}
			start = -1
		}
	}
	if start >= 0 && len(b)-start >= 4 {
		runs = append(runs, strings.TrimSpace(string(b[start:])))
	}
	return runs
}

// ---------- JSON / NDJSON Record Mapping ----------

func mapUnifiedLogRecord(rec map[string]any, normRelPath string, recordSeq int) (model.Event, bool) {
	_, hasEventMessage := rec["eventMessage"]
	_, hasMessage := rec["message"]
	_, hasProcImgPath := rec["processImagePath"]
	_, hasProcessID := rec["processID"]
	_, hasMachTS := rec["machTimestamp"]
	_, hasMessageType := rec["messageType"]
	_, hasProcess := rec["process"]
	_, hasSubsystem := rec["subsystem"]

	// Ignore trailing summary/footer objects emitted by `log show --style ndjson`
	// (e.g. {"finished": 1}) that contain no unified log entry fields.
	if !hasEventMessage && !hasMessage && !hasProcImgPath && !hasProcess && !hasSubsystem {
		return model.Event{}, false
	}

	logFormat := "mandiant_unifiedlogs"
	if hasEventMessage || hasProcImgPath || hasProcessID || hasMachTS || hasMessageType {
		logFormat = "log_show_json"
	}

	rawMsg := firstNonEmpty(strVal(rec["eventMessage"]), strVal(rec["message"]))
	msg := clipUTF8(redactStringSecrets(rawMsg), maxMessageLen)

	subsystem := clipUTF8(strings.TrimSpace(strVal(rec["subsystem"])), maxFieldLen)
	category := clipUTF8(strings.TrimSpace(strVal(rec["category"])), maxFieldLen)
	procImagePath := clipUTF8(strings.TrimSpace(firstNonEmpty(
		strVal(rec["processImagePath"]),
		strVal(rec["process"]),
	)), maxFieldLen)
	senderImagePath := clipUTF8(strings.TrimSpace(firstNonEmpty(
		strVal(rec["senderImagePath"]),
		strVal(rec["library"]),
	)), maxFieldLen)

	procName := extractProcessName(procImagePath)
	pidStr := strings.TrimSpace(firstNonEmpty(strVal(rec["processID"]), strVal(rec["pid"])))
	uidStr := strings.TrimSpace(firstNonEmpty(strVal(rec["userID"]), strVal(rec["euid"]), strVal(rec["uid"])))
	eventTypeStr := clipUTF8(strings.TrimSpace(firstNonEmpty(strVal(rec["eventType"]), strVal(rec["event_type"]))), maxFieldLen)
	messageTypeStr := clipUTF8(strings.TrimSpace(firstNonEmpty(strVal(rec["messageType"]), strVal(rec["log_type"]))), maxFieldLen)

	var pid int64
	if pidStr != "" {
		if parsedPID, err := strconv.ParseInt(pidStr, 10, 64); err == nil && parsedPID > 0 {
			pid = parsedPID
		}
	}

	ts := parseTimestampValue(rec["timestamp"])

	secDomain := classifySecurityDomain(subsystem, category, procName, procImagePath, senderImagePath, msg)
	sourceIP := extractRemoteIP(msg)
	user := extractUser(rec, procName, msg)

	claimNote := buildJSONClaimNote(logFormat, subsystem, procName, secDomain)

	extra := map[string]string{
		"log_format": logFormat,
		"claim_note": claimNote,
	}
	setExtra(extra, "subsystem", subsystem)
	setExtra(extra, "category", category)
	setExtra(extra, "process_name", procName)
	setExtra(extra, "process_image_path", procImagePath)
	setExtra(extra, "sender_image_path", senderImagePath)
	setExtra(extra, "pid", pidStr)
	setExtra(extra, "uid", uidStr)
	setExtra(extra, "event_type", eventTypeStr)
	setExtra(extra, "message_type", messageTypeStr)
	setExtra(extra, "security_domain", secDomain)
	setExtra(extra, "source_ip", sourceIP)
	setExtra(extra, "message", msg)

	ev := model.Event{
		Timestamp:       ts,
		User:            user,
		EventType:       eventMacOSUnifiedLogEntry,
		Provider:        providerMacOSUnifiedLog,
		ProcessName:     procName,
		ProcessPath:     procImagePath,
		PID:             pid,
		FilePath:        normRelPath,
		NetworkSource:   sourceIP,
		ArtifactType:    artifactMacOSUnifiedLog,
		SourceReference: "record:" + strconv.Itoa(recordSeq),
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}
	return ev, true
}

func classifySecurityDomain(subsystem, category, procName, procPath, senderPath, msg string) string {
	subL := strings.ToLower(subsystem)
	catL := strings.ToLower(category)
	procL := strings.ToLower(procName)
	pathL := strings.ToLower(procPath)
	senderL := strings.ToLower(senderPath)
	combined := subL + " " + catL + " " + procL + " " + pathL + " " + senderL

	// Gatekeeper / XProtect / MRT / syspolicy.
	if strings.Contains(combined, "syspolicy") ||
		strings.Contains(combined, "xprotect") ||
		strings.Contains(combined, "gatekeeper") ||
		isMRTIndicator(subL, procL, pathL, senderL) {
		return "gatekeeper_xprotect"
	}

	// TCC (Transparency, Consent, and Control).
	if strings.Contains(subL, "com.apple.tcc") ||
		procL == "tccd" ||
		strings.Contains(pathL, "/tccd") ||
		strings.Contains(senderL, "/tccd") {
		return "tcc"
	}

	// Application Firewall (ALF / socketfilterfw).
	if strings.Contains(subL, "com.apple.alf") ||
		procL == "socketfilterfw" ||
		strings.Contains(pathL, "/socketfilterfw") ||
		strings.Contains(senderL, "/socketfilterfw") {
		return "firewall"
	}

	// Remote access (SSH, Screen Sharing, Apple Remote Desktop / Remote Management).
	if strings.Contains(combined, "sshd") ||
		strings.Contains(combined, "screensharing") ||
		strings.Contains(combined, "remotemanagement") ||
		strings.Contains(combined, "ardagent") {
		return "remote_access"
	}

	// Authentication / authorization / sudo / directory services.
	if strings.Contains(combined, "authorization") ||
		strings.Contains(combined, "securityd") ||
		strings.Contains(combined, "sudo") ||
		strings.Contains(combined, "opendirectoryd") ||
		strings.Contains(combined, "loginwindow") ||
		strings.Contains(combined, "dscl") ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(msg)), "sudo:") {
		return "auth_sudo"
	}

	return ""
}

func isMRTIndicator(subL, procL, pathL, senderL string) bool {
	if procL == "mrt" || strings.HasPrefix(procL, "mrt.") || procL == "mrthelper" {
		return true
	}
	if subL == "mrt" || strings.Contains(subL, ".mrt") || strings.HasPrefix(subL, "mrt.") {
		return true
	}
	if strings.Contains(pathL, "/mrt.app") || strings.HasSuffix(pathL, "/mrt") ||
		strings.Contains(senderL, "/mrt.app") || strings.HasSuffix(senderL, "/mrt") {
		return true
	}
	return false
}

func extractRemoteIP(msg string) string {
	if msg == "" {
		return ""
	}
	for _, re := range reRemoteIPPatterns {
		matches := re.FindAllStringSubmatch(msg, -1)
		for _, m := range matches {
			if len(m) < 2 {
				continue
			}
			if ip, ok := parseValidIP(m[1]); ok {
				return ip
			}
		}
	}
	return ""
}

func parseValidIP(raw string) (string, bool) {
	cand := strings.TrimSpace(raw)
	cand = strings.TrimRight(cand, ",;.)")
	if strings.HasPrefix(cand, "[") {
		if closeIdx := strings.IndexByte(cand, ']'); closeIdx > 1 {
			cand = cand[1:closeIdx]
		}
	}
	if addr, err := netip.ParseAddr(cand); err == nil {
		return addr.Unmap().String(), true
	}
	if ap, err := netip.ParseAddrPort(cand); err == nil {
		return ap.Addr().Unmap().String(), true
	}
	return "", false
}

func extractUser(rec map[string]any, procName, msg string) string {
	if explicit := strings.TrimSpace(firstNonEmpty(strVal(rec["username"]), strVal(rec["user"]))); isPlausibleUser(explicit) {
		return explicit
	}
	if msg == "" {
		return ""
	}
	if m := reUserSudoPrefix.FindStringSubmatch(msg); len(m) >= 2 && isPlausibleUser(m[1]) {
		return m[1]
	}
	if strings.EqualFold(procName, "sudo") {
		if m := reUserSudoTTY.FindStringSubmatch(msg); len(m) >= 2 && isPlausibleUser(m[1]) {
			return m[1]
		}
	}
	if m := reUserSSHAuth.FindStringSubmatch(msg); len(m) >= 2 && isPlausibleUser(m[1]) {
		return m[1]
	}
	if m := reUserInvalidSSH.FindStringSubmatch(msg); len(m) >= 2 && isPlausibleUser(m[1]) {
		return m[1]
	}
	if m := reUserForUser.FindStringSubmatch(msg); len(m) >= 2 && isPlausibleUser(m[1]) {
		return m[1]
	}
	if m := reUserKeyValue.FindStringSubmatch(msg); len(m) >= 2 && isPlausibleUser(m[1]) {
		return m[1]
	}
	return ""
}

func isPlausibleUser(u string) bool {
	if u == "" || !reValidUser.MatchString(u) {
		return false
	}
	if _, ignored := ignoredExtractedUsers[strings.ToLower(u)]; ignored {
		return false
	}
	return true
}

func buildJSONClaimNote(logFormat, subsystem, procName, secDomain string) string {
	var parts []string
	parts = append(parts, "format "+logFormat)
	if subsystem != "" {
		parts = append(parts, "subsystem "+subsystem)
	}
	if procName != "" {
		parts = append(parts, "process "+procName)
	}
	if secDomain != "" {
		parts = append(parts, "domain "+secDomain)
	}
	return "macOS Unified Log entry (" + strings.Join(parts, ", ") + ")"
}

// ---------- Timestamp Parsing ----------

func parseTimestampValue(v any) time.Time {
	switch tv := v.(type) {
	case string:
		return parseTimestampString(tv)
	case json.Number:
		if n, err := tv.Int64(); err == nil {
			return unixIntToTime(n)
		}
		if f, err := tv.Float64(); err == nil {
			return unixFloatToTime(f)
		}
		return time.Time{}
	case int64:
		return unixIntToTime(tv)
	case float64:
		return unixFloatToTime(tv)
	default:
		return time.Time{}
	}
}

func parseTimestampString(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.999999999-0700",
		"2006-01-02 15:04:05-0700",
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05-0700",
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return unixIntToTime(n)
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return unixFloatToTime(f)
	}
	return time.Time{}
}

func unixIntToTime(n int64) time.Time {
	switch {
	case n <= 0:
		return time.Time{}
	case n >= 10_000_000_000_000_000: // >= 1e16: nanoseconds
		return time.Unix(0, n).UTC()
	case n >= 10_000_000_000_000: // >= 1e13: microseconds
		return time.UnixMicro(n).UTC()
	case n >= 100_000_000_000: // >= 1e11: milliseconds
		return time.UnixMilli(n).UTC()
	case n >= 100_000_000 && n <= 4_102_444_800: // Unix seconds (1973..2100)
		return time.Unix(n, 0).UTC()
	default:
		return time.Time{}
	}
}

func unixFloatToTime(f float64) time.Time {
	if math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
		return time.Time{}
	}
	switch {
	case f >= 1e16:
		return time.Unix(0, int64(f)).UTC()
	case f >= 1e13:
		return time.UnixMicro(int64(f)).UTC()
	case f >= 1e11:
		return time.UnixMilli(int64(f)).UTC()
	case f >= 1e8 && f <= 4_102_444_800:
		sec := int64(f)
		nsec := int64((f - float64(sec)) * 1e9)
		return time.Unix(sec, nsec).UTC()
	default:
		return time.Time{}
	}
}

// ---------- Secret Redaction ----------

func sanitizeRecord(rec map[string]any) map[string]any {
	out := make(map[string]any, len(rec))
	for k, v := range rec {
		if isSecretKey(k) {
			if v != nil {
				out[k] = redactedPlaceholder
			} else {
				out[k] = nil
			}
			continue
		}
		out[k] = sanitizeValue(v)
	}
	return out
}

func sanitizeValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return sanitizeRecord(tv)
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = sanitizeValue(elem)
		}
		return out
	case string:
		return redactStringSecrets(tv)
	default:
		return v
	}
}

func normalizeKey(key string) string {
	var b strings.Builder
	b.Grow(len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '_' || c == '-' || c == ' ' || c == '.' {
			continue
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isSecretKey(key string) bool {
	_, ok := secretKeyNames[normalizeKey(key)]
	return ok
}

func redactStringSecrets(s string) string {
	if s == "" {
		return s
	}
	if strings.Contains(s, "-----BEGIN ") {
		s = rePEMBlock.ReplaceAllString(s, redactedPlaceholder)
		if strings.Contains(s, "PRIVATE KEY") {
			s = reTruncatedPrivPEM.ReplaceAllString(s, redactedPlaceholder)
		}
	}
	if strings.Contains(s, "eyJ") {
		s = reJWT.ReplaceAllString(s, redactedPlaceholder)
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "bearer") {
		s = reBearerToken.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if strings.Contains(lower, "basic ") {
		s = reBasicAuth.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if strings.ContainsRune(s, '-') && (strings.Contains(lower, "token") || strings.Contains(lower, "secret") || strings.Contains(lower, "key")) {
		s = reSecretCLIFlag.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if strings.ContainsRune(s, '=') {
		s = reInlineSecretEq.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if strings.ContainsRune(s, ':') {
		s = reInlineSecretHd.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if mayContainCmdsemSecret(lower) {
		s = cmdsem.Redact(s)
	}
	return s
}

// mayContainCmdsemSecret is a fast pre-filter covering every pattern handled by
// cmdsem.Redact so benign log fields skip regex evaluation during high-volume
// streaming.
func mayContainCmdsemSecret(lower string) bool {
	if strings.Contains(lower, "://") ||
		strings.Contains(lower, "pass") ||
		strings.Contains(lower, "pwd") ||
		strings.Contains(lower, "mysql") ||
		strings.Contains(lower, "/rp") ||
		strings.Contains(lower, "useradd") ||
		strings.Contains(lower, "usermod") ||
		strings.Contains(lower, "convertto-securestring") ||
		strings.Contains(lower, "sqlcmd") ||
		strings.Contains(lower, "osql") ||
		strings.Contains(lower, "bcp") ||
		strings.Contains(lower, "@new") ||
		strings.Contains(lower, "@old") {
		return true
	}
	return strings.Contains(lower, "net") && strings.Contains(lower, "user")
}

// ---------- Helpers ----------

func normalizeLowerPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, `\`, "/"))
	p = strings.TrimLeft(p, "/")
	if p == "" {
		return ""
	}
	return strings.ToLower(path.Clean(p))
}

func resolveEvidencePath(absPath, evidencePath string) string {
	if ep := strings.TrimSpace(evidencePath); ep != "" {
		norm := strings.TrimLeft(strings.ReplaceAll(ep, `\`, "/"), "/")
		cleaned := path.Clean(norm)
		if cleaned != "." && cleaned != "" {
			return cleaned
		}
	}
	return filepath.Base(absPath)
}

func extractProcessName(procPath string) string {
	if procPath == "" {
		return ""
	}
	norm := strings.ReplaceAll(procPath, `\`, "/")
	base := path.Base(norm)
	if base == "." || base == "/" {
		return ""
	}
	return base
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func setExtra(m map[string]string, k, v string) {
	if v != "" {
		m[k] = v
	}
}

func strVal(v any) string {
	switch tv := v.(type) {
	case string:
		return tv
	case json.Number:
		return tv.String()
	case float64:
		return strconv.FormatFloat(tv, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(tv, 10)
	case int:
		return strconv.Itoa(tv)
	default:
		return ""
	}
}

func clipUTF8(s string, maxBytes int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
