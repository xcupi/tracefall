// Package m365ual parses Microsoft 365 Unified Audit Log (Purview / Exchange /
// SharePoint / OneDrive / Entra ID / Teams) exports in CSV (with nested JSON
// AuditData column), JSON array, {"value":[...]}, {"Records":[...]}, NDJSON,
// and gzip-compressed (.csv.gz, .json.gz, .jsonl.gz, .ndjson.gz) formats
// natively in Go with bounded O(1)-memory streaming and strict secret redaction.
package m365ual

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName        = "m365ual@1"
	artifactM365UAL   = "m365_unified_audit_log"
	eventM365UALEntry = "m365_ual_entry"

	maxDecompressedBytes = 512 << 20 // 512 MiB decompressed cap
	maxEvents            = 1_000_000
	maxSniffDecompressed = 8 << 10 // 8 KiB header inspection window
	maxAuditSummaryLen   = 1024
	maxCommandLineLen    = 2048
	maxRawBytes          = 64 << 10
	batchEvents          = 256
	batchByteLimit       = 1 << 20

	redactedPlaceholder = "[REDACTED]"
)

var (
	errDecompressedLimitExceeded = errors.New("m365ual: decompressed size exceeds 512 MiB limit")
	errEventLimitExceeded        = errors.New("m365ual: event count exceeds 1000000 limit")
	errNotM365UAL                = errors.New("m365ual: unrecognized Microsoft 365 Unified Audit Log format")

	// Matches "ual" as a standalone token (avoiding false positives on words
	// like "manual", "actual", "virtual", "firewall", or "usual").
	reUALToken = regexp.MustCompile(`(?:^|[^a-z])ual(?:[^a-z]|$)`)

	// Strict M365 UAL JSON content fingerprint regexes.
	reJSONRecordType     = regexp.MustCompile(`"RecordType"\s*:`)
	reJSONWorkload       = regexp.MustCompile(`"Workload"\s*:\s*"[^"\r\n]+"`)
	reJSONOperation      = regexp.MustCompile(`"Operation"\s*:\s*"[^"\r\n]+"`)
	reJSONOrganizationID = regexp.MustCompile(`"OrganizationId"\s*:`)

	// UUID matcher used to prefer AppId/ServicePrincipal GUIDs in Target arrays.
	reUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

	// Secret redaction regexes applied to string values and serialized evidence.
	rePrivateKey       = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reBearerToken      = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"';,\\]+)`)
	reJWTToken         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b`)
	reKVSecret         = regexp.MustCompile(`(?i)\b(client_?secret|access_?token|refresh_?token|id_?token|oauth_?token|api_?key|secret_?value|secret_?key|session_?token)\s*([=:])\s*([^\s&"';,}]+)`)
	reJSONStringSecret = regexp.MustCompile(`(?i)("(?:client_?secret|access_?token|refresh_?token|id_?token|oauth_?token|password|new_?password|old_?password|secret_?value|secret_?key|api_?key|authorization|session_?token|private_?key)"\s*:\s*")([^"]*)(")`)

	// Scope/permission key extractor for M365 Purview non-JSON formatted strings.
	reScopeClause = regexp.MustCompile(`(?i)\b(?:Scope|Scopes|Permissions|Permission)\s*:\s*([^,\]]+)`)
)

// secretKeyNames holds normalized (lowercased, punctuation-stripped) JSON key
// names and M365 Name/Value property names whose values must always be replaced
// with "[REDACTED]" before serialization into Event.Extra or RawEvidence.
var secretKeyNames = map[string]struct{}{
	"password":              {},
	"newpassword":           {},
	"oldpassword":           {},
	"currentpassword":       {},
	"userpassword":          {},
	"adminpassword":         {},
	"passphrase":            {},
	"pwd":                   {},
	"clientsecret":          {},
	"secret":                {},
	"secretvalue":           {},
	"secretkey":             {},
	"secretstring":          {},
	"secretbinary":          {},
	"secretaccesskey":       {},
	"appsecret":             {},
	"accesstoken":           {},
	"refreshtoken":          {},
	"idtoken":               {},
	"oauthtoken":            {},
	"bearertoken":           {},
	"token":                 {},
	"sessiontoken":          {},
	"securitytoken":         {},
	"authtoken":             {},
	"apitoken":              {},
	"sastoken":              {},
	"authorization":         {},
	"cookie":                {},
	"setcookie":             {},
	"apikey":                {},
	"xapikey":               {},
	"privatekey":            {},
	"privatekeybody":        {},
	"certificateprivatekey": {},
	"keymaterial":           {},
	"pfxpassword":           {},
	"signingkey":            {},
	"encryptionkey":         {},
	"samlassertion":         {},
	"webidentitytoken":      {},
	"jwt":                   {},
}

// securityInboxRuleParams lists security-relevant Exchange inbox rule parameter
// names (lowercased) to surface in Extra["inbox_rule_actions"].
var securityInboxRuleParams = map[string]struct{}{
	"deletemessage":                 {},
	"softdeletemessage":             {},
	"markasread":                    {},
	"movetofolder":                  {},
	"copytofolder":                  {},
	"forwardto":                     {},
	"redirectto":                    {},
	"forwardasattachmentto":         {},
	"subjectcontainswords":          {},
	"bodycontainswords":             {},
	"subjectorbodycontainswords":    {},
	"from":                          {},
	"fromaddresscontainswords":      {},
	"headercontainswords":           {},
	"sentto":                        {},
	"recipientaddresscontainswords": {},
	"stopprocessingrules":           {},
	"hasattachment":                 {},
	"markimportance":                {},
	"mynameintoorccbox":             {},
	"exceptiffrom":                  {},
	"exceptifsubjectcontainswords":  {},
}

var timestampLayouts = []string{
	time.RFC3339Nano,
	time.RFC3339,
	"2006-01-02T15:04:05.999999999",
	"2006-01-02T15:04:05",
	"1/2/2006 3:04:05 PM",
	"01/02/2006 03:04:05 PM",
	"1/2/2006 15:04:05",
	"2006-01-02 15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02 15:04:05Z",
	"2006-01-02 15:04:05 -0700",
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

// New returns a new Microsoft 365 Unified Audit Log parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactM365UAL }

// Detect matches Microsoft 365 Unified Audit Log filenames containing
// unifiedauditlog, unified_audit, m365, o365, ual, or purview with supported
// CSV/JSON/NDJSON (plain or gzipped) extensions.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	stem, ok := stripM365UALExtension(base)
	if !ok {
		return false
	}
	for _, kw := range []string{"unifiedauditlog", "unified_audit", "unified-audit", "m365", "o365", "purview"} {
		if strings.Contains(stem, kw) {
			return true
		}
	}
	return reUALToken.MatchString(stem)
}

func stripM365UALExtension(base string) (string, bool) {
	for _, ext := range []string{".csv.gz", ".json.gz", ".jsonl.gz", ".ndjson.gz", ".csv", ".json", ".jsonl", ".ndjson"} {
		if strings.HasSuffix(base, ext) {
			return strings.TrimSuffix(base, ext), true
		}
	}
	return "", false
}

// DetectContent recognizes Microsoft 365 Unified Audit Log CSV and JSON/NDJSON
// (plain or gzip-compressed) files strictly by schema fingerprint.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeM365UAL(header)
}

// ConfirmContent validates the Microsoft 365 UAL schema fingerprint before parsing.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeM365UAL(header)
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func looksLikeM365UAL(header []byte) bool {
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
	if text == "" {
		return false
	}
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		return looksLikeM365UALJSON(text)
	}
	return looksLikeM365UALCSV(text)
}

func looksLikeM365UALJSON(text string) bool {
	return reJSONRecordType.MatchString(text) &&
		reJSONWorkload.MatchString(text) &&
		reJSONOperation.MatchString(text) &&
		reJSONOrganizationID.MatchString(text)
}

func looksLikeM365UALCSV(text string) bool {
	firstLine := text
	if idx := strings.IndexByte(text, '\n'); idx >= 0 {
		firstLine = text[:idx]
	}
	firstLine = strings.TrimSpace(strings.TrimRight(firstLine, "\r"))
	if firstLine == "" || !strings.Contains(firstLine, ",") {
		return false
	}
	cr := csv.NewReader(strings.NewReader(firstLine))
	cr.LazyQuotes = true
	cols, err := cr.Read()
	if err != nil || len(cols) < 4 {
		return false
	}
	return hasM365UALCSVColumns(cols)
}

func hasM365UALCSVColumns(cols []string) bool {
	var hasCreation, hasUsers, hasOps, hasAuditData bool
	for _, raw := range cols {
		col := normalizeCSVHeader(raw)
		switch col {
		case "creationdate", "creationtime":
			hasCreation = true
		case "userids", "userid":
			hasUsers = true
		case "operations", "operation":
			hasOps = true
		case "auditdata":
			hasAuditData = true
		}
	}
	return hasCreation && hasUsers && hasOps && hasAuditData
}

func normalizeCSVHeader(h string) string {
	h = strings.TrimPrefix(h, "\xef\xbb\xbf")
	h = strings.TrimSpace(h)
	h = strings.Trim(h, `"`)
	return strings.ToLower(strings.TrimSpace(h))
}

// gunzipPrefix safely decompresses up to maxBytes from a possibly truncated
// gzip header buffer, ignoring io.ErrUnexpectedEOF when header is truncated.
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

// Parse reads a Microsoft 365 Unified Audit Log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a Microsoft 365 Unified Audit Log file and collects
// all normalized events.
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

// ParseStream streams Microsoft 365 Unified Audit Log events from CSV (with
// nested JSON AuditData), JSON arrays, {"value":[...]}, {"Records":[...]},
// NDJSON, or gzip-compressed files in bounded memory while maintaining strict
// ParseCoverage invariants and redacting all secrets.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, emit parsers.RecordSink) (*model.ParseCoverage, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	cov := &model.ParseCoverage{}
	if st.Size() == 0 {
		return cov, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	brFile := bufio.NewReaderSize(f, 64*1024)
	magic, peekErr := brFile.Peek(2)
	if peekErr != nil && !errors.Is(peekErr, io.EOF) && !errors.Is(peekErr, bufio.ErrBufferFull) {
		return cov, peekErr
	}

	var src io.Reader = brFile
	var gz *gzip.Reader
	if isGzipMagic(magic) {
		gz, err = gzip.NewReader(brFile)
		if err != nil {
			cov.RecordsFailed++
			return cov, fmt.Errorf("m365ual: gzip open: %w", err)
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

	// Skip leading whitespace to detect JSON vs CSV cleanly.
	var firstByte byte
	for {
		b, rerr := br.ReadByte()
		if errors.Is(rerr, io.EOF) {
			return cov, nil
		}
		if rerr != nil {
			if lr.exceeded || errors.Is(rerr, errDecompressedLimitExceeded) {
				cov.LimitReached = true
				return cov, errDecompressedLimitExceeded
			}
			cov.RecordsFailed++
			return cov, fmt.Errorf("m365ual: reading prefix: %w", rerr)
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		firstByte = b
		if uerr := br.UnreadByte(); uerr != nil {
			cov.RecordsFailed++
			return cov, fmt.Errorf("m365ual: unread prefix: %w", uerr)
		}
		break
	}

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

	emitRecord := func(sanitized map[string]any, sourceRef string) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if cov.RecordsRead >= maxEvents {
			cov.LimitReached = true
			return errEventLimitExceeded
		}
		cov.RecordsRead++

		if len(sanitized) == 0 {
			cov.Unmapped++
			return nil
		}

		ev, ok := mapM365Record(sanitized, sourceRef)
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
		if ev.Timestamp.IsZero() {
			cov.Undated++
		}
		batchBytes += len(rawStr) + len(ev.CommandLine) + 256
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
		return cov, fmt.Errorf("m365ual: %s: %w", op, rerr)
	}

	if firstByte == '{' || firstByte == '[' {
		if cov, err := parseJSONStream(ctx, br, cov, emitRecord, handleReadErr); err != nil {
			return cov, err
		}
	} else {
		if cov, err := parseCSVStream(ctx, br, cov, emitRecord, handleReadErr); err != nil {
			return cov, err
		}
	}

	if err := flush(); err != nil {
		return cov, err
	}
	return cov, nil
}

func parseJSONStream(
	ctx context.Context,
	br *bufio.Reader,
	cov *model.ParseCoverage,
	emitRecord func(map[string]any, string) error,
	handleReadErr func(string, error) (*model.ParseCoverage, error),
) (*model.ParseCoverage, error) {
	dec := json.NewDecoder(br)
	dec.UseNumber()

	recordSeq := 0
	processObj := func(rawMap map[string]any) error {
		recordSeq++
		merged := expandAndSanitizeJSONRecord(rawMap)
		return emitRecord(merged, "record:"+strconv.Itoa(recordSeq))
	}

	for {
		if err := ctx.Err(); err != nil {
			return cov, err
		}
		tok, terr := dec.Token()
		if errors.Is(terr, io.EOF) {
			break
		}
		if terr != nil {
			return handleReadErr("reading JSON token", terr)
		}

		delim, ok := tok.(json.Delim)
		if !ok {
			return handleReadErr("unexpected top-level JSON token", fmt.Errorf("got %T", tok))
		}

		switch delim {
		case '[':
			for dec.More() {
				var rec map[string]any
				if derr := dec.Decode(&rec); derr != nil {
					return handleReadErr("decoding JSON array element", derr)
				}
				if herr := processObj(rec); herr != nil {
					return cov, herr
				}
			}
			if _, cerr := dec.Token(); cerr != nil {
				return handleReadErr("closing JSON array", cerr)
			}

		case '{':
			sawWrapper := false
			directObj := make(map[string]any)
			for dec.More() {
				if err := ctx.Err(); err != nil {
					return cov, err
				}
				keyTok, kerr := dec.Token()
				if kerr != nil {
					return handleReadErr("reading JSON object key", kerr)
				}
				key, ok := keyTok.(string)
				if !ok {
					return handleReadErr("invalid JSON object key", fmt.Errorf("got %T", keyTok))
				}

				if isWrapperArrayKey(key) {
					valTok, verr := dec.Token()
					if verr != nil {
						return handleReadErr("reading wrapper field "+key, verr)
					}
					if valTok == nil {
						sawWrapper = true
						continue
					}
					if d, isDelim := valTok.(json.Delim); isDelim && d == '[' {
						sawWrapper = true
						for dec.More() {
							var rec map[string]any
							if derr := dec.Decode(&rec); derr != nil {
								return handleReadErr("decoding "+key+" element", derr)
							}
							if herr := processObj(rec); herr != nil {
								return cov, herr
							}
						}
						if _, cerr := dec.Token(); cerr != nil {
							return handleReadErr("closing "+key+" array", cerr)
						}
						continue
					}
					if d, isDelim := valTok.(json.Delim); isDelim && d == '{' {
						if derr := skipObjectBody(dec); derr != nil {
							return handleReadErr("skipping "+key+" object", derr)
						}
						continue
					}
					if !sawWrapper {
						directObj[key] = valTok
					}
					continue
				}

				var val any
				if derr := dec.Decode(&val); derr != nil {
					return handleReadErr("decoding field "+key, derr)
				}
				if !sawWrapper {
					directObj[key] = val
				}
			}
			if _, cerr := dec.Token(); cerr != nil {
				return handleReadErr("closing JSON object", cerr)
			}
			if !sawWrapper {
				if herr := processObj(directObj); herr != nil {
					return cov, herr
				}
			}

		default:
			return handleReadErr("unexpected JSON delimiter", fmt.Errorf("got %q", delim))
		}
	}
	return cov, nil
}

func isWrapperArrayKey(key string) bool {
	return strings.EqualFold(key, "value") || strings.EqualFold(key, "records")
}

func skipObjectBody(dec *json.Decoder) error {
	for dec.More() {
		if _, err := dec.Token(); err != nil {
			return err
		}
		var discard any
		if err := dec.Decode(&discard); err != nil {
			return err
		}
	}
	_, err := dec.Token()
	return err
}

func parseCSVStream(
	ctx context.Context,
	br *bufio.Reader,
	cov *model.ParseCoverage,
	emitRecord func(map[string]any, string) error,
	handleReadErr func(string, error) (*model.ParseCoverage, error),
) (*model.ParseCoverage, error) {
	cr := csv.NewReader(br)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true

	headerRow, err := cr.Read()
	if errors.Is(err, io.EOF) {
		return cov, nil
	}
	if err != nil {
		return handleReadErr("reading CSV header", err)
	}
	if !hasM365UALCSVColumns(headerRow) {
		cov.RecordsFailed++
		return cov, errNotM365UAL
	}

	colIdx := make(map[string]int, len(headerRow))
	for i, raw := range headerRow {
		name := normalizeCSVHeader(raw)
		if name != "" {
			if _, exists := colIdx[name]; !exists {
				colIdx[name] = i
			}
		}
	}

	getCol := func(row []string, names ...string) string {
		for _, n := range names {
			if idx, ok := colIdx[n]; ok && idx < len(row) {
				if v := strings.TrimSpace(row[idx]); v != "" {
					return v
				}
			}
		}
		return ""
	}

	rowSeq := 0
	for {
		if err := ctx.Err(); err != nil {
			return cov, err
		}
		row, rerr := cr.Read()
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			return handleReadErr("reading CSV row", rerr)
		}
		if isBlankCSVRow(row) {
			continue
		}
		rowSeq++

		merged := buildRecordFromCSVRow(row, getCol)
		if herr := emitRecord(merged, "row:"+strconv.Itoa(rowSeq)); herr != nil {
			return cov, herr
		}
	}
	return cov, nil
}

func isBlankCSVRow(row []string) bool {
	for _, cell := range row {
		if strings.TrimSpace(cell) != "" {
			return false
		}
	}
	return true
}

func buildRecordFromCSVRow(row []string, getCol func([]string, ...string) string) map[string]any {
	merged := make(map[string]any)

	auditDataRaw := getCol(row, "auditdata")
	if auditDataRaw != "" {
		if parsed := parseJSONObjectString(auditDataRaw); len(parsed) > 0 {
			for k, v := range parsed {
				merged[k] = v
			}
		} else {
			merged["AuditDataRaw"] = auditDataRaw
		}
	}

	setIfMissing := func(key, val string) {
		if val == "" {
			return
		}
		if existing, ok := merged[key]; !ok || strings.TrimSpace(strOrBoolVal(existing)) == "" {
			merged[key] = val
		}
	}

	setIfMissing("CreationDate", getCol(row, "creationdate"))
	setIfMissing("CreationTime", getCol(row, "creationtime"))
	setIfMissing("UserId", getCol(row, "userid", "userids"))
	setIfMissing("UserIds", getCol(row, "userids", "userid"))
	setIfMissing("Operation", getCol(row, "operation", "operations"))
	setIfMissing("Operations", getCol(row, "operations", "operation"))
	setIfMissing("RecordType", getCol(row, "recordtype"))
	setIfMissing("Id", getCol(row, "recordid", "id"))
	setIfMissing("Workload", getCol(row, "workload"))
	setIfMissing("OrganizationId", getCol(row, "organizationid"))
	setIfMissing("ResultStatus", getCol(row, "resultstatus"))
	setIfMissing("ObjectId", getCol(row, "objectid"))
	setIfMissing("ClientIP", getCol(row, "clientip", "clientipaddress"))

	return sanitizeMap(merged)
}

// expandAndSanitizeJSONRecord handles both direct UAL AuditData JSON objects
// and Search-UnifiedAuditLog | ConvertTo-Json objects that embed AuditData as a
// JSON-encoded string, recursively redacting secrets across both layers.
func expandAndSanitizeJSONRecord(rawMap map[string]any) map[string]any {
	if len(rawMap) == 0 {
		return nil
	}
	merged := make(map[string]any, len(rawMap))
	var auditDataVal any
	hasAuditData := false
	for k, v := range rawMap {
		if strings.EqualFold(k, "AuditData") {
			auditDataVal = v
			hasAuditData = true
			continue
		}
		merged[k] = v
	}
	overlay := func(parsed map[string]any) {
		for ak, av := range parsed {
			if av == nil {
				if _, exists := merged[ak]; !exists {
					merged[ak] = nil
				}
				continue
			}
			if s, isStr := av.(string); isStr && strings.TrimSpace(s) == "" {
				if _, exists := merged[ak]; !exists {
					merged[ak] = av
				}
				continue
			}
			merged[ak] = av
		}
	}
	if hasAuditData {
		switch tv := auditDataVal.(type) {
		case string:
			if parsed := parseJSONObjectString(tv); len(parsed) > 0 {
				overlay(parsed)
			} else if strings.TrimSpace(tv) != "" {
				merged["AuditDataRaw"] = tv
			}
		case map[string]any:
			overlay(tv)
		}
	}
	return sanitizeMap(merged)
}

func parseJSONObjectString(raw string) map[string]any {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, "{") {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil
	}
	return obj
}

func mapM365Record(rec map[string]any, sourceRef string) (model.Event, bool) {
	operation := firstNonEmpty(rec, "Operation", "Operations")
	workload := firstNonEmpty(rec, "Workload")
	recordType := firstNonEmpty(rec, "RecordType")
	if operation == "" && workload == "" && recordType == "" {
		return model.Event{}, false
	}

	ts := parseM365Time(firstNonEmpty(rec, "CreationTime"))
	if ts.IsZero() {
		ts = parseM365Time(firstNonEmpty(rec, "CreationDate"))
	}
	userID := firstNonEmpty(rec, "UserId", "UserIds")
	if userID == "" {
		userID = extractActorID(rec)
	}
	orgID := firstNonEmpty(rec, "OrganizationId")
	clientIP := cleanClientIP(firstNonEmpty(rec, "ClientIP", "ClientIPAddress"))
	resultStatus := firstNonEmpty(rec, "ResultStatus")
	objectID := firstNonEmpty(rec, "ObjectId")
	sourceFileName := firstNonEmpty(rec, "SourceFileName", "FileName")

	host := "m365"
	if orgID != "" {
		host = "m365:" + orgID
	}
	provider := workload
	if provider == "" {
		provider = artifactM365UAL
	}

	extra := map[string]string{
		"cloud_provider": "microsoft365",
	}
	setExtra(extra, "record_type", recordType)
	setExtra(extra, "workload", workload)
	setExtra(extra, "operation", operation)
	setExtra(extra, "user_id", userID)
	setExtra(extra, "client_ip", clientIP)
	setExtra(extra, "organization_id", orgID)
	setExtra(extra, "result_status", resultStatus)
	setExtra(extra, "object_id", objectID)
	setExtra(extra, "source_file_name", sourceFileName)

	params := extractParameters(rec)
	var inboxRuleName, inboxRuleActions string
	if isInboxRuleOperation(operation) {
		inboxRuleName, inboxRuleActions = extractInboxRuleDetails(params)
		setExtra(extra, "inbox_rule_name", inboxRuleName)
		setExtra(extra, "inbox_rule_actions", inboxRuleActions)
	}

	var delegateUser, accessRights string
	if isDelegationOperation(operation) {
		delegateUser, accessRights = extractDelegationDetails(params)
		setExtra(extra, "delegate_user", delegateUser)
		setExtra(extra, "access_rights", accessRights)
	}

	var oauthAppID, oauthPermissions string
	if isOAuthOperation(operation) {
		oauthAppID = extractOAuthAppID(rec)
		oauthPermissions = extractOAuthPermissions(rec)
		setExtra(extra, "oauth_app_id", oauthAppID)
		setExtra(extra, "oauth_permissions", oauthPermissions)
	}

	extra["audit_summary"] = buildAuditSummary(
		workload, operation, userID, resultStatus, objectID,
		sourceFileName, inboxRuleName, inboxRuleActions,
		delegateUser, accessRights, oauthAppID, oauthPermissions, clientIP,
	)
	extra["claim_note"] = buildClaimNote(workload, operation, orgID, resultStatus)

	cmdLine := buildCommandLine(
		operation, objectID, sourceFileName,
		inboxRuleName, inboxRuleActions,
		delegateUser, accessRights,
		oauthAppID, oauthPermissions,
	)

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		User:            userID,
		EventType:       eventM365UALEntry,
		Provider:        provider,
		CommandLine:     cmdLine,
		NetworkSource:   clientIP,
		ArtifactType:    artifactM365UAL,
		SourceReference: sourceRef,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}
	return ev, true
}

type paramPair struct {
	Name  string
	Value string
}

func extractParameters(rec map[string]any) []paramPair {
	raw, ok := rec["Parameters"]
	if !ok || raw == nil {
		raw = rec["OperationProperties"]
	}
	if raw == nil {
		return nil
	}
	var pairs []paramPair
	switch tv := raw.(type) {
	case []any:
		for _, item := range tv {
			m := asMap(item)
			if m == nil {
				continue
			}
			name := strings.TrimSpace(firstNonEmpty(m, "Name", "name"))
			val := strings.TrimSpace(firstNonEmpty(m, "Value", "value"))
			if name != "" {
				pairs = append(pairs, paramPair{Name: name, Value: val})
			}
		}
	case map[string]any:
		for k, v := range tv {
			name := strings.TrimSpace(k)
			val := strings.TrimSpace(strOrBoolVal(v))
			if name != "" {
				pairs = append(pairs, paramPair{Name: name, Value: val})
			}
		}
	}
	return pairs
}

func normalizeOpName(op string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(op)), ".")
}

func isInboxRuleOperation(op string) bool {
	switch normalizeOpName(op) {
	case "new-inboxrule", "set-inboxrule", "enable-inboxrule":
		return true
	default:
		return false
	}
}

func extractInboxRuleDetails(params []paramPair) (string, string) {
	var ruleName, identityFallback string
	var actions []string
	for _, p := range params {
		lk := strings.ToLower(p.Name)
		val := strings.TrimSpace(redactStringSecrets(p.Value))
		switch lk {
		case "name":
			if val != "" && ruleName == "" {
				ruleName = val
			}
		case "identity":
			if val != "" && identityFallback == "" {
				identityFallback = val
			}
		default:
			if _, ok := securityInboxRuleParams[lk]; ok && val != "" {
				actions = append(actions, p.Name+"="+val)
			}
		}
	}
	if ruleName == "" {
		ruleName = identityFallback
	}
	return ruleName, strings.Join(actions, "; ")
}

func isDelegationOperation(op string) bool {
	switch normalizeOpName(op) {
	case "add-mailboxpermission", "add-recipientpermission", "add-mailboxfolderpermission":
		return true
	default:
		return false
	}
}

func extractDelegationDetails(params []paramPair) (string, string) {
	var delegateUser, accessRights string
	for _, p := range params {
		lk := strings.ToLower(p.Name)
		val := strings.TrimSpace(redactStringSecrets(p.Value))
		if val == "" {
			continue
		}
		switch lk {
		case "user", "trustee":
			if delegateUser == "" {
				delegateUser = val
			}
		case "accessrights":
			if accessRights == "" {
				accessRights = val
			}
		}
	}
	return delegateUser, accessRights
}

func isOAuthOperation(op string) bool {
	norm := normalizeOpName(op)
	return norm == "consent to application" ||
		strings.HasPrefix(norm, "add app role assignment") ||
		strings.HasPrefix(norm, "add delegated permission grant") ||
		strings.HasPrefix(norm, "add oauth2permissiongrant")
}

func extractOAuthAppID(rec map[string]any) string {
	if v := firstNonEmpty(rec, "AppId"); v != "" {
		return v
	}

	// Search ModifiedProperties for AppId / ClientId / ServicePrincipalNames.
	for _, item := range asSlice(rec["ModifiedProperties"]) {
		m := asMap(item)
		if m == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(firstNonEmpty(m, "Name", "name")))
		val := strings.TrimSpace(firstNonEmpty(m, "NewValue", "newValue", "Value", "value"))
		if val == "" {
			continue
		}
		switch name {
		case "appid", "consentaction.appid", "clientid", "applicationid", "serviceprincipal.appid":
			return extractFirstIdentifier(val)
		case "targetid.serviceprincipalnames":
			if id := extractPreferredUUIDOrFirst(val); id != "" {
				return id
			}
		}
	}

	// Search ExtendedProperties for AppId / ClientId.
	for _, item := range asSlice(rec["ExtendedProperties"]) {
		m := asMap(item)
		if m == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(firstNonEmpty(m, "Name", "name")))
		val := strings.TrimSpace(firstNonEmpty(m, "Value", "value"))
		if val != "" && (name == "appid" || name == "clientid" || name == "applicationid") {
			return extractFirstIdentifier(val)
		}
	}

	// Search Target array, preferring UUID identifiers (AppId / ServicePrincipal ObjectId).
	var firstTarget string
	for _, item := range asSlice(rec["Target"]) {
		m := asMap(item)
		if m == nil {
			continue
		}
		id := strings.TrimSpace(firstNonEmpty(m, "ID", "Id", "id"))
		if id == "" {
			continue
		}
		if reUUID.MatchString(id) {
			return id
		}
		if firstTarget == "" {
			firstTarget = id
		}
	}
	if firstTarget != "" {
		return firstTarget
	}

	return firstNonEmpty(rec, "ApplicationId", "ClientAppId", "ObjectId")
}

func extractFirstIdentifier(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "[") {
		var list []string
		if err := json.Unmarshal([]byte(raw), &list); err == nil {
			for _, item := range list {
				if s := strings.TrimSpace(item); s != "" {
					return s
				}
			}
		}
	}
	return strings.Trim(raw, `"`)
}

func extractPreferredUUIDOrFirst(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.HasPrefix(raw, "[") {
		var list []string
		if err := json.Unmarshal([]byte(raw), &list); err == nil {
			var first string
			for _, item := range list {
				s := strings.TrimSpace(item)
				if s == "" {
					continue
				}
				if reUUID.MatchString(s) {
					return s
				}
				if first == "" {
					first = s
				}
			}
			return first
		}
	}
	return strings.Trim(raw, `"`)
}

func extractOAuthPermissions(rec map[string]any) string {
	var perms []string
	seen := make(map[string]struct{})
	addPerm := func(token string) {
		token = strings.Trim(strings.TrimSpace(token), `"'[]`)
		if token == "" || token == redactedPlaceholder {
			return
		}
		if _, exists := seen[token]; exists {
			return
		}
		seen[token] = struct{}{}
		perms = append(perms, redactStringSecrets(token))
	}

	for _, item := range asSlice(rec["ModifiedProperties"]) {
		m := asMap(item)
		if m == nil {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(firstNonEmpty(m, "Name", "name")))
		if !isOAuthPermissionProperty(name) {
			continue
		}
		rawVal := strings.TrimSpace(firstNonEmpty(m, "NewValue", "newValue", "Value", "value"))
		if rawVal == "" {
			continue
		}
		for _, tok := range parsePermissionValue(rawVal) {
			addPerm(tok)
		}
	}
	return strings.Join(perms, ", ")
}

func isOAuthPermissionProperty(lowerName string) bool {
	if lowerName == "" {
		return false
	}
	if strings.Contains(lowerName, "consentaction.permissions") ||
		strings.Contains(lowerName, "delegatedpermissiongrant") ||
		strings.Contains(lowerName, "approle") ||
		lowerName == "scope" ||
		lowerName == "scopes" ||
		lowerName == "permissions" ||
		lowerName == "permission" {
		// Exclude metadata-only IDs like AppRole.Id when a value/scope field is distinct.
		if strings.HasSuffix(lowerName, ".id") || strings.HasSuffix(lowerName, ".objectid") || strings.HasSuffix(lowerName, ".resourceid") || strings.HasSuffix(lowerName, ".principalid") {
			return false
		}
		return true
	}
	return false
}

func parsePermissionValue(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	var out []string
	splitAndAppend := func(s string) {
		for _, part := range strings.FieldsFunc(s, func(r rune) bool {
			return r == ' ' || r == ',' || r == ';' || r == '\t' || r == '\n' || r == '\r'
		}) {
			p := strings.Trim(strings.TrimSpace(part), `"'[]`)
			if p != "" {
				out = append(out, p)
			}
		}
	}

	if strings.HasPrefix(raw, "[") || strings.HasPrefix(raw, "{") {
		var parsed any
		if err := json.Unmarshal([]byte(raw), &parsed); err == nil {
			extractScopesFromJSON(parsed, splitAndAppend)
			if len(out) > 0 {
				return out
			}
		}
	}

	if matches := reScopeClause.FindAllStringSubmatch(raw, -1); len(matches) > 0 {
		for _, m := range matches {
			if len(m) > 1 {
				splitAndAppend(m[1])
			}
		}
		if len(out) > 0 {
			return out
		}
	}

	splitAndAppend(raw)
	return out
}

func extractScopesFromJSON(v any, collect func(string)) {
	switch tv := v.(type) {
	case []any:
		for _, elem := range tv {
			extractScopesFromJSON(elem, collect)
		}
	case map[string]any:
		for k, val := range tv {
			lk := strings.ToLower(strings.TrimSpace(k))
			if lk == "scope" || lk == "scopes" || lk == "permissions" || lk == "permission" || lk == "approle" || lk == "value" || lk == "role" {
				switch sv := val.(type) {
				case string:
					collect(sv)
				case []any:
					for _, e := range sv {
						if s := strOrBoolVal(e); s != "" {
							collect(s)
						}
					}
				}
			}
		}
	case string:
		collect(tv)
	}
}

func extractActorID(rec map[string]any) string {
	for _, item := range asSlice(rec["Actor"]) {
		if m := asMap(item); m != nil {
			if id := firstNonEmpty(m, "ID", "Id", "id"); id != "" {
				return id
			}
		}
	}
	return ""
}

func cleanClientIP(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "<null>") || strings.EqualFold(raw, "null") {
		return ""
	}
	// Bracketed IPv6 without port, e.g. "[2001:db8::1]".
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		inner := raw[1 : len(raw)-1]
		if net.ParseIP(inner) != nil {
			return inner
		}
	}
	// IPv4:port or [IPv6]:port.
	if host, _, err := net.SplitHostPort(raw); err == nil && host != "" {
		return host
	}
	return raw
}

func buildAuditSummary(
	workload, operation, userID, resultStatus, objectID,
	sourceFileName, inboxRuleName, inboxRuleActions,
	delegateUser, accessRights, oauthAppID, oauthPermissions, clientIP string,
) string {
	var parts []string
	add := func(k, v string) {
		if v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	add("workload", workload)
	add("operation", operation)
	add("user", userID)
	add("status", resultStatus)
	add("object", objectID)
	add("file", sourceFileName)
	add("inbox_rule", inboxRuleName)
	add("actions", inboxRuleActions)
	add("delegate", delegateUser)
	add("access_rights", accessRights)
	add("oauth_app", oauthAppID)
	add("oauth_permissions", oauthPermissions)
	add("client_ip", clientIP)
	return clipUTF8(redactStringSecrets(strings.Join(parts, " ")), maxAuditSummaryLen)
}

func buildClaimNote(workload, operation, orgID, resultStatus string) string {
	var parts []string
	if workload != "" && operation != "" {
		parts = append(parts, workload+":"+operation)
	} else if operation != "" {
		parts = append(parts, operation)
	} else if workload != "" {
		parts = append(parts, workload)
	}
	if orgID != "" {
		parts = append(parts, "org "+orgID)
	}
	if resultStatus != "" {
		parts = append(parts, "status "+resultStatus)
	}
	if len(parts) == 0 {
		return "Microsoft 365 Unified Audit Log record exported from Microsoft Purview/M365"
	}
	return "Microsoft 365 Unified Audit Log record (" + strings.Join(parts, ", ") + ")"
}

func buildCommandLine(
	operation, objectID, sourceFileName,
	inboxRuleName, inboxRuleActions,
	delegateUser, accessRights,
	oauthAppID, oauthPermissions string,
) string {
	var parts []string
	if inboxRuleName != "" {
		parts = append(parts, "rule="+inboxRuleName)
	}
	if inboxRuleActions != "" {
		parts = append(parts, inboxRuleActions)
	}
	if delegateUser != "" {
		parts = append(parts, "delegate="+delegateUser)
	}
	if accessRights != "" {
		parts = append(parts, "rights="+accessRights)
	}
	if oauthAppID != "" {
		parts = append(parts, "app="+oauthAppID)
	}
	if oauthPermissions != "" {
		parts = append(parts, "permissions="+oauthPermissions)
	}
	if sourceFileName != "" {
		parts = append(parts, "file="+sourceFileName)
	} else if objectID != "" && len(parts) == 0 {
		parts = append(parts, "object="+objectID)
	}
	if len(parts) == 0 {
		return ""
	}
	summary := strings.TrimSpace(operation + " " + strings.Join(parts, " "))
	return clipUTF8(redactStringSecrets(summary), maxCommandLineLen)
}

// sanitizeMap recursively returns a copy of m with all secret key values,
// secret Name/Value or Name/NewValue/OldValue M365 property entries, and inline
// string secrets (OAuth/Bearer/JWT tokens, client secrets, PEM private keys,
// CLI/URL passwords) redacted before serialization into RawEvidence or Extra.
func sanitizeMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	isSecretNamedProp := false
	if rawName, ok := m["Name"]; ok {
		if isSecretKey(strOrBoolVal(rawName)) {
			isSecretNamedProp = true
		}
	} else if rawName, ok := m["name"]; ok {
		if isSecretKey(strOrBoolVal(rawName)) {
			isSecretNamedProp = true
		}
	}

	out := make(map[string]any, len(m))
	for k, v := range m {
		if isSecretKey(k) {
			if v != nil {
				out[k] = redactedPlaceholder
			} else {
				out[k] = nil
			}
			continue
		}
		if isSecretNamedProp && isPropertyValueKey(k) {
			if v != nil && strings.TrimSpace(strOrBoolVal(v)) != "" {
				out[k] = redactedPlaceholder
			} else {
				out[k] = v
			}
			continue
		}
		out[k] = sanitizeValue(v)
	}
	return out
}

func isPropertyValueKey(k string) bool {
	switch strings.ToLower(k) {
	case "value", "newvalue", "oldvalue":
		return true
	default:
		return false
	}
}

func sanitizeValue(v any) any {
	switch tv := v.(type) {
	case map[string]any:
		return sanitizeMap(tv)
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

func isSecretKey(key string) bool {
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
	_, ok := secretKeyNames[b.String()]
	return ok
}

func redactStringSecrets(s string) string {
	if s == "" {
		return s
	}
	if strings.Contains(s, "PRIVATE KEY") {
		s = rePrivateKey.ReplaceAllString(s, redactedPlaceholder)
	}
	if strings.Contains(s, "eyJ") {
		s = reJWTToken.ReplaceAllString(s, redactedPlaceholder)
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "bearer") {
		s = reBearerToken.ReplaceAllString(s, "${1}"+redactedPlaceholder)
		lower = strings.ToLower(s)
	}
	if strings.Contains(lower, "secret") || strings.Contains(lower, "token") || strings.Contains(lower, "api_key") || strings.Contains(lower, "apikey") || strings.Contains(lower, "password") || strings.Contains(lower, "authorization") {
		s = reJSONStringSecret.ReplaceAllString(s, "${1}"+redactedPlaceholder+"${3}")
		s = reKVSecret.ReplaceAllString(s, "${1}${2}"+redactedPlaceholder)
		lower = strings.ToLower(s)
	}
	if mightMatchCmdsemRedact(lower) {
		s = cmdsem.Redact(s)
	}
	return s
}

// mightMatchCmdsemRedact is a 100%-sound pre-filter covering every trigger
// token used by cmdsem.Redact so high-throughput streaming avoids running
// unnecessary regexes on plain IDs, timestamps, email addresses, and tenant GUIDs.
func mightMatchCmdsemRedact(lower string) bool {
	if (strings.Contains(lower, "@") && (strings.Contains(lower, "://") || strings.Contains(lower, "="))) ||
		strings.Contains(lower, "pass") ||
		strings.Contains(lower, "pwd") ||
		strings.Contains(lower, "mysql") ||
		strings.Contains(lower, "/rp") ||
		strings.Contains(lower, "securestring") ||
		strings.Contains(lower, "sqlcmd") ||
		strings.Contains(lower, "osql") ||
		strings.Contains(lower, "bcp") {
		return true
	}
	if strings.Contains(lower, "user") {
		return strings.Contains(lower, "net") ||
			strings.Contains(lower, "useradd") ||
			strings.Contains(lower, "usermod")
	}
	return false
}

func parseM365Time(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	for _, layout := range timestampLayouts {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

func firstNonEmpty(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s := strings.TrimSpace(strOrBoolVal(v)); s != "" {
				return s
			}
		}
	}
	return ""
}

func setExtra(m map[string]string, k, v string) {
	if v != "" {
		m[k] = v
	}
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func strOrBoolVal(v any) string {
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
	case bool:
		if tv {
			return "True"
		}
		return "False"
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
