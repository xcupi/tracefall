// Package gworkspace parses Google Workspace Admin Reports API activity audit
// logs (admin, login, drive, token, gmail, saml, groups) in {"items":[...]},
// JSON array, NDJSON/JSONL, and gzip-compressed (.gz) formats with bounded
// O(1)-memory streaming, 1-to-N sub-event expansion, and strict secret/token
// redaction.
package gworkspace

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	parserName           = "gworkspace@1"
	maxDecompressedBytes = 512 << 20 // 512 MiB decompressed cap
	maxEvents            = 1_000_000
	maxSniffDecompressed = 8 << 10 // 8 KiB header inspection window
	maxRawBytes          = 64 << 10
	maxFieldLen          = 2048
	maxParamsSummaryLen  = 1024
	batchEvents          = 256
	batchByteLimit       = 1 << 20

	redactedPlaceholder = "[REDACTED]"
)

var (
	errDecompressedLimitExceeded = errors.New("gworkspace: decompressed size exceeds 512 MiB limit")
	errEventLimitExceeded        = errors.New("gworkspace: event count exceeds 1000000 limit")

	// Strict Google Workspace Admin Reports API schema fingerprint regexes.
	reAdminReportsActivity = regexp.MustCompile(`"admin#reports#activity"`)
	reApplicationName      = regexp.MustCompile(`"applicationName"\s*:`)
	reActorKey             = regexp.MustCompile(`"actor"\s*:`)

	// Inline secret and token redaction patterns.
	rePrivateKey       = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reBearerToken      = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"';,\\]+)`)
	reJWT              = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reGoogleOAuthToken = regexp.MustCompile(`\b(?:ya29\.[A-Za-z0-9._-]{8,}|1//[A-Za-z0-9._-]{8,}|GOCSPX-[A-Za-z0-9._-]{8,}|AIza[0-9A-Za-z_-]{20,})\b`)
	reKVSecret         = regexp.MustCompile(`(?i)\b(client_?secret|access_?token|refresh_?token|id_?token|oauth_?token|api_?key|secret_?value|secret_?key|session_?token|password|passphrase)\s*([=:])\s*([^\s&"';,}]+)`)
)

// secretKeyNames holds normalized (lowercased, punctuation-stripped) JSON keys
// and Google Workspace parameter names whose values must always be replaced
// with "[REDACTED]" before serialization into Event.Extra or RawEvidence.
var secretKeyNames = map[string]struct{}{
	"password":              {},
	"newpassword":           {},
	"oldpassword":           {},
	"currentpassword":       {},
	"userpassword":          {},
	"adminpassword":         {},
	"apppassword":           {},
	"passphrase":            {},
	"pwd":                   {},
	"secret":                {},
	"secrettext":            {},
	"secretvalue":           {},
	"secretkey":             {},
	"secretstring":          {},
	"secretbinary":          {},
	"secretaccesskey":       {},
	"clientsecret":          {},
	"appsecret":             {},
	"accesstoken":           {},
	"refreshtoken":          {},
	"idtoken":               {},
	"oauthtoken":            {},
	"sessiontoken":          {},
	"securitytoken":         {},
	"authtoken":             {},
	"apitoken":              {},
	"bearertoken":           {},
	"token":                 {},
	"tokenvalue":            {},
	"authorization":         {},
	"cookie":                {},
	"setcookie":             {},
	"apikey":                {},
	"xapikey":               {},
	"privatekey":            {},
	"privatekeybody":        {},
	"privatekeydata":        {},
	"certificateprivatekey": {},
	"keymaterial":           {},
	"signingkey":            {},
	"encryptionkey":         {},
	"samlassertion":         {},
	"webidentitytoken":      {},
	"jwt":                   {},
	"backupcode":            {},
	"recoverycode":          {},
	"verificationcode":      {},
	"otp":                   {},
	"totpsecret":            {},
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

// New returns a new Google Workspace Reports Audit Log parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactGoogleWorkspace }

// Detect matches Google Workspace Reports audit log filenames containing
// workspace, gws, gsuite, reports_activity, drive_audit, token_audit, or
// admin_audit with JSON/NDJSON (plain or gzipped) extensions. Every filename
// match is strictly verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !hasGWorkspaceExtension(base) {
		return false
	}
	for _, marker := range []string{
		"workspace",
		"gws",
		"gsuite",
		"reports_activity",
		"drive_audit",
		"token_audit",
		"admin_audit",
	} {
		if strings.Contains(base, marker) {
			return true
		}
	}
	return false
}

func hasGWorkspaceExtension(base string) bool {
	for _, ext := range []string{".json.gz", ".jsonl.gz", ".ndjson.gz", ".json", ".jsonl", ".ndjson"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// DetectContent recognizes Google Workspace Admin Reports API activity logs
// strictly by schema fingerprint so it never conflicts with GCP Cloud Audit,
// AWS CloudTrail, GuardDuty, M365 UAL, Entra ID, Azure Activity, Docker,
// Suricata, or Velociraptor logs.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeGWorkspace(header)
}

// ConfirmContent validates the Google Workspace Reports API schema fingerprint.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeGWorkspace(header)
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func looksLikeGWorkspace(header []byte) bool {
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
	return reAdminReportsActivity.MatchString(text) &&
		reApplicationName.MatchString(text) &&
		reActorKey.MatchString(text)
}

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

// Parse reads a Google Workspace Reports Audit Log file without context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a Google Workspace Reports Audit Log file.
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

// ParseStream streams Google Workspace Admin Reports API activity records from
// {"items":[...]}, JSON arrays, NDJSON, or gzip-compressed files in bounded
// memory while maintaining strict ParseCoverage invariants (including
// EmittedEvents for 1-to-N events[] expansion).
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, emit parsers.RecordSink) (*model.ParseCoverage, error) {
	if emit == nil {
		return &model.ParseCoverage{}, errors.New("gworkspace: nil record sink")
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
			return cov, fmt.Errorf("gworkspace: gzip open: %w", err)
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
			cov.LimitReached = true
			return errEventLimitExceeded
		}
		recordSeq++
		cov.RecordsRead++

		if len(rawMap) == 0 {
			cov.Unmapped++
			return nil
		}

		// Sanitize secret keys, secret parameters, and inline tokens recursively
		// BEFORE extracting fields or marshaling RawEvidence.
		sanitized := sanitizeMap(rawMap)
		events, raws := mapActivityRecord(sanitized, recordSeq)
		if len(events) == 0 {
			cov.Unmapped++
			return nil
		}

		cov.Mapped++
		for i, ev := range events {
			if emittedCount >= maxEvents {
				if err := flush(); err != nil {
					return err
				}
				cov.LimitReached = true
				return errEventLimitExceeded
			}
			rawStr := clipUTF8(redactStringSecrets(raws[i]), maxRawBytes)
			batch.Events = append(batch.Events, ev)
			batch.Raw = append(batch.Raw, model.RawEvidence{
				SourceReference: ev.SourceReference,
				Raw:             rawStr,
			})
			emittedCount++
			if ev.Timestamp.IsZero() {
				cov.Undated++
			}
			batchBytes += len(rawStr) + 256
			if len(batch.Events) >= batchEvents || batchBytes >= batchByteLimit {
				if err := flush(); err != nil {
					return err
				}
			}
		}
		return nil
	}

	handleReadErr := func(op string, rerr error) (*model.ParseCoverage, error) {
		if lr.exceeded || errors.Is(rerr, errDecompressedLimitExceeded) {
			cov.LimitReached = true
			return cov, errDecompressedLimitExceeded
		}
		cov.RecordsFailed++
		return cov, fmt.Errorf("gworkspace: %s: %w", op, rerr)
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
			sawWrapper := false
			directObj := make(map[string]any)
			for dec.More() {
				if err := ctx.Err(); err != nil {
					return cov, err
				}
				keyTok, kerr := dec.Token()
				if kerr != nil {
					return handleReadErr("reading object key", kerr)
				}
				key, ok := keyTok.(string)
				if !ok {
					return handleReadErr("invalid object key", fmt.Errorf("got %T", keyTok))
				}

				if strings.EqualFold(key, "items") {
					valTok, verr := dec.Token()
					if verr != nil {
						return handleReadErr("reading items field", verr)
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
								return handleReadErr("decoding items element", derr)
							}
							if herr := handleRecord(rec); herr != nil {
								return cov, herr
							}
						}
						if _, cerr := dec.Token(); cerr != nil {
							return handleReadErr("closing items array", cerr)
						}
						continue
					}
					if d, isDelim := valTok.(json.Delim); isDelim && d == '{' {
						nested, derr := decodeRemainingObject(dec)
						if derr != nil {
							return handleReadErr("decoding items object", derr)
						}
						if !sawWrapper {
							directObj[key] = nested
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
				return handleReadErr("closing object", cerr)
			}
			if !sawWrapper {
				if herr := handleRecord(directObj); herr != nil {
					return cov, herr
				}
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
			return cov, fmt.Errorf("gworkspace: gzip close: %w", err)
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
			return nil, fmt.Errorf("invalid nested object key %T", keyTok)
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

// mapActivityRecord expands a single sanitized admin#reports#activity record
// into one normalized model.EventGWorkspaceEntry per sub-event in events[].
func mapActivityRecord(rec map[string]any, recordSeq int) ([]model.Event, []string) {
	idMap := asMap(rec["id"])
	actorMap := asMap(rec["actor"])
	rawEvents := asSlice(rec["events"])
	if len(rawEvents) == 0 {
		return nil, nil
	}

	appName := ""
	customerID := ""
	var ts time.Time
	if idMap != nil {
		ts = firstParsedTime(strVal(idMap["time"]))
		appName = strings.TrimSpace(strVal(idMap["applicationName"]))
		customerID = strings.TrimSpace(strVal(idMap["customerId"]))
	}

	actorEmail := ""
	actorProfileID := ""
	if actorMap != nil {
		actorEmail = strings.TrimSpace(strVal(actorMap["email"]))
		actorProfileID = strings.TrimSpace(strVal(actorMap["profileId"]))
	}
	ipAddress := strings.TrimSpace(strVal(rec["ipAddress"]))

	host := "gworkspace"
	if customerID != "" {
		host = "gworkspace:" + customerID
	}
	user := firstNonEmpty(actorEmail, actorProfileID)

	var events []model.Event
	var raws []string
	evIdx := 0

	for _, rawEv := range rawEvents {
		evMap := asMap(rawEv)
		if evMap == nil {
			continue
		}
		evName := strings.TrimSpace(strVal(evMap["name"]))
		evType := strings.TrimSpace(strVal(evMap["type"]))
		if evName == "" && evType == "" && appName == "" {
			continue
		}

		evIdx++
		pvals := extractParameters(asSlice(evMap["parameters"]))

		extra := map[string]string{
			"cloud_provider": "google_workspace",
		}
		setExtra(extra, "application_name", clipUTF8(redactStringSecrets(appName), maxFieldLen))
		setExtra(extra, "event_name", clipUTF8(redactStringSecrets(evName), maxFieldLen))
		setExtra(extra, "event_type", clipUTF8(redactStringSecrets(evType), maxFieldLen))
		setExtra(extra, "actor_email", clipUTF8(redactStringSecrets(actorEmail), maxFieldLen))
		setExtra(extra, "caller_ip", clipUTF8(ipAddress, maxFieldLen))
		setExtra(extra, "customer_id", clipUTF8(customerID, maxFieldLen))
		setExtra(extra, "app_name", clipUTF8(redactStringSecrets(pvals.appName), maxFieldLen))
		setExtra(extra, "client_id", clipUTF8(redactStringSecrets(pvals.clientID), maxFieldLen))
		setExtra(extra, "oauth_scopes", clipUTF8(redactStringSecrets(pvals.oauthScopes), maxFieldLen))
		setExtra(extra, "doc_title", clipUTF8(redactStringSecrets(pvals.docTitle), maxFieldLen))
		setExtra(extra, "doc_id", clipUTF8(redactStringSecrets(pvals.docID), maxFieldLen))
		setExtra(extra, "visibility", clipUTF8(redactStringSecrets(pvals.visibility), maxFieldLen))
		setExtra(extra, "target_user", clipUTF8(redactStringSecrets(pvals.targetUser), maxFieldLen))
		setExtra(extra, "params_summary", clipUTF8(redactStringSecrets(pvals.summary), maxParamsSummaryLen))
		extra["claim_note"] = buildClaimNote(appName, evName, customerID)

		srcRef := "record:" + strconv.Itoa(recordSeq) + ":event:" + strconv.Itoa(evIdx)
		ev := model.Event{
			Timestamp:       ts,
			Host:            host,
			User:            clipUTF8(redactStringSecrets(user), maxFieldLen),
			EventType:       model.EventGWorkspaceEntry,
			Provider:        "Google-Workspace-Reports",
			NetworkSource:   ipAddress,
			ArtifactType:    model.ArtifactGoogleWorkspace,
			SourceReference: srcRef,
			Parser:          parserName,
			Confidence:      1.0,
			Extra:           extra,
		}
		events = append(events, ev)

		rawObj := map[string]any{
			"kind":  rec["kind"],
			"id":    idMap,
			"actor": actorMap,
			"event": evMap,
		}
		if ipAddress != "" {
			rawObj["ipAddress"] = ipAddress
		}
		if ownerDomain := strings.TrimSpace(strVal(rec["ownerDomain"])); ownerDomain != "" {
			rawObj["ownerDomain"] = ownerDomain
		}
		if b, err := json.Marshal(rawObj); err == nil {
			raws = append(raws, string(b))
		} else {
			raws = append(raws, "{}")
		}
	}

	return events, raws
}

type extractedParams struct {
	appName     string
	clientID    string
	oauthScopes string
	docTitle    string
	docID       string
	visibility  string
	targetUser  string
	summary     string
}

func extractParameters(params []any) extractedParams {
	var out extractedParams
	if len(params) == 0 {
		return out
	}

	var scopes []string
	var visibilityFallback string
	var targetUserFallback string
	var summaryParts []string

	for _, item := range params {
		pm := asMap(item)
		if pm == nil {
			continue
		}
		name := strings.TrimSpace(strVal(pm["name"]))
		if name == "" {
			continue
		}
		val, multi := extractParamValue(pm)
		if isSecretKey(name) {
			val = redactedPlaceholder
			multi = nil
		}

		lower := strings.ToLower(name)
		switch lower {
		case "app_name":
			if out.appName == "" && val != "" {
				out.appName = val
			}
		case "client_id":
			if out.clientID == "" && val != "" {
				out.clientID = val
			}
		case "scope", "scopes":
			if len(multi) > 0 {
				scopes = append(scopes, multi...)
			} else if val != "" {
				scopes = append(scopes, val)
			}
		case "doc_title":
			if out.docTitle == "" && val != "" {
				out.docTitle = val
			}
		case "doc_id":
			if out.docID == "" && val != "" {
				out.docID = val
			}
		case "visibility":
			if out.visibility == "" && val != "" {
				out.visibility = val
			}
		case "visibility_change":
			if visibilityFallback == "" && val != "" {
				visibilityFallback = val
			}
		case "target_user":
			if out.targetUser == "" && val != "" {
				out.targetUser = val
			}
		case "user_email":
			if targetUserFallback == "" && val != "" {
				targetUserFallback = val
			}
		}

		if val != "" {
			summaryParts = append(summaryParts, name+"="+val)
		}
	}

	if out.visibility == "" {
		out.visibility = visibilityFallback
	}
	if out.targetUser == "" {
		out.targetUser = targetUserFallback
	}
	if len(scopes) > 0 {
		out.oauthScopes = strings.Join(dedupeStrings(scopes), ",")
	}
	if len(summaryParts) > 0 {
		out.summary = strings.Join(summaryParts, "; ")
	}
	return out
}

func extractParamValue(pm map[string]any) (string, []string) {
	if s := strings.TrimSpace(strVal(pm["value"])); s != "" {
		return s, nil
	}
	if s := strings.TrimSpace(strVal(pm["intValue"])); s != "" {
		return s, nil
	}
	if b, ok := pm["boolValue"].(bool); ok {
		return strconv.FormatBool(b), nil
	}
	if mv := asSlice(pm["multiValue"]); len(mv) > 0 {
		vals := make([]string, 0, len(mv))
		for _, elem := range mv {
			if s := strings.TrimSpace(strVal(elem)); s != "" {
				vals = append(vals, s)
			}
		}
		if len(vals) > 0 {
			return strings.Join(vals, ","), vals
		}
	}
	if miv := asSlice(pm["multiIntValue"]); len(miv) > 0 {
		vals := make([]string, 0, len(miv))
		for _, elem := range miv {
			if s := strings.TrimSpace(strVal(elem)); s != "" {
				vals = append(vals, s)
			}
		}
		if len(vals) > 0 {
			return strings.Join(vals, ","), vals
		}
	}
	if msg := asMap(pm["messageValue"]); msg != nil {
		if nested := asSlice(msg["parameter"]); len(nested) > 0 {
			sub := extractParameters(nested)
			if sub.summary != "" {
				return "{" + sub.summary + "}", nil
			}
		}
	}
	if mmsg := asSlice(pm["multiMessageValue"]); len(mmsg) > 0 {
		parts := make([]string, 0, len(mmsg))
		for _, elem := range mmsg {
			if em := asMap(elem); em != nil {
				if nested := asSlice(em["parameter"]); len(nested) > 0 {
					sub := extractParameters(nested)
					if sub.summary != "" {
						parts = append(parts, "{"+sub.summary+"}")
					}
				}
			}
		}
		if len(parts) > 0 {
			return strings.Join(parts, ","), parts
		}
	}
	return "", nil
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func buildClaimNote(appName, evName, customerID string) string {
	var parts []string
	if appName != "" {
		parts = append(parts, "app="+appName)
	}
	if evName != "" {
		parts = append(parts, "event="+evName)
	}
	if customerID != "" {
		parts = append(parts, "customer="+customerID)
	}
	if len(parts) == 0 {
		return "Google Workspace Admin Reports API audit record."
	}
	return "Google Workspace Admin Reports API audit record (" + strings.Join(parts, ", ") + ")."
}

// sanitizeMap recursively returns a copy of m with secret key values, secret
// Reports API parameter entries ({"name":"<secret>","value":"..."}), and inline
// tokens/passwords redacted before serialization into Event.Extra or RawEvidence.
func sanitizeMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))

	// Handle Google Workspace parameter objects of the form
	// {"name": "access_token", "value": "..."} so secret values are redacted
	// even though the JSON key itself is "value" or "multiValue".
	paramIsSecret := false
	if rawName, ok := m["name"]; ok {
		if nameStr, isStr := rawName.(string); isStr && isSecretKey(nameStr) {
			paramIsSecret = true
		}
	}

	for k, v := range m {
		if isSecretKey(k) {
			if v != nil {
				out[k] = redactedPlaceholder
			} else {
				out[k] = nil
			}
			continue
		}
		if paramIsSecret && isParamValueField(k) {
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

func isParamValueField(key string) bool {
	switch strings.ToLower(key) {
	case "value", "intvalue", "boolvalue", "multivalue", "multiintvalue", "messagevalue", "multimessagevalue":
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
		return sanitizeString(tv)
	default:
		return v
	}
}

func sanitizeString(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 && ((trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}') || (trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']')) {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var nested any
		if err := dec.Decode(&nested); err == nil {
			sanitized := sanitizeValue(nested)
			if b, merr := json.Marshal(sanitized); merr == nil {
				return string(b)
			}
		}
	}
	return redactStringSecrets(s)
}

func isSecretKey(key string) bool {
	var b strings.Builder
	b.Grow(len(key))
	for i := 0; i < len(key); i++ {
		c := key[i]
		if c == '_' || c == '-' || c == ' ' {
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
		s = reJWT.ReplaceAllString(s, redactedPlaceholder)
	}
	if strings.Contains(s, "ya29.") || strings.Contains(s, "1//") || strings.Contains(s, "GOCSPX-") || strings.Contains(s, "AIza") {
		s = reGoogleOAuthToken.ReplaceAllString(s, redactedPlaceholder)
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "bearer") {
		s = reBearerToken.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if strings.Contains(lower, "secret") || strings.Contains(lower, "token") || strings.Contains(lower, "password") || strings.Contains(lower, "api_key") || strings.Contains(lower, "apikey") || strings.Contains(lower, "passphrase") {
		s = reKVSecret.ReplaceAllString(s, "${1}${2}"+redactedPlaceholder)
	}
	return cmdsem.Redact(s)
}

func firstParsedTime(candidates ...string) time.Time {
	for _, raw := range candidates {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.9999999Z",
			"2006-01-02T15:04:05Z",
		} {
			if t, err := time.Parse(layout, raw); err == nil {
				return t.UTC()
			}
		}
	}
	return time.Time{}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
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
