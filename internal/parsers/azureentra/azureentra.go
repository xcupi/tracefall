// Package azureentra parses Microsoft Entra ID (formerly Azure AD) Sign-In and
// Directory Audit logs exported via Azure Monitor Diagnostic Settings
// ({"records":[...]}) or Microsoft Graph API ({"value":[...]}, JSON arrays,
// NDJSON/JSONL, and gzip-compressed .gz files) with bounded O(1)-memory
// streaming and strict secret redaction.
package azureentra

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
	parserName           = "azureentra@1"
	maxDecompressedBytes = 512 << 20 // 512 MiB decompressed cap
	maxEvents            = 1_000_000
	maxSniffDecompressed = 8 << 10 // 8 KiB header inspection window
	maxRawBytes          = 64 << 10
	maxFieldLen          = 2048
	batchEvents          = 256
	batchByteLimit       = 1 << 20

	redactedPlaceholder = "[REDACTED]"
)

var (
	errDecompressedLimitExceeded = errors.New("azureentra: decompressed size exceeds 512 MiB limit")
	errEventLimitExceeded        = errors.New("azureentra: event count exceeds 1000000 limit")

	// Strict Entra ID content fingerprint regexes.
	reTenantID        = regexp.MustCompile(`"tenantId"\s*:`)
	reEntraCategory   = regexp.MustCompile(`"category"\s*:\s*"(?:SignInLogs|NonInteractiveUserSignInLogs|ServicePrincipalSignInLogs|ManagedIdentitySignInLogs|AuditLogs)"`)
	reUPN             = regexp.MustCompile(`"userPrincipalName"\s*:`)
	reCondAccess      = regexp.MustCompile(`"conditionalAccessStatus"\s*:`)
	reAppDisplayName  = regexp.MustCompile(`"appDisplayName"\s*:`)
	reCreatedDateTime = regexp.MustCompile(`"createdDateTime"\s*:`)
	reClientAppUsed   = regexp.MustCompile(`"clientAppUsed"\s*:`)
	reDeviceDetail    = regexp.MustCompile(`"deviceDetail"\s*:`)
	reRiskLevel       = regexp.MustCompile(`"riskLevel(?:Aggregated|DuringSignIn)"\s*:`)
	reInitiatedBy     = regexp.MustCompile(`"initiatedBy"\s*:`)
	reActivityDisplay = regexp.MustCompile(`"activityDisplayName"\s*:`)

	// Inline secret redaction patterns.
	rePrivateKey     = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
	reBearerToken    = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"';,\\]+)`)
	reJWT            = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`)
	reSASSig         = regexp.MustCompile(`(?i)([?&]sig=)([^&\s"'\\]+)`)
	reStorageKey     = regexp.MustCompile(`(?i)\b(AccountKey=|SharedAccessKey=)([^;\s"'\\]+)`)
	reSharedAccessSg = regexp.MustCompile(`(?i)\b(SharedAccessSignature\s+)([^\s"';,\\]+)`)
)

// secretKeyNames holds normalized (lowercased, punctuation-stripped) JSON key
// names whose values must always be replaced with "[REDACTED]" before any
// serialization into Event.Extra or RawEvidence.
var secretKeyNames = map[string]struct{}{
	"password":              {},
	"newpassword":           {},
	"oldpassword":           {},
	"adminpassword":         {},
	"masteruserpassword":    {},
	"secret":                {},
	"secrettext":            {},
	"secretvalue":           {},
	"secretstring":          {},
	"secretbinary":          {},
	"secretaccesskey":       {},
	"clientsecret":          {},
	"accesstoken":           {},
	"refreshtoken":          {},
	"idtoken":               {},
	"sessiontoken":          {},
	"bearertoken":           {},
	"sastoken":              {},
	"sharedaccesssignature": {},
	"authorization":         {},
	"privatekey":            {},
	"privatekeybody":        {},
	"certificateprivatekey": {},
	"keymaterial":           {},
	"apikey":                {},
	"passphrase":            {},
	"samlassertion":         {},
	"webidentitytoken":      {},
	"connectionstring":      {},
	"primarykey":            {},
	"secondarykey":          {},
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

// New returns a new Microsoft Entra ID Sign-In and Audit Log parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactAzureEntra }

// Detect matches Entra ID / Azure AD Sign-In and Audit log filenames with
// .json, .jsonl, .ndjson, .json.gz, .jsonl.gz, or .ndjson.gz extensions.
// Every name match is strictly verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !hasEntraExtension(base) {
		return false
	}
	for _, marker := range []string{"signinlog", "signin_log", "sign_in", "auditlog", "audit_log", "entra", "azuread", "azure_ad", "aad"} {
		if strings.Contains(base, marker) {
			return true
		}
	}
	return false
}

func hasEntraExtension(base string) bool {
	for _, ext := range []string{".json", ".jsonl", ".ndjson", ".json.gz", ".jsonl.gz", ".ndjson.gz"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// DetectContent recognizes Microsoft Entra ID Sign-In and Directory Audit JSON,
// NDJSON, and gzipped exports strictly by schema fingerprint so it never
// conflicts with Azure ARM Activity, AWS CloudTrail, GuardDuty, M365 UAL,
// Suricata, Docker, or Velociraptor logs.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeEntra(header)
}

// ConfirmContent validates the Microsoft Entra ID schema fingerprint before parsing.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeEntra(header)
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func looksLikeEntra(header []byte) bool {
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
	// Never claim Azure ARM Activity / Key Vault / NSG Flow logs carrying /subscriptions/.
	if strings.Contains(strings.ToLower(text), "/subscriptions/") {
		return false
	}
	if reEntraCategory.MatchString(text) {
		return true
	}
	if reUPN.MatchString(text) && (reCondAccess.MatchString(text) || reAppDisplayName.MatchString(text) || reCreatedDateTime.MatchString(text) || reClientAppUsed.MatchString(text) || reDeviceDetail.MatchString(text) || reRiskLevel.MatchString(text)) {
		return true
	}
	if reInitiatedBy.MatchString(text) && reActivityDisplay.MatchString(text) {
		return true
	}
	if reTenantID.MatchString(text) && reUPN.MatchString(text) {
		return true
	}
	return false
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

// Parse reads a Microsoft Entra ID log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a Microsoft Entra ID log file and collects all events.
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

// ParseStream streams Microsoft Entra ID Sign-In and Audit events from
// {"records":[...]}, {"value":[...]}, JSON array, NDJSON, or gzipped files in
// O(1) memory while maintaining strict ParseCoverage invariants and redacting
// all secrets.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, emit parsers.RecordSink) (*model.ParseCoverage, error) {
	if emit == nil {
		return &model.ParseCoverage{}, errors.New("azureentra: nil record sink")
	}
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
			return cov, fmt.Errorf("azureentra: gzip open: %w", err)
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
		if cov.RecordsRead >= maxEvents {
			cov.LimitReached = true
			return errEventLimitExceeded
		}
		recordSeq++
		cov.RecordsRead++

		if len(rawMap) == 0 {
			cov.Unmapped++
			return nil
		}

		// Sanitize secret fields recursively BEFORE extracting or marshaling RawEvidence.
		sanitized := sanitizeMap(rawMap)
		ev, ok := mapEntraRecord(sanitized, recordSeq)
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
		return cov, fmt.Errorf("azureentra: %s: %w", op, rerr)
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

				if strings.EqualFold(key, "records") || strings.EqualFold(key, "value") {
					valTok, verr := dec.Token()
					if verr != nil {
						return handleReadErr("reading "+key+" field", verr)
					}
					if valTok == nil {
						if strings.EqualFold(key, "records") {
							sawWrapper = true
						} else if !sawWrapper {
							directObj[key] = nil
						}
						continue
					}
					if d, isDelim := valTok.(json.Delim); isDelim && d == '[' {
						sawWrapper = true
						for dec.More() {
							var rec map[string]any
							if derr := dec.Decode(&rec); derr != nil {
								return handleReadErr("decoding "+key+" element", derr)
							}
							if herr := handleRecord(rec); herr != nil {
								return cov, herr
							}
						}
						if _, cerr := dec.Token(); cerr != nil {
							return handleReadErr("closing "+key+" array", cerr)
						}
						continue
					}
					if d, isDelim := valTok.(json.Delim); isDelim && d == '{' {
						nested, derr := decodeRemainingObject(dec)
						if derr != nil {
							return handleReadErr("decoding "+key+" object", derr)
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
			return cov, fmt.Errorf("azureentra: gzip close: %w", err)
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

func mapEntraRecord(rec map[string]any, recordSeq int) (model.Event, bool) {
	props := asMap(rec["properties"])

	// Helper to read from properties first, then top-level record (handles both
	// Azure Monitor Diagnostic Export and Microsoft Graph API Export).
	getAny := func(key string) any {
		if props != nil {
			if v, ok := props[key]; ok && v != nil {
				return v
			}
		}
		if v, ok := rec[key]; ok && v != nil {
			return v
		}
		return nil
	}
	getStr := func(key string) string {
		if props != nil {
			if s := strings.TrimSpace(strVal(props[key])); s != "" {
				return s
			}
		}
		return strings.TrimSpace(strVal(rec[key]))
	}

	tenantID := firstNonEmpty(
		strVal(rec["tenantId"]),
		getStr("tenantId"),
		getStr("homeTenantId"),
		getStr("resourceTenantId"),
	)
	rawTopCategory := strings.TrimSpace(strVal(rec["category"]))
	activityDisplayName := getStr("activityDisplayName")
	operationName := firstNonEmpty(activityDisplayName, strings.TrimSpace(strVal(rec["operationName"])))

	initiatedBy := asMap(getAny("initiatedBy"))
	initUser := asMap(initiatedBy["user"])
	initApp := asMap(initiatedBy["app"])

	upn := firstNonEmpty(
		getStr("userPrincipalName"),
		strings.TrimSpace(strVal(initUser["userPrincipalName"])),
	)
	userID := firstNonEmpty(
		getStr("userId"),
		strings.TrimSpace(strVal(initUser["id"])),
		getStr("servicePrincipalId"),
		strings.TrimSpace(strVal(initApp["servicePrincipalId"])),
	)
	spName := getStr("servicePrincipalName")
	appDisplayName := firstNonEmpty(
		getStr("appDisplayName"),
		strings.TrimSpace(strVal(initApp["displayName"])),
		spName,
	)
	appID := firstNonEmpty(
		getStr("appId"),
		strings.TrimSpace(strVal(initApp["appId"])),
		getStr("servicePrincipalId"),
		strings.TrimSpace(strVal(initApp["servicePrincipalId"])),
	)

	statusMap := asMap(getAny("status"))
	condAccess := getStr("conditionalAccessStatus")
	targetResources := asSlice(getAny("targetResources"))

	category := normalizeEntraCategory(rawTopCategory, initiatedBy, activityDisplayName, getStr("activityDateTime"), getStr("servicePrincipalId"), upn, getAny("isInteractive"), asSlice(getAny("signInEventTypes")))
	if operationName == "" && strings.Contains(category, "SignIn") {
		operationName = "Sign-in activity"
	}

	// Validate that the record actually carries Entra ID fields.
	if tenantID == "" && operationName == "" && upn == "" && condAccess == "" && len(initiatedBy) == 0 && len(targetResources) == 0 {
		return model.Event{}, false
	}

	ts := firstParsedTime(
		getStr("createdDateTime"),
		getStr("activityDateTime"),
		strVal(rec["time"]),
	)

	clientIP := firstNonEmpty(
		getStr("ipAddress"),
		strings.TrimSpace(strVal(rec["callerIpAddress"])),
		strings.TrimSpace(strVal(initUser["ipAddress"])),
		strings.TrimSpace(strVal(initApp["ipAddress"])),
	)

	locationCountry := extractLocationCountry(props, rec)

	errorCode := extractErrorCode(statusMap, rec, category)
	failureReason := firstNonEmpty(
		strings.TrimSpace(strVal(statusMap["failureReason"])),
		getStr("resultReason"),
		strings.TrimSpace(strVal(rec["resultDescription"])),
	)
	result := firstNonEmpty(
		getStr("result"),
		strings.TrimSpace(strVal(rec["resultType"])),
	)
	if result == "" && errorCode != "" {
		if errorCode == "0" {
			result = "success"
		} else {
			result = "failure"
		}
	}

	targetResource, roleName, oauthPerms, credModified := extractTargetDetails(targetResources)
	credAdded := detectCredentialAdded(operationName, credModified)

	user := firstNonEmpty(
		upn,
		strings.TrimSpace(strVal(initApp["displayName"])),
		spName,
		strings.TrimSpace(strVal(rec["identity"])),
		userID,
	)
	host := "entra"
	if tenantID != "" {
		host = "entra:" + tenantID
	}

	extra := map[string]string{
		"cloud_provider": "azure",
	}
	setExtra(extra, "category", category)
	setExtra(extra, "operation_name", clipUTF8(redactStringSecrets(operationName), maxFieldLen))
	setExtra(extra, "tenant_id", tenantID)
	setExtra(extra, "upn", upn)
	setExtra(extra, "user_id", userID)
	setExtra(extra, "app_display_name", clipUTF8(redactStringSecrets(appDisplayName), maxFieldLen))
	setExtra(extra, "app_id", appID)
	setExtra(extra, "client_ip", clientIP)
	setExtra(extra, "location_country", locationCountry)
	setExtra(extra, "error_code", errorCode)
	setExtra(extra, "failure_reason", clipUTF8(redactStringSecrets(failureReason), maxFieldLen))
	setExtra(extra, "result", result)
	setExtra(extra, "conditional_access_status", condAccess)
	setExtra(extra, "target_resource", clipUTF8(redactStringSecrets(targetResource), maxFieldLen))
	setExtra(extra, "role_name", clipUTF8(redactStringSecrets(roleName), maxFieldLen))
	setExtra(extra, "oauth_permissions", clipUTF8(redactStringSecrets(oauthPerms), maxFieldLen))
	if credAdded {
		extra["credential_added"] = "true"
	}
	extra["claim_note"] = buildClaimNote(category, operationName, tenantID, result, errorCode)

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		User:            user,
		EventType:       model.EventAzureEntraEntry,
		Provider:        "Microsoft-Entra-ID",
		NetworkSource:   clientIP,
		ArtifactType:    model.ArtifactAzureEntra,
		SourceReference: "record:" + strconv.Itoa(recordSeq),
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}
	return ev, true
}

func normalizeEntraCategory(rawCategory string, initiatedBy map[string]any, activityDisplayName, activityDateTime, servicePrincipalID, upn string, isInteractive any, signInTypes []any) string {
	switch rawCategory {
	case "SignInLogs", "NonInteractiveUserSignInLogs", "ServicePrincipalSignInLogs", "ManagedIdentitySignInLogs", "AuditLogs":
		return rawCategory
	}
	if len(initiatedBy) > 0 || activityDisplayName != "" || activityDateTime != "" {
		return "AuditLogs"
	}
	for _, t := range signInTypes {
		lt := strings.ToLower(strings.TrimSpace(strVal(t)))
		switch lt {
		case "noninteractiveuser":
			return "NonInteractiveUserSignInLogs"
		case "serviceprincipal":
			return "ServicePrincipalSignInLogs"
		case "managedidentity":
			return "ManagedIdentitySignInLogs"
		}
	}
	if servicePrincipalID != "" && upn == "" {
		return "ServicePrincipalSignInLogs"
	}
	if b, ok := isInteractive.(bool); ok && !b {
		return "NonInteractiveUserSignInLogs"
	}
	return "SignInLogs"
}

func extractLocationCountry(props, rec map[string]any) string {
	for _, container := range []map[string]any{props, rec} {
		if container == nil {
			continue
		}
		if loc := asMap(container["location"]); loc != nil {
			if c := strings.TrimSpace(strVal(loc["countryOrRegion"])); c != "" {
				return c
			}
		}
	}
	if s, ok := rec["location"].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func extractErrorCode(statusMap, rec map[string]any, category string) string {
	if statusMap != nil {
		if raw, ok := statusMap["errorCode"]; ok && raw != nil {
			if s := strings.TrimSpace(strVal(raw)); s != "" {
				return s
			}
		}
	}
	// Azure Monitor SignInLogs also place the AADSTS numeric code in top-level resultType.
	if strings.Contains(category, "SignIn") {
		if rt := strings.TrimSpace(strVal(rec["resultType"])); rt != "" && isAllDigits(rt) {
			return rt
		}
	}
	return ""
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

func extractTargetDetails(targets []any) (targetResource, roleName, oauthPerms string, credModified bool) {
	var permParts []string
	seenPerms := make(map[string]struct{})
	addPerm := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || v == "null" || v == "[]" {
			return
		}
		if _, dup := seenPerms[v]; dup {
			return
		}
		seenPerms[v] = struct{}{}
		permParts = append(permParts, v)
	}

	for idx, item := range targets {
		tm := asMap(item)
		if tm == nil {
			continue
		}
		if idx == 0 {
			targetResource = firstNonEmpty(
				strings.TrimSpace(strVal(tm["displayName"])),
				strings.TrimSpace(strVal(tm["userPrincipalName"])),
				strings.TrimSpace(strVal(tm["id"])),
			)
		}
		for _, mp := range asSlice(tm["modifiedProperties"]) {
			mm := asMap(mp)
			if mm == nil {
				continue
			}
			dn := strings.TrimSpace(strVal(mm["displayName"]))
			ldn := strings.ToLower(dn)
			newVal := trimAzureQuoted(strVal(mm["newValue"]))
			oldVal := trimAzureQuoted(strVal(mm["oldValue"]))

			if roleName == "" && (ldn == "role.displayname" || ldn == "roledefinition.displayname" || ldn == "rolename") {
				roleName = firstNonEmpty(newVal, oldVal)
			}
			if ldn == "consentaction.permissions" ||
				strings.Contains(ldn, "delegatedpermissiongrant") ||
				strings.Contains(ldn, "approle") ||
				strings.Contains(ldn, "consentaction.reason") ||
				ldn == "included updated properties" && strings.Contains(strings.ToLower(newVal), "permission") {
				if v := firstNonEmpty(newVal, oldVal); v != "" {
					addPerm(v)
				}
			}
			if strings.Contains(ldn, "keydescription") ||
				ldn == "appkeycredentials" ||
				ldn == "apppasswordcredentials" ||
				ldn == "serviceprincipalkeycredentials" ||
				ldn == "serviceprincipalpasswordcredentials" {
				if newVal != "" && newVal != "null" && newVal != "[]" {
					credModified = true
				}
			}
		}
	}

	if len(permParts) > 0 {
		oauthPerms = strings.Join(permParts, "; ")
	}
	return targetResource, roleName, oauthPerms, credModified
}

func detectCredentialAdded(operationName string, credModified bool) bool {
	if credModified {
		return true
	}
	lo := strings.ToLower(strings.TrimSpace(operationName))
	if lo == "" {
		return false
	}
	if strings.Contains(lo, "add service principal credentials") ||
		strings.Contains(lo, "add application credentials") ||
		strings.Contains(lo, "add key credential") ||
		strings.Contains(lo, "add password credential") {
		return true
	}
	if (strings.Contains(lo, "update application") || strings.Contains(lo, "update service principal")) &&
		(strings.Contains(lo, "certificates and secrets") || strings.Contains(lo, "credential")) {
		return true
	}
	return false
}

func trimAzureQuoted(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || s == "null" {
		return ""
	}
	// Entra AuditLogs frequently double-encode JSON strings like "\"Global Administrator\"".
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		var unq string
		if err := json.Unmarshal([]byte(s), &unq); err == nil {
			return strings.TrimSpace(unq)
		}
		return strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func buildClaimNote(category, operationName, tenantID, result, errorCode string) string {
	var parts []string
	if category != "" {
		parts = append(parts, category)
	}
	if operationName != "" {
		parts = append(parts, operationName)
	}
	if tenantID != "" {
		parts = append(parts, "tenant "+tenantID)
	}
	if errorCode != "" {
		parts = append(parts, "error_code "+errorCode)
	} else if result != "" {
		parts = append(parts, "result "+result)
	}
	if len(parts) == 0 {
		return "Microsoft Entra ID audit record"
	}
	return "Microsoft Entra ID record (" + strings.Join(parts, ", ") + ")"
}

// sanitizeMap recursively returns a copy of m with all secret key values and
// inline secrets (JWTs, Bearer tokens, PEM private keys, SAS tokens, passwords)
// redacted before serialization into Event.Extra or RawEvidence.
func sanitizeMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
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
		out[k] = sanitizeValue(v)
	}
	return out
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
	lower := strings.ToLower(s)
	if strings.Contains(lower, "bearer") {
		s = reBearerToken.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if strings.Contains(lower, "sig=") {
		s = reSASSig.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if strings.Contains(lower, "accountkey=") || strings.Contains(lower, "sharedaccesskey=") {
		s = reStorageKey.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if strings.Contains(lower, "sharedaccesssignature") {
		s = reSharedAccessSg.ReplaceAllString(s, "${1}"+redactedPlaceholder)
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
