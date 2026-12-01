// Package awscloudtrail parses AWS CloudTrail audit logs in standard
// {"Records": [...]} JSON, NDJSON / JSONL, and gzip-compressed (.json.gz,
// .jsonl.gz) formats natively in Go with bounded O(1)-memory streaming and
// strict secret redaction.
package awscloudtrail

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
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
	parserName            = "awscloudtrail@1"
	artifactAWSCloudTrail = "aws_cloudtrail"
	eventAWSCloudTrail    = "aws_cloudtrail_event"

	maxDecompressedBytes = 512 << 20 // 512 MiB decompressed cap
	maxEvents            = 1_000_000
	maxSniffDecompressed = 8 << 10 // 8 KiB header inspection window
	maxRequestParamsLen  = 2048
	maxResponseSumLen    = 1024
	maxCommandLineLen    = 2048
	maxRawBytes          = 64 << 10
	batchEvents          = 256
	batchByteLimit       = 1 << 20

	redactedPlaceholder = "[REDACTED]"
)

var (
	errDecompressedLimitExceeded = errors.New("awscloudtrail: decompressed size exceeds 512 MiB limit")
	errEventLimitExceeded        = errors.New("awscloudtrail: event count exceeds 1000000 limit")

	// AWS default S3 key pattern: <12-digit-account>_CloudTrail_<region>_*.json(.gz)
	reAWSS3Key = regexp.MustCompile(`^\d{12}_cloudtrail_[a-z0-9-]+_.*\.(?:json|jsonl|ndjson)(?:\.gz)?$`)

	// Strict CloudTrail content fingerprint regexes.
	reEventSource  = regexp.MustCompile(`"eventSource"\s*:\s*"[^"\r\n]*\.amazonaws\.com"`)
	reEventName    = regexp.MustCompile(`"eventName"\s*:\s*"[^"\r\n]+"`)
	reUserIdentity = regexp.MustCompile(`"userIdentity"\s*:\s*\{`)

	// Secret redaction regexes applied to string values.
	reBearerToken = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"';,\\]+)`)
	rePrivateKey  = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

// secretKeyNames holds normalized (lowercased, punctuation-stripped) JSON key
// names whose values must always be replaced with "[REDACTED]" before any
// serialization into Event.Extra, CommandLine, or RawEvidence.
var secretKeyNames = map[string]struct{}{
	"secretaccesskey":       {},
	"sessiontoken":          {},
	"password":              {},
	"newpassword":           {},
	"oldpassword":           {},
	"masteruserpassword":    {},
	"adminpassword":         {},
	"secretstring":          {},
	"secretbinary":          {},
	"privatekey":            {},
	"privatekeybody":        {},
	"certificateprivatekey": {},
	"keymaterial":           {},
	"accesstoken":           {},
	"refreshtoken":          {},
	"idtoken":               {},
	"authorization":         {},
	"xamzsecuritytoken":     {},
	"clientsecret":          {},
	"apikey":                {},
	"passphrase":            {},
	"samlassertion":         {},
	"webidentitytoken":      {},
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

// New returns a new AWS CloudTrail parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactAWSCloudTrail }

// Detect matches filenames containing "cloudtrail" with .json, .jsonl, .ndjson,
// .json.gz, .jsonl.gz, or .ndjson.gz extensions, as well as the AWS default S3
// key pattern <12-digit-account>_CloudTrail_<region>_*.json(.gz).
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !hasCloudTrailExtension(base) {
		return false
	}
	if reAWSS3Key.MatchString(base) {
		return true
	}
	return strings.Contains(base, "cloudtrail")
}

func hasCloudTrailExtension(base string) bool {
	for _, ext := range []string{".json", ".jsonl", ".ndjson", ".json.gz", ".jsonl.gz", ".ndjson.gz"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// DetectContent recognizes AWS CloudTrail JSON, NDJSON, and gzipped CloudTrail
// files strictly by schema fingerprint so it never conflicts with Suricata EVE,
// Docker container logs, MongoDB logs, GuardDuty, Azure, GCP, or Velociraptor.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeCloudTrail(header)
}

// ConfirmContent validates the CloudTrail schema fingerprint before parsing.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeCloudTrail(header)
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func looksLikeCloudTrail(header []byte) bool {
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
	return reEventSource.MatchString(text) &&
		reEventName.MatchString(text) &&
		reUserIdentity.MatchString(text)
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

// Parse reads an AWS CloudTrail file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses an AWS CloudTrail file and collects all normalized events.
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

// ParseStream streams AWS CloudTrail events from standard {"Records":[...]} JSON,
// NDJSON/JSONL, or gzipped (.json.gz/.jsonl.gz) files in O(1) memory while
// maintaining strict ParseCoverage invariants and redacting all secrets.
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

	// Peek the first 2 bytes to detect gzip magic transparently.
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
			return cov, fmt.Errorf("awscloudtrail: gzip open: %w", err)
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
		ev, ok := mapCloudTrailRecord(sanitized, recordSeq)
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
		return cov, fmt.Errorf("awscloudtrail: %s: %w", op, rerr)
	}

	// Stream top-level JSON values: supports {"Records":[...]}, concatenated
	// {"Records":[...]} batches, NDJSON/JSONL objects, and top-level JSON arrays.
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
			sawRecords := false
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

				if key == "Records" {
					valTok, verr := dec.Token()
					if verr != nil {
						return handleReadErr("reading Records field", verr)
					}
					if valTok == nil {
						sawRecords = true
						continue
					}
					if d, isDelim := valTok.(json.Delim); isDelim && d == '[' {
						sawRecords = true
						for dec.More() {
							var rec map[string]any
							if derr := dec.Decode(&rec); derr != nil {
								return handleReadErr("decoding Records element", derr)
							}
							if herr := handleRecord(rec); herr != nil {
								return cov, herr
							}
						}
						if _, cerr := dec.Token(); cerr != nil {
							return handleReadErr("closing Records array", cerr)
						}
						continue
					}
					// Non-array "Records" value: skip safely if it's an object.
					if d, isDelim := valTok.(json.Delim); isDelim && d == '{' {
						var discard map[string]any
						if derr := skipObjectBody(dec, &discard); derr != nil {
							return handleReadErr("skipping Records object", derr)
						}
					}
					continue
				}

				var val any
				if derr := dec.Decode(&val); derr != nil {
					return handleReadErr("decoding field "+key, derr)
				}
				if !sawRecords {
					directObj[key] = val
				}
			}
			if _, cerr := dec.Token(); cerr != nil {
				return handleReadErr("closing object", cerr)
			}
			if !sawRecords {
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
	return cov, nil
}

func skipObjectBody(dec *json.Decoder, _ *map[string]any) error {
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

func mapCloudTrailRecord(rec map[string]any, recordSeq int) (model.Event, bool) {
	eventSource := strVal(rec["eventSource"])
	eventName := strVal(rec["eventName"])
	if eventSource == "" && eventName == "" {
		return model.Event{}, false
	}

	ts := parseEventTime(strVal(rec["eventTime"]))
	eventID := strVal(rec["eventID"])
	awsRegion := strVal(rec["awsRegion"])
	sourceIP := strVal(rec["sourceIPAddress"])
	userAgent := strVal(rec["userAgent"])
	errorCode := strVal(rec["errorCode"])
	errorMessage := strVal(rec["errorMessage"])

	userIdentity := asMap(rec["userIdentity"])
	uiType := strVal(userIdentity["type"])
	uiARN := strVal(userIdentity["arn"])
	uiPrincipalID := strVal(userIdentity["principalId"])
	uiAccessKeyID := strVal(userIdentity["accessKeyId"])
	uiUserName := strVal(userIdentity["userName"])
	uiAccountID := strVal(userIdentity["accountId"])

	accountID := strVal(rec["recipientAccountId"])
	if accountID == "" {
		accountID = uiAccountID
	}

	user := pickActor(userIdentity, uiUserName, uiARN, uiPrincipalID)
	host := buildHost(accountID, awsRegion)
	provider := eventSource
	if provider == "" {
		provider = artifactAWSCloudTrail
	}

	extra := map[string]string{
		"cloud_provider": "aws",
	}
	setExtra(extra, "event_source", eventSource)
	setExtra(extra, "event_name", eventName)
	setExtra(extra, "event_id", eventID)
	setExtra(extra, "aws_region", awsRegion)
	setExtra(extra, "account_id", accountID)
	setExtra(extra, "user_identity_type", uiType)
	setExtra(extra, "user_arn", uiARN)
	setExtra(extra, "principal_id", uiPrincipalID)
	setExtra(extra, "access_key_id", uiAccessKeyID)
	setExtra(extra, "user_agent", userAgent)
	setExtra(extra, "error_code", errorCode)
	setExtra(extra, "error_message", errorMessage)

	if ro, ok := boolStringVal(rec["readOnly"]); ok {
		extra["read_only"] = ro
	}

	reqParams := asMap(rec["requestParameters"])
	respElems := asMap(rec["responseElements"])

	if len(reqParams) > 0 {
		if b, err := json.Marshal(reqParams); err == nil {
			extra["request_params"] = clipUTF8(redactStringSecrets(string(b)), maxRequestParamsLen)
		}
	}
	if len(respElems) > 0 {
		if b, err := json.Marshal(respElems); err == nil {
			extra["response_summary"] = clipUTF8(redactStringSecrets(string(b)), maxResponseSumLen)
		}
	}

	// Rich extracted helper fields.
	targetUser := extractTargetUser(reqParams, respElems)
	policyARN := extractPolicyARN(reqParams, respElems)
	bucketName := strVal(reqParams["bucketName"])
	instanceType := extractInstanceType(reqParams, respElems)
	snapshotID := extractSnapshotID(reqParams, respElems)
	ssmDoc := strVal(reqParams["documentName"])
	ssmInstances := extractSSMInstances(reqParams)
	ssmCommands := extractSSMCommands(reqParams)

	setExtra(extra, "target_user", targetUser)
	setExtra(extra, "policy_arn", policyARN)
	setExtra(extra, "bucket_name", bucketName)
	setExtra(extra, "instance_type", instanceType)
	setExtra(extra, "snapshot_id", snapshotID)
	setExtra(extra, "ssm_document", ssmDoc)
	setExtra(extra, "ssm_instances", ssmInstances)
	setExtra(extra, "ssm_commands", ssmCommands)

	if detectPublicAccess(eventName, reqParams) {
		extra["public_access"] = "true"
	}
	if detectExternalAccount(eventName, reqParams, accountID) {
		extra["external_account"] = "true"
	}

	extra["claim_note"] = buildClaimNote(eventSource, eventName, accountID, awsRegion, errorCode)

	cmdLine := buildCommandLine(eventName, ssmCommands, ssmDoc, ssmInstances, targetUser, policyARN, bucketName, snapshotID, instanceType)

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		User:            user,
		EventType:       eventAWSCloudTrail,
		Provider:        provider,
		CommandLine:     cmdLine,
		NetworkSource:   sourceIP,
		ArtifactType:    artifactAWSCloudTrail,
		SourceReference: "record:" + strconv.Itoa(recordSeq),
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}
	return ev, true
}

func pickActor(ui map[string]any, userName, arn, principalID string) string {
	if userName != "" {
		return userName
	}
	if arn != "" {
		return arn
	}
	if sc := asMap(ui["sessionContext"]); sc != nil {
		if issuer := asMap(sc["sessionIssuer"]); issuer != nil {
			if issuerName := strVal(issuer["userName"]); issuerName != "" {
				return issuerName
			}
		}
	}
	if principalID != "" {
		return principalID
	}
	if invokedBy := strVal(ui["invokedBy"]); invokedBy != "" {
		return invokedBy
	}
	return strVal(ui["type"])
}

func buildHost(accountID, region string) string {
	switch {
	case accountID != "" && region != "":
		return "aws:" + accountID + ":" + region
	case accountID != "":
		return "aws:" + accountID
	case region != "":
		return "aws:" + region
	default:
		return "aws"
	}
}

func buildClaimNote(eventSource, eventName, accountID, region, errorCode string) string {
	var parts []string
	if eventSource != "" && eventName != "" {
		parts = append(parts, eventSource+":"+eventName)
	} else if eventName != "" {
		parts = append(parts, eventName)
	} else if eventSource != "" {
		parts = append(parts, eventSource)
	}
	if accountID != "" {
		parts = append(parts, "account "+accountID)
	}
	if region != "" {
		parts = append(parts, "region "+region)
	}
	if errorCode != "" {
		parts = append(parts, "error "+errorCode)
	}
	if len(parts) == 0 {
		return "AWS CloudTrail audit record"
	}
	return "AWS CloudTrail audit record (" + strings.Join(parts, ", ") + ")"
}

func buildCommandLine(eventName, ssmCommands, ssmDoc, ssmInstances, targetUser, policyARN, bucketName, snapshotID, instanceType string) string {
	if ssmCommands != "" {
		return clipUTF8(redactStringSecrets(ssmCommands), maxCommandLineLen)
	}
	var parts []string
	if ssmDoc != "" {
		parts = append(parts, "document="+ssmDoc)
	}
	if ssmInstances != "" {
		parts = append(parts, "instances="+ssmInstances)
	}
	if targetUser != "" {
		parts = append(parts, "target="+targetUser)
	}
	if policyARN != "" {
		parts = append(parts, "policy="+policyARN)
	}
	if bucketName != "" {
		parts = append(parts, "bucket="+bucketName)
	}
	if snapshotID != "" {
		parts = append(parts, "snapshot="+snapshotID)
	}
	if instanceType != "" {
		parts = append(parts, "instance_type="+instanceType)
	}
	if len(parts) == 0 {
		return ""
	}
	summary := eventName + " " + strings.Join(parts, " ")
	return clipUTF8(redactStringSecrets(strings.TrimSpace(summary)), maxCommandLineLen)
}

func extractTargetUser(reqParams, respElems map[string]any) string {
	for _, k := range []string{"userName", "roleName", "targetUserName"} {
		if v := strVal(reqParams[k]); v != "" {
			return v
		}
	}
	if u := asMap(respElems["user"]); u != nil {
		if v := strVal(u["userName"]); v != "" {
			return v
		}
	}
	if r := asMap(respElems["role"]); r != nil {
		if v := strVal(r["roleName"]); v != "" {
			return v
		}
	}
	return ""
}

func extractPolicyARN(reqParams, respElems map[string]any) string {
	for _, k := range []string{"policyArn", "policyARN"} {
		if v := strVal(reqParams[k]); v != "" {
			return v
		}
	}
	if p := asMap(respElems["policy"]); p != nil {
		if v := strVal(p["arn"]); v != "" {
			return v
		}
	}
	return ""
}

func extractInstanceType(reqParams, respElems map[string]any) string {
	if v := strVal(reqParams["instanceType"]); v != "" {
		return v
	}
	if v := extractInstanceTypeFromSet(reqParams["instancesSet"]); v != "" {
		return v
	}
	if v := extractInstanceTypeFromSet(respElems["instancesSet"]); v != "" {
		return v
	}
	return ""
}

func extractInstanceTypeFromSet(v any) string {
	m := asMap(v)
	if m == nil {
		return ""
	}
	items := asSlice(m["items"])
	for _, item := range items {
		if im := asMap(item); im != nil {
			if it := strVal(im["instanceType"]); it != "" {
				return it
			}
		}
	}
	return ""
}

func extractSnapshotID(reqParams, respElems map[string]any) string {
	if v := strVal(reqParams["snapshotId"]); v != "" {
		return v
	}
	return strVal(respElems["snapshotId"])
}

func extractSSMInstances(reqParams map[string]any) string {
	if len(reqParams) == 0 {
		return ""
	}
	var out []string
	seen := make(map[string]struct{})
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		if _, exists := seen[s]; exists {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}

	if ids, ok := reqParams["instanceIds"]; ok {
		switch tv := ids.(type) {
		case []any:
			for _, item := range tv {
				add(strVal(item))
			}
		case string:
			for _, part := range strings.Split(tv, ",") {
				add(part)
			}
		}
	}
	if target := strVal(reqParams["target"]); target != "" {
		add(target)
	}
	if targets := asSlice(reqParams["targets"]); len(targets) > 0 {
		for _, t := range targets {
			tm := asMap(t)
			if tm == nil {
				continue
			}
			vals := asSlice(tm["values"])
			if len(vals) == 0 {
				vals = asSlice(tm["Values"])
			}
			for _, v := range vals {
				add(strVal(v))
			}
		}
	}
	return strings.Join(out, ",")
}

func extractSSMCommands(reqParams map[string]any) string {
	params := asMap(reqParams["parameters"])
	if params == nil {
		return ""
	}
	rawCmds, ok := params["commands"]
	if !ok {
		rawCmds = params["command"]
	}
	if rawCmds == nil {
		return ""
	}
	var lines []string
	switch tv := rawCmds.(type) {
	case []any:
		for _, item := range tv {
			if s := strings.TrimSpace(strVal(item)); s != "" {
				lines = append(lines, s)
			}
		}
	case string:
		if s := strings.TrimSpace(tv); s != "" {
			lines = append(lines, s)
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return clipUTF8(redactStringSecrets(strings.Join(lines, "; ")), maxCommandLineLen)
}

func detectPublicAccess(eventName string, reqParams map[string]any) bool {
	if len(reqParams) == 0 && !strings.EqualFold(eventName, "DeletePublicAccessBlock") && !strings.EqualFold(eventName, "DeleteBucketPublicAccessBlock") {
		return false
	}
	switch eventName {
	case "PutBucketAcl":
		for _, key := range []string{"x-amz-acl", "acl", "ACL"} {
			v := strings.ToLower(strVal(reqParams[key]))
			if v == "public-read" || v == "public-read-write" || v == "authenticated-read" {
				return true
			}
		}
		for _, key := range []string{"x-amz-grant-read", "x-amz-grant-write", "x-amz-grant-full-control", "x-amz-grant-read-acp", "x-amz-grant-write-acp"} {
			v := strVal(reqParams[key])
			if strings.Contains(v, "AllUsers") || strings.Contains(v, "AuthenticatedUsers") {
				return true
			}
		}
		for _, key := range []string{"accessControlPolicy", "AccessControlPolicy"} {
			if acp, ok := reqParams[key]; ok {
				if containsPublicACLURI(acp) {
					return true
				}
			}
		}
		return false

	case "PutBucketPolicy":
		if pol, ok := reqParams["bucketPolicy"]; ok {
			return policyGrantsPublicAccess(pol)
		}
		if pol, ok := reqParams["policy"]; ok {
			return policyGrantsPublicAccess(pol)
		}
		return false

	case "UpdateAssumeRolePolicy":
		if pol, ok := reqParams["policyDocument"]; ok {
			return policyGrantsPublicAccess(pol)
		}
		return false

	case "DeletePublicAccessBlock", "DeleteBucketPublicAccessBlock":
		return true

	case "PutPublicAccessBlock", "PutBucketPublicAccessBlock":
		cfg := asMap(reqParams["PublicAccessBlockConfiguration"])
		if cfg == nil {
			cfg = asMap(reqParams["publicAccessBlockConfiguration"])
		}
		if cfg == nil {
			return false
		}
		for k, v := range cfg {
			lk := strings.ToLower(k)
			if lk == "blockpublicacls" || lk == "ignorepublicacls" || lk == "blockpublicpolicy" || lk == "restrictpublicbuckets" {
				if b, ok := boolStringVal(v); ok && b == "false" {
					return true
				}
			}
		}
		return false
	}
	return false
}

func containsPublicACLURI(v any) bool {
	switch tv := v.(type) {
	case string:
		return strings.Contains(tv, "AllUsers") || strings.Contains(tv, "AuthenticatedUsers")
	case map[string]any:
		for _, sub := range tv {
			if containsPublicACLURI(sub) {
				return true
			}
		}
	case []any:
		for _, sub := range tv {
			if containsPublicACLURI(sub) {
				return true
			}
		}
	}
	return false
}

func policyGrantsPublicAccess(raw any) bool {
	var doc map[string]any
	switch tv := raw.(type) {
	case map[string]any:
		doc = tv
	case string:
		s := strings.TrimSpace(tv)
		if strings.HasPrefix(s, "%7B") || strings.HasPrefix(s, "%7b") {
			if unescaped, err := url.QueryUnescape(s); err == nil {
				s = unescaped
			}
		}
		if err := json.Unmarshal([]byte(s), &doc); err != nil {
			return false
		}
	default:
		return false
	}
	if doc == nil {
		return false
	}

	var stmts []any
	switch st := doc["Statement"].(type) {
	case []any:
		stmts = st
	case map[string]any:
		stmts = []any{st}
	default:
		return false
	}

	for _, item := range stmts {
		sm := asMap(item)
		if sm == nil {
			continue
		}
		effect := strVal(sm["Effect"])
		if !strings.EqualFold(effect, "Allow") {
			continue
		}
		if !principalIsWildcard(sm["Principal"]) {
			continue
		}
		if hasRestrictiveCondition(sm["Condition"]) {
			continue
		}
		return true
	}
	return false
}

func principalIsWildcard(p any) bool {
	switch tv := p.(type) {
	case string:
		return strings.TrimSpace(tv) == "*"
	case map[string]any:
		for _, k := range []string{"AWS", "*", "Federated", "CanonicalUser"} {
			v, ok := tv[k]
			if !ok {
				continue
			}
			switch pv := v.(type) {
			case string:
				if strings.TrimSpace(pv) == "*" {
					return true
				}
			case []any:
				for _, elem := range pv {
					if strings.TrimSpace(strVal(elem)) == "*" {
						return true
					}
				}
			}
		}
	}
	return false
}

func hasRestrictiveCondition(c any) bool {
	cm := asMap(c)
	if len(cm) == 0 {
		return false
	}
	for _, opVal := range cm {
		if sub := asMap(opVal); len(sub) > 0 {
			return true
		}
	}
	return false
}

func detectExternalAccount(eventName string, reqParams map[string]any, accountID string) bool {
	if eventName != "ModifySnapshotAttribute" || len(reqParams) == 0 {
		return false
	}

	checkItem := func(m map[string]any) bool {
		if strings.EqualFold(strVal(m["group"]), "all") {
			return true
		}
		if uid := strings.TrimSpace(strVal(m["userId"])); uid != "" {
			if accountID == "" || uid != accountID {
				return true
			}
		}
		return false
	}

	if cvp := asMap(reqParams["createVolumePermission"]); cvp != nil {
		if addRaw, ok := cvp["add"]; ok {
			switch tv := addRaw.(type) {
			case map[string]any:
				for _, item := range asSlice(tv["items"]) {
					if im := asMap(item); im != nil && checkItem(im) {
						return true
					}
				}
			case []any:
				for _, item := range tv {
					if im := asMap(item); im != nil && checkItem(im) {
						return true
					}
				}
			}
		}
	}

	// Alternative flat CLI/SDK parameter encoding.
	if strings.EqualFold(strVal(reqParams["attributeType"]), "createVolumePermission") &&
		strings.EqualFold(strVal(reqParams["operationType"]), "add") {
		for _, g := range asSlice(reqParams["groupNames"]) {
			if strings.EqualFold(strVal(g), "all") {
				return true
			}
		}
		for _, u := range asSlice(reqParams["userIds"]) {
			if uid := strings.TrimSpace(strVal(u)); uid != "" && (accountID == "" || uid != accountID) {
				return true
			}
		}
	}
	return false
}

// sanitizeMap recursively returns a copy of m with all secret key values and
// inline string secrets (Bearer tokens, PEM private keys, CLI passwords)
// redacted before serialization into RawEvidence or Event.Extra.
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
	lower := strings.ToLower(s)
	if strings.Contains(lower, "bearer") {
		s = reBearerToken.ReplaceAllString(s, "${1}"+redactedPlaceholder)
		lower = strings.ToLower(s)
	}
	if mightMatchCmdsemRedact(lower) {
		s = cmdsem.Redact(s)
	}
	return s
}

// mightMatchCmdsemRedact is a 100%-sound pre-filter covering every trigger
// token used by cmdsem.Redact so high-throughput CloudTrail streaming avoids
// running 14 regexes on plain IDs, timestamps, regions, and ARNs.
func mightMatchCmdsemRedact(lower string) bool {
	if strings.Contains(lower, "@") ||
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

func parseEventTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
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

func boolStringVal(v any) (string, bool) {
	switch tv := v.(type) {
	case bool:
		if tv {
			return "true", true
		}
		return "false", true
	case string:
		ls := strings.ToLower(strings.TrimSpace(tv))
		if ls == "true" || ls == "false" {
			return ls, true
		}
	}
	return "", false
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
