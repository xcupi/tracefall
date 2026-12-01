// Package gcpaudit parses Google Cloud Platform (GCP) Cloud Audit Logs and
// GCP VPC Flow Logs in JSON array ([...]), {"entries":[...]}, NDJSON/JSONL,
// and gzip-compressed (.json.gz, .jsonl.gz, .ndjson.gz) formats with bounded
// O(1)-memory streaming and strict secret redaction.
package gcpaudit

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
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
	parserName            = "gcpaudit@1"
	artifactGCPCloudAudit = "gcp_cloud_audit"
	eventGCPAuditEntry    = "gcp_audit_event"

	maxDecompressedBytes = 512 << 20 // 512 MiB decompressed cap
	maxEvents            = 1_000_000
	maxSniffDecompressed = 8 << 10 // 8 KiB header inspection window
	maxRequestSummaryLen = 1024
	maxFieldLen          = 2048
	maxRawBytes          = 64 << 10
	batchEvents          = 256
	batchByteLimit       = 1 << 20

	redactedPlaceholder = "[REDACTED]"
	vpcFlowClaimNote    = "GCP VPC Flow Log records observed IP-level network flow metadata for a gce_subnetwork; it does not capture packet payloads or prove host process identity."
)

var (
	errDecompressedLimitExceeded = errors.New("gcpaudit: decompressed size exceeds 512 MiB limit")
	errEventLimitExceeded        = errors.New("gcpaudit: event count exceeds 1000000 limit")

	// Strict content fingerprint patterns for GCP Cloud Audit Logs and GCP VPC Flow Logs.
	reServiceName = regexp.MustCompile(`"serviceName"\s*:`)
	reMethodName  = regexp.MustCompile(`"methodName"\s*:`)
	reConnection  = regexp.MustCompile(`"connection"\s*:\s*\{`)
	reSrcIP       = regexp.MustCompile(`"src_ip"\s*:`)
	reDestIP      = regexp.MustCompile(`"dest_ip"\s*:`)

	// Inline secret redaction patterns applied to all string values.
	rePEMBlock         = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	reTruncatedPrivPEM = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----[^"]*`)
	reBearerToken      = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"';,\\]+)`)
	reJWT              = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b`)
)

// secretKeyNames holds normalized (lowercased, punctuation-stripped) JSON key
// names whose values must always be replaced with "[REDACTED]" before any
// serialization into Event.Extra or RawEvidence.
var secretKeyNames = map[string]struct{}{
	"privatekeydata":        {},
	"privatekey":            {},
	"privatekeybody":        {},
	"certificateprivatekey": {},
	"secret":                {},
	"secretdata":            {},
	"secretvalue":           {},
	"secretstring":          {},
	"secretbinary":          {},
	"secretaccesskey":       {},
	"clientsecret":          {},
	"payloaddata":           {},
	"password":              {},
	"newpassword":           {},
	"oldpassword":           {},
	"adminpassword":         {},
	"masteruserpassword":    {},
	"accesstoken":           {},
	"refreshtoken":          {},
	"idtoken":               {},
	"sessiontoken":          {},
	"bearertoken":           {},
	"authorization":         {},
	"apikey":                {},
	"passphrase":            {},
	"keymaterial":           {},
	"samlassertion":         {},
	"webidentitytoken":      {},
	"serviceaccountkey":     {},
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

// New returns a new GCP Cloud Audit & VPC Flow Log parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactGCPCloudAudit }

// Detect matches GCP Cloud Audit Log and GCP VPC Flow Log filenames with
// .json, .jsonl, .ndjson, .json.gz, .jsonl.gz, or .ndjson.gz extensions.
// Every filename match is strictly verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !hasGCPAuditExtension(base) {
		return false
	}
	for _, marker := range []string{"cloudaudit", "gcp_audit", "gcp-audit", "gcp_vpc", "gcp-vpc", "vpc_flows", "gcp"} {
		if strings.Contains(base, marker) {
			return true
		}
	}
	return false
}

func hasGCPAuditExtension(base string) bool {
	for _, ext := range []string{".json", ".jsonl", ".ndjson", ".json.gz", ".jsonl.gz", ".ndjson.gz"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// DetectContent recognizes GCP Cloud Audit Logs and GCP VPC Flow Logs strictly
// by schema fingerprint so it never conflicts with AWS CloudTrail, GuardDuty,
// M365 UAL, Entra ID, Azure Activity, Google Workspace, Docker, Suricata, or
// Velociraptor logs.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeGCPAuditOrVPCFlow(header)
}

// ConfirmContent validates the GCP Cloud Audit or GCP VPC Flow schema fingerprint.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeGCPAuditOrVPCFlow(header)
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func looksLikeGCPAuditOrVPCFlow(header []byte) bool {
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

	// Case A: GCP Cloud Audit Log fingerprint.
	if strings.Contains(text, `"type.googleapis.com/google.cloud.audit.AuditLog"`) &&
		reServiceName.MatchString(text) &&
		reMethodName.MatchString(text) {
		return true
	}

	// Case B: GCP VPC Flow Log fingerprint.
	if strings.Contains(text, `"gce_subnetwork"`) &&
		reConnection.MatchString(text) &&
		reSrcIP.MatchString(text) &&
		reDestIP.MatchString(text) {
		return true
	}

	return false
}

// gunzipPrefix safely decompresses up to maxBytes from a possibly truncated
// gzip header buffer, ignoring io.ErrUnexpectedEOF on truncated sniff headers.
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

// Parse reads a GCP Cloud Audit or GCP VPC Flow Log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a GCP Cloud Audit or GCP VPC Flow Log file and
// collects all normalized events.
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

// ParseStream streams GCP Cloud Audit Log and GCP VPC Flow Log events from JSON
// arrays ([...]), {"entries":[...]}, NDJSON/JSONL, or gzipped (.gz) files in
// O(1) memory while maintaining strict ParseCoverage invariants and redacting
// all secrets before serialization.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, emit parsers.RecordSink) (*model.ParseCoverage, error) {
	if emit == nil {
		return &model.ParseCoverage{}, errors.New("gcpaudit: nil record sink")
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
			return cov, fmt.Errorf("gcpaudit: gzip open: %w", err)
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

		// Recursively redact secret keys and inline secrets BEFORE extracting
		// Event.Extra, request_summary, or RawEvidence.
		sanitized := sanitizeMap(rawMap, "")
		ev, ok := mapGCPRecord(sanitized, recordSeq)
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
		return cov, fmt.Errorf("gcpaudit: %s: %w", op, rerr)
	}

	// Stream top-level JSON values: supports JSON array [...], {"entries":[...]},
	// concatenated wrapper batches, and NDJSON/JSONL objects.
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
			sawEntries := false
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

				if key == "entries" {
					valTok, verr := dec.Token()
					if verr != nil {
						return handleReadErr("reading entries field", verr)
					}
					if valTok == nil {
						sawEntries = true
						continue
					}
					if d, isDelim := valTok.(json.Delim); isDelim && d == '[' {
						sawEntries = true
						for dec.More() {
							var rec map[string]any
							if derr := dec.Decode(&rec); derr != nil {
								return handleReadErr("decoding entries element", derr)
							}
							if herr := handleRecord(rec); herr != nil {
								return cov, herr
							}
						}
						if _, cerr := dec.Token(); cerr != nil {
							return handleReadErr("closing entries array", cerr)
						}
						continue
					}
					if d, isDelim := valTok.(json.Delim); isDelim && d == '{' {
						nested, derr := decodeRemainingObject(dec)
						if derr != nil {
							return handleReadErr("decoding entries object", derr)
						}
						if !sawEntries {
							directObj[key] = nested
						}
						continue
					}
					if !sawEntries {
						directObj[key] = valTok
					}
					continue
				}

				var val any
				if derr := dec.Decode(&val); derr != nil {
					return handleReadErr("decoding field "+key, derr)
				}
				if !sawEntries {
					directObj[key] = val
				}
			}
			if _, cerr := dec.Token(); cerr != nil {
				return handleReadErr("closing object", cerr)
			}
			if !sawEntries {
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
			return cov, fmt.Errorf("gcpaudit: gzip close: %w", err)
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

func mapGCPRecord(rec map[string]any, recordSeq int) (model.Event, bool) {
	// Case A: GCP Cloud Audit Log (protoPayload with AuditLog).
	if pp := asMap(rec["protoPayload"]); pp != nil {
		ppType := strVal(pp["@type"])
		serviceName := strings.TrimSpace(strVal(pp["serviceName"]))
		methodName := strings.TrimSpace(strVal(pp["methodName"]))
		if strings.Contains(ppType, "google.cloud.audit.AuditLog") || (serviceName != "" && methodName != "") {
			return mapCloudAuditRecord(rec, pp, recordSeq)
		}
	}

	// Case B: GCP VPC Flow Log (resource.type == "gce_subnetwork" + jsonPayload.connection).
	res := asMap(rec["resource"])
	resType := strings.TrimSpace(strVal(res["type"]))
	if strings.EqualFold(resType, "gce_subnetwork") {
		if jp := asMap(rec["jsonPayload"]); jp != nil {
			if conn := asMap(jp["connection"]); conn != nil {
				return mapVPCFlowRecord(rec, res, jp, conn, recordSeq)
			}
		}
	}

	return model.Event{}, false
}

func mapCloudAuditRecord(rec, pp map[string]any, recordSeq int) (model.Event, bool) {
	serviceName := strings.TrimSpace(strVal(pp["serviceName"]))
	methodName := strings.TrimSpace(strVal(pp["methodName"]))
	resourceName := strings.TrimSpace(strVal(pp["resourceName"]))

	res := asMap(rec["resource"])
	resType := strings.TrimSpace(strVal(res["type"]))
	resLabels := asMap(res["labels"])

	projectID := firstNonEmpty(
		strVal(resLabels["project_id"]),
		extractProjectFromLogName(strVal(rec["logName"])),
		extractProjectFromResourceName(resourceName),
	)

	authInfo := asMap(pp["authenticationInfo"])
	principalEmail := strings.TrimSpace(strVal(authInfo["principalEmail"]))

	reqMeta := asMap(pp["requestMetadata"])
	callerIP := strings.TrimSpace(strVal(reqMeta["callerIp"]))
	userAgent := strings.TrimSpace(strVal(reqMeta["callerSuppliedUserAgent"]))

	status := asMap(pp["status"])
	statusCode := strings.TrimSpace(strVal(status["code"]))
	statusMessage := strings.TrimSpace(strVal(status["message"]))

	req := asMap(pp["request"])
	serviceData := asMap(pp["serviceData"])
	metaData := asMap(pp["metadata"])

	policyDelta := asMap(serviceData["policyDelta"])
	if policyDelta == nil {
		policyDelta = asMap(metaData["policyDelta"])
	}

	iamRolesAdded, iamMembersAdded, publicAccess := extractIAMChanges(policyDelta, req)
	metadataKeys := extractMetadataKeys(methodName, req)
	auditConfigRemoved := detectAuditConfigRemoved(policyDelta, req)

	var secretResource string
	if strings.EqualFold(serviceName, "secretmanager.googleapis.com") && resourceName != "" {
		secretResource = resourceName
	}

	var requestSummary string
	if len(req) > 0 {
		if b, err := json.Marshal(req); err == nil {
			requestSummary = clipUTF8(redactStringSecrets(string(b)), maxRequestSummaryLen)
		}
	}

	ts := firstParsedTime(
		strVal(rec["timestamp"]),
		strVal(rec["receiveTimestamp"]),
	)

	host := buildHost(projectID)
	provider := serviceName
	if provider == "" {
		provider = artifactGCPCloudAudit
	}

	extra := map[string]string{
		"cloud_provider": "gcp",
	}
	setExtra(extra, "service_name", serviceName)
	setExtra(extra, "method_name", methodName)
	setExtra(extra, "project_id", projectID)
	setExtra(extra, "resource_name", clipUTF8(redactStringSecrets(resourceName), maxFieldLen))
	setExtra(extra, "resource_type", resType)
	setExtra(extra, "principal_email", principalEmail)
	setExtra(extra, "caller_ip", callerIP)
	setExtra(extra, "user_agent", clipUTF8(redactStringSecrets(userAgent), maxFieldLen))
	setExtra(extra, "status_code", statusCode)
	setExtra(extra, "status_message", clipUTF8(redactStringSecrets(statusMessage), maxFieldLen))
	setExtra(extra, "iam_roles_added", iamRolesAdded)
	setExtra(extra, "iam_members_added", iamMembersAdded)
	if publicAccess {
		extra["public_access"] = "true"
	}
	setExtra(extra, "metadata_keys", metadataKeys)
	if auditConfigRemoved {
		extra["audit_config_removed"] = "true"
	}
	setExtra(extra, "secret_resource", clipUTF8(redactStringSecrets(secretResource), maxFieldLen))
	setExtra(extra, "request_summary", requestSummary)
	extra["claim_note"] = buildAuditClaimNote(serviceName, methodName, projectID, statusCode)

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		User:            principalEmail,
		EventType:       eventGCPAuditEntry,
		Provider:        provider,
		NetworkSource:   callerIP,
		ArtifactType:    artifactGCPCloudAudit,
		SourceReference: "record:" + strconv.Itoa(recordSeq),
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}
	return ev, true
}

func mapVPCFlowRecord(rec, res, jp, conn map[string]any, recordSeq int) (model.Event, bool) {
	srcIP := strings.TrimSpace(strVal(conn["src_ip"]))
	destIP := strings.TrimSpace(strVal(conn["dest_ip"]))
	if srcIP == "" || destIP == "" {
		return model.Event{}, false
	}

	srcPort := strings.TrimSpace(strVal(conn["src_port"]))
	destPort := strings.TrimSpace(strVal(conn["dest_port"]))
	destPortNum := 0
	if p, err := strconv.Atoi(destPort); err == nil && p > 0 && p <= 65535 {
		destPortNum = p
	}

	proto := mapIPProtocol(strings.TrimSpace(strVal(conn["protocol"])))
	packets := strings.TrimSpace(strVal(jp["packets_sent"]))
	bytesSent := strings.TrimSpace(strVal(jp["bytes_sent"]))
	reporter := strings.TrimSpace(strVal(jp["reporter"]))

	resLabels := asMap(res["labels"])
	srcVPC := asMap(jp["src_vpc"])
	destVPC := asMap(jp["dest_vpc"])

	projectID := firstNonEmpty(
		strVal(resLabels["project_id"]),
		strVal(srcVPC["project_id"]),
		strVal(destVPC["project_id"]),
		extractProjectFromLogName(strVal(rec["logName"])),
	)

	var subnetworkName, vpcName string
	if strings.EqualFold(reporter, "DEST") {
		subnetworkName = firstNonEmpty(
			strVal(resLabels["subnetwork_name"]),
			strVal(destVPC["subnetwork_name"]),
			strVal(srcVPC["subnetwork_name"]),
		)
		vpcName = firstNonEmpty(
			strVal(destVPC["vpc_name"]),
			strVal(srcVPC["vpc_name"]),
		)
	} else {
		subnetworkName = firstNonEmpty(
			strVal(resLabels["subnetwork_name"]),
			strVal(srcVPC["subnetwork_name"]),
			strVal(destVPC["subnetwork_name"]),
		)
		vpcName = firstNonEmpty(
			strVal(srcVPC["vpc_name"]),
			strVal(destVPC["vpc_name"]),
		)
	}

	ts := firstParsedTime(
		strVal(jp["start_time"]),
		strVal(rec["timestamp"]),
		strVal(rec["receiveTimestamp"]),
	)

	extra := map[string]string{
		"cloud_provider": "gcp",
	}
	setExtra(extra, "project_id", projectID)
	setExtra(extra, "subnetwork_name", subnetworkName)
	setExtra(extra, "vpc_name", vpcName)
	setExtra(extra, "protocol", proto)
	setExtra(extra, "packets", packets)
	setExtra(extra, "bytes", bytesSent)
	setExtra(extra, "reporter", reporter)
	extra["claim_note"] = vpcFlowClaimNote

	ev := model.Event{
		Timestamp:       ts,
		Host:            buildHost(projectID),
		EventType:       model.EventNetworkConnection,
		Provider:        "GCP-VPC-Flow",
		NetworkSource:   formatEndpoint(srcIP, srcPort),
		NetworkDest:     formatEndpoint(destIP, destPort),
		NetworkDestPort: destPortNum,
		ArtifactType:    artifactGCPCloudAudit,
		SourceReference: "record:" + strconv.Itoa(recordSeq),
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}
	return ev, true
}

func extractIAMChanges(policyDelta, req map[string]any) (rolesJoined, membersJoined string, publicAccess bool) {
	var roles []string
	var members []string
	seenRoles := make(map[string]struct{})
	seenMembers := make(map[string]struct{})

	addRole := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" {
			return
		}
		if _, ok := seenRoles[r]; ok {
			return
		}
		seenRoles[r] = struct{}{}
		roles = append(roles, r)
	}
	addMember := func(m string) {
		m = strings.TrimSpace(m)
		if m == "" {
			return
		}
		if strings.EqualFold(m, "allUsers") || strings.EqualFold(m, "allAuthenticatedUsers") {
			publicAccess = true
		}
		if _, ok := seenMembers[m]; ok {
			return
		}
		seenMembers[m] = struct{}{}
		members = append(members, m)
	}

	// Prefer explicit policyDelta.bindingDeltas when present.
	deltas := asSlice(policyDelta["bindingDeltas"])
	if len(deltas) > 0 {
		for _, elem := range deltas {
			dm := asMap(elem)
			if dm == nil {
				continue
			}
			if !strings.EqualFold(strings.TrimSpace(strVal(dm["action"])), "ADD") {
				continue
			}
			addRole(strVal(dm["role"]))
			addMember(strVal(dm["member"]))
		}
		return strings.Join(roles, ","), strings.Join(members, ","), publicAccess
	}

	// Fallback: inspect request.policy.bindings (or request.setIamPolicyRequest.policy.bindings / request.bindings).
	var bindings []any
	if req != nil {
		if pol := asMap(req["policy"]); pol != nil {
			bindings = asSlice(pol["bindings"])
		}
		if len(bindings) == 0 {
			if sip := asMap(req["setIamPolicyRequest"]); sip != nil {
				if pol := asMap(sip["policy"]); pol != nil {
					bindings = asSlice(pol["bindings"])
				}
			}
		}
		if len(bindings) == 0 {
			bindings = asSlice(req["bindings"])
		}
	}

	for _, elem := range bindings {
		bm := asMap(elem)
		if bm == nil {
			continue
		}
		addRole(strVal(bm["role"]))
		for _, m := range asSlice(bm["members"]) {
			addMember(strVal(m))
		}
	}

	return strings.Join(roles, ","), strings.Join(members, ","), publicAccess
}

func extractMetadataKeys(methodName string, req map[string]any) string {
	if len(req) == 0 {
		return ""
	}
	var keys []string
	seen := make(map[string]struct{})
	addFromItems := func(items []any) {
		for _, elem := range items {
			im := asMap(elem)
			if im == nil {
				continue
			}
			k := strings.TrimSpace(strVal(im["key"]))
			if k == "" {
				continue
			}
			if _, ok := seen[k]; ok {
				continue
			}
			seen[k] = struct{}{}
			keys = append(keys, k)
		}
	}

	if md := asMap(req["metadata"]); md != nil {
		addFromItems(asSlice(md["items"]))
	}
	lowerMethod := strings.ToLower(methodName)
	if strings.Contains(lowerMethod, "setmetadata") || strings.Contains(lowerMethod, "setcommoninstancemetadata") {
		addFromItems(asSlice(req["items"]))
		if cmd := asMap(req["commonInstanceMetadata"]); cmd != nil {
			addFromItems(asSlice(cmd["items"]))
		}
	}

	return strings.Join(keys, ",")
}

func detectAuditConfigRemoved(policyDelta, req map[string]any) bool {
	if policyDelta != nil {
		for _, elem := range asSlice(policyDelta["auditConfigDeltas"]) {
			dm := asMap(elem)
			if dm == nil {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(strVal(dm["action"])), "REMOVE") {
				return true
			}
		}
	}

	if req == nil {
		return false
	}

	if updateMaskMentionsAuditConfigs(req["updateMask"]) {
		var auditConfigs []any
		if pol := asMap(req["policy"]); pol != nil {
			auditConfigs = asSlice(pol["auditConfigs"])
		}
		if len(auditConfigs) == 0 {
			auditConfigs = asSlice(req["auditConfigs"])
		}
		if len(auditConfigs) == 0 {
			return true
		}
	}
	return false
}

func updateMaskMentionsAuditConfigs(mask any) bool {
	switch mv := mask.(type) {
	case string:
		return strings.Contains(strings.ToLower(mv), "auditconfigs")
	case map[string]any:
		for _, p := range asSlice(mv["paths"]) {
			if strings.Contains(strings.ToLower(strVal(p)), "auditconfigs") {
				return true
			}
		}
	case []any:
		for _, p := range mv {
			if strings.Contains(strings.ToLower(strVal(p)), "auditconfigs") {
				return true
			}
		}
	}
	return false
}

func extractProjectFromLogName(logName string) string {
	logName = strings.TrimSpace(logName)
	if logName == "" {
		return ""
	}
	const prefix = "projects/"
	if !strings.HasPrefix(logName, prefix) {
		return ""
	}
	rest := logName[len(prefix):]
	if idx := strings.Index(rest, "/logs/"); idx > 0 {
		return rest[:idx]
	}
	if idx := strings.IndexByte(rest, '/'); idx > 0 {
		return rest[:idx]
	}
	return ""
}

func extractProjectFromResourceName(resourceName string) string {
	resourceName = strings.TrimSpace(resourceName)
	if resourceName == "" {
		return ""
	}
	parts := strings.Split(resourceName, "/")
	for i := 0; i < len(parts)-1; i++ {
		if parts[i] == "projects" && parts[i+1] != "" && parts[i+1] != "-" {
			return parts[i+1]
		}
	}
	return ""
}

func buildHost(projectID string) string {
	if projectID != "" {
		return "gcp:" + projectID
	}
	return "gcp"
}

func buildAuditClaimNote(serviceName, methodName, projectID, statusCode string) string {
	var parts []string
	switch {
	case serviceName != "" && methodName != "":
		parts = append(parts, serviceName+":"+methodName)
	case methodName != "":
		parts = append(parts, methodName)
	case serviceName != "":
		parts = append(parts, serviceName)
	}
	if projectID != "" {
		parts = append(parts, "project "+projectID)
	}
	if statusCode != "" && statusCode != "0" {
		parts = append(parts, "status "+statusCode)
	}
	if len(parts) == 0 {
		return "GCP Cloud Audit Log record"
	}
	return "GCP Cloud Audit Log record (" + strings.Join(parts, ", ") + ")"
}

func mapIPProtocol(proto string) string {
	switch strings.ToUpper(strings.TrimSpace(proto)) {
	case "6", "TCP":
		return "TCP"
	case "17", "UDP":
		return "UDP"
	case "1", "ICMP":
		return "ICMP"
	case "58", "ICMPV6":
		return "ICMPv6"
	default:
		return strings.TrimSpace(proto)
	}
}

func formatEndpoint(ip, port string) string {
	if port == "" {
		return ip
	}
	if strings.Contains(ip, ":") {
		return net.JoinHostPort(ip, port)
	}
	return ip + ":" + port
}

// sanitizeMap recursively returns a copy of m with all secret key values
// (including payload.data and privateKeyData) and inline secrets (PEM blocks,
// JWTs, Bearer tokens, cmdsem credentials) redacted before serialization into
// Event.Extra or RawEvidence.
func sanitizeMap(m map[string]any, parentKey string) map[string]any {
	if m == nil {
		return nil
	}
	parentNorm := normalizeKey(parentKey)
	out := make(map[string]any, len(m))
	for k, v := range m {
		if isSecretKey(k) || (parentNorm == "payload" && normalizeKey(k) == "data") {
			if v != nil {
				out[k] = redactedPlaceholder
			} else {
				out[k] = nil
			}
			continue
		}
		out[k] = sanitizeValue(v, k)
	}
	return out
}

func sanitizeValue(v any, parentKey string) any {
	switch tv := v.(type) {
	case map[string]any:
		return sanitizeMap(tv, parentKey)
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = sanitizeValue(elem, parentKey)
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
			sanitized := sanitizeValue(nested, "")
			if b, merr := json.Marshal(sanitized); merr == nil {
				return redactStringSecrets(string(b))
			}
		}
	}
	return redactStringSecrets(s)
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
	if strings.Contains(strings.ToLower(s), "bearer") {
		s = reBearerToken.ReplaceAllString(s, "${1}"+redactedPlaceholder)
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
			"2006-01-02T15:04:05.999999999Z",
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
