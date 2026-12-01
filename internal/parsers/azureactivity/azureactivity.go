// Package azureactivity parses Azure ARM Activity Logs, Azure Key Vault
// Diagnostic Logs, and Azure Network Security Group (NSG) Flow Logs (v1 & v2)
// in {"records":[...]}, {"value":[...]}, JSON array, NDJSON/JSONL, and
// gzip-compressed (.gz) formats with bounded O(1)-memory streaming and strict
// secret/SAS token redaction.
package azureactivity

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
	parserName           = "azureactivity@1"
	maxDecompressedBytes = 512 << 20 // 512 MiB decompressed cap
	maxEvents            = 1_000_000
	maxSniffDecompressed = 8 << 10 // 8 KiB header inspection window
	maxRawBytes          = 64 << 10
	maxFieldLen          = 2048
	batchEvents          = 256
	batchByteLimit       = 1 << 20

	redactedPlaceholder = "[REDACTED]"
	nsgClaimNote        = "Azure NSG Flow Log records observed IP-level network flows and NSG allow/deny decisions; it does not capture packet payloads or prove host process identity."
)

var (
	errDecompressedLimitExceeded = errors.New("azureactivity: decompressed size exceeds 512 MiB limit")
	errEventLimitExceeded        = errors.New("azureactivity: event count exceeds 1000000 limit")

	// Strict Azure Activity / Key Vault / NSG Flow content fingerprint regexes.
	reSubResourceID = regexp.MustCompile(`(?i)"(?:resourceId|id)"\s*:\s*"[^"\r\n]*/subscriptions/[^"\r\n]*"`)
	reOperationName = regexp.MustCompile(`"operationName"\s*:`)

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
// serialization into Event.Extra, CommandLine, or RawEvidence.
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
	"storageaccountkey":     {},
	"storageaccountsaskey":  {},
	"protectedsettings":     {},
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

// New returns a new Azure Activity / Key Vault / NSG Flow Log parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactAzureActivity }

// Detect matches Azure Activity, NSG Flow, and Key Vault log filenames with
// .json, .jsonl, .ndjson, .json.gz, .jsonl.gz, or .ndjson.gz extensions.
// Every name match is strictly verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !hasAzureActivityExtension(base) {
		return false
	}
	for _, marker := range []string{"activitylog", "activity_log", "nsgflow", "nsg_flow", "keyvault", "azure"} {
		if strings.Contains(base, marker) {
			return true
		}
	}
	return false
}

func hasAzureActivityExtension(base string) bool {
	for _, ext := range []string{".json", ".jsonl", ".ndjson", ".json.gz", ".jsonl.gz", ".ndjson.gz"} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// DetectContent recognizes Azure ARM Activity, Key Vault diagnostic, and NSG
// Flow logs strictly by schema fingerprint so it never conflicts with Entra ID,
// M365 UAL, AWS CloudTrail, GuardDuty, Suricata, Docker, or Velociraptor logs.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeAzureActivity(header)
}

// ConfirmContent validates the Azure Activity / NSG Flow / Key Vault schema fingerprint.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeAzureActivity(header)
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func looksLikeAzureActivity(header []byte) bool {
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
	if !reSubResourceID.MatchString(text) {
		return false
	}
	return reOperationName.MatchString(text) || strings.Contains(text, `"NetworkSecurityGroupFlowEvent"`)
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

// Parse reads an Azure Activity / NSG Flow / Key Vault log file without context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses an Azure Activity / NSG Flow / Key Vault log file.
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

// ParseStream streams Azure Activity, Key Vault diagnostic, and NSG Flow Log
// events from {"records":[...]}, {"value":[...]}, JSON array, NDJSON, or gzip
// files in O(1) memory while maintaining strict ParseCoverage invariants
// (including EmittedEvents for 1-to-N NSG flow tuple expansion).
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, emit parsers.RecordSink) (*model.ParseCoverage, error) {
	if emit == nil {
		return &model.ParseCoverage{}, errors.New("azureactivity: nil record sink")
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
			return cov, fmt.Errorf("azureactivity: gzip open: %w", err)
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

		// Sanitize secret fields recursively BEFORE extracting or marshaling RawEvidence.
		sanitized := sanitizeMap(rawMap)
		events, raws := mapAzureRecord(sanitized, recordSeq)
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
			batchBytes += len(rawStr) + len(ev.CommandLine) + 256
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
		return cov, fmt.Errorf("azureactivity: %s: %w", op, rerr)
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
			return cov, fmt.Errorf("azureactivity: gzip close: %w", err)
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

func mapAzureRecord(rec map[string]any, recordSeq int) ([]model.Event, []string) {
	rawCategory := extractStringOrValue(rec["category"])
	opName := extractStringOrValue(rec["operationName"])

	if strings.EqualFold(rawCategory, "NetworkSecurityGroupFlowEvent") ||
		strings.EqualFold(opName, "NetworkSecurityGroupFlowEvents") {
		return mapNSGFlowRecord(rec, recordSeq)
	}

	ev, ok := mapActivityOrKeyVaultRecord(rec, rawCategory, opName, recordSeq)
	if !ok {
		return nil, nil
	}
	rawBytes, err := json.Marshal(rec)
	if err != nil {
		return nil, nil
	}
	return []model.Event{ev}, []string{string(rawBytes)}
}

func mapNSGFlowRecord(rec map[string]any, recordSeq int) ([]model.Event, []string) {
	props := asMap(rec["properties"])
	if props == nil {
		return nil, nil
	}
	outerFlows := asSlice(props["flows"])
	if len(outerFlows) == 0 {
		return nil, nil
	}

	resourceID := firstNonEmpty(strVal(rec["resourceId"]), strVal(rec["id"]))
	subID := extractPathSegment(resourceID, "subscriptions")
	rg := extractPathSegment(resourceID, "resourceGroups")
	nsgName := extractPathSegment(resourceID, "networkSecurityGroups")
	fallbackTS := firstParsedTime(strVal(rec["time"]))

	host := nsgName
	if host == "" {
		if subID != "" {
			host = "azure:" + subID
		} else {
			host = "azure"
		}
	}

	var events []model.Event
	var raws []string
	flowIdx := 0

	for _, outer := range outerFlows {
		om := asMap(outer)
		if om == nil {
			continue
		}
		rule := strings.TrimSpace(strVal(om["rule"]))
		innerFlows := asSlice(om["flows"])
		for _, inner := range innerFlows {
			im := asMap(inner)
			if im == nil {
				continue
			}
			mac := strings.TrimSpace(strVal(im["mac"]))
			for _, rawTuple := range asSlice(im["flowTuples"]) {
				tupleStr := strings.TrimSpace(strVal(rawTuple))
				if tupleStr == "" {
					continue
				}
				ev, ok := parseNSGFlowTuple(tupleStr, rule, mac, resourceID, subID, rg, host, fallbackTS, recordSeq, flowIdx+1)
				if !ok {
					continue
				}
				flowIdx++
				events = append(events, ev)
				rawObj := map[string]string{
					"resourceId": resourceID,
					"rule":       rule,
					"mac":        mac,
					"flowTuple":  tupleStr,
				}
				if b, err := json.Marshal(rawObj); err == nil {
					raws = append(raws, string(b))
				} else {
					raws = append(raws, tupleStr)
				}
			}
		}
	}

	return events, raws
}

func parseNSGFlowTuple(tupleStr, rule, mac, resourceID, subID, rg, host string, fallbackTS time.Time, recordSeq, flowIdx int) (model.Event, bool) {
	parts := strings.Split(tupleStr, ",")
	if len(parts) < 8 {
		return model.Event{}, false
	}

	epochStr := strings.TrimSpace(parts[0])
	srcIP := strings.TrimSpace(parts[1])
	dstIP := strings.TrimSpace(parts[2])
	srcPort := strings.TrimSpace(parts[3])
	dstPort := strings.TrimSpace(parts[4])
	protoCode := strings.ToUpper(strings.TrimSpace(parts[5]))
	dirCode := strings.ToUpper(strings.TrimSpace(parts[6]))
	decisionCode := strings.ToUpper(strings.TrimSpace(parts[7]))

	if srcIP == "" || dstIP == "" {
		return model.Event{}, false
	}

	ts := fallbackTS
	if sec, err := strconv.ParseInt(epochStr, 10, 64); err == nil && sec > 0 {
		ts = time.Unix(sec, 0).UTC()
	}

	dstPortNum := 0
	if p, err := strconv.Atoi(dstPort); err == nil && p > 0 && p <= 65535 {
		dstPortNum = p
	}

	proto := mapNSGProto(protoCode)
	flowDir := mapNSGDirection(dirCode)
	action := mapNSGDecision(decisionCode)

	var state, packetsStr, bytesStr string
	if len(parts) >= 9 {
		state = mapNSGState(strings.ToUpper(strings.TrimSpace(parts[8])))
	}
	if len(parts) >= 11 {
		packetsStr = sumIntFields(parts, 9, 11)
		bytesStr = sumIntFields(parts, 10, 12)
	}

	extra := map[string]string{
		"cloud_provider": "azure",
	}
	setExtra(extra, "nsg_rule", rule)
	setExtra(extra, "flow_direction", flowDir)
	setExtra(extra, "action", action)
	setExtra(extra, "protocol", proto)
	setExtra(extra, "packets", packetsStr)
	setExtra(extra, "bytes", bytesStr)
	setExtra(extra, "resource_id", resourceID)
	setExtra(extra, "subscription_id", subID)
	setExtra(extra, "resource_group", rg)
	setExtra(extra, "flow_state", state)
	setExtra(extra, "src_ip", srcIP)
	setExtra(extra, "src_port", srcPort)
	setExtra(extra, "dst_ip", dstIP)
	setExtra(extra, "dst_port", dstPort)
	setExtra(extra, "mac_address", mac)
	extra["claim_note"] = nsgClaimNote

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		EventType:       model.EventNetworkConnection,
		Provider:        "Azure-NSG-Flow",
		NetworkSource:   formatEndpoint(srcIP, srcPort),
		NetworkDest:     formatEndpoint(dstIP, dstPort),
		NetworkDestPort: dstPortNum,
		ArtifactType:    model.ArtifactAzureActivity,
		SourceReference: "record:" + strconv.Itoa(recordSeq) + ":flow:" + strconv.Itoa(flowIdx),
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}
	return ev, true
}

func mapActivityOrKeyVaultRecord(rec map[string]any, rawCategory, opName string, recordSeq int) (model.Event, bool) {
	resourceID := firstNonEmpty(
		strings.TrimSpace(strVal(rec["resourceId"])),
		armIDIfSubscription(strVal(rec["id"])),
	)
	if opName == "" && resourceID == "" {
		return model.Event{}, false
	}

	props := asMap(rec["properties"])
	subID := firstNonEmpty(
		extractPathSegment(resourceID, "subscriptions"),
		strings.TrimSpace(strVal(rec["subscriptionId"])),
	)
	rg := firstNonEmpty(
		extractPathSegment(resourceID, "resourceGroups"),
		strings.TrimSpace(strVal(rec["resourceGroupName"])),
	)

	vaultName := extractPathSegment(resourceID, "vaults")
	isKeyVault := strings.EqualFold(rawCategory, "AuditEvent") ||
		strings.Contains(strings.ToLower(resourceID), "/providers/microsoft.keyvault/vaults/")

	category := normalizeActivityCategory(rawCategory, isKeyVault)
	if vaultName == "" && isKeyVault && props != nil {
		vaultName = extractVaultNameFromURL(strVal(props["id"]))
	}

	var secretName string
	if isKeyVault && props != nil {
		secretName = extractKeyVaultObjectName(strVal(props["id"]))
	}

	caller := extractCaller(rec)
	callerIP := extractCallerIP(rec)
	resultType := firstNonEmpty(
		strings.TrimSpace(strVal(rec["resultType"])),
		extractStringOrValue(rec["status"]),
	)
	status := firstNonEmpty(
		strings.TrimSpace(strVal(rec["resultSignature"])),
		extractPropStr(props, "httpStatusCode"),
		extractStringOrValue(rec["subStatus"]),
		strings.TrimSpace(strVal(rec["httpStatusCode"])),
	)
	level := firstNonEmpty(
		strings.TrimSpace(strVal(rec["level"])),
		strings.TrimSpace(strVal(rec["Level"])),
	)

	extType, cmdLine := extractExtensionAndCommand(props, resourceID, opName)

	ts := firstParsedTime(
		strVal(rec["time"]),
		strVal(rec["eventTimestamp"]),
		strVal(rec["submissionTimestamp"]),
	)

	host := buildHost(vaultName, resourceID, subID)
	provider := "Azure-Activity"
	if category == "KeyVaultAudit" {
		provider = "Azure-KeyVault"
	}

	extra := map[string]string{
		"cloud_provider": "azure",
	}
	setExtra(extra, "category", category)
	setExtra(extra, "operation_name", clipUTF8(redactStringSecrets(opName), maxFieldLen))
	setExtra(extra, "subscription_id", subID)
	setExtra(extra, "resource_group", rg)
	setExtra(extra, "resource_id", clipUTF8(redactStringSecrets(resourceID), maxFieldLen))
	setExtra(extra, "caller", clipUTF8(redactStringSecrets(caller), maxFieldLen))
	setExtra(extra, "caller_ip", callerIP)
	setExtra(extra, "result_type", resultType)
	setExtra(extra, "status", status)
	setExtra(extra, "level", level)
	setExtra(extra, "vault_name", vaultName)
	setExtra(extra, "secret_name", secretName)
	setExtra(extra, "extension_type", clipUTF8(redactStringSecrets(extType), maxFieldLen))
	extra["claim_note"] = buildActivityClaimNote(category, opName, subID, resultType)

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		User:            caller,
		EventType:       model.EventAzureActivityEntry,
		Provider:        provider,
		CommandLine:     clipUTF8(redactStringSecrets(cmdLine), maxFieldLen),
		NetworkSource:   callerIP,
		ArtifactType:    model.ArtifactAzureActivity,
		SourceReference: "record:" + strconv.Itoa(recordSeq),
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}
	return ev, true
}

func normalizeActivityCategory(raw string, isKeyVault bool) string {
	if isKeyVault {
		return "KeyVaultAudit"
	}
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "administrative":
		return "Administrative"
	case "security":
		return "Security"
	case "policy":
		return "Policy"
	case "":
		return "Administrative"
	default:
		return strings.TrimSpace(raw)
	}
}

func extractCaller(rec map[string]any) string {
	if c := strings.TrimSpace(strVal(rec["caller"])); c != "" {
		return c
	}
	ident := asMap(rec["identity"])
	if ident == nil {
		return ""
	}
	for _, claimKey := range []string{"claim", "claims"} {
		claims := asMap(ident[claimKey])
		if claims == nil {
			continue
		}
		if v := firstNonEmpty(
			strVal(claims["upn"]),
			strVal(claims["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"]),
			strVal(claims["preferred_username"]),
			strVal(claims["http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name"]),
			strVal(claims["name"]),
			strVal(claims["appid"]),
			strVal(claims["oid"]),
			strVal(claims["http://schemas.microsoft.com/identity/claims/objectidentifier"]),
		); v != "" {
			return v
		}
	}
	if auth := asMap(ident["authorization"]); auth != nil {
		if ev := asMap(auth["evidence"]); ev != nil {
			if pid := strings.TrimSpace(strVal(ev["principalId"])); pid != "" {
				return pid
			}
		}
	}
	return ""
}

func extractCallerIP(rec map[string]any) string {
	if ip := strings.TrimSpace(strVal(rec["callerIpAddress"])); ip != "" {
		return ip
	}
	if req := asMap(rec["httpRequest"]); req != nil {
		if ip := strings.TrimSpace(strVal(req["clientIpAddress"])); ip != "" {
			return ip
		}
	}
	if ident := asMap(rec["identity"]); ident != nil {
		for _, claimKey := range []string{"claim", "claims"} {
			if claims := asMap(ident[claimKey]); claims != nil {
				if ip := strings.TrimSpace(strVal(claims["ipaddr"])); ip != "" {
					return ip
				}
			}
		}
	}
	return ""
}

func extractExtensionAndCommand(props map[string]any, resourceID, opName string) (extType, cmdLine string) {
	if props != nil {
		extType = firstNonEmpty(
			strings.TrimSpace(strVal(props["extensionType"])),
			strings.TrimSpace(strVal(props["type"])),
		)

		if rawBody, ok := props["requestbody"]; ok && rawBody != nil {
			var bodyMap map[string]any
			switch bv := rawBody.(type) {
			case map[string]any:
				bodyMap = bv
			case string:
				trimmed := strings.TrimSpace(bv)
				if strings.HasPrefix(trimmed, "{") {
					var parsed map[string]any
					if json.Unmarshal([]byte(trimmed), &parsed) == nil {
						bodyMap = parsed
					}
				}
			}
			if bodyMap != nil {
				innerProps := asMap(bodyMap["properties"])
				if extType == "" {
					extType = firstNonEmpty(
						strings.TrimSpace(strVal(bodyMap["extensionType"])),
						strings.TrimSpace(strVal(bodyMap["type"])),
						extractPropStr(innerProps, "type"),
						extractPropStr(innerProps, "extensionType"),
					)
				}
				cmdLine = extractCommandFromBody(bodyMap, innerProps)
			}
		}
	}

	if extType == "" && strings.Contains(strings.ToLower(opName), "virtualmachines/extensions/") {
		extType = extractPathSegment(resourceID, "extensions")
	}
	return extType, cmdLine
}

func extractCommandFromBody(bodyMap, innerProps map[string]any) string {
	if scripts := asSlice(bodyMap["script"]); len(scripts) > 0 {
		var lines []string
		for _, s := range scripts {
			if t := strings.TrimSpace(strVal(s)); t != "" {
				lines = append(lines, t)
			}
		}
		if len(lines) > 0 {
			return strings.Join(lines, "; ")
		}
	}
	if cmdID := strings.TrimSpace(strVal(bodyMap["commandId"])); cmdID != "" {
		return cmdID
	}
	if innerProps != nil {
		if settings := asMap(innerProps["settings"]); settings != nil {
			if cmd := strings.TrimSpace(strVal(settings["commandToExecute"])); cmd != "" {
				return cmd
			}
		}
	}
	return ""
}

func extractVaultNameFromURL(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return ""
	}
	host := strings.ToLower(u.Hostname())
	if idx := strings.Index(host, ".vault."); idx > 0 {
		return host[:idx]
	}
	return ""
}

func extractKeyVaultObjectName(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	segs := strings.Split(strings.Trim(u.Path, "/"), "/")
	// Expected path: /secrets/<name>[/<version>] or /keys/<name> or /certificates/<name>
	if len(segs) >= 2 {
		switch strings.ToLower(segs[0]) {
		case "secrets", "keys", "certificates":
			return segs[1]
		}
	}
	return ""
}

func extractPathSegment(resourceID, marker string) string {
	if resourceID == "" {
		return ""
	}
	parts := strings.Split(resourceID, "/")
	for i := 0; i < len(parts)-1; i++ {
		if strings.EqualFold(parts[i], marker) && parts[i+1] != "" {
			return parts[i+1]
		}
	}
	return ""
}

func armIDIfSubscription(id string) string {
	id = strings.TrimSpace(id)
	if strings.Contains(strings.ToLower(id), "/subscriptions/") {
		return id
	}
	return ""
}

func buildHost(vaultName, resourceID, subID string) string {
	if vaultName != "" {
		return vaultName
	}
	if vm := extractPathSegment(resourceID, "virtualMachines"); vm != "" {
		return vm
	}
	if subID != "" {
		return "azure:" + subID
	}
	return "azure"
}

func buildActivityClaimNote(category, opName, subID, resultType string) string {
	var parts []string
	if category != "" {
		parts = append(parts, category)
	}
	if opName != "" {
		parts = append(parts, opName)
	}
	if subID != "" {
		parts = append(parts, "subscription "+subID)
	}
	if resultType != "" {
		parts = append(parts, "result "+resultType)
	}
	if len(parts) == 0 {
		return "Azure Activity audit record"
	}
	return "Azure Activity record (" + strings.Join(parts, ", ") + ")"
}

func mapNSGProto(code string) string {
	switch code {
	case "T":
		return "TCP"
	case "U":
		return "UDP"
	default:
		return code
	}
}

func mapNSGDirection(code string) string {
	switch code {
	case "I":
		return "inbound"
	case "O":
		return "outbound"
	default:
		return strings.ToLower(code)
	}
}

func mapNSGDecision(code string) string {
	switch code {
	case "A":
		return "ALLOW"
	case "D":
		return "DENY"
	default:
		return code
	}
}

func mapNSGState(code string) string {
	switch code {
	case "B":
		return "begin"
	case "C":
		return "continuing"
	case "E":
		return "end"
	default:
		return strings.ToLower(code)
	}
}

func sumIntFields(parts []string, idxA, idxB int) string {
	var total int64
	found := false
	for _, idx := range []int{idxA, idxB} {
		if idx < len(parts) {
			if s := strings.TrimSpace(parts[idx]); s != "" {
				if v, err := strconv.ParseInt(s, 10, 64); err == nil && v >= 0 {
					total += v
					found = true
				}
			}
		}
	}
	if !found {
		return ""
	}
	return strconv.FormatInt(total, 10)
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

func extractStringOrValue(v any) string {
	if s := strings.TrimSpace(strVal(v)); s != "" {
		return s
	}
	if m := asMap(v); m != nil {
		return firstNonEmpty(
			strings.TrimSpace(strVal(m["value"])),
			strings.TrimSpace(strVal(m["localizedValue"])),
		)
	}
	return ""
}

func extractPropStr(props map[string]any, key string) string {
	if props == nil {
		return ""
	}
	return strings.TrimSpace(strVal(props[key]))
}

// sanitizeMap recursively returns a copy of m with all secret key values and
// inline secrets (SAS tokens, JWTs, Bearer tokens, PEM keys, storage keys,
// passwords) redacted before serialization into Event.Extra, CommandLine, or
// RawEvidence.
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
