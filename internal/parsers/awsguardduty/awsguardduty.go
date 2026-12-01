// Package awsguardduty parses AWS GuardDuty threat-detection finding exports in
// single-object JSON, {"Findings": [...]} wrapper JSON, JSON array [...],
// NDJSON (.jsonl / .ndjson), and gzip-compressed (.json.gz) formats.
//
// Descriptions and raw evidence records pass through cmdsem.Redact so any
// secret-like literals embedded in finding text are redacted before storage.
package awsguardduty

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName           = "awsguardduty@1"
	maxSniffBytes        = 8 << 10   // 8 KiB decompressed prefix for sniffing
	maxDecompressedBytes = 256 << 20 // 256 MiB decompressed input cap
	maxEvents            = 100_000
	maxRawBytes          = 16 << 10

	claimNote = "AWS GuardDuty finding records an AWS threat-detection alert derived from CloudTrail, VPC Flow Logs, DNS logs, or runtime telemetry; corroborate against underlying source logs before confirming impact."
)

// ErrNotGuardDuty indicates the file is not a recognized AWS GuardDuty finding export.
var ErrNotGuardDuty = errors.New("awsguardduty: unrecognized AWS GuardDuty finding format")

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, and parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

// New returns a new AWS GuardDuty finding parser.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactAWSGuardDuty }

// Detect matches GuardDuty finding filenames with .json, .jsonl, .ndjson, or .json.gz extensions.
// Every match is strictly verified by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	hasExt := strings.HasSuffix(base, ".json") ||
		strings.HasSuffix(base, ".jsonl") ||
		strings.HasSuffix(base, ".ndjson") ||
		strings.HasSuffix(base, ".json.gz")
	if !hasExt {
		return false
	}
	return strings.Contains(base, "guardduty")
}

// DetectContent recognizes GuardDuty finding JSON strictly by schema markers,
// transparently decompressing gzip headers up to 8 KiB.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeGuardDuty(header)
}

// ConfirmContent validates that a name-matched file carries GuardDuty schema markers.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeGuardDuty(header)
}

func looksLikeGuardDuty(header []byte) bool {
	data := decompressPrefix(header, maxSniffBytes)
	if len(data) < 20 || bytes.IndexByte(data, 0x00) >= 0 {
		return false
	}
	s := strings.TrimSpace(strings.TrimPrefix(string(data), "\xef\xbb\xbf"))
	if !strings.HasPrefix(s, "{") && !strings.HasPrefix(s, "[") {
		return false
	}
	return strings.Contains(s, `"schemaVersion"`) &&
		strings.Contains(s, "arn:aws:guardduty:") &&
		strings.Contains(s, `"type"`) &&
		strings.Contains(s, `"severity"`)
}

// decompressPrefix transparently inflates gzip data (including truncated sniff prefixes)
// up to maxBytes. Non-gzip input is returned sliced to at most maxBytes.
func decompressPrefix(data []byte, maxBytes int) []byte {
	if len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil
		}
		defer zr.Close()
		var out bytes.Buffer
		buf := make([]byte, 1024)
		for out.Len() < maxBytes {
			toRead := maxBytes - out.Len()
			if toRead > len(buf) {
				toRead = len(buf)
			}
			n, rerr := zr.Read(buf[:toRead])
			if n > 0 {
				out.Write(buf[:n])
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) || errors.Is(rerr, io.ErrUnexpectedEOF) {
					break
				}
				return nil
			}
		}
		return out.Bytes()
	}
	if len(data) > maxBytes {
		return data[:maxBytes]
	}
	return data
}

// Parse reads a GuardDuty finding export without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses single-object, {"Findings":[...]}, JSON array, and NDJSON
// GuardDuty exports (plain or gzip-compressed) into EventAWSGuardDutyFinding events.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	sourceName := filepath.Base(absPath)
	if pc.EvidencePath != "" {
		sourceName = pc.EvidencePath
	}

	peekRd := bufio.NewReaderSize(f, 64<<10)
	magic, _ := peekRd.Peek(2)
	var stream io.Reader = peekRd
	var gz *gzip.Reader
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err = gzip.NewReader(peekRd)
		if err != nil {
			return parsers.ParseResult{}, fmt.Errorf("awsguardduty: invalid gzip header: %w", err)
		}
		defer gz.Close()
		stream = gz
	}

	lr := &io.LimitedReader{R: stream, N: maxDecompressedBytes + 1}
	br := bufio.NewReaderSize(lr, 64<<10)

	// Strip optional UTF-8 BOM.
	if bom, _ := br.Peek(3); len(bom) == 3 && bom[0] == 0xef && bom[1] == 0xbb && bom[2] == 0xbf {
		_, _ = br.Discard(3)
	}

	// Skip leading whitespace to detect JSON array vs object / NDJSON.
	var firstByte byte
	for {
		b, rerr := br.ReadByte()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return parsers.ParseResult{}, ErrNotGuardDuty
			}
			return parsers.ParseResult{}, rerr
		}
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			firstByte = b
			_ = br.UnreadByte()
			break
		}
	}
	if firstByte != '{' && firstByte != '[' {
		return parsers.ParseResult{}, ErrNotGuardDuty
	}

	var res parsers.ParseResult
	cov := &model.ParseCoverage{}
	seq := 0
	explicitWrapper := false
	capped := false

	processFindingRaw := func(raw json.RawMessage) {
		if len(res.Events) >= maxEvents {
			capped = true
			return
		}
		cov.RecordsRead++
		var gf guardDutyFinding
		if err := json.Unmarshal(raw, &gf); err != nil || !gf.isValid() {
			cov.Unmapped++
			return
		}
		seq++
		ev := mapFinding(gf, sourceName, seq)
		var compact bytes.Buffer
		rawStr := strings.TrimSpace(string(raw))
		if json.Compact(&compact, raw) == nil {
			rawStr = compact.String()
		}
		rawStr = clip(cmdsem.Redact(rawStr), maxRawBytes)

		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             rawStr,
		})
		cov.Mapped++
		if ev.Timestamp.IsZero() {
			cov.Undated++
		}
	}

	dec := json.NewDecoder(br)
	if firstByte == '[' {
		tok, err := dec.Token()
		if err != nil || tok != json.Delim('[') {
			return parsers.ParseResult{}, ErrNotGuardDuty
		}
		for dec.More() {
			if lr.N <= 0 {
				return parsers.ParseResult{}, fmt.Errorf("awsguardduty: decompressed input exceeds %d bytes", maxDecompressedBytes)
			}
			var elem json.RawMessage
			if err := dec.Decode(&elem); err != nil {
				return parsers.ParseResult{}, fmt.Errorf("awsguardduty: invalid JSON array element: %w", err)
			}
			processFindingRaw(elem)
			if capped {
				break
			}
		}
	} else {
		for {
			if lr.N <= 0 {
				return parsers.ParseResult{}, fmt.Errorf("awsguardduty: decompressed input exceeds %d bytes", maxDecompressedBytes)
			}
			var obj json.RawMessage
			err := dec.Decode(&obj)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return parsers.ParseResult{}, fmt.Errorf("awsguardduty: invalid JSON record: %w", err)
			}
			trimmedObj := bytes.TrimSpace(obj)
			if len(trimmedObj) == 0 || trimmedObj[0] != '{' {
				cov.RecordsRead++
				cov.Unmapped++
				continue
			}

			var env findingEnvelope
			if json.Unmarshal(trimmedObj, &env) == nil && env.Findings != nil {
				explicitWrapper = true
				for _, item := range *env.Findings {
					processFindingRaw(item)
					if capped {
						break
					}
				}
				if capped {
					break
				}
				continue
			}

			processFindingRaw(trimmedObj)
			if capped {
				break
			}
		}
	}

	if lr.N <= 0 {
		return parsers.ParseResult{}, fmt.Errorf("awsguardduty: decompressed input exceeds %d bytes", maxDecompressedBytes)
	}
	if gz != nil && !capped {
		if err := gz.Close(); err != nil {
			return parsers.ParseResult{}, fmt.Errorf("awsguardduty: gzip stream close failed: %w", err)
		}
	}
	if cov.Mapped == 0 && !explicitWrapper {
		return parsers.ParseResult{}, ErrNotGuardDuty
	}
	if capped {
		cov.Notes = append(cov.Notes, fmt.Sprintf("stopped after reaching %d GuardDuty finding cap", maxEvents))
	}
	res.Coverage = cov
	return res, nil
}

type findingEnvelope struct {
	Findings *[]json.RawMessage `json:"Findings"`
}

type guardDutyFinding struct {
	SchemaVersion string            `json:"schemaVersion"`
	AccountID     string            `json:"accountId"`
	Region        string            `json:"region"`
	Partition     string            `json:"partition"`
	ID            string            `json:"id"`
	ARN           string            `json:"arn"`
	Type          string            `json:"type"`
	Severity      float64           `json:"severity"`
	CreatedAt     string            `json:"createdAt"`
	UpdatedAt     string            `json:"updatedAt"`
	Title         string            `json:"title"`
	Description   string            `json:"description"`
	Resource      guardDutyResource `json:"resource"`
	Service       guardDutyService  `json:"service"`
}

func (f guardDutyFinding) isValid() bool {
	if strings.Contains(f.ARN, "arn:aws:guardduty:") {
		return true
	}
	return f.SchemaVersion != "" && f.Type != "" && f.ID != ""
}

type guardDutyResource struct {
	ResourceType    string `json:"resourceType"`
	InstanceDetails struct {
		InstanceID   string `json:"instanceId"`
		InstanceType string `json:"instanceType"`
	} `json:"instanceDetails"`
	AccessKeyDetails struct {
		AccessKeyID string `json:"accessKeyId"`
		PrincipalID string `json:"principalId"`
		UserType    string `json:"userType"`
		UserName    string `json:"userName"`
	} `json:"accessKeyDetails"`
}

type guardDutyRemoteIP struct {
	IPAddressV4 string `json:"ipAddressV4"`
	IPAddressV6 string `json:"ipAddressV6"`
}

func (r guardDutyRemoteIP) firstIP() string {
	if s := strings.TrimSpace(r.IPAddressV4); s != "" {
		return s
	}
	return strings.TrimSpace(r.IPAddressV6)
}

type guardDutyService struct {
	ServiceName    string `json:"serviceName"`
	DetectorID     string `json:"detectorId"`
	EventFirstSeen string `json:"eventFirstSeen"`
	EventLastSeen  string `json:"eventLastSeen"`
	Count          int    `json:"count"`
	Action         struct {
		ActionType       string            `json:"actionType"`
		RemoteIPDetails  guardDutyRemoteIP `json:"remoteIpDetails"`
		AWSApiCallAction *struct {
			API             string            `json:"api"`
			ServiceName     string            `json:"serviceName"`
			CallerType      string            `json:"callerType"`
			RemoteIPDetails guardDutyRemoteIP `json:"remoteIpDetails"`
		} `json:"awsApiCallAction"`
		NetworkConnectionAction *struct {
			ConnectionDirection string            `json:"connectionDirection"`
			Protocol            string            `json:"protocol"`
			RemoteIPDetails     guardDutyRemoteIP `json:"remoteIpDetails"`
			RemotePortDetails   struct {
				Port int `json:"port"`
			} `json:"remotePortDetails"`
		} `json:"networkConnectionAction"`
		PortProbeAction *struct {
			PortProbeDetails []struct {
				RemoteIPDetails guardDutyRemoteIP `json:"remoteIpDetails"`
			} `json:"portProbeDetails"`
		} `json:"portProbeAction"`
		KubernetesApiCallAction *struct {
			RemoteIPDetails guardDutyRemoteIP `json:"remoteIpDetails"`
		} `json:"kubernetesApiCallAction"`
		RDSLoginAttemptAction *struct {
			RemoteIPDetails guardDutyRemoteIP `json:"remoteIpDetails"`
		} `json:"rdsLoginAttemptAction"`
	} `json:"action"`
}

func (f guardDutyFinding) extractRemoteIP() string {
	act := f.Service.Action
	if act.AWSApiCallAction != nil {
		if ip := act.AWSApiCallAction.RemoteIPDetails.firstIP(); ip != "" {
			return ip
		}
	}
	if act.NetworkConnectionAction != nil {
		if ip := act.NetworkConnectionAction.RemoteIPDetails.firstIP(); ip != "" {
			return ip
		}
	}
	if act.PortProbeAction != nil {
		for _, d := range act.PortProbeAction.PortProbeDetails {
			if ip := d.RemoteIPDetails.firstIP(); ip != "" {
				return ip
			}
		}
	}
	if act.KubernetesApiCallAction != nil {
		if ip := act.KubernetesApiCallAction.RemoteIPDetails.firstIP(); ip != "" {
			return ip
		}
	}
	if act.RDSLoginAttemptAction != nil {
		if ip := act.RDSLoginAttemptAction.RemoteIPDetails.firstIP(); ip != "" {
			return ip
		}
	}
	return act.RemoteIPDetails.firstIP()
}

func mapFinding(f guardDutyFinding, sourceName string, seq int) model.Event {
	ts := firstParsedTime(f.Service.EventLastSeen, f.UpdatedAt, f.CreatedAt)

	host := strings.TrimSpace(f.Resource.InstanceDetails.InstanceID)
	if host == "" {
		host = strings.TrimSpace(f.AccountID)
	}

	user := strings.TrimSpace(f.Resource.AccessKeyDetails.UserName)
	if user == "" {
		user = strings.TrimSpace(f.Resource.AccessKeyDetails.PrincipalID)
	}

	principal := strings.TrimSpace(f.Resource.AccessKeyDetails.PrincipalID)
	if principal == "" {
		principal = user
	}

	remoteIP := f.extractRemoteIP()
	sevBand := mapSeverityBand(f.Severity)
	sevScore := strconv.FormatFloat(f.Severity, 'f', 1, 64)

	ref := "record:" + strconv.Itoa(seq)
	if id := strings.TrimSpace(f.ID); id != "" {
		ref = "finding:" + id
	}

	extra := map[string]string{
		"cloud_provider": "aws",
		"finding_id":     strings.TrimSpace(f.ID),
		"finding_arn":    strings.TrimSpace(f.ARN),
		"finding_type":   strings.TrimSpace(f.Type),
		"severity_score": sevScore,
		"severity_band":  sevBand,
		"aws_region":     strings.TrimSpace(f.Region),
		"account_id":     strings.TrimSpace(f.AccountID),
		"title":          clip(cmdsem.Redact(strings.TrimSpace(f.Title)), 512),
		"description":    clip(cmdsem.Redact(strings.TrimSpace(f.Description)), 2048),
		"resource_type":  strings.TrimSpace(f.Resource.ResourceType),
		"instance_id":    strings.TrimSpace(f.Resource.InstanceDetails.InstanceID),
		"principal":      principal,
		"remote_ip":      remoteIP,
		"action_type":    strings.TrimSpace(f.Service.Action.ActionType),
		"claim_note":     claimNote,
	}
	for k, v := range extra {
		if v == "" {
			delete(extra, k)
		}
	}

	return model.Event{
		Timestamp:       ts,
		Host:            host,
		User:            user,
		EventType:       model.EventAWSGuardDutyFinding,
		Provider:        "AWS-GuardDuty",
		FilePath:        sourceName,
		NetworkSource:   remoteIP,
		ArtifactType:    model.ArtifactAWSGuardDuty,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}
}

func mapSeverityBand(sev float64) string {
	switch {
	case sev >= 8.0:
		return "critical"
	case sev >= 7.0:
		return "high"
	case sev >= 4.0:
		return "medium"
	default:
		return "low"
	}
}

func firstParsedTime(candidates ...string) time.Time {
	for _, s := range candidates {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02T15:04:05.000Z",
			"2006-01-02T15:04:05Z",
		} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC()
			}
		}
	}
	return time.Time{}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
