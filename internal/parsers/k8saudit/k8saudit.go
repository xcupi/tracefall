// Package k8saudit parses Kubernetes API Server Audit Logs (audit.k8s.io/v1,
// audit.k8s.io/v1beta1) in NDJSON/JSONL, JSON array ([...]), EventList
// ({"items":[...]}), and gzip-compressed (.gz) formats with bounded O(1)-memory
// streaming and strict secret redaction.
package k8saudit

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
	parserName          = "k8saudit@1"
	artifactK8sAuditLog = "k8s_audit_log"
	eventK8sAuditEntry  = "k8s_audit_event"
	providerKubeAPI     = "kube-apiserver"

	maxDecompressedBytes = 512 << 20 // 512 MiB decompressed cap
	maxEvents            = 1_000_000
	maxSniffDecompressed = 8 << 10 // 8 KiB header inspection window
	maxFieldLen          = 2048
	maxCommandLen        = 4096
	maxRawBytes          = 64 << 10
	batchEvents          = 256
	batchByteLimit       = 1 << 20

	redactedPlaceholder = "[REDACTED]"
)

var (
	errDecompressedLimitExceeded = errors.New("k8saudit: decompressed size exceeds 512 MiB limit")
	errEventLimitExceeded        = errors.New("k8saudit: event count exceeds 1000000 limit")

	// Strict Kubernetes audit.k8s.io/* content fingerprint patterns.
	reAPIVersion = regexp.MustCompile(`"apiVersion"\s*:\s*"[^"]*audit\.k8s\.io/[^"]*"`)
	reKindEvent  = regexp.MustCompile(`"kind"\s*:\s*"Event(?:List)?"`)
	reVerb       = regexp.MustCompile(`"verb"\s*:\s*"`)
	reAuditID    = regexp.MustCompile(`"auditID"\s*:\s*"`)

	// Inline secret redaction patterns applied to all string values.
	rePEMBlock         = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	reTruncatedPrivPEM = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----[^"]*`)
	reBearerToken      = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"';,\\]+)`)
	reBasicAuth        = regexp.MustCompile(`(?i)\b(Basic\s+)([A-Za-z0-9+/=]{8,})`)
	reJWT              = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b`)
	reInlineSecretEq   = regexp.MustCompile(`(?i)\b([a-z0-9_]*(?:password|passwd|secret|token|private_key|api_key|apikey|access_key)\s*=\s*)([^\s&"';,\\]+)`)
	reInlineSecretHd   = regexp.MustCompile(`(?i)\b((?:x-api-key|api-key|api_key|apikey|access_token|refresh_token|id_token|client_secret|secret_key|private_key|auth_token)\s*:\s*)([^\s&"';,\\]+)`)
)

// secretKeyNames holds normalized (lowercased, punctuation-stripped) JSON key
// names whose values must always be replaced with "[REDACTED]" before any
// serialization into Event.Extra, CommandLine, or RawEvidence.
var secretKeyNames = map[string]struct{}{
	"stringdata":            {},
	"password":              {},
	"passwd":                {},
	"newpassword":           {},
	"oldpassword":           {},
	"adminpassword":         {},
	"masteruserpassword":    {},
	"passphrase":            {},
	"token":                 {},
	"accesstoken":           {},
	"refreshtoken":          {},
	"idtoken":               {},
	"sessiontoken":          {},
	"bearertoken":           {},
	"bootstraptoken":        {},
	"serviceaccounttoken":   {},
	"webidentitytoken":      {},
	"secret":                {},
	"secretdata":            {},
	"secretvalue":           {},
	"secretstring":          {},
	"secretbinary":          {},
	"secretkey":             {},
	"secretaccesskey":       {},
	"clientsecret":          {},
	"webhooksecret":         {},
	"privatekey":            {},
	"privatekeydata":        {},
	"privatekeybody":        {},
	"certificateprivatekey": {},
	"tlskey":                {},
	"clientkey":             {},
	"clientkeydata":         {},
	"cakey":                 {},
	"sshprivatekey":         {},
	"sshkey":                {},
	"signingkey":            {},
	"encryptionkey":         {},
	"masterkey":             {},
	"keymaterial":           {},
	"apikey":                {},
	"authorization":         {},
	"cookie":                {},
	"credentials":           {},
	"dockerconfigjson":      {},
	"dockercfg":             {},
	"samlassertion":         {},
}

// secretQueryParams holds normalized URL query parameter names redacted in requestURI.
var secretQueryParams = map[string]struct{}{
	"token":             {},
	"accesstoken":       {},
	"refreshtoken":      {},
	"idtoken":           {},
	"sessiontoken":      {},
	"bearertoken":       {},
	"password":          {},
	"passwd":            {},
	"pwd":               {},
	"secret":            {},
	"clientsecret":      {},
	"apikey":            {},
	"key":               {},
	"authorization":     {},
	"auth":              {},
	"sig":               {},
	"signature":         {},
	"xamzsecuritytoken": {},
	"xamzcredential":    {},
	"xamzsignature":     {},
	"xgoogsignature":    {},
}

// secretEnvNameFragments identifies Kubernetes container EnvVar names carrying secrets.
var secretEnvNameFragments = []string{
	"PASSWORD",
	"PASSWD",
	"SECRET",
	"TOKEN",
	"PRIVATE_KEY",
	"API_KEY",
	"APIKEY",
	"ACCESS_KEY",
	"CREDENTIAL",
	"BEARER",
	"SIGNING_KEY",
	"ENCRYPTION_KEY",
	"MASTER_KEY",
	"TLS_KEY",
	"DB_PASS",
	"REDIS_PASS",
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

// New returns a new Kubernetes API Server Audit Log parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return artifactK8sAuditLog }

// Detect matches Kubernetes API server audit log filenames carrying an explicit
// Kubernetes audit marker. Bare "audit.log" is deliberately NOT claimed here so
// Linux auditd retains filename priority on /var/log/audit/audit.log; bare
// audit.log files containing Kubernetes audit JSON are claimed via DetectContent.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !hasK8sAuditExtension(base) {
		return false
	}
	for _, marker := range []string{
		"kube-audit",
		"kube_audit",
		"k8s-audit",
		"k8s_audit",
		"apiserver-audit",
		"apiserver_audit",
		"kubernetes-audit",
		"kubernetes_audit",
	} {
		if strings.Contains(base, marker) {
			return true
		}
	}
	return false
}

func hasK8sAuditExtension(base string) bool {
	for _, ext := range []string{
		".log",
		".json",
		".jsonl",
		".ndjson",
		".log.gz",
		".json.gz",
		".jsonl.gz",
		".ndjson.gz",
	} {
		if strings.HasSuffix(base, ext) {
			return true
		}
	}
	return false
}

// DetectContent recognizes Kubernetes API Server audit logs strictly by schema
// fingerprint (audit.k8s.io/* apiVersion + Event/EventList kind + verb + auditID)
// so it never collides with Linux auditd, Docker, Suricata, AWS CloudTrail,
// Azure, GCP, or Velociraptor logs.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeK8sAudit(header)
}

// ConfirmContent verifies that a filename-matched file carries the Kubernetes
// API Server audit log schema fingerprint.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeK8sAudit(header)
}

func isGzipMagic(b []byte) bool {
	return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b
}

func looksLikeK8sAudit(header []byte) bool {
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
	return reAPIVersion.MatchString(text) &&
		reKindEvent.MatchString(text) &&
		reVerb.MatchString(text) &&
		reAuditID.MatchString(text)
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

// Parse reads a Kubernetes API Server audit log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a Kubernetes API Server audit log file and collects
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

// ParseStream streams Kubernetes API Server audit events from NDJSON/JSONL,
// JSON arrays ([...]), EventList wrappers ({"items":[...]}), or gzipped (.gz)
// files in bounded memory while maintaining strict ParseCoverage invariants and
// redacting all secrets before serialization.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, emit parsers.RecordSink) (*model.ParseCoverage, error) {
	if emit == nil {
		return &model.ParseCoverage{}, errors.New("k8saudit: nil record sink")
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
			return cov, fmt.Errorf("k8saudit: gzip open: %w", err)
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

		// Recursively redact Kubernetes Secret data/stringData, sensitive keys,
		// requestURI secrets, and inline secrets BEFORE extracting Event fields
		// or serializing RawEvidence.
		sanitized := sanitizeAuditRecord(rawMap)
		ev, ok := mapK8sAuditRecord(sanitized, recordSeq)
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
		return cov, fmt.Errorf("k8saudit: %s: %w", op, rerr)
	}

	// Stream top-level JSON values: supports JSON array [...], EventList
	// {"items":[...]}, concatenated wrapper batches, and NDJSON/JSONL objects.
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
			sawItems := false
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

				if key == "items" {
					valTok, verr := dec.Token()
					if verr != nil {
						return handleReadErr("reading items field", verr)
					}
					if valTok == nil {
						sawItems = true
						continue
					}
					if d, isDelim := valTok.(json.Delim); isDelim && d == '[' {
						sawItems = true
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
						if !sawItems {
							directObj[key] = nested
						}
						continue
					}
					if !sawItems {
						directObj[key] = valTok
					}
					continue
				}

				var val any
				if derr := dec.Decode(&val); derr != nil {
					return handleReadErr("decoding field "+key, derr)
				}
				if !sawItems {
					directObj[key] = val
				}
			}
			if _, cerr := dec.Token(); cerr != nil {
				return handleReadErr("closing object", cerr)
			}
			if !sawItems {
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
			return cov, fmt.Errorf("k8saudit: gzip close: %w", err)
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

func mapK8sAuditRecord(rec map[string]any, recordSeq int) (model.Event, bool) {
	verb := strings.TrimSpace(strVal(rec["verb"]))
	auditID := strings.TrimSpace(strVal(rec["auditID"]))
	apiVersion := strings.TrimSpace(strVal(rec["apiVersion"]))
	kind := strings.TrimSpace(strVal(rec["kind"]))

	// Require a verb plus at least one Kubernetes audit event anchor so random
	// JSON records in mixed inputs stay unmapped rather than polluting timelines.
	if verb == "" {
		return model.Event{}, false
	}
	if auditID == "" && !strings.Contains(apiVersion, "audit.k8s.io/") && !strings.EqualFold(kind, "Event") {
		return model.Event{}, false
	}

	stage := strings.TrimSpace(strVal(rec["stage"]))
	requestURI := strings.TrimSpace(strVal(rec["requestURI"]))
	userAgent := strings.TrimSpace(strVal(rec["userAgent"]))

	userObj := asMap(rec["user"])
	username := strings.TrimSpace(strVal(userObj["username"]))
	userGroups := joinStringSlice(asSlice(userObj["groups"]))

	impObj := asMap(rec["impersonatedUser"])
	impersonatedUser := strings.TrimSpace(strVal(impObj["username"]))

	sourceIP := firstStringFromSlice(asSlice(rec["sourceIPs"]))

	objRef := asMap(rec["objectRef"])
	resource := strings.TrimSpace(strVal(objRef["resource"]))
	subresource := strings.TrimSpace(strVal(objRef["subresource"]))
	namespace := strings.TrimSpace(strVal(objRef["namespace"]))
	objectName := strings.TrimSpace(strVal(objRef["name"]))
	apiGroup := strings.TrimSpace(strVal(objRef["apiGroup"]))

	respStatus := asMap(rec["responseStatus"])
	responseCode := strings.TrimSpace(strVal(respStatus["code"]))

	reqObj := asMap(rec["requestObject"])
	podInfo := inspectRequestObjectPodSpec(reqObj)
	clusterRoleRef, bindingSubjects := inspectRequestObjectRBAC(reqObj)

	var execCmd string
	if isExecRequest(subresource, requestURI) {
		execCmd = extractExecCommand(requestURI)
	}

	ts := firstParsedTime(
		strVal(rec["stageTimestamp"]),
		strVal(rec["requestReceivedTimestamp"]),
	)

	host := "k8s:cluster"
	if namespace != "" {
		host = "k8s:" + namespace
	}

	extra := map[string]string{
		"cloud_provider": "kubernetes",
	}
	setExtra(extra, "audit_id", auditID)
	setExtra(extra, "stage", stage)
	setExtra(extra, "verb", verb)
	setExtra(extra, "username", username)
	setExtra(extra, "user_groups", userGroups)
	setExtra(extra, "impersonated_user", impersonatedUser)
	setExtra(extra, "source_ip", sourceIP)
	setExtra(extra, "user_agent", clipUTF8(redactStringSecrets(userAgent), maxFieldLen))
	setExtra(extra, "resource", resource)
	setExtra(extra, "subresource", subresource)
	setExtra(extra, "namespace", namespace)
	setExtra(extra, "object_name", objectName)
	setExtra(extra, "api_group", apiGroup)
	setExtra(extra, "request_uri", clipUTF8(redactStringSecrets(requestURI), maxCommandLen))
	setExtra(extra, "response_code", responseCode)

	if podInfo.privileged {
		extra["pod_privileged"] = "true"
	}
	if podInfo.hostPID {
		extra["pod_host_pid"] = "true"
	}
	if podInfo.hostNetwork {
		extra["pod_host_network"] = "true"
	}
	if podInfo.hostIPC {
		extra["pod_host_ipc"] = "true"
	}
	setExtra(extra, "host_paths", podInfo.hostPaths)
	setExtra(extra, "cluster_role_ref", clusterRoleRef)
	setExtra(extra, "binding_subjects", bindingSubjects)
	setExtra(extra, "exec_command", execCmd)
	extra["claim_note"] = buildClaimNote(verb, resource, subresource, namespace, objectName, stage, responseCode)

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		User:            username,
		EventType:       eventK8sAuditEntry,
		Provider:        providerKubeAPI,
		CommandLine:     execCmd,
		NetworkSource:   sourceIP,
		ArtifactType:    artifactK8sAuditLog,
		SourceReference: "record:" + strconv.Itoa(recordSeq),
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}
	return ev, true
}

type podSecurityInfo struct {
	privileged  bool
	hostPID     bool
	hostNetwork bool
	hostIPC     bool
	hostPaths   string
}

// inspectRequestObjectPodSpec safely inspects Pod spec, Workload
// spec.template.spec (DaemonSet, Deployment, StatefulSet, ReplicaSet, Job),
// CronJob spec.jobTemplate.spec.template.spec, and EphemeralContainers.
func inspectRequestObjectPodSpec(reqObj map[string]any) podSecurityInfo {
	var info podSecurityInfo
	if len(reqObj) == 0 {
		return info
	}

	var podSpec map[string]any
	if spec := asMap(reqObj["spec"]); spec != nil {
		switch {
		case asMap(spec["jobTemplate"]) != nil:
			if jtSpec := asMap(asMap(spec["jobTemplate"])["spec"]); jtSpec != nil {
				if tpl := asMap(jtSpec["template"]); tpl != nil {
					podSpec = asMap(tpl["spec"])
				}
			}
		case asMap(spec["template"]) != nil:
			podSpec = asMap(asMap(spec["template"])["spec"])
		default:
			podSpec = spec
		}
	}

	checkContainers := func(list []any) {
		for _, elem := range list {
			cm := asMap(elem)
			if cm == nil {
				continue
			}
			sc := asMap(cm["securityContext"])
			if sc != nil && boolVal(sc["privileged"]) {
				info.privileged = true
			}
		}
	}

	if podSpec != nil {
		info.hostPID = boolVal(podSpec["hostPID"])
		info.hostNetwork = boolVal(podSpec["hostNetwork"])
		info.hostIPC = boolVal(podSpec["hostIPC"])

		checkContainers(asSlice(podSpec["containers"]))
		checkContainers(asSlice(podSpec["initContainers"]))
		checkContainers(asSlice(podSpec["ephemeralContainers"]))

		var paths []string
		seenPaths := make(map[string]struct{})
		for _, volElem := range asSlice(podSpec["volumes"]) {
			vm := asMap(volElem)
			if vm == nil {
				continue
			}
			hp := asMap(vm["hostPath"])
			if hp == nil {
				continue
			}
			p := strings.TrimSpace(strVal(hp["path"]))
			if p == "" {
				continue
			}
			if _, ok := seenPaths[p]; ok {
				continue
			}
			seenPaths[p] = struct{}{}
			paths = append(paths, p)
		}
		info.hostPaths = strings.Join(paths, ",")
	}

	// Also support pods/ephemeralcontainers subresource requestObject.
	checkContainers(asSlice(reqObj["ephemeralContainers"]))

	return info
}

func inspectRequestObjectRBAC(reqObj map[string]any) (roleRefName, subjectsJoined string) {
	if len(reqObj) == 0 {
		return "", ""
	}
	if rr := asMap(reqObj["roleRef"]); rr != nil {
		roleRefName = strings.TrimSpace(strVal(rr["name"]))
	}
	var subjects []string
	seen := make(map[string]struct{})
	for _, elem := range asSlice(reqObj["subjects"]) {
		sm := asMap(elem)
		if sm == nil {
			continue
		}
		kind := strings.TrimSpace(strVal(sm["kind"]))
		name := strings.TrimSpace(strVal(sm["name"]))
		var formatted string
		switch {
		case kind != "" && name != "":
			formatted = kind + ":" + name
		case name != "":
			formatted = name
		case kind != "":
			formatted = kind
		default:
			continue
		}
		if _, ok := seen[formatted]; ok {
			continue
		}
		seen[formatted] = struct{}{}
		subjects = append(subjects, formatted)
	}
	return roleRefName, strings.Join(subjects, ",")
}

func isExecRequest(subresource, requestURI string) bool {
	if strings.EqualFold(subresource, "exec") {
		return true
	}
	if subresource == "" && requestURI != "" {
		pathPart := requestURI
		if idx := strings.IndexByte(pathPart, '?'); idx >= 0 {
			pathPart = pathPart[:idx]
		}
		return strings.HasSuffix(strings.ToLower(pathPart), "/exec")
	}
	return false
}

func extractExecCommand(requestURI string) string {
	idx := strings.IndexByte(requestURI, '?')
	if idx < 0 || idx+1 >= len(requestURI) {
		return ""
	}
	vals, _ := url.ParseQuery(requestURI[idx+1:])
	cmds := vals["command"]
	if len(cmds) == 0 {
		return ""
	}
	joined := strings.TrimSpace(strings.Join(cmds, " "))
	if joined == "" {
		return ""
	}
	return clipUTF8(cmdsem.Redact(redactStringSecrets(joined)), maxCommandLen)
}

func buildClaimNote(verb, resource, subresource, namespace, objectName, stage, responseCode string) string {
	target := resource
	if subresource != "" {
		if target != "" {
			target += "/" + subresource
		} else {
			target = subresource
		}
	}
	if objectName != "" {
		if target != "" {
			target += " " + objectName
		} else {
			target = objectName
		}
	}
	var parts []string
	switch {
	case verb != "" && target != "":
		parts = append(parts, verb+" "+target)
	case verb != "":
		parts = append(parts, verb)
	case target != "":
		parts = append(parts, target)
	}
	if namespace != "" {
		parts = append(parts, "namespace "+namespace)
	} else {
		parts = append(parts, "cluster-scoped")
	}
	if stage != "" {
		parts = append(parts, "stage "+stage)
	}
	if responseCode != "" {
		parts = append(parts, "HTTP "+responseCode)
	}
	if len(parts) == 0 {
		return "Kubernetes API Server audit event"
	}
	return "Kubernetes API Server audit event (" + strings.Join(parts, ", ") + ")"
}

// sanitizeAuditRecord recursively clones and redacts a top-level Kubernetes
// audit event before any field extraction or RawEvidence serialization.
func sanitizeAuditRecord(rec map[string]any) map[string]any {
	objRef := asMap(rec["objectRef"])
	isSecretResource := strings.EqualFold(strings.TrimSpace(strVal(objRef["resource"])), "secrets")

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
		if k == "requestURI" {
			if s, ok := v.(string); ok {
				out[k] = sanitizeRequestURI(s)
				continue
			}
		}
		childSecretCtx := isSecretResource && (k == "requestObject" || k == "responseObject")
		out[k] = sanitizeValue(v, k, childSecretCtx)
	}
	return out
}

// sanitizeRequestURI redacts secret query parameters, inline tokens/credentials,
// and secret-bearing exec command arguments inside requestURI so neither
// Event.Extra["request_uri"], Event.CommandLine, nor RawEvidence can leak secrets.
func sanitizeRequestURI(rawURI string) string {
	if rawURI == "" {
		return ""
	}
	qIdx := strings.IndexByte(rawURI, '?')
	if qIdx < 0 {
		return redactStringSecrets(rawURI)
	}

	pathPart := redactStringSecrets(rawURI[:qIdx])
	rawQuery := rawURI[qIdx+1:]
	vals, parseErr := url.ParseQuery(rawQuery)
	if parseErr != nil && len(vals) == 0 {
		return redactStringSecrets(rawURI)
	}

	changed := pathPart != rawURI[:qIdx]
	for k, list := range vals {
		if _, isSec := secretQueryParams[normalizeKey(k)]; isSec {
			vals[k] = []string{redactedPlaceholder}
			changed = true
			continue
		}
		if k == "command" {
			continue
		}
		for i, item := range list {
			redacted := redactStringSecrets(item)
			if redacted != item {
				list[i] = redacted
				changed = true
			}
		}
	}

	if cmds := vals["command"]; len(cmds) > 0 {
		joined := strings.Join(cmds, " ")
		redactedJoined := redactStringSecrets(joined)
		if redactedJoined != joined {
			vals["command"] = []string{redactedJoined}
			changed = true
		}
	}

	if !changed {
		return redactStringSecrets(rawURI)
	}
	return redactStringSecrets(pathPart + "?" + vals.Encode())
}

func sanitizeMap(m map[string]any, parentKey string, secretCtx bool) map[string]any {
	if m == nil {
		return nil
	}
	localSecretCtx := secretCtx || isSecretObject(m)
	parentNorm := normalizeKey(parentKey)
	isEnvSecret := isSecretEnvVar(m)
	isSecretPatch := isSecretJSONPatchOp(m, localSecretCtx)

	out := make(map[string]any, len(m))
	for k, v := range m {
		normK := normalizeKey(k)
		redactField := isSecretKey(k) ||
			(localSecretCtx && (normK == "data" || normK == "stringdata" || normK == "binarydata")) ||
			(parentNorm == "payload" && normK == "data") ||
			((isEnvSecret || isSecretPatch) && normK == "value")

		if redactField {
			if v != nil {
				out[k] = redactedPlaceholder
			} else {
				out[k] = nil
			}
			continue
		}
		out[k] = sanitizeValue(v, k, localSecretCtx)
	}
	return out
}

func sanitizeValue(v any, parentKey string, secretCtx bool) any {
	switch tv := v.(type) {
	case map[string]any:
		return sanitizeMap(tv, parentKey, secretCtx)
	case []any:
		out := make([]any, len(tv))
		for i, elem := range tv {
			out[i] = sanitizeValue(elem, parentKey, secretCtx)
		}
		return out
	case string:
		return sanitizeString(tv, secretCtx)
	default:
		return v
	}
}

func sanitizeString(s string, secretCtx bool) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) >= 2 && ((trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}') || (trimmed[0] == '[' && trimmed[len(trimmed)-1] == ']')) {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var nested any
		if err := dec.Decode(&nested); err == nil {
			sanitized := sanitizeValue(nested, "", secretCtx)
			if b, merr := json.Marshal(sanitized); merr == nil {
				return redactStringSecrets(string(b))
			}
		}
	}
	return redactStringSecrets(s)
}

func isSecretObject(m map[string]any) bool {
	kind := strings.ToLower(strings.TrimSpace(strVal(m["kind"])))
	return kind == "secret" || kind == "secretlist"
}

func isSecretEnvVar(m map[string]any) bool {
	if _, hasVal := m["value"]; !hasVal {
		return false
	}
	name, ok := m["name"].(string)
	if !ok || name == "" {
		return false
	}
	upper := strings.ToUpper(name)
	for _, frag := range secretEnvNameFragments {
		if strings.Contains(upper, frag) {
			return true
		}
	}
	return false
}

func isSecretJSONPatchOp(m map[string]any, secretCtx bool) bool {
	if _, hasVal := m["value"]; !hasVal {
		return false
	}
	pathStr, ok := m["path"].(string)
	if !ok || pathStr == "" {
		return false
	}
	lowerPath := strings.ToLower(pathStr)
	if secretCtx && (strings.HasPrefix(lowerPath, "/data") || strings.HasPrefix(lowerPath, "/stringdata") || strings.HasPrefix(lowerPath, "/binarydata")) {
		return true
	}
	if strings.HasPrefix(lowerPath, "/stringdata") {
		return true
	}
	for _, seg := range strings.Split(lowerPath, "/") {
		if seg != "" && isSecretKey(seg) {
			return true
		}
	}
	return false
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
	hasEq := strings.ContainsRune(s, '=')
	hasColon := strings.ContainsRune(s, ':')
	if hasEq {
		s = reInlineSecretEq.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if hasColon {
		s = reInlineSecretHd.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	lower := strings.ToLower(s)
	if strings.Contains(lower, "bearer") {
		s = reBearerToken.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if strings.Contains(lower, "basic ") {
		s = reBasicAuth.ReplaceAllString(s, "${1}"+redactedPlaceholder)
	}
	if mayContainCmdsemSecret(lower) {
		s = cmdsem.Redact(s)
	}
	return s
}

// mayContainCmdsemSecret is a fast pre-filter covering every pattern handled by
// cmdsem.Redact so benign short audit fields skip regex evaluation.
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

func firstStringFromSlice(s []any) string {
	for _, elem := range s {
		if v := strings.TrimSpace(strVal(elem)); v != "" {
			return v
		}
	}
	return ""
}

func joinStringSlice(s []any) string {
	if len(s) == 0 {
		return ""
	}
	out := make([]string, 0, len(s))
	for _, elem := range s {
		if v := strings.TrimSpace(strVal(elem)); v != "" {
			out = append(out, v)
		}
	}
	return strings.Join(out, ",")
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

func boolVal(v any) bool {
	switch tv := v.(type) {
	case bool:
		return tv
	case string:
		return strings.EqualFold(strings.TrimSpace(tv), "true")
	default:
		return false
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
