// Package k8smanifest parses Kubernetes cluster YAML manifest snapshots
// (single documents, multi-document "---" streams, and kubectl List / *List
// exports) into normalized model.EventK8sManifest records using a bounded,
// pure-Go stdlib YAML subset parser with strict secret-value suppression.
package k8smanifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "k8smanifest@1"
	providerName = "kubernetes"

	maxFileBytes      = 32 << 20 // 32 MiB raw file cap
	maxYAMLDepth      = 32
	maxYAMLLines      = 200_000
	maxEvents         = 5_000
	maxSniffBytes     = 8 << 10 // 8 KiB content sniff window
	maxScalarBytes    = 8 << 10 // 8 KiB cap per scalar string in AST
	maxFlowBytes      = 64 << 10
	maxFlowJoinLines  = 256
	maxCmdPreview     = 512
	maxDataKeys       = 32
	maxJoinedItems    = 64
	maxFieldLen       = 2048
	maxRawBytes       = 16 << 10
	redactedTokenText = "[REDACTED]"
)

var (
	// ErrTooLarge indicates the manifest file exceeds the 32 MiB bounded read ceiling.
	ErrTooLarge = errors.New("k8smanifest: file exceeds maximum allowed size (32 MiB)")
	// ErrInvalidYAML indicates no valid Kubernetes YAML document could be parsed.
	ErrInvalidYAML = errors.New("k8smanifest: invalid YAML manifest")

	rePEMBlock         = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`)
	reTruncatedPrivPEM = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY[A-Z0-9 ]*-----[^\s]*`)
	reBearerToken      = regexp.MustCompile(`(?i)\b(Bearer\s+)([^\s"';,\\]+)`)
	reBasicAuth        = regexp.MustCompile(`(?i)\b(Basic\s+)([A-Za-z0-9+/=]{8,})`)
	reJWT              = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b`)
	reInlineSecretEq   = regexp.MustCompile(`(?i)((?:--?[a-z0-9_-]*|[a-z0-9_]*)(?:password|passwd|secret|token|private[-_]?key|api[-_]?key|apikey|access[-_]?key|client[-_]?secret)\s*=\s*)([^\s&"';,\\]+)`)
	reFlagSecretSpace  = regexp.MustCompile(`(?i)(--(?:password|passwd|secret|token|api-key|apikey|access-key|client-secret|auth-token|bearer-token)\s+)([^\s"';,\\]+)`)
	reHeaderSecret     = regexp.MustCompile(`(?i)\b((?:authorization|x-api-key|api-key)\s*:\s*)([^\s"';,\\]+)`)
	reURLCreds         = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^/\s@]+)(@)`)
)

// clusterScopedKinds lists standard Kubernetes cluster-scoped resource kinds
// whose metadata.namespace is empty rather than defaulting to "default".
var clusterScopedKinds = map[string]struct{}{
	"ClusterRole":                    {},
	"ClusterRoleBinding":             {},
	"Namespace":                      {},
	"Node":                           {},
	"PersistentVolume":               {},
	"StorageClass":                   {},
	"CustomResourceDefinition":       {},
	"MutatingWebhookConfiguration":   {},
	"ValidatingWebhookConfiguration": {},
	"IngressClass":                   {},
	"PriorityClass":                  {},
	"RuntimeClass":                   {},
	"VolumeAttachment":               {},
	"CSIDriver":                      {},
	"CSINode":                        {},
	"CertificateSigningRequest":      {},
	"APIService":                     {},
	"ClusterIssuer":                  {},
}

// workloadKinds lists Kubernetes workload kinds carrying a PodSpec.
var workloadKinds = map[string]struct{}{
	"Pod":                   {},
	"Deployment":            {},
	"DaemonSet":             {},
	"StatefulSet":           {},
	"ReplicaSet":            {},
	"Job":                   {},
	"CronJob":               {},
	"ReplicationController": {},
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, and parsers.ContentConfirmer for Kubernetes YAML
// manifest snapshots.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new k8smanifest@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactK8sManifest }

// Detect matches .yaml and .yml files case-insensitively.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	return strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml")
}

// DetectContent recognizes Kubernetes YAML manifests from leading bytes.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeK8sManifest(header)
}

// ConfirmContent confirms a filename-matched YAML file is a Kubernetes manifest
// by requiring apiVersion: together with kind: or items: in the header.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeK8sManifest(header)
}

// looksLikeK8sManifest inspects leading bytes for Kubernetes YAML markers:
// top-level apiVersion: AND (kind: OR items:). JSON, XML, binary data,
// Docker Compose, Ansible, GitHub Actions, Helm Chart.yaml, and Tracefall
// rule YAMLs are rejected.
func looksLikeK8sManifest(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	if len(header) > maxSniffBytes {
		header = header[:maxSniffBytes]
	}
	if bytes.IndexByte(header, 0x00) >= 0 {
		return false
	}

	s := strings.TrimPrefix(string(header), "\xef\xbb\xbf")
	trimmedAll := strings.TrimSpace(s)
	if trimmedAll == "" {
		return false
	}
	// Reject JSON and XML payloads so k8smanifest never collides with k8saudit
	// JSON exports or XML artifacts.
	if trimmedAll[0] == '{' || trimmedAll[0] == '[' || trimmedAll[0] == '<' {
		return false
	}

	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")

	hasAPIVersion := false
	hasKind := false
	hasItems := false

	for _, line := range lines {
		indent := 0
		for indent < len(line) && line[indent] == ' ' {
			indent++
		}
		body := strings.TrimSpace(line[indent:])
		if body == "" || strings.HasPrefix(body, "#") {
			continue
		}
		if indent == 0 && (isDocMarker(body, "---") || isDocMarker(body, "...") || strings.HasPrefix(body, "%")) {
			continue
		}

		if indent == 0 {
			key, val, ok := quickTopLevelKeyVal(body)
			if !ok {
				continue
			}
			switch key {
			case "apiVersion":
				if isPlausibleAPIVersion(val) {
					hasAPIVersion = true
				}
			case "kind":
				if isPlausibleKind(val) {
					hasKind = true
				}
			case "items":
				if val == "" || val == "[]" || val == "null" || val == "~" {
					hasItems = true
				}
			}
		} else if hasItems && indent <= 4 {
			// Also recognize nested item kind inside kubectl List headers.
			check := body
			if strings.HasPrefix(check, "- ") {
				check = strings.TrimSpace(check[2:])
			}
			if key, val, ok := quickTopLevelKeyVal(check); ok && key == "kind" && isPlausibleKind(val) {
				hasKind = true
			}
		}

		if hasAPIVersion && (hasKind || hasItems) {
			return true
		}
	}

	return hasAPIVersion && (hasKind || hasItems)
}

func quickTopLevelKeyVal(line string) (string, string, bool) {
	if line == "" || line[0] == '-' || line[0] == '[' || line[0] == '{' {
		return "", "", false
	}
	// Strip inline comment outside quotes best-effort for sniff speed.
	clean := stripInlineCommentBestEffort(line)
	idx := strings.IndexByte(clean, ':')
	if idx <= 0 {
		return "", "", false
	}
	if idx+1 < len(clean) && clean[idx+1] != ' ' && clean[idx+1] != '\t' {
		return "", "", false
	}
	key := strings.TrimSpace(clean[:idx])
	val := strings.TrimSpace(clean[idx+1:])
	val = unquoteSimple(val)
	return key, val, true
}

func stripInlineCommentBestEffort(s string) string {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			if isQuoteStartBoundary(s, i) {
				inSingle = true
			}
		case '"':
			if isQuoteStartBoundary(s, i) {
				inDouble = true
			}
		case '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimRight(s[:i], " \t")
			}
		}
	}
	return strings.TrimRight(s, " \t")
}

func unquoteSimple(s string) string {
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func isPlausibleAPIVersion(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	slashCount := 0
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c == '/' {
			slashCount++
			if slashCount > 1 || i == 0 || i == len(v)-1 {
				return false
			}
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func isPlausibleKind(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	c0 := v[0]
	if !((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z')) {
		return false
	}
	for i := 1; i < len(v); i++ {
		c := v[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Parse reads a Kubernetes YAML manifest snapshot without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads absPath with bounded size/line/depth/event caps and
// emits normalized model.EventK8sManifest records.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	emitted := 0
	cov := &model.ParseCoverage{EmittedEvents: &emitted}
	if st.Size() == 0 {
		return parsers.ParseResult{Coverage: cov}, nil
	}
	if st.Size() > maxFileBytes {
		cov.LimitReached = true
		return parsers.ParseResult{Coverage: cov}, ErrTooLarge
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{Coverage: cov}, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return parsers.ParseResult{Coverage: cov}, err
	}
	if len(data) > maxFileBytes {
		cov.LimitReached = true
		return parsers.ParseResult{Coverage: cov}, ErrTooLarge
	}
	if bytes.IndexByte(data, 0x00) >= 0 {
		cov.RecordsFailed++
		return parsers.ParseResult{Coverage: cov}, fmt.Errorf("%w: binary NUL byte detected", ErrInvalidYAML)
	}

	filePathLabel := strings.ReplaceAll(strings.TrimSpace(ctx.EvidencePath), `\`, "/")
	if filePathLabel == "" {
		filePathLabel = filepath.Base(absPath)
	}

	docResults, lineLimitReached := parseYAMLDocuments(data)
	if lineLimitReached {
		cov.LimitReached = true
	}

	var res parsers.ParseResult
	res.Coverage = cov

	emitItem := func(obj map[string]any, fallbackKind, fallbackAPI, srcRef string) {
		cov.RecordsRead++
		if obj == nil {
			cov.Unmapped++
			return
		}
		ev, raw, ok := normalizeK8sObject(obj, fallbackKind, fallbackAPI, filePathLabel, srcRef)
		if !ok {
			cov.Unmapped++
			return
		}
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, raw)
		cov.Mapped++
		emitted++
		if ev.Timestamp.IsZero() {
			cov.Undated++
		}
	}

	for docIdx, doc := range docResults {
		if emitted >= maxEvents {
			cov.LimitReached = true
			break
		}
		if doc.depthExceeded {
			cov.LimitReached = true
		}
		if doc.err != nil {
			cov.RecordsFailed++
			continue
		}

		// Support top-level YAML sequence of Kubernetes objects.
		if topSlice := asSlice(doc.val); topSlice != nil {
			for itemIdx, elem := range topSlice {
				if emitted >= maxEvents {
					cov.LimitReached = true
					break
				}
				srcRef := fmt.Sprintf("doc:%d:item:%d", docIdx+1, itemIdx+1)
				emitItem(asMap(elem), "", "", srcRef)
			}
			continue
		}

		rootMap := asMap(doc.val)
		if rootMap == nil {
			if doc.val != nil {
				cov.RecordsRead++
				cov.Unmapped++
			}
			continue
		}

		// Check whether this document is a List / *List wrapper containing items.
		rootKind := strings.TrimSpace(strVal(rootMap["kind"]))
		rootAPI := strings.TrimSpace(strVal(rootMap["apiVersion"]))
		if isListObject(rootKind, rootMap) {
			items := asSlice(rootMap["items"])
			inferredKind := ""
			if strings.HasSuffix(rootKind, "List") && rootKind != "List" {
				inferredKind = strings.TrimSuffix(rootKind, "List")
			}
			for itemIdx, elem := range items {
				if emitted >= maxEvents {
					cov.LimitReached = true
					break
				}
				srcRef := fmt.Sprintf("doc:%d:item:%d", docIdx+1, itemIdx+1)
				emitItem(asMap(elem), inferredKind, rootAPI, srcRef)
			}
			continue
		}

		srcRef := fmt.Sprintf("doc:%d", docIdx+1)
		emitItem(rootMap, "", "", srcRef)
	}

	if len(res.Events) == 0 && cov.RecordsFailed > 0 && cov.RecordsRead == 0 {
		return res, ErrInvalidYAML
	}

	return res, nil
}

func isListObject(kind string, m map[string]any) bool {
	if _, hasItems := m["items"]; !hasItems {
		return false
	}
	if kind == "" || kind == "List" || strings.HasSuffix(kind, "List") {
		return true
	}
	return false
}

// normalizeK8sObject converts one parsed Kubernetes resource map into a
// normalized model.EventK8sManifest and a secret-safe model.RawEvidence.
func normalizeK8sObject(obj map[string]any, fallbackKind, fallbackAPI, filePathLabel, srcRef string) (model.Event, model.RawEvidence, bool) {
	kind := strings.TrimSpace(strVal(obj["kind"]))
	if kind == "" {
		kind = fallbackKind
	}
	apiVersion := strings.TrimSpace(strVal(obj["apiVersion"]))
	if apiVersion == "" {
		apiVersion = fallbackAPI
	}
	if kind == "" && apiVersion == "" {
		return model.Event{}, model.RawEvidence{}, false
	}

	meta := asMap(obj["metadata"])
	name := strings.TrimSpace(strVal(mapGet(meta, "name")))
	namespace := strings.TrimSpace(strVal(mapGet(meta, "namespace")))
	if namespace == "" && !isClusterScopedKind(kind) {
		namespace = "default"
	}

	ts := parseK8sTimestamp(strVal(mapGet(meta, "creationTimestamp")))

	host := "k8s:cluster"
	if namespace != "" {
		host = "k8s:" + namespace
	}

	extra := make(map[string]string, 16)
	setExtra(extra, "k8s_kind", kind)
	setExtra(extra, "k8s_name", name)
	setExtra(extra, "k8s_namespace", namespace)
	setExtra(extra, "k8s_api_version", apiVersion)

	rawSummary := map[string]any{
		"apiVersion": apiVersion,
		"kind":       kind,
		"metadata":   sanitizedMetadataSummary(meta, name, namespace),
	}

	var commandLine string

	switch {
	case isWorkloadKind(kind):
		podSpec := locatePodSpec(kind, obj)
		if podSpec != nil {
			commandLine = extractWorkloadAttributes(podSpec, extra, rawSummary)
		}

	case kind == "Role" || kind == "ClusterRole":
		extractRBACRoleAttributes(obj, extra, rawSummary)

	case kind == "RoleBinding" || kind == "ClusterRoleBinding":
		extractRBACBindingAttributes(obj, extra, rawSummary)

	case kind == "Secret":
		extractSecretMetadata(obj, extra, rawSummary)

	case kind == "ConfigMap":
		extractConfigMapMetadata(obj, extra, rawSummary)

	case kind == "ServiceAccount":
		if v, ok := explicitBool(obj["automountServiceAccountToken"]); ok {
			extra["automount_sa_token"] = strconv.FormatBool(v)
			rawSummary["automountServiceAccountToken"] = v
		}

	case kind == "Service":
		if spec := asMap(obj["spec"]); spec != nil {
			if svcType := strings.TrimSpace(strVal(spec["type"])); svcType != "" {
				setExtra(extra, "service_type", svcType)
				rawSummary["serviceType"] = svcType
			}
		}
	}

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		EventType:       model.EventK8sManifest,
		Provider:        providerName,
		CommandLine:     commandLine,
		FilePath:        filePathLabel,
		ArtifactType:    model.ArtifactK8sManifest,
		SourceReference: srcRef,
		Parser:          parserName,
		Confidence:      1.0,
		Extra:           extra,
	}

	rawJSON, err := json.Marshal(rawSummary)
	rawStr := "{}"
	if err == nil {
		rawStr = clipUTF8(string(rawJSON), maxRawBytes)
	}

	rawEv := model.RawEvidence{
		SourceReference: srcRef,
		Raw:             rawStr,
	}

	return ev, rawEv, true
}

func isClusterScopedKind(kind string) bool {
	_, ok := clusterScopedKinds[kind]
	return ok
}

func isWorkloadKind(kind string) bool {
	_, ok := workloadKinds[kind]
	return ok
}

func sanitizedMetadataSummary(meta map[string]any, name, namespace string) map[string]any {
	out := make(map[string]any, 4)
	if name != "" {
		out["name"] = name
	}
	if namespace != "" {
		out["namespace"] = namespace
	}
	if ts := strings.TrimSpace(strVal(mapGet(meta, "creationTimestamp"))); ts != "" {
		out["creationTimestamp"] = ts
	}
	if uid := strings.TrimSpace(strVal(mapGet(meta, "uid"))); uid != "" {
		out["uid"] = uid
	}
	return out
}

func parseK8sTimestamp(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "null") {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func locatePodSpec(kind string, obj map[string]any) map[string]any {
	spec := asMap(obj["spec"])
	if spec == nil {
		return nil
	}
	switch kind {
	case "Pod":
		return spec
	case "CronJob":
		if jt := asMap(spec["jobTemplate"]); jt != nil {
			if jtSpec := asMap(jt["spec"]); jtSpec != nil {
				if tpl := asMap(jtSpec["template"]); tpl != nil {
					return asMap(tpl["spec"])
				}
			}
		}
		return nil
	default:
		// Deployment, DaemonSet, StatefulSet, ReplicaSet, Job, ReplicationController
		if tpl := asMap(spec["template"]); tpl != nil {
			return asMap(tpl["spec"])
		}
		return nil
	}
}

func extractWorkloadAttributes(podSpec map[string]any, extra map[string]string, rawSummary map[string]any) string {
	sa := strings.TrimSpace(strVal(podSpec["serviceAccountName"]))
	if sa == "" {
		sa = strings.TrimSpace(strVal(podSpec["serviceAccount"]))
	}
	setExtra(extra, "service_account", sa)

	if v, ok := explicitBool(podSpec["automountServiceAccountToken"]); ok {
		extra["automount_sa_token"] = strconv.FormatBool(v)
	}

	nodeName := strings.TrimSpace(strVal(podSpec["nodeName"]))
	setExtra(extra, "node_name", nodeName)

	if boolVal(podSpec["hostPID"]) {
		extra["pod_host_pid"] = "true"
	}
	if boolVal(podSpec["hostNetwork"]) {
		extra["pod_host_network"] = "true"
	}
	if boolVal(podSpec["hostIPC"]) {
		extra["pod_host_ipc"] = "true"
	}

	var (
		privileged      bool
		allowPrivEsc    bool
		runAsRoot       bool
		caps            = newOrderedSet(maxJoinedItems)
		images          = newOrderedSet(maxJoinedItems)
		containerNames  = newOrderedSet(maxJoinedItems)
		envNames        = newOrderedSet(maxJoinedItems)
		hostPaths       = newOrderedSet(maxJoinedItems)
		cmdParts        []string
	)

	if podSC := asMap(podSpec["securityContext"]); podSC != nil {
		if isExplicitZero(podSC["runAsUser"]) {
			runAsRoot = true
		}
	}

	inspectContainerList := func(list []any) {
		for _, elem := range list {
			cm := asMap(elem)
			if cm == nil {
				continue
			}
			if cname := strings.TrimSpace(strVal(cm["name"])); cname != "" {
				containerNames.add(cname)
			}
			if img := strings.TrimSpace(strVal(cm["image"])); img != "" {
				images.add(img)
			}

			if sc := asMap(cm["securityContext"]); sc != nil {
				if boolVal(sc["privileged"]) {
					privileged = true
				}
				if v, ok := explicitBool(sc["allowPrivilegeEscalation"]); ok && v {
					allowPrivEsc = true
				}
				if isExplicitZero(sc["runAsUser"]) {
					runAsRoot = true
				}
				if capMap := asMap(sc["capabilities"]); capMap != nil {
					for _, capElem := range asSlice(capMap["add"]) {
						if c := strings.TrimSpace(strVal(capElem)); c != "" {
							caps.add(c)
						}
					}
				}
			}

			// Extract env variable NAMES only — never values!
			for _, envElem := range asSlice(cm["env"]) {
				em := asMap(envElem)
				if em == nil {
					continue
				}
				if en := strings.TrimSpace(strVal(em["name"])); en != "" {
					envNames.add(en)
				}
			}

			// Collect container command + args preview.
			var tokens []string
			for _, tok := range asSlice(cm["command"]) {
				if s := strings.TrimSpace(strVal(tok)); s != "" {
					tokens = append(tokens, s)
				}
			}
			for _, tok := range asSlice(cm["args"]) {
				if s := strings.TrimSpace(strVal(tok)); s != "" {
					tokens = append(tokens, s)
				}
			}
			if len(tokens) > 0 {
				cmdParts = append(cmdParts, strings.Join(tokens, " "))
			}
		}
	}

	inspectContainerList(asSlice(podSpec["containers"]))
	inspectContainerList(asSlice(podSpec["initContainers"]))
	inspectContainerList(asSlice(podSpec["ephemeralContainers"]))

	for _, volElem := range asSlice(podSpec["volumes"]) {
		vm := asMap(volElem)
		if vm == nil {
			continue
		}
		if hp := asMap(vm["hostPath"]); hp != nil {
			if p := strings.TrimSpace(strVal(hp["path"])); p != "" {
				hostPaths.add(p)
			}
		}
	}

	if privileged {
		extra["pod_privileged"] = "true"
	}
	if allowPrivEsc {
		extra["allow_privilege_escalation"] = "true"
	}
	if runAsRoot {
		extra["run_as_root"] = "true"
	}

	setExtra(extra, "capabilities_add", clipUTF8(caps.join(","), maxFieldLen))
	setExtra(extra, "host_paths", clipUTF8(hostPaths.join(","), maxFieldLen))
	setExtra(extra, "images", clipUTF8(images.join(","), maxFieldLen))
	setExtra(extra, "container_names", clipUTF8(containerNames.join(","), maxFieldLen))
	setExtra(extra, "env_names", clipUTF8(envNames.join(","), maxFieldLen))

	var cmdPreview string
	if len(cmdParts) > 0 {
		combined := strings.Join(cmdParts, " ; ")
		cmdPreview = clipUTF8(redactCommandSecrets(combined), maxCmdPreview)
		setExtra(extra, "commands", cmdPreview)
	}

	// Populate sanitized rawSummary for auditable RawEvidence.
	specSummary := make(map[string]any)
	if sa != "" {
		specSummary["serviceAccountName"] = sa
	}
	if v, ok := extra["automount_sa_token"]; ok {
		specSummary["automountServiceAccountToken"] = v == "true"
	}
	if nodeName != "" {
		specSummary["nodeName"] = nodeName
	}
	if extra["pod_host_pid"] == "true" {
		specSummary["hostPID"] = true
	}
	if extra["pod_host_network"] == "true" {
		specSummary["hostNetwork"] = true
	}
	if extra["pod_host_ipc"] == "true" {
		specSummary["hostIPC"] = true
	}
	if privileged {
		specSummary["privileged"] = true
	}
	if allowPrivEsc {
		specSummary["allowPrivilegeEscalation"] = true
	}
	if runAsRoot {
		specSummary["runAsRoot"] = true
	}
	if len(caps.items) > 0 {
		specSummary["capabilitiesAdd"] = caps.items
	}
	if len(hostPaths.items) > 0 {
		specSummary["hostPaths"] = hostPaths.items
	}
	if len(images.items) > 0 {
		specSummary["images"] = images.items
	}
	if len(containerNames.items) > 0 {
		specSummary["containers"] = containerNames.items
	}
	if len(envNames.items) > 0 {
		specSummary["envNames"] = envNames.items
	}
	if cmdPreview != "" {
		specSummary["commands"] = cmdPreview
	}
	rawSummary["podSpec"] = specSummary

	return cmdPreview
}

func extractRBACRoleAttributes(obj map[string]any, extra map[string]string, rawSummary map[string]any) {
	verbs := newOrderedSet(maxJoinedItems)
	resources := newOrderedSet(maxJoinedItems)
	apiGroups := newOrderedSet(maxJoinedItems)
	sensitive := newOrderedSet(maxJoinedItems)
	wildcard := false

	for _, ruleElem := range asSlice(obj["rules"]) {
		rm := asMap(ruleElem)
		if rm == nil {
			continue
		}

		var ruleVerbs []string
		verbSet := make(map[string]bool)
		for _, v := range asSlice(rm["verbs"]) {
			s := strings.TrimSpace(strVal(v))
			if s == "" {
				continue
			}
			ls := strings.ToLower(s)
			verbs.add(s)
			ruleVerbs = append(ruleVerbs, ls)
			verbSet[ls] = true
			if s == "*" {
				wildcard = true
			}
		}

		var ruleResources []string
		resSet := make(map[string]bool)
		for _, r := range asSlice(rm["resources"]) {
			s := strings.TrimSpace(strVal(r))
			if s == "" {
				continue
			}
			ls := strings.ToLower(s)
			resources.add(s)
			ruleResources = append(ruleResources, ls)
			resSet[ls] = true
			if s == "*" {
				wildcard = true
			}
		}

		for _, g := range asSlice(rm["apiGroups"]) {
			s := strings.TrimSpace(strVal(g))
			if s == "" {
				apiGroups.add("core")
			} else {
				apiGroups.add(s)
			}
		}

		// Evaluate sensitive grants for this rule.
		hasAnyVerb := func(candidates ...string) bool {
			if verbSet["*"] {
				return true
			}
			for _, c := range candidates {
				if verbSet[c] {
					return true
				}
			}
			return false
		}

		if verbSet["*"] || resSet["*"] {
			sensitive.add("wildcard:*")
		}
		if verbSet["impersonate"] {
			sensitive.add("impersonate")
		}
		if verbSet["escalate"] {
			sensitive.add("escalate")
		}
		if verbSet["bind"] {
			sensitive.add("bind")
		}

		if resSet["secrets"] && hasAnyVerb("get", "list", "watch") {
			sensitive.add("secrets:get/list/watch")
		}
		if resSet["pods/exec"] && hasAnyVerb("create") {
			sensitive.add("pods/exec:create")
		}
		if resSet["pods/attach"] && hasAnyVerb("create") {
			sensitive.add("pods/attach:create")
		}
		if resSet["pods/portforward"] && hasAnyVerb("create") {
			sensitive.add("pods/portforward:create")
		}
		if resSet["pods/proxy"] && hasAnyVerb("create", "get") {
			sensitive.add("pods/proxy")
		}
		if resSet["nodes/proxy"] && hasAnyVerb("create", "get") {
			sensitive.add("nodes/proxy")
		}
		if resSet["pods"] && hasAnyVerb("create") {
			sensitive.add("pods:create")
		}
		if resSet["clusterrolebindings"] && hasAnyVerb("create", "patch", "update") {
			sensitive.add("clusterrolebindings:create/patch/update")
		}
		if resSet["rolebindings"] && hasAnyVerb("create", "patch", "update") {
			sensitive.add("rolebindings:create/patch/update")
		}
		if resSet["clusterroles"] && hasAnyVerb("create", "patch", "update", "escalate", "bind") {
			sensitive.add("clusterroles:create/patch/update")
		}
		if resSet["roles"] && hasAnyVerb("create", "patch", "update", "escalate", "bind") {
			sensitive.add("roles:create/patch/update")
		}
		if resSet["serviceaccounts/token"] && hasAnyVerb("create") {
			sensitive.add("serviceaccounts/token:create")
		}
		if (resSet["mutatingwebhookconfigurations"] || resSet["validatingwebhookconfigurations"]) && hasAnyVerb("create", "patch", "update") {
			sensitive.add("webhooks:create/patch/update")
		}
		if resSet["certificatesigningrequests/approval"] && hasAnyVerb("update", "patch") {
			sensitive.add("csr/approval:update")
		}

		_ = ruleVerbs
		_ = ruleResources
	}

	setExtra(extra, "rbac_verbs", clipUTF8(verbs.join(","), maxFieldLen))
	setExtra(extra, "rbac_resources", clipUTF8(resources.join(","), maxFieldLen))
	setExtra(extra, "rbac_api_groups", clipUTF8(apiGroups.join(","), maxFieldLen))
	if wildcard {
		extra["rbac_wildcard"] = "true"
	}
	setExtra(extra, "rbac_sensitive_grants", clipUTF8(sensitive.join(","), maxFieldLen))

	rawSummary["rbac"] = map[string]any{
		"verbs":           verbs.items,
		"resources":       resources.items,
		"apiGroups":       apiGroups.items,
		"wildcard":        wildcard,
		"sensitiveGrants": sensitive.items,
	}
}

func extractRBACBindingAttributes(obj map[string]any, extra map[string]string, rawSummary map[string]any) {
	roleRef := asMap(obj["roleRef"])
	refKind := strings.TrimSpace(strVal(mapGet(roleRef, "kind")))
	refName := strings.TrimSpace(strVal(mapGet(roleRef, "name")))
	setExtra(extra, "role_ref_kind", refKind)
	setExtra(extra, "role_ref_name", refName)

	subjects := newOrderedSet(maxJoinedItems)
	hasAnon := false

	for _, subElem := range asSlice(obj["subjects"]) {
		sm := asMap(subElem)
		if sm == nil {
			continue
		}
		skind := strings.TrimSpace(strVal(sm["kind"]))
		sname := strings.TrimSpace(strVal(sm["name"]))
		sns := strings.TrimSpace(strVal(sm["namespace"]))
		if skind == "" && sname == "" {
			continue
		}
		var formatted string
		if sns != "" {
			formatted = fmt.Sprintf("%s:%s/%s", skind, sns, sname)
		} else {
			formatted = fmt.Sprintf("%s:%s", skind, sname)
		}
		subjects.add(formatted)

		lname := strings.ToLower(sname)
		if lname == "system:anonymous" || lname == "system:unauthenticated" {
			hasAnon = true
		}
	}

	setExtra(extra, "subjects", clipUTF8(subjects.join(","), maxFieldLen))
	if hasAnon {
		extra["has_anonymous_subject"] = "true"
	}

	rawSummary["roleRef"] = map[string]any{
		"kind": refKind,
		"name": refName,
	}
	rawSummary["subjects"] = subjects.items
	if hasAnon {
		rawSummary["hasAnonymousSubject"] = true
	}
}

// extractSecretMetadata records ONLY secret type and key names/count.
// Raw data and stringData values are NEVER stored anywhere.
func extractSecretMetadata(obj map[string]any, extra map[string]string, rawSummary map[string]any) {
	secretType := strings.TrimSpace(strVal(obj["type"]))
	setExtra(extra, "secret_type", secretType)

	keys := collectSortedMapKeys(asMap(obj["data"]), asMap(obj["stringData"]))
	extra["data_key_count"] = strconv.Itoa(len(keys))
	bounded := keys
	if len(bounded) > maxDataKeys {
		bounded = bounded[:maxDataKeys]
	}
	setExtra(extra, "data_keys", clipUTF8(strings.Join(bounded, ","), maxFieldLen))

	if secretType != "" {
		rawSummary["type"] = secretType
	}
	rawSummary["dataKeys"] = bounded
	rawSummary["dataKeyCount"] = len(keys)
}

// extractConfigMapMetadata records ONLY key names and count (no raw config dumps).
func extractConfigMapMetadata(obj map[string]any, extra map[string]string, rawSummary map[string]any) {
	keys := collectSortedMapKeys(asMap(obj["data"]), asMap(obj["binaryData"]))
	extra["data_key_count"] = strconv.Itoa(len(keys))
	bounded := keys
	if len(bounded) > maxDataKeys {
		bounded = bounded[:maxDataKeys]
	}
	setExtra(extra, "data_keys", clipUTF8(strings.Join(bounded, ","), maxFieldLen))

	rawSummary["dataKeys"] = bounded
	rawSummary["dataKeyCount"] = len(keys)
}

func collectSortedMapKeys(maps ...map[string]any) []string {
	seen := make(map[string]struct{})
	for _, m := range maps {
		for k := range m {
			if k != "" {
				seen[k] = struct{}{}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func redactCommandSecrets(s string) string {
	if s == "" {
		return ""
	}
	out := rePEMBlock.ReplaceAllString(s, redactedTokenText)
	out = reTruncatedPrivPEM.ReplaceAllString(out, redactedTokenText)
	out = reJWT.ReplaceAllString(out, redactedTokenText)
	out = reBearerToken.ReplaceAllString(out, "${1}"+redactedTokenText)
	out = reBasicAuth.ReplaceAllString(out, "${1}"+redactedTokenText)
	out = reURLCreds.ReplaceAllString(out, "${1}"+redactedTokenText+"${3}")
	out = reInlineSecretEq.ReplaceAllString(out, "${1}"+redactedTokenText)
	out = reFlagSecretSpace.ReplaceAllString(out, "${1}"+redactedTokenText)
	out = reHeaderSecret.ReplaceAllString(out, "${1}"+redactedTokenText)
	return out
}

// ============================================================================
// Self-contained bounded linear YAML parser (zero external dependencies)
// ============================================================================

type yamlDocResult struct {
	val           any
	err           error
	depthExceeded bool
}

type yamlLine struct {
	num    int    // 1-based line number
	indent int    // leading spaces
	raw    string // original line
	text   string // trimmed content after indent & comment stripping
}

type rawDocLine struct {
	num  int
	text string
}

var errDepthExceeded = errors.New("maximum YAML nesting depth exceeded")

func parseYAMLDocuments(data []byte) ([]yamlDocResult, bool) {
	src := string(data)
	src = strings.TrimPrefix(src, "\xef\xbb\xbf")
	src = strings.ReplaceAll(src, "\r\n", "\n")
	src = strings.ReplaceAll(src, "\r", "\n")

	rawLines := strings.Split(src, "\n")
	lineLimitReached := false
	if len(rawLines) > maxYAMLLines {
		rawLines = rawLines[:maxYAMLLines]
		lineLimitReached = true
	}

	var docChunks [][]rawDocLine
	var cur []rawDocLine
	flush := func() {
		if len(cur) > 0 {
			docChunks = append(docChunks, cur)
			cur = nil
		}
	}
	for i, line := range rawLines {
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			trimmed := strings.TrimSpace(line)
			if isDocMarker(trimmed, "---") || isDocMarker(trimmed, "...") {
				flush()
				continue
			}
		}
		cur = append(cur, rawDocLine{num: i + 1, text: line})
	}
	flush()

	var results []yamlDocResult
	for _, chunk := range docChunks {
		lines, err := preprocessYAMLLines(chunk)
		if err != nil {
			results = append(results, yamlDocResult{err: err})
			continue
		}
		if len(lines) == 0 {
			continue
		}
		p := &yamlParser{
			lines:    lines,
			rawByNum: make(map[int]string, len(chunk)),
		}
		for _, rl := range chunk {
			p.rawByNum[rl.num] = rl.text
		}
		val, err := p.parseNode(lines[0].indent, 0)
		if err != nil {
			results = append(results, yamlDocResult{
				err:           err,
				depthExceeded: errors.Is(err, errDepthExceeded),
			})
			continue
		}
		if p.pos < len(p.lines) {
			results = append(results, yamlDocResult{
				err: fmt.Errorf("line %d: unexpected trailing content", p.lines[p.pos].num),
			})
			continue
		}
		results = append(results, yamlDocResult{val: val})
	}
	return results, lineLimitReached
}

func isDocMarker(trimmed, marker string) bool {
	if trimmed == marker {
		return true
	}
	if !strings.HasPrefix(trimmed, marker) {
		return false
	}
	rest := strings.TrimSpace(trimmed[len(marker):])
	return rest == "" || strings.HasPrefix(rest, "#")
}

func preprocessYAMLLines(chunk []rawDocLine) ([]yamlLine, error) {
	var out []yamlLine
	inBlock := false
	blockParentIndent := -1

	for i := 0; i < len(chunk); i++ {
		rl := chunk[i]
		indent := 0
		for indent < len(rl.text) && rl.text[indent] == ' ' {
			indent++
		}

		if inBlock {
			if strings.TrimSpace(rl.text) == "" {
				continue
			}
			if indent > blockParentIndent {
				out = append(out, yamlLine{
					num:    rl.num,
					indent: indent,
					raw:    rl.text,
					text:   rl.text[indent:],
				})
				continue
			}
			inBlock = false
			blockParentIndent = -1
		}

		if indent < len(rl.text) && rl.text[indent] == '\t' {
			if strings.TrimSpace(rl.text) != "" {
				return nil, fmt.Errorf("line %d: tabs are not allowed for indentation", rl.num)
			}
			continue
		}

		body := rl.text[indent:]
		if strings.TrimSpace(body) == "" || strings.HasPrefix(body, "#") {
			continue
		}
		if indent == 0 && strings.HasPrefix(body, "%") {
			// Skip YAML directives (%YAML, %TAG).
			continue
		}

		stripped, newIdx, err := scanLogicalLine(chunk, i, body)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", rl.num, err)
		}
		i = newIdx
		stripped = strings.TrimRight(stripped, " \t")
		if stripped == "" {
			continue
		}

		out = append(out, yamlLine{
			num:    rl.num,
			indent: indent,
			raw:    rl.text,
			text:   stripped,
		})

		if parentInd, ok := opensBlockScalar(indent, stripped); ok {
			inBlock = true
			blockParentIndent = parentInd
		}
	}
	return out, nil
}

// scanLogicalLine strips unquoted inline comments and joins continuation lines
// when a quoted scalar or flow collection ([...] / {...}) spans multiple lines.
func scanLogicalLine(chunk []rawDocLine, startIdx int, firstBody string) (string, int, error) {
	var b strings.Builder
	inSingle := false
	inDouble := false
	depthBracket := 0
	depthBrace := 0

	scanSegment := func(seg string, capBytes int) {
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if inSingle {
				if c == '\'' {
					if i+1 < len(seg) && seg[i+1] == '\'' {
						if b.Len()+2 <= capBytes {
							b.WriteString("''")
						}
						i++
						continue
					}
					inSingle = false
					// Always preserve the closing single quote even if truncated.
					b.WriteByte('\'')
					continue
				}
				if b.Len() < capBytes {
					b.WriteByte(c)
				}
				continue
			}
			if inDouble {
				if c == '\\' {
					if i+1 < len(seg) {
						if b.Len()+2 <= capBytes {
							b.WriteByte(c)
							b.WriteByte(seg[i+1])
						}
						i++
						continue
					}
					continue
				}
				if c == '"' {
					inDouble = false
					// Always preserve the closing double quote even if truncated.
					b.WriteByte('"')
					continue
				}
				if b.Len() < capBytes {
					b.WriteByte(c)
				}
				continue
			}
			switch c {
			case '\'':
				if isQuoteStartBoundary(seg, i) {
					inSingle = true
				}
				if b.Len() < capBytes {
					b.WriteByte(c)
				}
			case '"':
				if isQuoteStartBoundary(seg, i) {
					inDouble = true
				}
				if b.Len() < capBytes {
					b.WriteByte(c)
				}
			case '[':
				depthBracket++
				if b.Len() < capBytes {
					b.WriteByte(c)
				}
			case ']':
				if depthBracket > 0 {
					depthBracket--
				}
				if b.Len() < capBytes {
					b.WriteByte(c)
				}
			case '{':
				depthBrace++
				if b.Len() < capBytes {
					b.WriteByte(c)
				}
			case '}':
				if depthBrace > 0 {
					depthBrace--
				}
				if b.Len() < capBytes {
					b.WriteByte(c)
				}
			case '#':
				if i == 0 || seg[i-1] == ' ' || seg[i-1] == '\t' {
					return
				}
				if b.Len() < capBytes {
					b.WriteByte(c)
				}
			default:
				if b.Len() < capBytes {
					b.WriteByte(c)
				}
			}
		}
	}

	capLimit := maxScalarBytes
	if strings.ContainsAny(firstBody, "[{") {
		capLimit = maxFlowBytes
	}
	scanSegment(firstBody, capLimit)

	idx := startIdx
	joined := 0
	for (inSingle || inDouble || depthBracket > 0 || depthBrace > 0) && idx+1 < len(chunk) && joined < maxFlowJoinLines {
		idx++
		joined++
		nextLine := strings.TrimLeft(chunk[idx].text, " \t")
		if inSingle || inDouble {
			if nextLine == "" {
				if b.Len() < capLimit {
					b.WriteByte('\n')
				}
				continue
			}
			if b.Len() < capLimit {
				b.WriteByte(' ')
			}
			scanSegment(nextLine, capLimit)
		} else {
			if nextLine == "" || strings.HasPrefix(nextLine, "#") {
				continue
			}
			if b.Len() < maxFlowBytes {
				b.WriteByte(' ')
			}
			scanSegment(nextLine, maxFlowBytes)
		}
	}

	if inSingle {
		return "", idx, errors.New("unterminated single-quoted string")
	}
	if inDouble {
		return "", idx, errors.New("unterminated double-quoted string")
	}
	if depthBracket != 0 || depthBrace != 0 {
		return "", idx, errors.New("unbalanced flow brackets or braces")
	}
	return b.String(), idx, nil
}

func opensBlockScalar(lineIndent int, stripped string) (int, bool) {
	if isSequenceLine(stripped) && len(stripped) > 2 {
		afterDash := stripped[2:]
		extraSpaces := 0
		for extraSpaces < len(afterDash) && afterDash[extraSpaces] == ' ' {
			extraSpaces++
		}
		rest := afterDash[extraSpaces:]
		if _, _, ok := blockScalarStyle(stripYAMLTag(rest)); ok {
			return lineIndent, true
		}
		if _, valStr, isMap, err := splitMappingLine(rest, false); err == nil && isMap {
			if _, _, ok := blockScalarStyle(stripYAMLTag(valStr)); ok {
				return lineIndent + 2 + extraSpaces, true
			}
		}
		return -1, false
	}
	if _, valStr, isMap, err := splitMappingLine(stripped, false); err == nil && isMap {
		if _, _, ok := blockScalarStyle(stripYAMLTag(valStr)); ok {
			return lineIndent, true
		}
	}
	return -1, false
}

func isQuoteStartBoundary(s string, i int) bool {
	if i == 0 {
		return true
	}
	switch s[i-1] {
	case ' ', '\t', '[', '{', ',', ':':
		return true
	}
	return false
}

type yamlParser struct {
	lines    []yamlLine
	pos      int
	rawByNum map[int]string
}

func (p *yamlParser) parseNode(minIndent, depth int) (any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: %w (%d)", p.currentLineNum(), errDepthExceeded, maxYAMLDepth)
	}
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	cur := p.lines[p.pos]
	if cur.indent < minIndent {
		return nil, nil
	}
	if isSequenceLine(cur.text) {
		return p.parseSequence(cur.indent, depth+1)
	}
	if _, _, ok, err := splitMappingLine(cur.text, false); err != nil {
		return nil, fmt.Errorf("line %d: %w", cur.num, err)
	} else if ok {
		return p.parseMapping(cur.indent, depth+1)
	}
	p.pos++
	return parseYAMLScalarOrFlow(cur.text, cur.num, depth+1)
}

func (p *yamlParser) currentLineNum() int {
	if p.pos < len(p.lines) {
		return p.lines[p.pos].num
	}
	if len(p.lines) > 0 {
		return p.lines[len(p.lines)-1].num
	}
	return 0
}

func isSequenceLine(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func (p *yamlParser) parseSequence(seqIndent, depth int) ([]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: %w (%d)", p.currentLineNum(), errDepthExceeded, maxYAMLDepth)
	}
	var out []any
	for p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.indent < seqIndent {
			break
		}
		if cur.indent > seqIndent {
			return nil, fmt.Errorf("line %d: unexpected indentation %d (expected %d)", cur.num, cur.indent, seqIndent)
		}
		if !isSequenceLine(cur.text) {
			break
		}
		p.pos++

		if cur.text == "-" {
			if p.pos < len(p.lines) && p.lines[p.pos].indent > seqIndent {
				item, err := p.parseNode(p.lines[p.pos].indent, depth)
				if err != nil {
					return nil, err
				}
				out = append(out, item)
			} else {
				out = append(out, nil)
			}
			continue
		}

		afterDash := cur.text[2:]
		extraSpaces := 0
		for extraSpaces < len(afterDash) && afterDash[extraSpaces] == ' ' {
			extraSpaces++
		}
		rest := afterDash[extraSpaces:]
		contentIndent := seqIndent + 2 + extraSpaces

		// Block scalar directly as sequence item: "- |"
		if style, expIndent, ok := blockScalarStyle(stripYAMLTag(rest)); ok {
			val := p.consumeBlockScalar(cur.num, seqIndent, style, expIndent)
			out = append(out, val)
			continue
		}

		// Inline mapping item starting on the same line: "- apiVersion: v1"
		key, valStr, isMap, err := splitMappingLine(rest, false)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", cur.num, err)
		}
		if isMap {
			if depth+1 > maxYAMLDepth {
				return nil, fmt.Errorf("line %d: %w (%d)", cur.num, errDepthExceeded, maxYAMLDepth)
			}
			m := make(map[string]any)
			v, err := p.parseMappingValue(cur.num, contentIndent, valStr, depth+1)
			if err != nil {
				return nil, err
			}
			m[key] = v
			if err := p.parseMappingInto(m, contentIndent, depth+1); err != nil {
				return nil, err
			}
			out = append(out, m)
			continue
		}

		// Plain scalar that may continue across indented lines.
		if isPlainScalarStart(rest) {
			rest = p.consumePlainContinuation(rest, seqIndent)
		}

		item, err := parseYAMLScalarOrFlow(rest, cur.num, depth)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, nil
}

func (p *yamlParser) parseMapping(mapIndent, depth int) (map[string]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: %w (%d)", p.currentLineNum(), errDepthExceeded, maxYAMLDepth)
	}
	m := make(map[string]any)
	if err := p.parseMappingInto(m, mapIndent, depth); err != nil {
		return nil, err
	}
	return m, nil
}

func (p *yamlParser) parseMappingInto(m map[string]any, mapIndent, depth int) error {
	for p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.indent < mapIndent {
			break
		}
		if cur.indent > mapIndent {
			return fmt.Errorf("line %d: unexpected indentation %d (expected %d)", cur.num, cur.indent, mapIndent)
		}
		if isSequenceLine(cur.text) {
			break
		}
		key, valStr, ok, err := splitMappingLine(cur.text, false)
		if err != nil {
			return fmt.Errorf("line %d: %w", cur.num, err)
		}
		if !ok {
			return fmt.Errorf("line %d: expected mapping entry 'key: value', got %q", cur.num, clipUTF8(cur.text, 64))
		}
		p.pos++
		v, err := p.parseMappingValue(cur.num, mapIndent, valStr, depth)
		if err != nil {
			return err
		}
		m[key] = v
	}
	return nil
}

func (p *yamlParser) parseMappingValue(lineNum, keyIndent int, valStr string, depth int) (any, error) {
	cleaned := stripYAMLTag(valStr)
	if style, expIndent, ok := blockScalarStyle(cleaned); ok {
		return p.consumeBlockScalar(lineNum, keyIndent, style, expIndent), nil
	}
	if cleaned != "" {
		if isPlainScalarStart(cleaned) {
			cleaned = p.consumePlainContinuation(cleaned, keyIndent)
		}
		return parseYAMLScalarOrFlow(cleaned, lineNum, depth)
	}
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	next := p.lines[p.pos]
	if next.indent > keyIndent {
		return p.parseNode(next.indent, depth)
	}
	if next.indent == keyIndent && isSequenceLine(next.text) {
		return p.parseSequence(next.indent, depth+1)
	}
	return nil, nil
}

func isPlainScalarStart(s string) bool {
	if s == "" {
		return false
	}
	switch s[0] {
	case '[', '{', '"', '\'':
		return false
	}
	return true
}

func (p *yamlParser) consumePlainContinuation(first string, parentIndent int) string {
	if p.pos >= len(p.lines) || p.lines[p.pos].indent <= parentIndent {
		return first
	}
	var b strings.Builder
	b.WriteString(clipUTF8(first, maxScalarBytes))
	for p.pos < len(p.lines) && p.lines[p.pos].indent > parentIndent {
		if b.Len() < maxScalarBytes {
			b.WriteByte(' ')
			rem := maxScalarBytes - b.Len()
			b.WriteString(clipUTF8(p.lines[p.pos].text, rem))
		}
		p.pos++
	}
	return b.String()
}

func stripYAMLTag(s string) string {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "!!") {
		return s
	}
	sp := strings.IndexAny(s, " \t")
	if sp < 0 {
		return ""
	}
	return strings.TrimSpace(s[sp+1:])
}

type blockScalarKind int

const (
	blockScalarNone blockScalarKind = iota
	blockScalarLiteral
	blockScalarLiteralStrip
	blockScalarLiteralKeep
	blockScalarFolded
	blockScalarFoldedStrip
	blockScalarFoldedKeep
)

func blockScalarStyle(valStr string) (blockScalarKind, int, bool) {
	if valStr == "" {
		return blockScalarNone, 0, false
	}
	if valStr[0] != '|' && valStr[0] != '>' {
		return blockScalarNone, 0, false
	}
	folded := valStr[0] == '>'
	rest := valStr[1:]
	chomp := byte(0) // 0=clip, '-'=strip, '+'=keep
	expIndent := 0
	for i := 0; i < len(rest); i++ {
		c := rest[i]
		if (c == '-' || c == '+') && chomp == 0 {
			chomp = c
		} else if c >= '1' && c <= '9' && expIndent == 0 {
			expIndent = int(c - '0')
		} else {
			return blockScalarNone, 0, false
		}
	}
	if folded {
		switch chomp {
		case '-':
			return blockScalarFoldedStrip, expIndent, true
		case '+':
			return blockScalarFoldedKeep, expIndent, true
		default:
			return blockScalarFolded, expIndent, true
		}
	}
	switch chomp {
	case '-':
		return blockScalarLiteralStrip, expIndent, true
	case '+':
		return blockScalarLiteralKeep, expIndent, true
	default:
		return blockScalarLiteral, expIndent, true
	}
}

func (p *yamlParser) consumeBlockScalar(headerLineNum, parentIndent int, style blockScalarKind, explicitIndent int) string {
	startPos := p.pos
	for p.pos < len(p.lines) && p.lines[p.pos].indent > parentIndent {
		p.pos++
	}
	if p.pos == startPos {
		return ""
	}
	lastLineNum := p.lines[p.pos-1].num

	blockIndent := -1
	if explicitIndent > 0 {
		blockIndent = parentIndent + explicitIndent
	}

	var blockLines []string
	totalBytes := 0
	for ln := headerLineNum + 1; ln <= lastLineNum; ln++ {
		raw, ok := p.rawByNum[ln]
		if !ok {
			continue
		}
		if strings.TrimSpace(raw) == "" {
			if blockIndent >= 0 && totalBytes < maxScalarBytes {
				blockLines = append(blockLines, "")
				totalBytes++
			}
			continue
		}
		ind := 0
		for ind < len(raw) && raw[ind] == ' ' {
			ind++
		}
		if ind <= parentIndent {
			break
		}
		if blockIndent < 0 {
			blockIndent = ind
		}
		if totalBytes >= maxScalarBytes {
			continue
		}
		var content string
		if ind >= blockIndent {
			content = raw[blockIndent:]
		} else {
			content = strings.TrimLeft(raw, " ")
		}
		rem := maxScalarBytes - totalBytes
		if len(content) > rem {
			content = clipUTF8(content, rem)
		}
		blockLines = append(blockLines, content)
		totalBytes += len(content) + 1
	}

	for len(blockLines) > 0 && blockLines[len(blockLines)-1] == "" {
		blockLines = blockLines[:len(blockLines)-1]
	}
	if len(blockLines) == 0 {
		return ""
	}

	var out string
	if style == blockScalarFolded || style == blockScalarFoldedStrip || style == blockScalarFoldedKeep {
		var b strings.Builder
		for i, l := range blockLines {
			if i > 0 {
				if l == "" || blockLines[i-1] == "" {
					b.WriteByte('\n')
				} else {
					b.WriteByte(' ')
				}
			}
			b.WriteString(l)
		}
		out = b.String()
	} else {
		out = strings.Join(blockLines, "\n")
	}
	if style == blockScalarLiteral || style == blockScalarFolded || style == blockScalarLiteralKeep || style == blockScalarFoldedKeep {
		out += "\n"
	}
	return out
}

func splitMappingLine(text string, flowContext bool) (string, string, bool, error) {
	if text == "" {
		return "", "", false, nil
	}
	if text[0] == '"' || text[0] == '\'' {
		quote := text[0]
		end := findClosingQuote(text, quote)
		if end < 0 {
			return "", "", false, errors.New("unterminated quoted key")
		}
		rest := strings.TrimLeft(text[end+1:], " \t")
		if !strings.HasPrefix(rest, ":") {
			return "", "", false, nil
		}
		afterColon := rest[1:]
		if !flowContext && afterColon != "" && afterColon[0] != ' ' && afterColon[0] != '\t' {
			return "", "", false, nil
		}
		key, err := unquoteYAMLString(text[:end+1])
		if err != nil {
			return "", "", false, err
		}
		return key, strings.TrimSpace(afterColon), true, nil
	}

	if text[0] == '[' || text[0] == '{' {
		return "", "", false, nil
	}

	inSingle := false
	inDouble := false
	for i := 0; i < len(text); i++ {
		c := text[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(text) && text[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			if isQuoteStartBoundary(text, i) {
				inSingle = true
			}
		case '"':
			if isQuoteStartBoundary(text, i) {
				inDouble = true
			}
		case ':':
			if i+1 == len(text) || text[i+1] == ' ' || text[i+1] == '\t' {
				key := strings.TrimSpace(text[:i])
				if key == "" {
					return "", "", false, errors.New("empty mapping key")
				}
				val := strings.TrimSpace(text[i+1:])
				return key, val, true, nil
			}
		}
	}
	return "", "", false, nil
}

func parseYAMLScalarOrFlow(s string, lineNum, depth int) (any, error) {
	s = stripYAMLTag(s)
	if s == "" {
		return nil, nil
	}
	if s[0] == '[' {
		return parseFlowList(s, lineNum, depth+1)
	}
	if s[0] == '{' {
		return parseFlowMap(s, lineNum, depth+1)
	}
	return parseYAMLScalar(s, lineNum)
}

func parseFlowList(s string, lineNum, depth int) ([]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: %w (%d)", lineNum, errDepthExceeded, maxYAMLDepth)
	}
	if len(s) < 2 || s[0] != '[' || s[len(s)-1] != ']' {
		return nil, fmt.Errorf("line %d: unterminated flow list", lineNum)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []any{}, nil
	}
	parts, err := splitFlowItems(inner, lineNum)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(parts))
	for i, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			if i == len(parts)-1 {
				// Tolerate trailing comma in flow lists.
				continue
			}
			return nil, fmt.Errorf("line %d: empty element in flow list", lineNum)
		}
		v, err := parseYAMLScalarOrFlow(part, lineNum, depth)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func parseFlowMap(s string, lineNum, depth int) (map[string]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("line %d: %w (%d)", lineNum, errDepthExceeded, maxYAMLDepth)
	}
	if len(s) < 2 || s[0] != '{' || s[len(s)-1] != '}' {
		return nil, fmt.Errorf("line %d: unterminated flow mapping", lineNum)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	out := make(map[string]any)
	if inner == "" {
		return out, nil
	}
	parts, err := splitFlowItems(inner, lineNum)
	if err != nil {
		return nil, err
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, valStr, ok, err := splitMappingLine(part, true)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if !ok {
			return nil, fmt.Errorf("line %d: invalid flow mapping entry", lineNum)
		}
		v, err := parseYAMLScalarOrFlow(valStr, lineNum, depth)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func splitFlowItems(s string, lineNum int) ([]string, error) {
	var parts []string
	start := 0
	depthBracket := 0
	depthBrace := 0
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inSingle {
			if c == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			if isQuoteStartBoundary(s, i) {
				inSingle = true
			}
		case '"':
			if isQuoteStartBoundary(s, i) {
				inDouble = true
			}
		case '[':
			depthBracket++
		case ']':
			depthBracket--
			if depthBracket < 0 {
				return nil, fmt.Errorf("line %d: unexpected ']'", lineNum)
			}
		case '{':
			depthBrace++
		case '}':
			depthBrace--
			if depthBrace < 0 {
				return nil, fmt.Errorf("line %d: unexpected '}'", lineNum)
			}
		case ',':
			if depthBracket == 0 && depthBrace == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	if inSingle || inDouble || depthBracket != 0 || depthBrace != 0 {
		return nil, fmt.Errorf("line %d: unbalanced quotes or brackets in flow collection", lineNum)
	}
	parts = append(parts, s[start:])
	return parts, nil
}

func parseYAMLScalar(s string, lineNum int) (any, error) {
	if s == "" {
		return nil, nil
	}
	if s[0] == '"' || s[0] == '\'' {
		end := findClosingQuote(s, s[0])
		if end == len(s)-1 {
			v, err := unquoteYAMLString(s)
			if err != nil {
				return nil, fmt.Errorf("line %d: %w", lineNum, err)
			}
			return clipUTF8(v, maxScalarBytes), nil
		}
		return nil, fmt.Errorf("line %d: invalid quoted scalar", lineNum)
	}
	switch strings.ToLower(s) {
	case "null", "~":
		return nil, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	if isPlainDecimalInt(s) {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			return n, nil
		}
	}
	return clipUTF8(s, maxScalarBytes), nil
}

func isPlainDecimalInt(s string) bool {
	if s == "" {
		return false
	}
	start := 0
	if s[0] == '-' {
		if len(s) == 1 {
			return false
		}
		start = 1
	}
	if len(s)-start > 1 && s[start] == '0' {
		return false
	}
	for i := start; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func findClosingQuote(s string, quote byte) int {
	if len(s) < 2 || s[0] != quote {
		return -1
	}
	if quote == '\'' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				return i
			}
		}
		return -1
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '\\' {
			i++
			continue
		}
		if s[i] == '"' {
			return i
		}
	}
	return -1
}

func unquoteYAMLString(s string) (string, error) {
	if len(s) < 2 {
		return "", errors.New("unterminated quoted string")
	}
	if s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	}
	if s[0] == '"' && s[len(s)-1] == '"' {
		var b strings.Builder
		b.Grow(len(s) - 2)
		inner := s[1 : len(s)-1]
		for i := 0; i < len(inner); i++ {
			if inner[i] != '\\' {
				b.WriteByte(inner[i])
				continue
			}
			if i+1 >= len(inner) {
				return "", errors.New("dangling escape in double-quoted string")
			}
			i++
			switch inner[i] {
			case '"':
				b.WriteByte('"')
			case '\\':
				b.WriteByte('\\')
			case '/':
				b.WriteByte('/')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case '0':
				b.WriteByte(0)
			case 'u':
				if i+4 < len(inner) {
					if r, err := strconv.ParseUint(inner[i+1:i+5], 16, 32); err == nil {
						b.WriteRune(rune(r))
						i += 4
						continue
					}
				}
				b.WriteByte('u')
			case 'x':
				if i+2 < len(inner) {
					if r, err := strconv.ParseUint(inner[i+1:i+3], 16, 8); err == nil {
						b.WriteByte(byte(r))
						i += 2
						continue
					}
				}
				b.WriteByte('x')
			default:
				// Preserve unknown escape char rather than failing a K8s manifest.
				b.WriteByte(inner[i])
			}
		}
		return b.String(), nil
	}
	return "", errors.New("invalid quoted string")
}

// ============================================================================
// Typed extraction helpers
// ============================================================================

type orderedSet struct {
	limit int
	seen  map[string]struct{}
	items []string
}

func newOrderedSet(limit int) *orderedSet {
	return &orderedSet{
		limit: limit,
		seen:  make(map[string]struct{}),
	}
}

func (s *orderedSet) add(v string) {
	if v == "" {
		return
	}
	if _, ok := s.seen[v]; ok {
		return
	}
	if s.limit > 0 && len(s.items) >= s.limit {
		return
	}
	s.seen[v] = struct{}{}
	s.items = append(s.items, v)
}

func (s *orderedSet) join(sep string) string {
	return strings.Join(s.items, sep)
}

func asMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func asSlice(v any) []any {
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func mapGet(m map[string]any, key string) any {
	if m == nil {
		return nil
	}
	return m[key]
}

func strVal(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case int64:
		return strconv.FormatInt(t, 10)
	case int:
		return strconv.Itoa(t)
	case bool:
		return strconv.FormatBool(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(t)
	}
}

func boolVal(v any) bool {
	b, ok := explicitBool(v)
	return ok && b
}

func explicitBool(v any) (bool, bool) {
	switch t := v.(type) {
	case bool:
		return t, true
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "true":
			return true, true
		case "false":
			return false, true
		}
	}
	return false, false
}

func isExplicitZero(v any) bool {
	switch t := v.(type) {
	case int64:
		return t == 0
	case int:
		return t == 0
	case float64:
		return t == 0
	case string:
		return strings.TrimSpace(t) == "0"
	}
	return false
}

func setExtra(extra map[string]string, k, v string) {
	if v != "" {
		extra[k] = v
	}
}

func clipUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
