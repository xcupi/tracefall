// Package velociraptor parses Velociraptor NDJSON collection result files
// (such as results/All Linux.Sys.Pslist.json, All Generic.System.Pstree.json,
// All Linux.Network.Netstat.json, All Linux.Sys.Services.json,
// All Linux.Applications.Docker.Info.json, All Linux.Sys.BashHistory.json,
// All Windows.System.Pslist.json, and All Windows.Network.Netstat.json).
package velociraptor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const parserName = "velociraptor@1"

const (
	maxLineBytes       = 4 << 20 // 4 MiB (Docker.Info / Pstree rows can be large)
	maxMetaFileBytes   = 256 << 10
	maxRawBytes        = 16 << 10
	maxFieldLen        = 4096
	batchEvents        = 256
	batchByteLimit     = 1 << 20
	maxEventsNonStream = 1_000_000
)

var reVeloClientDir = regexp.MustCompile(`^(.+)-(C\.[0-9A-Za-z]+)$`)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentConfirmer, and parsers.StreamingParser.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.StreamingParser  = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactVelociraptor }

// Detect matches JSON/NDJSON files that could be Velociraptor exported results.
// Confirmation against actual Velociraptor schema keys happens strictly in
// ConfirmContent so unrelated JSON files are never claimed.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)
	if !strings.HasSuffix(base, ".json") && !strings.HasSuffix(base, ".jsonl") && !strings.HasSuffix(base, ".ndjson") {
		return false
	}
	// Exclude known non-Velociraptor metadata / package / container files and
	// Velociraptor companion metadata files (consumed via ParseContext/siblings).
	switch base {
	case "metadata.json", "package.json", "package-lock.json", "tsconfig.json",
		"composer.json", "manifest.json", "config.v2.json", "hostconfig.json",
		"volatility.json", "diskimage.json", "memory.json",
		"client_info.json", "collection_context.json", "uploads.json",
		"requests.json", "logs.json", "log.json", "results_index.json":
		return false
	}
	return true
}

var veloIdentityKeys = []string{
	`"FlowId"`, `"ClientId"`, `"Fqdn"`,
}

var veloSchemaKeys = []string{
	`"Pid"`, `"Ppid"`, `"LocalAddr"`, `"Laddr"`, `"RemoteAddr"`, `"Raddr"`,
	`"Unit"`, `"CommandLine"`, `"Container"`, `"Containers"`, `"ContainersRunning"`,
	`"Exe"`, `"Username"`, `"CreatedTime"`, `"CreateTime"`, `"Active"`, `"Sub"`,
	`"ServerVersion"`, `"DockerVersion"`, `"ApiVersion"`, `"HistoryLine"`,
	`"Command"`, `"Line"`, `"CallChain"`, `"Hash"`, `"Status"`, `"State"`,
	`"Description"`, `"OSPath"`, `"FullPath"`, `"Name"`,
}

func hasJSONKey(trimmed, quotedKey string) bool {
	return strings.Contains(trimmed, quotedKey+":") || strings.Contains(trimmed, quotedKey+" :")
}

func hasAnyJSONKey(trimmed string, quotedKeys ...string) bool {
	for _, k := range quotedKeys {
		if hasJSONKey(trimmed, k) {
			return true
		}
	}
	return false
}

// ConfirmContent strictly verifies that header starts with a JSON object line
// matching either:
//  1. A Hunt-level Velociraptor row carrying identity fields ("FlowId",
//     "ClientId", or "Fqdn") combined with known Velociraptor schema keys, OR
//  2. A single-host / per-client Velociraptor artifact row carrying an
//     unmistakable multi-key Velociraptor artifact schema (Pslist/Pstree,
//     Netstat, Services, BashHistory, Docker.Info, or Docker.Version).
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	text := strings.TrimPrefix(string(header), "\xef\xbb\xbf")
	trimmed := strings.TrimSpace(text)
	if !strings.HasPrefix(trimmed, "{") {
		return false
	}
	if hasAnyJSONKey(trimmed, veloIdentityKeys...) {
		return hasAnyJSONKey(trimmed, veloSchemaKeys...)
	}
	// Reject unrelated event/log schemas that might reuse generic keys.
	if hasAnyJSONKey(trimmed, `"EventID"`, `"eventType"`, `"alertId"`, `"manifest_version"`) {
		return false
	}
	// Single-host Pslist / Pstree.
	if hasJSONKey(trimmed, `"Pid"`) && hasAnyJSONKey(trimmed, `"Ppid"`, `"CallChain"`, `"Exe"`, `"CommandLine"`, `"CreatedTime"`, `"CreateTime"`) {
		return true
	}
	// Single-host Netstat.
	if hasJSONKey(trimmed, `"Laddr"`) && hasAnyJSONKey(trimmed, `"Raddr"`, `"Status"`, `"Type"`, `"Pid"`, `"Lport"`) {
		return true
	}
	if hasJSONKey(trimmed, `"Laddr.IP"`) && hasAnyJSONKey(trimmed, `"Raddr.IP"`, `"Status"`, `"Pid"`) {
		return true
	}
	if hasJSONKey(trimmed, `"LocalAddr"`) && hasAnyJSONKey(trimmed, `"RemoteAddr"`, `"LocalPort"`, `"Status"`, `"State"`) {
		return true
	}
	// Single-host Services.
	if hasJSONKey(trimmed, `"Unit"`) && hasAnyJSONKey(trimmed, `"Active"`, `"Sub"`, `"Load"`, `"Description"`) {
		return true
	}
	if hasJSONKey(trimmed, `"ServiceName"`) && hasAnyJSONKey(trimmed, `"PathName"`, `"StartMode"`, `"State"`, `"Status"`) {
		return true
	}
	// Single-host BashHistory.
	if hasAnyJSONKey(trimmed, `"OSPath"`, `"HistoryFile"`) && hasAnyJSONKey(trimmed, `"Command"`, `"HistoryLine"`, `"Line"`) {
		return true
	}
	// Single-host Docker.Info (ServerVersion or ContainersRunning block at start of /info JSON).
	if hasJSONKey(trimmed, `"ServerVersion"`) && hasAnyJSONKey(trimmed, `"Containers"`, `"ContainersRunning"`, `"ContainersStopped"`, `"DockerRootDir"`, `"KernelVersion"`, `"OperatingSystem"`, `"Images"`, `"Name"`) {
		return true
	}
	if hasJSONKey(trimmed, `"ContainersRunning"`) && hasAnyJSONKey(trimmed, `"Containers"`, `"ContainersStopped"`, `"ContainersPaused"`, `"Images"`, `"Driver"`, `"ServerVersion"`) {
		return true
	}
	// Single-host Docker.Version.
	if hasJSONKey(trimmed, `"ApiVersion"`) && hasAnyJSONKey(trimmed, `"Version"`, `"GoVersion"`, `"MinAPIVersion"`, `"Platform"`, `"Os"`, `"Arch"`, `"KernelVersion"`) {
		return true
	}
	if hasJSONKey(trimmed, `"Platform"`) && hasJSONKey(trimmed, `"Components"`) && (hasJSONKey(trimmed, `"Version"`) || strings.Contains(trimmed, "Docker")) {
		return true
	}
	return false
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		if len(out.Events)+len(batch.Events) > maxEventsNonStream {
			return fmt.Errorf("velociraptor: exceeded non-streaming cap of %d events", maxEventsNonStream)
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

// ParseStream streams a Velociraptor NDJSON file in bounded batches. Empty
// 0-byte JSON files return cleanly with zero events and no error.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, emit parsers.RecordSink) (*model.ParseCoverage, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}
	cov := &model.ParseCoverage{}
	if st.Size() == 0 {
		return cov, nil
	}

	// Avoid duplicating events when a Hunt-level results/All <Artifact>.json
	// aggregate file already exists alongside per-client results/<Artifact>.json.
	if hasHuntAggregateSibling(absPath, pc) {
		return cov, nil
	}

	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	hint := inferArtifactHint(pc.EvidencePath, absPath)
	meta := loadCollectionMeta(absPath, pc)
	r := bufio.NewReaderSize(f, 128*1024)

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

	lineNo := 0
	for {
		if err := ctx.Err(); err != nil {
			return cov, err
		}
		line, readErr := readLineBounded(r, maxLineBytes)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return cov, fmt.Errorf("velociraptor: reading line %d: %w", lineNo+1, readErr)
		}
		if line == "" && errors.Is(readErr, io.EOF) {
			break
		}
		lineNo++
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		cov.RecordsRead++
		var row map[string]any
		if err := json.Unmarshal([]byte(trimmed), &row); err != nil || len(row) == 0 {
			cov.RecordsFailed++
			if errors.Is(readErr, io.EOF) {
				break
			}
			continue
		}

		ev, ok := mapRow(row, hint, meta, lineNo)
		if !ok {
			cov.Unmapped++
		} else {
			rawStr := clip(strings.ToValidUTF8(trimmed, "\uFFFD"), maxRawBytes)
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
				if err := flush(); err != nil {
					return cov, err
				}
			}
		}

		if errors.Is(readErr, io.EOF) {
			break
		}
	}

	if err := flush(); err != nil {
		return cov, err
	}
	return cov, nil
}

type artifactKind string

const (
	kindUnknown     artifactKind = ""
	kindPslist      artifactKind = "pslist"
	kindPstree      artifactKind = "pstree"
	kindNetstat     artifactKind = "netstat"
	kindServices    artifactKind = "services"
	kindBashHistory artifactKind = "bash_history"
	kindDocker      artifactKind = "docker_info"
)

func inferArtifactHint(evidencePath, absPath string) artifactKind {
	for _, p := range []string{evidencePath, absPath} {
		base := strings.ToLower(filepath.Base(strings.ReplaceAll(p, `\`, "/")))
		switch {
		case strings.Contains(base, "pstree"):
			return kindPstree
		case strings.Contains(base, "pslist"):
			return kindPslist
		case strings.Contains(base, "netstat"):
			return kindNetstat
		case strings.Contains(base, "services"):
			return kindServices
		case strings.Contains(base, "bashhistory") || strings.Contains(base, "shellhistory") || strings.Contains(base, "zshhistory"):
			return kindBashHistory
		case strings.Contains(base, "docker"):
			return kindDocker
		}
	}
	return kindUnknown
}

func detectRowKind(row map[string]any, hint artifactKind) artifactKind {
	if hint != kindUnknown {
		return hint
	}
	// Infer from schema keys when filename gives no hint.
	if hasAnyKey(row, "LocalAddr", "Laddr", "RemoteAddr", "Raddr", "Laddr.IP", "Raddr.IP") {
		return kindNetstat
	}
	if hasAnyKey(row, "Unit") && hasAnyKey(row, "Active", "Sub", "Load", "Description") {
		return kindServices
	}
	if hasAnyKey(row, "ServerVersion", "ContainersRunning", "DockerRootDir", "ApiVersion", "DockerVersion") {
		return kindDocker
	}
	if hasAnyKey(row, "HistoryLine", "Line") && hasAnyKey(row, "User", "Username", "OSPath", "FullPath", "Path") && !hasAnyKey(row, "Pid") {
		return kindBashHistory
	}
	if hasAnyKey(row, "Command") && hasAnyKey(row, "OSPath", "FullPath", "Path") && !hasAnyKey(row, "Pid") {
		return kindBashHistory
	}
	if hasAnyKey(row, "CallChain") && hasAnyKey(row, "Pid") {
		return kindPstree
	}
	if hasAnyKey(row, "Pid") && hasAnyKey(row, "CommandLine", "Exe", "Name", "Ppid", "Username") {
		return kindPslist
	}
	return kindUnknown
}

type collectionMeta struct {
	Host     string
	ClientID string
	FlowID   string
}

func isWithinRoot(root, target string) bool {
	if root == "" {
		return true
	}
	absRoot, err1 := filepath.Abs(root)
	absTarget, err2 := filepath.Abs(target)
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absRoot, absTarget)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func hasHuntAggregateSibling(absPath string, pc parsers.ParseContext) bool {
	base := filepath.Base(absPath)
	if strings.HasPrefix(strings.ToLower(base), "all ") {
		return false
	}
	dir := filepath.Dir(absPath)
	if !strings.EqualFold(filepath.Base(dir), "results") {
		return false
	}
	aggName := "All " + base

	// Check <huntRoot>/results/All <Artifact>.json two levels up from <clientDir>/results/.
	huntRoot := filepath.Dir(filepath.Dir(dir))
	candidates := []string{
		filepath.Join(huntRoot, "results", aggName),
	}
	if pc.EvidenceRoot != "" {
		candidates = append(candidates, filepath.Join(pc.EvidenceRoot, "results", aggName))
	}
	for _, cand := range candidates {
		if !isWithinRoot(pc.EvidenceRoot, cand) {
			continue
		}
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Size() > 0 {
			return true
		}
	}
	wantSuffix := "/results/" + strings.ToLower(aggName)
	for _, bf := range pc.BundleFiles {
		norm := "/" + strings.ToLower(strings.TrimLeft(strings.ReplaceAll(bf.Path, `\`, "/"), "/"))
		if strings.HasSuffix(norm, wantSuffix) {
			return true
		}
	}
	return false
}

func loadCollectionMeta(absPath string, pc parsers.ParseContext) collectionMeta {
	var meta collectionMeta
	var candidateDirs []string

	dir := filepath.Dir(absPath)
	if strings.EqualFold(filepath.Base(dir), "results") {
		parent := filepath.Dir(dir)
		if isWithinRoot(pc.EvidenceRoot, parent) {
			candidateDirs = append(candidateDirs, parent)
		}
	}
	if isWithinRoot(pc.EvidenceRoot, dir) {
		candidateDirs = append(candidateDirs, dir)
	}

	// Read sibling client_info.json and collection_context.json (bounded).
	for _, d := range candidateDirs {
		if m, ok := readJSONObjectBounded(filepath.Join(d, "client_info.json"), maxMetaFileBytes); ok {
			mergeClientInfoMeta(&meta, m)
		}
		if m, ok := readJSONObjectBounded(filepath.Join(d, "collection_context.json"), maxMetaFileBytes); ok {
			mergeCollectionContextMeta(&meta, m)
		}
	}

	// Fallback: derive host and client ID from <host>-C.<id> directory segment.
	for _, p := range []string{pc.EvidencePath, filepath.ToSlash(absPath)} {
		if meta.Host != "" && meta.ClientID != "" {
			break
		}
		parts := strings.Split(strings.ReplaceAll(p, `\`, "/"), "/")
		for i := len(parts) - 2; i >= 0; i-- {
			if m := reVeloClientDir.FindStringSubmatch(parts[i]); m != nil {
				if meta.Host == "" {
					meta.Host = strings.TrimSpace(m[1])
				}
				if meta.ClientID == "" {
					meta.ClientID = strings.TrimSpace(m[2])
				}
				break
			}
		}
	}
	return meta
}

func readJSONObjectBounded(p string, limit int64) (map[string]any, bool) {
	f, err := os.Open(p)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil || len(raw) == 0 {
		return nil, false
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var obj map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(raw), &obj); err != nil || len(obj) == 0 {
		return nil, false
	}
	return obj, true
}

func mergeClientInfoMeta(meta *collectionMeta, m map[string]any) {
	if meta.ClientID == "" {
		meta.ClientID = firstNonEmpty(strField(m, "client_id"), strField(m, "ClientId"), strField(m, "clientId"))
	}
	if meta.Host == "" {
		if osInfo, ok := m["os_info"].(map[string]any); ok {
			meta.Host = firstNonEmpty(strField(osInfo, "fqdn"), strField(osInfo, "Fqdn"), strField(osInfo, "hostname"), strField(osInfo, "Hostname"))
		}
	}
	if meta.Host == "" {
		if osInfo, ok := m["OsInfo"].(map[string]any); ok {
			meta.Host = firstNonEmpty(strField(osInfo, "Fqdn"), strField(osInfo, "fqdn"), strField(osInfo, "Hostname"), strField(osInfo, "hostname"))
		}
	}
	if meta.Host == "" {
		meta.Host = firstNonEmpty(strField(m, "fqdn"), strField(m, "Fqdn"), strField(m, "hostname"), strField(m, "Hostname"))
	}
}

func mergeCollectionContextMeta(meta *collectionMeta, m map[string]any) {
	if meta.ClientID == "" {
		meta.ClientID = firstNonEmpty(strField(m, "client_id"), strField(m, "ClientId"), strField(m, "clientId"))
	}
	if meta.FlowID == "" {
		meta.FlowID = firstNonEmpty(strField(m, "flow_id"), strField(m, "FlowId"), strField(m, "session_id"), strField(m, "SessionId"))
		if meta.FlowID == "" {
			if flowObj, ok := m["flow"].(map[string]any); ok {
				meta.FlowID = firstNonEmpty(strField(flowObj, "session_id"), strField(flowObj, "flow_id"), strField(flowObj, "FlowId"))
			}
		}
	}
	if meta.Host == "" {
		meta.Host = firstNonEmpty(strField(m, "fqdn"), strField(m, "Fqdn"), strField(m, "hostname"), strField(m, "Hostname"))
	}
	if ci, ok := m["client_info"].(map[string]any); ok {
		mergeClientInfoMeta(meta, ci)
	}
}

func mapRow(row map[string]any, hint artifactKind, meta collectionMeta, lineNo int) (model.Event, bool) {
	kind := detectRowKind(row, hint)
	host := firstNonEmpty(strField(row, "Fqdn"), strField(row, "Hostname"), strField(row, "Host"), meta.Host)
	clientID := firstNonEmpty(strField(row, "ClientId"), meta.ClientID)
	flowID := firstNonEmpty(strField(row, "FlowId"), meta.FlowID)

	extra := map[string]string{}
	if clientID != "" {
		extra["velociraptor_client_id"] = clientID
	}
	if flowID != "" {
		extra["velociraptor_flow_id"] = flowID
	}

	ev := model.Event{
		Host:            host,
		ArtifactType:    model.ArtifactVelociraptor,
		Parser:          parserName,
		Confidence:      0.9,
		SourceReference: "line:" + strconv.Itoa(lineNo),
		Extra:           extra,
	}

	switch kind {
	case kindPslist, kindPstree:
		ev.EventType = model.EventProcessCreate
		extra["velociraptor_artifact"] = string(kind)
		ev.PID = int64Field(row, "Pid", "PID")
		ev.PPID = int64Field(row, "Ppid", "PPID")
		exe := firstNonEmpty(strField(row, "Exe"), strField(row, "Image"), strField(row, "Binary"))
		cmdLine := cmdLineField(row, "CommandLine", "Cmdline", "Command")
		procName := firstNonEmpty(strField(row, "Name"), strField(row, "ProcessName"))
		if procName == "" && exe != "" {
			cleanExe := strings.TrimSuffix(exe, " (deleted)")
			procName = filepath.Base(strings.ReplaceAll(cleanExe, `\`, "/"))
		}
		if procName == "" && cmdLine != "" {
			procName = normalize.ExecutableFromCommandLine(cmdLine)
		}
		ev.ProcessName = procName
		ev.FilePath = clip(exe, maxFieldLen)
		ev.ProcessPath = clip(exe, maxFieldLen)
		ev.CommandLine = clip(cmdLine, maxFieldLen)
		ev.User = firstNonEmpty(strField(row, "Username"), strField(row, "User"))
		ev.Timestamp = parseVeloTime(row, "CreatedTime", "CreateTime", "StartTime", "Timestamp")

		sha256Val, md5Val := extractHashes(row)
		if sha256Val != "" {
			extra["sha256"] = sha256Val
		}
		if md5Val != "" {
			extra["md5"] = md5Val
		}
		if isDeletedProcess(row, exe) {
			extra["deleted"] = "true"
		}
		if cc := strField(row, "CallChain"); cc != "" {
			extra["call_chain"] = clip(cc, maxFieldLen)
		}
		if cwd := strField(row, "Cwd"); cwd != "" {
			extra["cwd"] = clip(cwd, maxFieldLen)
		}
		return ev, true

	case kindNetstat:
		ev.EventType = model.EventNetworkConnection
		extra["velociraptor_artifact"] = "netstat"
		srcIP, srcPort := extractEndpoint(row, "LocalAddr", "Laddr", "LocalPort", "Laddr.IP", "Laddr.Port")
		dstIP, dstPort := extractEndpoint(row, "RemoteAddr", "Raddr", "RemotePort", "Raddr.IP", "Raddr.Port")
		ev.NetworkSource = srcIP
		ev.NetworkDest = dstIP
		ev.NetworkDestPort = dstPort
		if srcPort > 0 {
			extra["source_port"] = strconv.Itoa(srcPort)
		}
		ev.PID = int64Field(row, "Pid", "PID")
		ev.User = firstNonEmpty(strField(row, "Username"), strField(row, "User"))
		exe := strField(row, "Exe")
		cmdLine := cmdLineField(row, "CommandLine", "Cmdline")
		procName := firstNonEmpty(strField(row, "Name"), strField(row, "ProcessName"))
		if procName == "" && exe != "" {
			procName = filepath.Base(strings.ReplaceAll(strings.TrimSuffix(exe, " (deleted)"), `\`, "/"))
		}
		ev.ProcessName = procName
		ev.CommandLine = clip(cmdLine, maxFieldLen)
		ev.FilePath = clip(exe, maxFieldLen)
		ev.Timestamp = parseVeloTime(row, "Timestamp", "CreatedTime", "CreateTime")

		if state := firstNonEmpty(strField(row, "Status"), strField(row, "State")); state != "" {
			extra["state"] = state
		}
		if proto := firstNonEmpty(strField(row, "Type"), strField(row, "Protocol"), strField(row, "Family")); proto != "" {
			extra["protocol"] = proto
		}
		return ev, true

	case kindServices:
		ev.EventType = model.EventServiceMessage
		extra["velociraptor_artifact"] = "services"
		extra["category"] = "velociraptor_service"
		unit := firstNonEmpty(strField(row, "Unit"), strField(row, "Name"), strField(row, "ServiceName"))
		active := strField(row, "Active")
		sub := strField(row, "Sub")
		load := strField(row, "Load")
		desc := strField(row, "Description")
		ev.ProcessName = unit
		ev.Timestamp = parseVeloTime(row, "Timestamp")
		if unit != "" {
			extra["unit"] = unit
		}
		if active != "" {
			extra["active"] = active
		}
		if sub != "" {
			extra["sub"] = sub
		}
		if load != "" {
			extra["load"] = load
		}
		if desc != "" {
			extra["description"] = clip(desc, maxFieldLen)
		}
		msg := unit
		if active != "" || sub != "" {
			msg += fmt.Sprintf(" (%s/%s)", active, sub)
		}
		if desc != "" {
			msg += ": " + desc
		}
		extra["message"] = clip(strings.TrimSpace(msg), maxFieldLen)
		return ev, true

	case kindBashHistory:
		cmd := firstNonEmpty(strField(row, "Command"), strField(row, "HistoryLine"), strField(row, "Line"), strField(row, "CommandLine"))
		if strings.TrimSpace(cmd) == "" {
			return model.Event{}, false
		}
		ev.EventType = model.EventBashHistoryCommand
		extra["velociraptor_artifact"] = "bash_history"
		ev.CommandLine = clip(cmd, maxFieldLen)
		histPath := firstNonEmpty(strField(row, "OSPath"), strField(row, "FullPath"), strField(row, "Path"), strField(row, "HistoryFile"))
		ev.FilePath = clip(histPath, maxFieldLen)
		ev.User = firstNonEmpty(strField(row, "User"), strField(row, "Username"), userFromUnixPath(histPath))
		ev.ProcessName = shellFromPath(histPath)
		ev.Timestamp = parseVeloTime(row, "Timestamp", "Time")
		if ev.Timestamp.IsZero() {
			extra["timestamp_known"] = "false"
		} else {
			extra["timestamp_known"] = "true"
		}
		return ev, true

	case kindDocker:
		ev.EventType = model.EventServiceMessage
		extra["velociraptor_artifact"] = "docker_info"
		extra["category"] = "velociraptor_docker_info"
		ev.ProcessName = "dockerd"
		dockerSrc := row
		if infoObj, ok := row["Info"].(map[string]any); ok && len(infoObj) > 0 && !hasAnyKey(row, "ServerVersion", "ContainersRunning", "Version", "ApiVersion") {
			dockerSrc = infoObj
		}
		ev.Timestamp = parseVeloTime(dockerSrc, "Timestamp", "SystemTime")
		if ev.Timestamp.IsZero() && dockerSrc != nil {
			ev.Timestamp = parseVeloTime(row, "Timestamp", "SystemTime")
		}
		var summary []string
		for _, pair := range [][2]string{
			{"ServerVersion", "server_version"},
			{"Version", "version"},
			{"ApiVersion", "api_version"},
			{"GoVersion", "go_version"},
			{"Os", "os"},
			{"Arch", "arch"},
			{"OperatingSystem", "operating_system"},
			{"KernelVersion", "kernel_version"},
			{"DockerRootDir", "docker_root_dir"},
			{"Driver", "storage_driver"},
			{"Containers", "containers"},
			{"ContainersRunning", "containers_running"},
			{"ContainersPaused", "containers_paused"},
			{"ContainersStopped", "containers_stopped"},
			{"Images", "images"},
			{"Container", "container"},
			{"Id", "container_id"},
			{"Name", "container_name"},
			{"Image", "container_image"},
			{"State", "state"},
			{"Status", "status"},
		} {
			if v := scalarField(dockerSrc, pair[0]); v != "" {
				extra[pair[1]] = clip(v, 512)
				summary = append(summary, pair[1]+"="+v)
			}
		}
		if platObj, ok := dockerSrc["Platform"].(map[string]any); ok {
			if pn := strField(platObj, "Name"); pn != "" {
				extra["platform"] = clip(pn, 512)
				summary = append(summary, "platform="+pn)
			}
		}
		if name := scalarField(dockerSrc, "Name"); name != "" {
			extra["docker_name"] = clip(name, 512)
			if ev.Host == "" && hasAnyKey(dockerSrc, "ServerVersion", "ContainersRunning", "DockerRootDir", "OperatingSystem") {
				ev.Host = clip(name, 512)
			}
		}
		if len(summary) == 0 {
			summary = append(summary, summarizeRow(dockerSrc))
		}
		extra["message"] = clip("Docker snapshot: "+strings.Join(summary, ", "), maxFieldLen)
		return ev, true

	default:
		// Generic Velociraptor row: preserve as a service metadata event.
		ev.EventType = model.EventServiceMessage
		extra["velociraptor_artifact"] = "generic"
		extra["category"] = "velociraptor_record"
		ev.Timestamp = parseVeloTime(row, "Timestamp", "CreatedTime", "Time")
		extra["message"] = clip(summarizeRow(row), maxFieldLen)
		return ev, true
	}
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func strField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	default:
		return ""
	}
}

func scalarField(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		if x == float64(int64(x)) {
			return strconv.FormatInt(int64(x), 10)
		}
		return strconv.FormatFloat(x, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(x)
	default:
		return ""
	}
}

func cmdLineField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			if s := strings.TrimSpace(x); s != "" {
				return s
			}
		case []any:
			var parts []string
			for _, elem := range x {
				if s, ok := elem.(string); ok && s != "" {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, " ")
			}
		}
	}
	return ""
}

func int64Field(m map[string]any, keys ...string) int64 {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case float64:
			return int64(x)
		case string:
			if n, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64); err == nil {
				return n
			}
		}
	}
	return 0
}

func parseVeloTime(m map[string]any, keys ...string) time.Time {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			s := strings.TrimSpace(x)
			if s == "" || strings.HasPrefix(s, "0001-01-01") || strings.HasPrefix(s, "1970-01-01T00:00:00Z") {
				continue
			}
			if ts, ok := normalize.Timestamp(s); ok && ts.Year() >= 1980 {
				return ts
			}
		case float64:
			sec := int64(x)
			if sec <= 0 {
				continue
			}
			if sec > 1_000_000_000_000 { // milliseconds
				return time.UnixMilli(sec).UTC()
			}
			t := time.Unix(sec, 0).UTC()
			if t.Year() >= 1980 {
				return t
			}
		}
	}
	return time.Time{}
}

func extractHashes(row map[string]any) (sha256Val, md5Val string) {
	sha256Val = firstNonEmpty(strField(row, "SHA256"), strField(row, "Sha256"), strField(row, "sha256"), strField(row, "Hash.SHA256"))
	md5Val = firstNonEmpty(strField(row, "MD5"), strField(row, "Md5"), strField(row, "md5"), strField(row, "Hash.MD5"))
	if hObj, ok := row["Hash"].(map[string]any); ok {
		if sha256Val == "" {
			sha256Val = firstNonEmpty(strField(hObj, "SHA256"), strField(hObj, "Sha256"), strField(hObj, "sha256"))
		}
		if md5Val == "" {
			md5Val = firstNonEmpty(strField(hObj, "MD5"), strField(hObj, "Md5"), strField(hObj, "md5"))
		}
	}
	return sha256Val, md5Val
}

func isDeletedProcess(row map[string]any, exe string) bool {
	if strings.HasSuffix(strings.ToLower(strings.TrimSpace(exe)), " (deleted)") {
		return true
	}
	for _, k := range []string{"Deleted", "IsDeleted", "deleted"} {
		if b, ok := row[k].(bool); ok && b {
			return true
		}
		if s := strings.ToLower(strField(row, k)); s == "true" || s == "1" {
			return true
		}
	}
	return false
}

func extractEndpoint(row map[string]any, flatKey, objKey, portKey, dotIPKey, dotPortKey string) (string, int) {
	// Nested object e.g. Laddr: {"IP": "10.0.0.1", "Port": 443}
	if obj, ok := row[objKey].(map[string]any); ok {
		ip := firstNonEmpty(strField(obj, "IP"), strField(obj, "Ip"), strField(obj, "Addr"))
		port := int(int64Field(obj, "Port"))
		return normalizeIP(ip), port
	}
	// Dot-flattened keys e.g. "Laddr.IP", "Laddr.Port"
	if ip := strField(row, dotIPKey); ip != "" {
		port := int(int64Field(row, dotPortKey))
		return normalizeIP(ip), port
	}
	// Flat string e.g. LocalAddr: "10.0.0.1:443" or LocalAddr: "10.0.0.1" + LocalPort: 443
	raw := firstNonEmpty(strField(row, flatKey), strField(row, objKey))
	port := int(int64Field(row, portKey))
	if raw == "" {
		return "", port
	}
	if h, pStr, err := net.SplitHostPort(raw); err == nil {
		if p, err := strconv.Atoi(pStr); err == nil && port == 0 {
			port = p
		}
		return normalizeIP(h), port
	}
	return normalizeIP(raw), port
}

func normalizeIP(ip string) string {
	ip = strings.TrimSpace(strings.Trim(ip, "[]"))
	if ip == "" || ip == "*" || ip == "0.0.0.0" || ip == "::" {
		return ip
	}
	if parsed := net.ParseIP(ip); parsed != nil {
		return parsed.String()
	}
	return ip
}

func userFromUnixPath(p string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	parts := strings.Split(norm, "/")
	for i := 0; i < len(parts)-1; i++ {
		if parts[i] == "home" && i+2 < len(parts) && parts[i+1] != "" {
			return parts[i+1]
		}
		if parts[i] == "root" {
			return "root"
		}
	}
	return ""
}

func shellFromPath(p string) string {
	base := strings.TrimPrefix(strings.ToLower(filepath.Base(strings.ReplaceAll(p, `\`, "/"))), ".")
	switch {
	case strings.Contains(base, "zsh"):
		return "zsh"
	case strings.Contains(base, "ash"):
		return "ash"
	case strings.Contains(base, "psql"):
		return "psql"
	case strings.Contains(base, "mysql"):
		return "mysql"
	default:
		return "bash"
	}
}

func summarizeRow(row map[string]any) string {
	keys := make([]string, 0, len(row))
	for k := range row {
		if k == "ClientId" || k == "FlowId" || k == "Fqdn" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		if v := scalarField(row, k); v != "" {
			parts = append(parts, k+"="+clip(v, 128))
		}
		if len(parts) >= 8 {
			break
		}
	}
	return strings.Join(parts, ", ")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func readLineBounded(r *bufio.Reader, limit int) (string, error) {
	var buf bytes.Buffer
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(frag) > 0 && buf.Len() < limit {
			remain := limit - buf.Len()
			if len(frag) > remain {
				buf.Write(frag[:remain])
			} else {
				buf.Write(frag)
			}
		}
		if err != nil {
			return buf.String(), err
		}
		if !isPrefix {
			return buf.String(), nil
		}
	}
}

func clip(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	b := s[:maxLen]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b + "..."
}
