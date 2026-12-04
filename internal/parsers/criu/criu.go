// Package criu parses CRIU (Checkpoint/Restore In Userspace) and Kubernetes
// container checkpoint artifacts (checkpoint/*.img, files.img, ghost-file-*.img,
// tcp-stream-*.img, core-*.img, pstree.img, pages-*.img, dump.log,
// container.log, spec.dump, config.dump).
//
// All parsing is pure Go, strictly bounded in memory and event count, and uses
// streaming chunked scans for potentially large pages-*.img memory dumps.
package criu

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// ParserName identifies the CRIU checkpoint parser and its version.
	ParserName = "criu@1"

	// ArtifactTypeCRIUCheckpoint is the artifact type produced by this parser.
	ArtifactTypeCRIUCheckpoint = "criu_checkpoint"

	// Event types emitted by the CRIU checkpoint parser.
	EventCRIUProcess         = "criu_process"
	EventCRIUGhostFile       = "criu_ghost_file"
	EventCRIUNetworkEndpoint = "criu_network_endpoint"
	EventCRIUMemoryIndicator = "criu_memory_indicator"
	EventCRIUContainerLog    = "criu_container_log"

	maxStandardFileBytes = 32 << 20 // 32 MiB for metadata, logs, and small CRIU images
	maxPagesScanBytes    = 64 << 20 // 64 MiB streaming scan cap for pages-*.img
	pagesChunkSize       = 256 << 10
	pagesOverlapSize     = 4 << 10
	maxEventsPerFile     = 2000
	maxFieldLen          = 4096
)

// Parser implements parsers.ArtifactParser and parsers.ContextualParser for
// CRIU and Kubernetes container checkpoint files.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = (*Parser)(nil)
	_ parsers.ContextualParser = (*Parser)(nil)
)

// New returns a new CRIU checkpoint parser.
func New() *Parser { return &Parser{} }

func (*Parser) Name() string         { return ParserName }
func (*Parser) ArtifactType() string { return ArtifactTypeCRIUCheckpoint }

// Detect reports whether relPath matches a known CRIU or Kubernetes container
// checkpoint file.
func (*Parser) Detect(relPath string) bool {
	return classifyCRIUFile(relPath) != ""
}

func classifyCRIUFile(relPath string) string {
	norm := "/" + strings.TrimLeft(strings.ToLower(strings.ReplaceAll(relPath, `\`, "/")), "/")
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" {
		return ""
	}

	switch base {
	case "pstree.img":
		return "pstree_img"
	case "files.img", "reg-files.img", "inetsk.img":
		return "files_img"
	case "dump.log", "criu-dump.log", "restore.log":
		return "dump_log"
	case "container.log":
		return "container_log"
	case "spec.dump":
		return "spec_dump"
	case "config.dump":
		return "config_dump"
	case "inventory.img", "cgroup.img", "seccomp.img", "unixsk.img":
		return "generic_img"
	}

	if strings.HasSuffix(base, ".img") {
		switch {
		case strings.HasPrefix(base, "ghost-file-"):
			return "ghost_file_img"
		case strings.HasPrefix(base, "tcp-stream-"):
			return "tcp_stream_img"
		case strings.HasPrefix(base, "core-"):
			return "core_img"
		case strings.HasPrefix(base, "pages-"):
			return "pages_img"
		case strings.HasPrefix(base, "fdinfo-"),
			strings.HasPrefix(base, "fs-"),
			strings.HasPrefix(base, "mm-"),
			strings.HasPrefix(base, "ids-"),
			strings.HasPrefix(base, "mountpoints-"),
			strings.HasPrefix(base, "pagemap-"),
			strings.HasPrefix(base, "netns-"),
			strings.HasPrefix(base, "timens-"),
			strings.HasPrefix(base, "iptables-"):
			return "generic_img"
		}
		if strings.Contains(norm, "/checkpoint/") {
			return "generic_img"
		}
	}

	return ""
}

// Parse parses a CRIU checkpoint file without collection context.
func (p *Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a CRIU checkpoint file using ctx.EvidencePath when
// provided to classify the checkpoint artifact role.
func (p *Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	sourcePath := strings.ReplaceAll(strings.TrimSpace(ctx.EvidencePath), `\`, "/")
	if sourcePath == "" {
		sourcePath = filepath.ToSlash(absPath)
	}
	kind := classifyCRIUFile(sourcePath)
	if kind == "" {
		kind = classifyCRIUFile(absPath)
	}
	if kind == "" {
		return parsers.ParseResult{}, fmt.Errorf("criu: unrecognized checkpoint file %q", sourcePath)
	}

	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	b := newEventBuilder(sourcePath, kind)

	switch kind {
	case "pages_img":
		if err := parsePagesImg(absPath, st.Size(), b); err != nil {
			b.res.Coverage = b.cov
			return b.res, err
		}
	default:
		if st.Size() > maxStandardFileBytes {
			return parsers.ParseResult{}, fmt.Errorf("criu: file %q exceeds %d bytes", path.Base(sourcePath), maxStandardFileBytes)
		}
		data, err := os.ReadFile(absPath)
		if err != nil {
			return parsers.ParseResult{}, err
		}
		switch kind {
		case "pstree_img":
			parsePstreeImg(data, b)
		case "core_img":
			parseCoreImg(data, path.Base(sourcePath), b)
		case "files_img":
			parseFilesImg(data, b)
		case "ghost_file_img":
			parseGhostFileImg(data, path.Base(sourcePath), b)
		case "tcp_stream_img":
			parseTCPStreamImg(data, path.Base(sourcePath), b)
		case "dump_log":
			parseDumpLog(data, b)
		case "container_log":
			parseContainerLog(data, b)
		case "spec_dump", "config_dump":
			parseSpecOrConfigDump(data, kind, b)
		case "generic_img":
			parseGenericImg(data, b)
		}
	}

	b.res.Coverage = b.cov
	return b.res, nil
}

type eventBuilder struct {
	sourcePath string
	fileKind   string
	res        parsers.ParseResult
	cov        *model.ParseCoverage
	seen       map[string]bool
	seq        int
}

func newEventBuilder(sourcePath, fileKind string) *eventBuilder {
	return &eventBuilder{
		sourcePath: sourcePath,
		fileKind:   fileKind,
		cov:        &model.ParseCoverage{},
		seen:       make(map[string]bool, 64),
	}
}

func (b *eventBuilder) full() bool {
	return len(b.res.Events) >= maxEventsPerFile
}

func (b *eventBuilder) emit(dedupKey string, ev model.Event, rawObj any) bool {
	if dedupKey != "" {
		if b.seen[dedupKey] {
			return false
		}
		b.seen[dedupKey] = true
	}
	b.cov.RecordsRead++
	if b.full() {
		b.cov.LimitReached = true
		b.cov.Unmapped++
		return false
	}

	b.seq++
	ev.ArtifactType = ArtifactTypeCRIUCheckpoint
	ev.Parser = ParserName
	if ev.SourceReference == "" {
		ev.SourceReference = fmt.Sprintf("%s#%d", path.Base(b.sourcePath), b.seq)
	}
	if ev.Confidence == 0 {
		ev.Confidence = 0.90
	}
	if ev.Extra == nil {
		ev.Extra = make(map[string]string, 4)
	}
	ev.Extra["criu_file_kind"] = b.fileKind
	ev.Extra["source_path"] = clip(b.sourcePath, maxFieldLen)
	if ev.Timestamp.IsZero() {
		ev.Extra["timestamp_known"] = "false"
		if ev.Extra["timestamp_basis"] == "" {
			ev.Extra["timestamp_basis"] = "CRIU checkpoint binary image carries state snapshot without wall-clock event timestamp"
		}
		b.cov.Undated++
	}

	var rawStr string
	switch v := rawObj.(type) {
	case string:
		rawStr = clip(v, 8192)
	default:
		if rawBytes, err := json.Marshal(v); err == nil {
			rawStr = clip(string(rawBytes), 8192)
		}
	}

	b.res.Events = append(b.res.Events, ev)
	b.res.Raw = append(b.res.Raw, model.RawEvidence{
		SourceReference: ev.SourceReference,
		Raw:             rawStr,
	})
	b.cov.Mapped++
	return true
}

var coreFilenamePIDRe = regexp.MustCompile(`(?i)^core-(\d+)\.img$`)
var ghostFilenameIDRe = regexp.MustCompile(`(?i)^ghost-file-(\d+)\.img$`)
var tcpStreamFilenameIDRe = regexp.MustCompile(`(?i)^tcp-stream-(\d+)\.img$`)

func parsePstreeImg(data []byte, b *eventBuilder) {
	frames := readCRIUFrames(data)
	emitted := false
	for idx, frame := range frames {
		if b.full() {
			break
		}
		pe := decodePstreeEntry(frame)
		if pe.pid <= 0 {
			continue
		}
		emitted = true
		extra := map[string]string{
			"pid":  strconv.Itoa(pe.pid),
			"ppid": strconv.Itoa(pe.ppid),
		}
		if pe.pgid > 0 {
			extra["pgid"] = strconv.Itoa(pe.pgid)
		}
		if pe.sid > 0 {
			extra["sid"] = strconv.Itoa(pe.sid)
		}
		if len(pe.threads) > 0 {
			ts := make([]string, len(pe.threads))
			for i, tid := range pe.threads {
				ts[i] = strconv.Itoa(tid)
			}
			extra["threads"] = strings.Join(ts, ",")
		}
		if pe.comm != "" {
			extra["comm"] = pe.comm
		}
		b.emit(
			fmt.Sprintf("pstree:%d:%d:%s", pe.pid, pe.ppid, pe.comm),
			model.Event{
				EventType:       EventCRIUProcess,
				ProcessName:     pe.comm,
				PID:             int64(pe.pid),
				PPID:            int64(pe.ppid),
				SourceReference: fmt.Sprintf("pstree:entry:%d", idx+1),
				Confidence:      0.95,
				Extra:           extra,
			},
			map[string]any{
				"source":  b.sourcePath,
				"entry":   idx + 1,
				"pid":     pe.pid,
				"ppid":    pe.ppid,
				"pgid":    pe.pgid,
				"sid":     pe.sid,
				"threads": pe.threads,
				"comm":    pe.comm,
			},
		)
	}
	if !emitted {
		// Fallback for plain text or non-framed pstree fixtures.
		extractTextProcesses(string(data), "pstree_img", b)
	}
}

func parseCoreImg(data []byte, base string, b *eventBuilder) {
	pid := 0
	if m := coreFilenamePIDRe.FindStringSubmatch(base); len(m) == 2 {
		pid, _ = strconv.Atoi(m[1])
	}

	frames := readCRIUFrames(data)
	emitted := false
	for idx, frame := range frames {
		if b.full() {
			break
		}
		ce := decodeCoreEntry(frame)
		if ce.comm == "" && ce.cmdline == "" {
			continue
		}
		emitted = true
		p := pid
		if ce.pid > 0 {
			p = ce.pid
		}
		extra := map[string]string{}
		if p > 0 {
			extra["pid"] = strconv.Itoa(p)
		}
		if ce.comm != "" {
			extra["comm"] = ce.comm
		}
		if ce.taskState > 0 {
			extra["task_state"] = strconv.Itoa(ce.taskState)
		}
		if ce.hasLoginUID {
			extra["loginuid"] = strconv.Itoa(ce.loginUID)
		}
		b.emit(
			fmt.Sprintf("core:%d:%s:%s", p, ce.comm, ce.cmdline),
			model.Event{
				EventType:       EventCRIUProcess,
				ProcessName:     ce.comm,
				PID:             int64(p),
				CommandLine:     clip(ce.cmdline, maxFieldLen),
				SourceReference: fmt.Sprintf("%s:entry:%d", base, idx+1),
				Confidence:      0.95,
				Extra:           extra,
			},
			map[string]any{
				"source":   b.sourcePath,
				"pid":      p,
				"comm":     ce.comm,
				"cmdline":  ce.cmdline,
				"entry":    idx + 1,
				"filename": base,
			},
		)
	}
	if !emitted {
		// Fallback: scan printable strings for comm / cmdline in non-standard core images.
		strs := extractPrintableStrings(data, 3, 512)
		for _, s := range strs {
			if b.full() {
				break
			}
			if looksLikeCommandLine(s) || (pid > 0 && isPlausibleComm(s)) {
				procName := s
				cmdline := ""
				if strings.ContainsAny(s, " /") {
					cmdline = s
					procName = path.Base(strings.Fields(s)[0])
				}
				extra := map[string]string{"fallback_string_scan": "true"}
				if pid > 0 {
					extra["pid"] = strconv.Itoa(pid)
				}
				b.emit(
					fmt.Sprintf("core_str:%d:%s", pid, s),
					model.Event{
						EventType:       EventCRIUProcess,
						ProcessName:     clip(procName, 256),
						PID:             int64(pid),
						CommandLine:     clip(cmdline, maxFieldLen),
						SourceReference: fmt.Sprintf("%s:string", base),
						Confidence:      0.80,
						Extra:           extra,
					},
					map[string]any{"source": b.sourcePath, "pid": pid, "extracted": s},
				)
				break
			}
		}
	}
}

func parseFilesImg(data []byte, b *eventBuilder) {
	frames := readCRIUFrames(data)
	for idx, frame := range frames {
		if b.full() {
			break
		}
		// 1. Extract structured inet socket endpoints if present.
		for _, sk := range decodeInetSockets(frame) {
			if b.full() {
				break
			}
			emitSocketEndpoint(sk, fmt.Sprintf("files:sock:%d", idx+1), b)
		}
		// 2. Extract file paths (including deleted / ghost paths in /tmp, /dev/shm, etc.).
		for _, fp := range decodeFilePaths(frame) {
			if b.full() {
				break
			}
			if isGhostOrSuspiciousPath(fp) {
				cleanPath, isDeleted := normalizeGhostPath(fp)
				extra := map[string]string{
					"ghost_path": cleanPath,
				}
				if isDeleted {
					extra["deleted"] = "true"
				}
				b.emit(
					"ghost:"+cleanPath,
					model.Event{
						EventType:       EventCRIUGhostFile,
						FilePath:        clip(cleanPath, maxFieldLen),
						SourceReference: fmt.Sprintf("files:entry:%d", idx+1),
						Confidence:      0.95,
						Extra:           extra,
					},
					map[string]any{
						"source":     b.sourcePath,
						"entry":      idx + 1,
						"raw_path":   fp,
						"ghost_path": cleanPath,
						"deleted":    isDeleted,
					},
				)
			}
		}
	}

	// Complement with raw string scan (handles unframed/synthetic fixtures or
	// nested protobuf fields with vendor extensions).
	for _, s := range extractPrintableStrings(data, 5, 1024) {
		if b.full() {
			break
		}
		scanGhostPathsFromText(s, "files_scan", b)
		scanNetworkEndpointsFromText(s, "files_scan", 0, b)
	}
}

func parseGhostFileImg(data []byte, base string, b *eventBuilder) {
	ghostID := ""
	if m := ghostFilenameIDRe.FindStringSubmatch(base); len(m) == 2 {
		ghostID = m[1]
	}

	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])

	// Locate payload: either after CRIU header+protobuf frame, or raw data.
	payload := extractGhostPayload(data)
	isELF := bytesHasELFMagic(payload) || bytesHasELFMagic(data)
	isScript := bytesHasShebang(payload) || bytesHasShebang(data)

	// Collect any ghost file paths embedded in protobuf or strings.
	var ghostPaths []string
	seenPath := map[string]bool{}
	for _, s := range extractPrintableStrings(data, 5, 1024) {
		for _, p := range findGhostPathsInString(s) {
			cp, _ := normalizeGhostPath(p)
			if !seenPath[cp] {
				seenPath[cp] = true
				ghostPaths = append(ghostPaths, cp)
			}
		}
	}
	sort.Strings(ghostPaths)

	primaryPath := base
	if len(ghostPaths) > 0 {
		primaryPath = ghostPaths[0]
	}

	extra := map[string]string{
		"ghost_file_image": base,
		"ghost_path":       primaryPath,
		"size_bytes":       strconv.Itoa(len(data)),
		"sha256":           shaHex,
		"deleted":          "true",
	}
	if ghostID != "" {
		extra["ghost_id"] = ghostID
	}
	if isELF {
		extra["is_elf"] = "true"
	}
	if isScript {
		extra["is_script"] = "true"
		extra["payload_preview"] = clip(sanitizePreview(payload), 512)
	}
	if len(ghostPaths) > 1 {
		extra["related_paths"] = strings.Join(ghostPaths[:minInt(len(ghostPaths), 10)], ",")
	}

	b.emit(
		"ghost_img:"+base+":"+primaryPath,
		model.Event{
			EventType:       EventCRIUGhostFile,
			FilePath:        clip(primaryPath, maxFieldLen),
			SourceReference: base,
			Confidence:      0.95,
			Extra:           extra,
		},
		map[string]any{
			"source":           b.sourcePath,
			"ghost_file_image": base,
			"ghost_id":         ghostID,
			"ghost_path":       primaryPath,
			"size_bytes":       len(data),
			"sha256":           shaHex,
			"is_elf":           isELF,
			"is_script":        isScript,
		},
	)

	// Emit additional distinct ghost paths if multiple were embedded.
	for i := 1; i < len(ghostPaths) && !b.full(); i++ {
		gp := ghostPaths[i]
		b.emit(
			"ghost:"+gp,
			model.Event{
				EventType:       EventCRIUGhostFile,
				FilePath:        clip(gp, maxFieldLen),
				SourceReference: fmt.Sprintf("%s:path:%d", base, i),
				Confidence:      0.90,
				Extra: map[string]string{
					"ghost_file_image": base,
					"ghost_path":       gp,
					"deleted":          "true",
				},
			},
			map[string]any{"source": b.sourcePath, "ghost_file_image": base, "ghost_path": gp},
		)
	}

	// Also inspect ghost file payload for network / mining / JWT indicators.
	scanIndicatorsInBytes(data, 0, "ghost_file_img", b)
}

func parseTCPStreamImg(data []byte, base string, b *eventBuilder) {
	streamID := ""
	if m := tcpStreamFilenameIDRe.FindStringSubmatch(base); len(m) == 2 {
		streamID = m[1]
	}

	// Scan for endpoints, stratum URLs, mining JSON-RPC, wallets, and JWTs.
	scanIndicatorsInBytes(data, 0, "tcp_stream_img", b)

	// If structured socket entries exist in CRIU frames, emit them too.
	for idx, frame := range readCRIUFrames(data) {
		if b.full() {
			break
		}
		for _, sk := range decodeInetSockets(frame) {
			if b.full() {
				break
			}
			ref := fmt.Sprintf("%s:sock:%d", base, idx+1)
			if streamID != "" {
				ref = fmt.Sprintf("tcp-stream-%s:sock:%d", streamID, idx+1)
			}
			emitSocketEndpoint(sk, ref, b)
		}
	}
}

func parsePagesImg(absPath string, fileSize int64, b *eventBuilder) error {
	f, err := os.Open(absPath)
	if err != nil {
		return err
	}
	defer f.Close()

	limit := fileSize
	truncated := false
	if limit > maxPagesScanBytes {
		limit = maxPagesScanBytes
		truncated = true
	}

	buf := make([]byte, pagesChunkSize+pagesOverlapSize)
	var overlapLen int
	var fileOffset int64
	var totalRead int64

	for totalRead < limit && !b.full() {
		toRead := int64(pagesChunkSize)
		if rem := limit - totalRead; rem < toRead {
			toRead = rem
		}
		n, readErr := io.ReadFull(f, buf[overlapLen:overlapLen+int(toRead)])
		if readErr != nil && readErr != io.EOF && readErr != io.ErrUnexpectedEOF {
			return readErr
		}
		if n == 0 {
			break
		}

		chunk := buf[:overlapLen+n]
		chunkBaseOffset := fileOffset - int64(overlapLen)
		scanIndicatorsInBytes(chunk, chunkBaseOffset, "pages_img", b)

		totalRead += int64(n)
		fileOffset += int64(n)

		if len(chunk) > pagesOverlapSize {
			copy(buf[:pagesOverlapSize], chunk[len(chunk)-pagesOverlapSize:])
			overlapLen = pagesOverlapSize
		} else {
			overlapLen = len(chunk)
		}

		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
	}

	if truncated {
		b.cov.Notes = append(b.cov.Notes, fmt.Sprintf("pages image scan capped at %d bytes (file size %d bytes)", maxPagesScanBytes, fileSize))
	}
	return nil
}

var (
	dumpLogProcessRe = regexp.MustCompile(`(?i)(?:Dumping\s+pstree|Process|Task|Add\s+process)\s+.*?\b(?:pid[:=\s]+(\d+)|(\d+)\s+\(([^)\s]{1,128})\))`)
	dumpLogPIDCommRe = regexp.MustCompile(`(?i)\b(?:pid[:=\s]+(\d+)).*?\b(?:comm|name)[:=\s]+["']?([a-zA-Z0-9_./:@+-]{1,128})["']?`)
	dumpLogCmdlineRe = regexp.MustCompile(`(?i)\bcmdline[:=\s]+(.+)$`)
	dumpLogGhostRe   = regexp.MustCompile(`(?i)(?:ghost\s+file|opening\s+ghost|dumping\s+ghost|deleted\s+file|unlinked\s+file)[^\n]*?((?:/[a-zA-Z0-9._@+%-]+)+(?:\s*\(deleted\))?)`)
	dumpLogSockPair  = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\s*(?:->|-->|<->)\s*(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})\b`)
)

func parseDumpLog(data []byte, b *eventBuilder) {
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	lineNo := 0
	for sc.Scan() && !b.full() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		ref := "line:" + strconv.Itoa(lineNo)

		// 1. Ghost / deleted files.
		if m := dumpLogGhostRe.FindStringSubmatch(line); len(m) == 2 {
			cleanPath, isDel := normalizeGhostPath(m[1])
			extra := map[string]string{
				"ghost_path":  cleanPath,
				"deleted":     "true",
				"line_number": strconv.Itoa(lineNo),
			}
			if !isDel {
				extra["deleted"] = "true"
			}
			b.emit(
				"ghost:"+cleanPath,
				model.Event{
					EventType:       EventCRIUGhostFile,
					FilePath:        clip(cleanPath, maxFieldLen),
					SourceReference: ref,
					Confidence:      0.95,
					Extra:           extra,
				},
				map[string]any{"source": b.sourcePath, "line": lineNo, "ghost_path": cleanPath, "raw": clip(line, 1024)},
			)
		} else {
			scanGhostPathsFromText(line, ref, b)
		}

		// 2. Socket src -> dst pairs.
		if m := dumpLogSockPair.FindStringSubmatch(line); len(m) == 5 {
			if isValidIPv4(m[1]) && isValidIPv4(m[3]) {
				sp, _ := strconv.Atoi(m[2])
				dp, _ := strconv.Atoi(m[4])
				if sp > 0 && sp <= 65535 && dp > 0 && dp <= 65535 {
					b.emit(
						fmt.Sprintf("sock:%s:%d->%s:%d", m[1], sp, m[3], dp),
						model.Event{
							EventType:       EventCRIUNetworkEndpoint,
							NetworkSource:   m[1],
							NetworkDest:     m[3],
							NetworkDestPort: dp,
							SourceReference: ref,
							Confidence:      0.95,
							Extra: map[string]string{
								"src_port":    strconv.Itoa(sp),
								"endpoint":    fmt.Sprintf("%s:%d", m[3], dp),
								"protocol":    "tcp",
								"line_number": strconv.Itoa(lineNo),
							},
						},
						map[string]any{"source": b.sourcePath, "line": lineNo, "raw": clip(line, 1024)},
					)
				}
			}
		}

		// 3. Process / PID / comm / cmdline lines.
		if m := dumpLogPIDCommRe.FindStringSubmatch(line); len(m) == 3 {
			pid, _ := strconv.Atoi(m[1])
			comm := m[2]
			cmdline := ""
			if cm := dumpLogCmdlineRe.FindStringSubmatch(line); len(cm) == 2 {
				cmdline = strings.TrimSpace(cm[1])
			}
			b.emit(
				fmt.Sprintf("proc:%d:%s:%s", pid, comm, cmdline),
				model.Event{
					EventType:       EventCRIUProcess,
					ProcessName:     comm,
					PID:             int64(pid),
					CommandLine:     clip(cmdline, maxFieldLen),
					SourceReference: ref,
					Confidence:      0.90,
					Extra: map[string]string{
						"pid":         strconv.Itoa(pid),
						"comm":        comm,
						"line_number": strconv.Itoa(lineNo),
					},
				},
				map[string]any{"source": b.sourcePath, "line": lineNo, "pid": pid, "comm": comm, "cmdline": cmdline, "raw": clip(line, 1024)},
			)
		} else if m := dumpLogProcessRe.FindStringSubmatch(line); len(m) == 4 {
			pidStr := m[1]
			comm := m[3]
			if pidStr == "" {
				pidStr = m[2]
			}
			pid, _ := strconv.Atoi(pidStr)
			if pid > 0 {
				cmdline := ""
				if cm := dumpLogCmdlineRe.FindStringSubmatch(line); len(cm) == 2 {
					cmdline = strings.TrimSpace(cm[1])
				}
				extra := map[string]string{
					"pid":         strconv.Itoa(pid),
					"line_number": strconv.Itoa(lineNo),
				}
				if comm != "" {
					extra["comm"] = comm
				}
				b.emit(
					fmt.Sprintf("proc:%d:%s:%s", pid, comm, cmdline),
					model.Event{
						EventType:       EventCRIUProcess,
						ProcessName:     comm,
						PID:             int64(pid),
						CommandLine:     clip(cmdline, maxFieldLen),
						SourceReference: ref,
						Confidence:      0.90,
						Extra:           extra,
					},
					map[string]any{"source": b.sourcePath, "line": lineNo, "pid": pid, "comm": comm, "raw": clip(line, 1024)},
				)
			}
		}

		// 4. General network / mining / JWT indicators in dump.log.
		scanIndicatorsInText(line, ref, 0, "dump_log", b)
	}
}

var criLogLineRe = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+(stdout|stderr)\s+([FP])\s*(.*)$`)

func parseContainerLog(data []byte, b *eventBuilder) {
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	lineNo := 0
	for sc.Scan() && !b.full() {
		lineNo++
		rawLine := strings.TrimRight(sc.Text(), "\r\n")
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		ref := "line:" + strconv.Itoa(lineNo)

		var ts time.Time
		stream := ""
		msg := trimmed
		tsBasis := ""

		// Format 1: Kubernetes CRI log line.
		if m := criLogLineRe.FindStringSubmatch(trimmed); len(m) == 5 {
			if parsed, err := time.Parse(time.RFC3339Nano, m[1]); err == nil {
				ts = parsed.UTC()
				tsBasis = "cri_container_log_timestamp"
			}
			stream = m[2]
			msg = strings.TrimSpace(m[4])
		} else if strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}") {
			// Format 2: Docker JSON-file log driver line.
			var obj struct {
				Log    string `json:"log"`
				Stream string `json:"stream"`
				Time   string `json:"time"`
			}
			if err := json.Unmarshal([]byte(trimmed), &obj); err == nil && (obj.Log != "" || obj.Time != "") {
				msg = strings.TrimSpace(obj.Log)
				stream = obj.Stream
				if obj.Time != "" {
					if parsed, err := time.Parse(time.RFC3339Nano, obj.Time); err == nil {
						ts = parsed.UTC()
						tsBasis = "docker_json_log_timestamp"
					}
				}
			}
		}

		extra := map[string]string{
			"line_number": strconv.Itoa(lineNo),
			"message":     clip(msg, maxFieldLen),
		}
		if stream != "" {
			extra["stream"] = stream
		}
		if tsBasis != "" {
			extra["timestamp_basis"] = tsBasis
		}

		// Emit container log event.
		b.emit(
			fmt.Sprintf("clog:%d", lineNo),
			model.Event{
				Timestamp:       ts,
				EventType:       EventCRIUContainerLog,
				FilePath:        clip(b.sourcePath, maxFieldLen),
				CommandLine:     clip(msg, maxFieldLen),
				SourceReference: ref,
				Confidence:      0.90,
				Extra:           extra,
			},
			map[string]any{
				"source":      b.sourcePath,
				"line_number": lineNo,
				"stream":      stream,
				"timestamp":   ts,
				"message":     clip(msg, 2048),
			},
		)

		// Also extract embedded JWT claims, endpoints, mining pools, and ghost paths from log message.
		scanIndicatorsInTextWithTime(msg, ref, 0, "container_log", ts, tsBasis, b)
		scanGhostPathsFromText(msg, ref, b)
	}
}

func parseSpecOrConfigDump(data []byte, kind string, b *eventBuilder) {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		// Fallback to indicator scan if malformed JSON.
		scanIndicatorsInBytes(data, 0, kind, b)
		return
	}

	var ts time.Time
	tsBasis := ""
	for _, k := range []string{"created", "checkPointTime", "checkpointTime", "timestamp"} {
		if s, ok := root[k].(string); ok && s != "" {
			if parsed, err := time.Parse(time.RFC3339Nano, s); err == nil {
				ts = parsed.UTC()
				tsBasis = "criu_" + kind + "_" + k
				break
			}
		}
	}

	hostname, _ := root["hostname"].(string)
	containerName, _ := root["name"].(string)
	imageName, _ := root["rootfsImageName"].(string)
	if imageName == "" {
		imageName, _ = root["rootfsImage"].(string)
	}

	// Extract OCI spec process args/cwd/env.
	var args []string
	var cwd string
	var envCount int
	if proc, ok := root["process"].(map[string]any); ok {
		cwd, _ = proc["cwd"].(string)
		if rawArgs, ok := proc["args"].([]any); ok {
			for _, a := range rawArgs {
				if s, ok := a.(string); ok {
					args = append(args, s)
				}
			}
		}
		if rawEnv, ok := proc["env"].([]any); ok {
			envCount = len(rawEnv)
		}
	}

	procName := ""
	cmdline := strings.Join(args, " ")
	if len(args) > 0 {
		procName = path.Base(args[0])
	}

	extra := map[string]string{
		"dump_kind": kind,
	}
	if tsBasis != "" {
		extra["timestamp_basis"] = tsBasis
	}
	if containerName != "" {
		extra["container_name"] = containerName
	}
	if imageName != "" {
		extra["container_image"] = imageName
	}
	if cwd != "" {
		extra["cwd"] = cwd
	}
	if envCount > 0 {
		extra["env_count"] = strconv.Itoa(envCount)
	}
	if ann, ok := root["annotations"].(map[string]any); ok {
		for _, k := range []string{
			"io.kubernetes.pod.name",
			"io.kubernetes.pod.namespace",
			"io.kubernetes.container.name",
			"io.kubernetes.cri.container-name",
			"io.kubernetes.cri.sandbox-name",
			"io.kubernetes.cri.sandbox-namespace",
		} {
			if v, ok := ann[k].(string); ok && v != "" {
				extra[k] = clip(v, 256)
			}
		}
	}

	if cmdline != "" || containerName != "" || imageName != "" || hostname != "" {
		b.emit(
			kind+":meta:"+hostname+":"+containerName+":"+cmdline,
			model.Event{
				Timestamp:       ts,
				Host:            hostname,
				EventType:       EventCRIUProcess,
				ProcessName:     clip(procName, 256),
				CommandLine:     clip(cmdline, maxFieldLen),
				FilePath:        clip(b.sourcePath, maxFieldLen),
				SourceReference: kind,
				Confidence:      0.95,
				Extra:           extra,
			},
			map[string]any{
				"source":          b.sourcePath,
				"dump_kind":       kind,
				"hostname":        hostname,
				"container_name":  containerName,
				"container_image": imageName,
				"cmdline":         cmdline,
				"cwd":             cwd,
			},
		)
	}

	// Scan JSON string values for embedded JWTs, stratum/pool URLs, etc.
	scanIndicatorsInBytes(data, 0, kind, b)
}

func parseGenericImg(data []byte, b *eventBuilder) {
	for _, s := range extractPrintableStrings(data, 5, 1024) {
		if b.full() {
			break
		}
		scanGhostPathsFromText(s, "generic_img", b)
		scanIndicatorsInText(s, "generic_img", 0, "generic_img", b)
	}
}

func emitSocketEndpoint(sk inetSocket, ref string, b *eventBuilder) {
	if sk.dstIP == "" && sk.srcIP == "" {
		return
	}
	if sk.dstIP == "0.0.0.0" && sk.dstPort == 0 && (sk.srcIP == "0.0.0.0" || sk.srcIP == "") {
		return
	}
	proto := "tcp"
	if sk.proto == 17 {
		proto = "udp"
	}
	endpoint := ""
	if sk.dstIP != "" && sk.dstPort > 0 {
		endpoint = fmt.Sprintf("%s:%d", sk.dstIP, sk.dstPort)
	} else if sk.srcIP != "" && sk.srcPort > 0 {
		endpoint = fmt.Sprintf("%s:%d", sk.srcIP, sk.srcPort)
	}
	extra := map[string]string{
		"endpoint": endpoint,
		"protocol": proto,
	}
	if sk.srcPort > 0 {
		extra["src_port"] = strconv.Itoa(sk.srcPort)
	}
	if sk.state > 0 {
		extra["tcp_state"] = strconv.Itoa(sk.state)
	}
	b.emit(
		fmt.Sprintf("sock:%s:%d->%s:%d:%s", sk.srcIP, sk.srcPort, sk.dstIP, sk.dstPort, proto),
		model.Event{
			EventType:       EventCRIUNetworkEndpoint,
			NetworkSource:   sk.srcIP,
			NetworkDest:     sk.dstIP,
			NetworkDestPort: sk.dstPort,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		},
		map[string]any{
			"source":   b.sourcePath,
			"src_ip":   sk.srcIP,
			"src_port": sk.srcPort,
			"dst_ip":   sk.dstIP,
			"dst_port": sk.dstPort,
			"protocol": proto,
		},
	)
}

func extractTextProcesses(text, ref string, b *eventBuilder) {
	sc := bufio.NewScanner(strings.NewReader(text))
	lineNo := 0
	for sc.Scan() && !b.full() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if m := dumpLogPIDCommRe.FindStringSubmatch(line); len(m) == 3 {
			pid, _ := strconv.Atoi(m[1])
			b.emit(
				fmt.Sprintf("proc:%d:%s", pid, m[2]),
				model.Event{
					EventType:       EventCRIUProcess,
					ProcessName:     m[2],
					PID:             int64(pid),
					SourceReference: fmt.Sprintf("%s:line:%d", ref, lineNo),
					Confidence:      0.85,
					Extra:           map[string]string{"pid": strconv.Itoa(pid), "comm": m[2]},
				},
				map[string]any{"source": b.sourcePath, "line": lineNo, "raw": clip(line, 512)},
			)
		}
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
