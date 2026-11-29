// Package linuxaudit parses Linux auditd logs (/var/log/audit/audit.log and
// plain numbered rotations such as audit.log.1).
//
// # Grouping and streaming
//
// Linux auditd splits a single kernel event (such as execve) across multiple
// records sharing the same audit(epoch.ms:serial) identifier: SYSCALL, EXECVE,
// CWD, PATH, and PROCTITLE. This parser streams line-by-line with a bounded
// FIFO grouping window so adjacent and interleaved multi-CPU records coalesce
// into one rich EventProcessCreate without loading large logs into RAM.
//
// # Timestamps
//
// Every auditd record carries a kernel UTC epoch timestamp with millisecond
// precision in msg=audit(<sec>.<ms>:<serial>):, so emitted events carry exact
// UTC timestamps.
package linuxaudit

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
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

const parserName = "linuxaudit@1"

const (
	maxLineBytes       = 64 << 10
	maxRawBytes        = 8 << 10
	maxCommandBytes    = 8192
	maxWindowGroups    = 64
	batchEvents        = 256
	batchByteLimit     = 1 << 20
	maxEventsNonStream = 2_000_000
)

var (
	auditRotationRe = regexp.MustCompile(`(?i)^audit\.log\.[0-9]+$`)
	auditLineRe     = regexp.MustCompile(`^(?:node=(\S+)\s+)?type=([A-Z0-9_]+)\s+msg=audit\(([0-9]+)\.([0-9]+):([0-9]+)\):\s*(.*)$`)
	execArgRe       = regexp.MustCompile(`^a([0-9]+)(?:\[([0-9]+)\])?$`)
)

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

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactLinuxAuditLog }

// Detect matches /var/log/audit/audit.log and plain numbered rotations
// (audit.log.1, etc.). Compressed rotations (.gz) are not claimed.
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(relPath, `\`, "/"))
	if strings.EqualFold(base, "audit.log") {
		return true
	}
	return auditRotationRe.MatchString(base)
}

// DetectContent claims a file whose leading lines match Linux auditd's
// unmistakable "type=<TYPE> msg=audit(<epoch>.<ms>:<serial>):" header.
func (Parser) DetectContent(header []byte) bool {
	return looksLikeAuditLog(header)
}

// ConfirmContent verifies that a name-matched file contains auditd records.
func (Parser) ConfirmContent(header []byte) bool {
	return looksLikeAuditLog(header)
}

func looksLikeAuditLog(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	text := strings.TrimPrefix(string(header), "\xef\xbb\xbf")
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if auditLineRe.MatchString(line) {
			return true
		}
	}
	return false
}

// Parse parses an audit.log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses an audit.log file with optional collection context.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(context.Background(), absPath, pc, func(batch parsers.ParseResult) error {
		if len(out.Events)+len(batch.Events) > maxEventsNonStream {
			return fmt.Errorf("linuxaudit: exceeded non-streaming cap of %d events", maxEventsNonStream)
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

type fieldVal struct {
	val    string
	quoted bool
}

type auditGroup struct {
	auditID   string
	serial    string
	ts        time.Time
	node      string
	firstLine int

	hasSyscall   bool
	syscallKV    map[string]fieldVal
	hasExecve    bool
	execArgs     map[int]map[int]string // argIdx -> partIdx -> decoded chunk
	hasProctitle bool
	proctitle    string
	cwd          string
	paths        []string

	authType string
	authKV   map[string]fieldVal
	authMsg  map[string]fieldVal

	addUserKV  map[string]fieldVal
	addUserMsg map[string]fieldVal

	rawLines []string
	rawLen   int
}

// ParseStream streams an audit.log file line-by-line, coalescing records by
// audit(epoch.ms:serial) within a bounded FIFO window.
func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	cov := &model.ParseCoverage{}
	if sink == nil {
		return cov, errors.New("linuxaudit: nil record sink")
	}

	f, err := os.Open(absPath)
	if err != nil {
		cov.RecordsFailed++
		return cov, err
	}
	defer f.Close()

	sourceName := filepath.Base(absPath)
	if pc.EvidencePath != "" {
		sourceName = pc.EvidencePath
	}

	rd := bufio.NewReaderSize(f, 64<<10)
	var (
		batch   parsers.ParseResult
		pending int
		lineNo  int
		order   []string
		groups  = make(map[string]*auditGroup, maxWindowGroups)
	)

	flushBatch := func() error {
		if len(batch.Events) == 0 {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := sink(batch); err != nil {
			return err
		}
		batch = parsers.ParseResult{}
		pending = 0
		return nil
	}

	emitGroup := func(g *auditGroup) error {
		evs := buildEventsFromGroup(g, sourceName)
		if len(evs) == 0 {
			cov.RecordsRead++
			cov.Unmapped++
			return nil
		}
		rawStr := clip(strings.Join(g.rawLines, "\n"), maxRawBytes)
		for _, ev := range evs {
			batch.Events = append(batch.Events, ev)
			batch.Raw = append(batch.Raw, model.RawEvidence{
				SourceReference: ev.SourceReference,
				Raw:             rawStr,
			})
			cov.RecordsRead++
			cov.Mapped++
			pending += len(rawStr) + len(ev.CommandLine)
			if len(batch.Events) >= batchEvents || pending >= batchByteLimit {
				if err := flushBatch(); err != nil {
					return err
				}
			}
		}
		return nil
	}

	evictOldest := func() error {
		if len(order) == 0 {
			return nil
		}
		id := order[0]
		order = order[1:]
		g := groups[id]
		delete(groups, id)
		return emitGroup(g)
	}

	for {
		if lineNo%256 == 0 {
			if err := ctx.Err(); err != nil {
				cov.LimitReached = true
				return cov, err
			}
		}
		line, tooLong, readErr := readLine(rd)
		if readErr == io.EOF && line == "" && !tooLong {
			break
		}
		if readErr != nil && readErr != io.EOF {
			cov.RecordsFailed++
			return cov, readErr
		}
		lineNo++
		if tooLong {
			cov.RecordsRead++
			cov.Unmapped++
			if readErr == io.EOF {
				break
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if readErr == io.EOF {
				break
			}
			continue
		}

		m := auditLineRe.FindStringSubmatch(trimmed)
		if m == nil {
			cov.RecordsRead++
			cov.Unmapped++
			if readErr == io.EOF {
				break
			}
			continue
		}

		node, recType, secStr, msStr, serial, body := m[1], m[2], m[3], m[4], m[5], m[6]
		if !isTargetRecordType(recType) {
			cov.RecordsRead++
			cov.Unmapped++
			if readErr == io.EOF {
				break
			}
			continue
		}

		sec, err1 := strconv.ParseInt(secStr, 10, 64)
		ms, err2 := strconv.ParseInt(msStr, 10, 64)
		if err1 != nil || err2 != nil {
			cov.RecordsRead++
			cov.Unmapped++
			if readErr == io.EOF {
				break
			}
			continue
		}
		ts := time.Unix(sec, ms*int64(time.Millisecond)).UTC()
		auditID := secStr + "." + msStr + ":" + serial

		g, exists := groups[auditID]
		if !exists {
			if len(order) >= maxWindowGroups {
				if err := evictOldest(); err != nil {
					return cov, err
				}
			}
			g = &auditGroup{
				auditID:   auditID,
				serial:    serial,
				ts:        ts,
				node:      normalize.Host(node),
				firstLine: lineNo,
			}
			groups[auditID] = g
			order = append(order, auditID)
		}
		if g.rawLen < maxRawBytes {
			g.rawLines = append(g.rawLines, clip(trimmed, maxRawBytes-g.rawLen))
			g.rawLen += len(trimmed) + 1
		}

		kv := parseKV(body)
		switch recType {
		case "SYSCALL":
			g.hasSyscall = true
			g.syscallKV = kv
		case "EXECVE":
			g.hasExecve = true
			if g.execArgs == nil {
				g.execArgs = make(map[int]map[int]string)
			}
			for k, fv := range kv {
				am := execArgRe.FindStringSubmatch(k)
				if am == nil {
					continue
				}
				idx, _ := strconv.Atoi(am[1])
				part := 0
				if am[2] != "" {
					part, _ = strconv.Atoi(am[2])
				}
				if g.execArgs[idx] == nil {
					g.execArgs[idx] = make(map[int]string)
				}
				g.execArgs[idx][part] = decodeAuditField(fv, false)
			}
		case "PROCTITLE":
			if fv, ok := kv["proctitle"]; ok {
				g.hasProctitle = true
				g.proctitle = decodeAuditField(fv, true)
			}
		case "CWD":
			if fv, ok := kv["cwd"]; ok {
				g.cwd = decodeAuditField(fv, false)
			}
		case "PATH":
			if fv, ok := kv["name"]; ok && len(g.paths) < 16 {
				p := decodeAuditField(fv, false)
				if p != "" && p != "(null)" {
					g.paths = append(g.paths, p)
				}
			}
		case "USER_AUTH", "USER_LOGIN", "USER_ACCT":
			g.authType = recType
			g.authKV = kv
			if mv, ok := kv["msg"]; ok {
				g.authMsg = parseKV(mv.val)
			}
		case "ADD_USER":
			g.addUserKV = kv
			if mv, ok := kv["msg"]; ok {
				g.addUserMsg = parseKV(mv.val)
			}
		}

		if readErr == io.EOF {
			break
		}
	}

	for len(order) > 0 {
		if err := evictOldest(); err != nil {
			return cov, err
		}
	}
	if err := flushBatch(); err != nil {
		return cov, err
	}
	return cov, nil
}

func isTargetRecordType(t string) bool {
	switch t {
	case "SYSCALL", "EXECVE", "PROCTITLE", "CWD", "PATH", "USER_AUTH", "USER_LOGIN", "USER_ACCT", "ADD_USER":
		return true
	default:
		return false
	}
}

func buildEventsFromGroup(g *auditGroup, sourceName string) []model.Event {
	var out []model.Event

	// 1. Process execution (EXECVE record, or SYSCALL for execve/execveat).
	// Non-exec syscalls (statx, openat, read, write, fstat, etc.) also carry
	// PROCTITLE in Linux auditd and must not be emitted as process_create.
	if isExecGroup(g) {
		out = append(out, buildExecEvent(g, sourceName))
	}

	// 2. Authentication (USER_AUTH / USER_LOGIN / USER_ACCT).
	if g.authType != "" {
		if ev, ok := buildAuthEvent(g, sourceName); ok {
			out = append(out, ev)
		}
	}

	// 3. Account creation (ADD_USER).
	if g.addUserKV != nil {
		out = append(out, buildAddUserEvent(g, sourceName))
	}

	return out
}

func isExecGroup(g *auditGroup) bool {
	if g.hasExecve {
		return true
	}
	if !g.hasSyscall {
		return false
	}
	if name := strings.TrimSpace(g.syscallKV["SYSCALL"].val); name != "" {
		return isExecSyscall(name)
	}
	return isExecSyscall(g.syscallKV["syscall"].val)
}

func isExecSyscall(sc string) bool {
	switch strings.ToLower(strings.TrimSpace(sc)) {
	case "59", "322", "221", "281", "11", "execve", "execveat":
		return true
	default:
		return false
	}
}

func buildExecEvent(g *auditGroup, sourceName string) model.Event {
	cmdLine := assembleExecveArgs(g.execArgs)
	if cmdLine == "" && g.proctitle != "" {
		cmdLine = g.proctitle
	}
	cmdLine = clip(strings.TrimSpace(cmdLine), maxCommandBytes)

	var exe, comm, uid, auid, euid, gid, tty, ses, key, syscallNum, success, exitCode string
	var pid, ppid int64

	if g.syscallKV != nil {
		exe = decodeAuditField(g.syscallKV["exe"], false)
		comm = decodeAuditField(g.syscallKV["comm"], false)
		uid = cleanUnknown(g.syscallKV["uid"].val)
		auid = cleanUnknown(g.syscallKV["auid"].val)
		euid = cleanUnknown(g.syscallKV["euid"].val)
		gid = cleanUnknown(g.syscallKV["gid"].val)
		tty = cleanUnknown(g.syscallKV["tty"].val)
		ses = cleanUnknown(g.syscallKV["ses"].val)
		key = decodeAuditField(g.syscallKV["key"], false)
		syscallNum = g.syscallKV["syscall"].val
		success = g.syscallKV["success"].val
		exitCode = g.syscallKV["exit"].val
		pid, _ = strconv.ParseInt(g.syscallKV["pid"].val, 10, 64)
		ppid, _ = strconv.ParseInt(g.syscallKV["ppid"].val, 10, 64)
	}

	procName := comm
	if procName == "" && exe != "" {
		procName = filepath.Base(exe)
	}
	user := pickAuditUser(g.syscallKV, uid, auid)

	auditType := "SYSCALL"
	switch {
	case g.hasSyscall && g.hasExecve:
		auditType = "SYSCALL+EXECVE"
	case g.hasExecve:
		auditType = "EXECVE"
	case g.hasSyscall && g.hasProctitle:
		auditType = "SYSCALL+PROCTITLE"
	case g.hasProctitle:
		auditType = "PROCTITLE"
	}

	extra := map[string]string{
		"audit_id":        g.auditID,
		"audit_serial":    g.serial,
		"audit_type":      auditType,
		"syscall":         syscallNum,
		"success":         success,
		"exit":            exitCode,
		"uid":             uid,
		"auid":            auid,
		"euid":            euid,
		"gid":             gid,
		"tty":             tty,
		"ses":             ses,
		"key":             key,
		"comm":            comm,
		"exe":             exe,
		"cwd":             g.cwd,
		"proctitle":       clip(g.proctitle, 2048),
		"line_number":     strconv.Itoa(g.firstLine),
		"timestamp_known": "true",
		"timestamp_basis": "UTC epoch from Linux auditd msg=audit(epoch.ms:serial)",
	}
	if len(g.paths) > 0 {
		extra["paths"] = clip(strings.Join(g.paths, ", "), 2048)
	}
	cleanEmpty(extra)

	return model.Event{
		Timestamp:       g.ts,
		Host:            g.node,
		User:            user,
		EventType:       model.EventProcessCreate,
		ProcessName:     procName,
		ProcessPath:     exe,
		PID:             pid,
		PPID:            ppid,
		CommandLine:     cmdLine,
		FilePath:        sourceName,
		ArtifactType:    model.ArtifactLinuxAuditLog,
		Parser:          parserName,
		SourceReference: "audit:" + g.auditID,
		Confidence:      0.95,
		Extra:           extra,
	}
}

func buildAuthEvent(g *auditGroup, sourceName string) (model.Event, bool) {
	res := strings.ToLower(cleanUnknown(g.authMsg["res"].val))
	var evType string
	switch res {
	case "success":
		evType = model.EventLogonSuccess
	case "failed", "fail":
		evType = model.EventLogonFailure
	default:
		return model.Event{}, false
	}

	acct := cleanUnknown(decodeAuditField(g.authMsg["acct"], false))
	if acct == "" {
		acct = cleanUnknown(g.authMsg["id"].val)
	}
	uid := cleanUnknown(g.authKV["uid"].val)
	auid := cleanUnknown(g.authKV["auid"].val)
	if acct == "" {
		acct = pickAuditUser(g.authKV, uid, auid)
	}

	exe := cleanUnknown(decodeAuditField(g.authMsg["exe"], false))
	addr := cleanUnknown(g.authMsg["addr"].val)
	hostname := cleanUnknown(g.authMsg["hostname"].val)
	terminal := cleanUnknown(g.authMsg["terminal"].val)
	op := cleanUnknown(g.authMsg["op"].val)
	grantors := cleanUnknown(g.authMsg["grantors"].val)
	pid, _ := strconv.ParseInt(g.authKV["pid"].val, 10, 64)

	procName := ""
	if exe != "" {
		procName = filepath.Base(exe)
	}

	extra := map[string]string{
		"audit_id":        g.auditID,
		"audit_serial":    g.serial,
		"audit_type":      g.authType,
		"outcome":         res,
		"op":              op,
		"grantors":        grantors,
		"terminal":        terminal,
		"remote_hostname": hostname,
		"uid":             uid,
		"auid":            auid,
		"ses":             cleanUnknown(g.authKV["ses"].val),
		"line_number":     strconv.Itoa(g.firstLine),
		"timestamp_known": "true",
		"timestamp_basis": "UTC epoch from Linux auditd msg=audit(epoch.ms:serial)",
	}
	cleanEmpty(extra)

	return model.Event{
		Timestamp:       g.ts,
		Host:            g.node,
		User:            acct,
		EventType:       evType,
		ProcessName:     procName,
		ProcessPath:     exe,
		PID:             pid,
		FilePath:        sourceName,
		NetworkSource:   addr,
		ArtifactType:    model.ArtifactLinuxAuditLog,
		Parser:          parserName,
		SourceReference: "audit:" + g.auditID,
		Confidence:      0.95,
		Extra:           extra,
	}, true
}

func buildAddUserEvent(g *auditGroup, sourceName string) model.Event {
	acct := cleanUnknown(decodeAuditField(g.addUserMsg["acct"], false))
	if acct == "" {
		acct = cleanUnknown(g.addUserMsg["id"].val)
	}
	exe := cleanUnknown(decodeAuditField(g.addUserMsg["exe"], false))
	res := strings.ToLower(cleanUnknown(g.addUserMsg["res"].val))
	op := cleanUnknown(g.addUserMsg["op"].val)
	addr := cleanUnknown(g.addUserMsg["addr"].val)
	terminal := cleanUnknown(g.addUserMsg["terminal"].val)
	uid := cleanUnknown(g.addUserKV["uid"].val)
	auid := cleanUnknown(g.addUserKV["auid"].val)
	pid, _ := strconv.ParseInt(g.addUserKV["pid"].val, 10, 64)

	procName := ""
	if exe != "" {
		procName = filepath.Base(exe)
	}

	extra := map[string]string{
		"audit_id":        g.auditID,
		"audit_serial":    g.serial,
		"audit_type":      "ADD_USER",
		"object_type":     "user",
		"object_name":     acct,
		"outcome":         res,
		"op":              op,
		"terminal":        terminal,
		"actor_uid":       uid,
		"actor_auid":      auid,
		"ses":             cleanUnknown(g.addUserKV["ses"].val),
		"line_number":     strconv.Itoa(g.firstLine),
		"timestamp_known": "true",
		"timestamp_basis": "UTC epoch from Linux auditd msg=audit(epoch.ms:serial)",
	}
	cleanEmpty(extra)

	return model.Event{
		Timestamp:       g.ts,
		Host:            g.node,
		User:            acct,
		EventType:       model.EventAccountCreated,
		ProcessName:     procName,
		ProcessPath:     exe,
		PID:             pid,
		FilePath:        sourceName,
		NetworkSource:   addr,
		ArtifactType:    model.ArtifactLinuxAuditLog,
		Parser:          parserName,
		SourceReference: "audit:" + g.auditID,
		Confidence:      0.95,
		Extra:           extra,
	}
}

func assembleExecveArgs(args map[int]map[int]string) string {
	if len(args) == 0 {
		return ""
	}
	idxs := make([]int, 0, len(args))
	for i := range args {
		idxs = append(idxs, i)
	}
	sort.Ints(idxs)

	out := make([]string, 0, len(idxs))
	for _, idx := range idxs {
		partsMap := args[idx]
		pIdxs := make([]int, 0, len(partsMap))
		for p := range partsMap {
			pIdxs = append(pIdxs, p)
		}
		sort.Ints(pIdxs)
		var b strings.Builder
		for _, p := range pIdxs {
			b.WriteString(partsMap[p])
		}
		out = append(out, b.String())
	}
	return strings.Join(out, " ")
}

func pickAuditUser(kv map[string]fieldVal, uid, auid string) string {
	if kv != nil {
		// Enriched audit logs (log_format=ENRICHED) emit uppercase UID="root" / AUID="alice".
		if v := cleanUnknown(kv["UID"].val); v != "" {
			return v
		}
		if v := cleanUnknown(kv["AUID"].val); v != "" {
			return v
		}
	}
	if auid != "" && auid != "4294967295" && auid != "unset" {
		return "auid:" + auid
	}
	if uid != "" {
		if uid == "0" {
			return "root"
		}
		return "uid:" + uid
	}
	return ""
}

// decodeAuditField decodes an auditd string value.
// Quoted values are already literal strings. Unquoted even-length hex strings
// are hex-decoded per Linux kernel audit_log_untrustedstring semantics.
func decodeAuditField(fv fieldVal, nulAsSpace bool) string {
	if fv.val == "" {
		return ""
	}
	if fv.quoted {
		return fv.val
	}
	if fv.val == "(null)" || fv.val == "?" {
		return ""
	}
	if len(fv.val) >= 2 && len(fv.val)%2 == 0 && isAllHex(fv.val) {
		decoded, err := hex.DecodeString(fv.val)
		if err == nil {
			if nulAsSpace {
				for i, c := range decoded {
					if c == 0 {
						decoded[i] = ' '
					}
				}
			}
			s := strings.TrimRight(string(decoded), "\x00 ")
			if utf8.ValidString(s) {
				return s
			}
		}
	}
	return fv.val
}

func isAllHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// parseKV parses space-separated key=value tokens, honoring double-quoted
// ("...") and single-quoted ('...') values (such as msg='...').
func parseKV(s string) map[string]fieldVal {
	out := make(map[string]fieldVal)
	i, n := 0, len(s)
	for i < n {
		for i < n && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= n {
			break
		}
		// Skip Linux ENRICHED separator "\x1d".
		if s[i] == 0x1d {
			i++
			continue
		}
		keyStart := i
		for i < n && s[i] != '=' && s[i] != ' ' && s[i] != '\t' && s[i] != 0x1d {
			i++
		}
		if i >= n || s[i] != '=' {
			for i < n && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			continue
		}
		key := s[keyStart:i]
		i++ // skip '='
		if i >= n {
			out[key] = fieldVal{}
			break
		}
		if s[i] == '"' || s[i] == '\'' {
			quote := s[i]
			i++
			valStart := i
			for i < n && s[i] != quote {
				i++
			}
			val := s[valStart:i]
			if i < n && s[i] == quote {
				i++
			}
			out[key] = fieldVal{val: val, quoted: true}
		} else {
			valStart := i
			for i < n && s[i] != ' ' && s[i] != '\t' && s[i] != 0x1d {
				i++
			}
			out[key] = fieldVal{val: s[valStart:i], quoted: false}
		}
	}
	return out
}

func cleanUnknown(v string) string {
	v = strings.TrimSpace(v)
	if v == "?" || v == "(null)" || v == "(none)" || v == "4294967295" {
		return ""
	}
	return v
}

func cleanEmpty(m map[string]string) {
	for k, v := range m {
		if v == "" {
			delete(m, k)
		}
	}
}

func readLine(rd *bufio.Reader) (line string, tooLong bool, err error) {
	var b []byte
	for {
		chunk, isPrefix, e := rd.ReadLine()
		if len(b)+len(chunk) > maxLineBytes {
			tooLong = true
		} else if !tooLong {
			b = append(b, chunk...)
		}
		if e != nil {
			return string(b), tooLong, e
		}
		if !isPrefix {
			return string(b), tooLong, nil
		}
	}
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 0 {
		return ""
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
