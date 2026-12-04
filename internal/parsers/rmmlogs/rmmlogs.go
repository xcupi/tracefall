// Package rmmlogs parses Remote Monitoring & Management (RMM) session and
// activity logs commonly leveraged for legitimate administration or
// adversary remote access (MITRE ATT&CK T1219):
//   - AnyDesk: ad.trace, ad_svc.trace, connection_trace.txt
//   - TeamViewer: Connections_incoming.txt, Connections.txt, TeamViewer*_Logfile.log
//   - ScreenConnect / ConnectWise Control: ScreenConnect*.log / *.txt
//   - NinjaOne RMM: ProgramData/NinjaRMMAgent/logs/*.log
package rmmlogs

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName   = "rmmlogs@1"
	maxFileBytes = 64 << 20 // 64 MiB
	maxEvents    = 25_000
	maxLines     = 250_000
)

// ErrNotRMMLog indicates the file does not contain recognized RMM log records.
var ErrNotRMMLog = errors.New("rmmlogs: unrecognized RMM log format")

var (
	// AnyDesk ad.trace / ad_svc.trace:
	// "info 2026-04-15 10:22:33.123 back 1234 5678 app.backend - Incoming session request: Operator (123456789)"
	reAnyDeskLine = regexp.MustCompile(`^(?i)(info|warning|error|debug)\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(.+)$`)
	reAnyDeskReq  = regexp.MustCompile(`(?i)incoming session request:\s*(.+?)\s*\(([^)]+)\)`)
	reAnyDeskIP   = regexp.MustCompile(`(?i)(?:logged in from|external address:?|connected from|client address:?)\s+([0-9a-fA-F:.]+)(?::(\d+))?`)
	reAnyDeskID   = regexp.MustCompile(`(?i)(?:accepting from|remote id[:=]?|client id[:=]?|from id[:=]?)\s*([0-9]{6,12}|[a-zA-Z0-9._-]+@ad)`)

	// AnyDesk connection_trace.txt:
	// "Incoming    2026-04-15, 10:22    123456789    Operator    ..."
	reAnyDeskConnTrace = regexp.MustCompile(`(?i)^(Incoming|Outgoing)\s+(\d{4}-\d{2}-\d{2},?\s+\d{2}:\d{2}(?::\d{2})?)\s+(\S+)(?:\s+(.*))?$`)

	// TeamViewer Connections_incoming.txt date format: DD-MM-YYYY HH:MM:SS
	reTVDate = regexp.MustCompile(`^\d{2}-\d{2}-\d{4}\s+\d{2}:\d{2}:\d{2}$`)

	// TeamViewer*_Logfile.log:
	// "2026/04/15 10:22:33.123  1234  5678 S0   Incoming connection from ..."
	reTVLogLine = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(.+)$`)

	// ScreenConnect / ConnectWise Control log line:
	// "2026-04-15T10:22:33Z ..." or "2026-04-15 10:22:33 ..."
	reSCLine = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(.+)$`)

	// NinjaOne RMM agent log line:
	// "2026-04-15 10:22:33.123 [INFO] ..." or "[2026-04-15T10:22:33Z] INFO ..."
	reNinjaLine = regexp.MustCompile(`^\[?(\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s*(?:\[?(?i)(info|warn|warning|error|debug|trace|fatal)\]?[:\s]+)?(.+)$`)

	reIPv4  = regexp.MustCompile(`\b(\d{1,3}(?:\.\d{1,3}){3})\b`)
	reNumID = regexp.MustCompile(`\b(\d{8,12})\b`)
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactRMMLog }

// Detect matches well-known AnyDesk, TeamViewer, and ScreenConnect log paths.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := filepath.Base(norm)

	// AnyDesk
	if base == "ad.trace" || base == "ad_svc.trace" {
		return true
	}
	if base == "connection_trace.txt" && strings.Contains(norm, "anydesk") {
		return true
	}

	// TeamViewer
	if base == "connections_incoming.txt" {
		return true
	}
	if base == "connections.txt" && strings.Contains(norm, "teamviewer") {
		return true
	}
	if strings.HasPrefix(base, "teamviewer") && (strings.HasSuffix(base, ".log") || strings.HasSuffix(base, ".txt")) {
		return true
	}

	// ScreenConnect / ConnectWise Control
	if (strings.HasPrefix(base, "screenconnect") || strings.Contains(norm, "screenconnect") || strings.Contains(norm, "connectwise")) &&
		(strings.HasSuffix(base, ".log") || strings.HasSuffix(base, ".txt")) {
		return true
	}

	// NinjaOne RMM (ProgramData/NinjaRMMAgent/logs/*.log)
	if strings.Contains(norm, "ninjarmmagent/logs/") && strings.HasSuffix(base, ".log") {
		return true
	}

	// Remote Utilities (rut_log_*.html, install.log) & Quick Assist WebView2 LevelDB (*.log)
	if detectRUTOrQuickAssist(relPath) {
		return true
	}

	return false
}

// ConfirmContent rejects unrelated binary files and checks for recognized RMM log syntax
// (including binary-framed Quick Assist WebView2 LevelDB logs).
func (Parser) ConfirmContent(header []byte) bool {
	if confirmQuickAssistLevelDB(header) {
		return true
	}
	if confirmRUTContent(header) {
		return true
	}
	if len(header) < 8 || bytes.IndexByte(header, 0x00) >= 0 {
		return false
	}
	text := string(header)
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if reAnyDeskLine.MatchString(line) || reAnyDeskConnTrace.MatchString(line) || reTVLogLine.MatchString(line) {
			return true
		}
		if isTVConnectionsLine(line) {
			return true
		}
		low := strings.ToLower(line)
		if reSCLine.MatchString(line) && (strings.Contains(low, "screenconnect") || strings.Contains(low, "session") || strings.Contains(low, "connected") || strings.Contains(low, "host") || strings.Contains(low, "guest")) {
			return true
		}
		if m := reNinjaLine.FindStringSubmatch(line); m != nil {
			if m[2] != "" || strings.Contains(low, "ninja") || strings.Contains(low, "action") || strings.Contains(low, "script") || strings.Contains(low, "remote") || strings.Contains(low, "shell") || strings.Contains(low, "agent") || strings.Contains(low, "connect") {
				return true
			}
		}
	}
	return false
}

func isTVConnectionsLine(line string) bool {
	cols := strings.Split(line, "\t")
	if len(cols) < 5 {
		return false
	}
	return reTVDate.MatchString(strings.TrimSpace(cols[2]))
}

// Parse parses an RMM log file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext classifies the RMM log kind and extracts session/transfer records.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("rmmlogs: file exceeds %d bytes", maxFileBytes)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = absPath
	}
	kind := classifyLogKind(evPath)

	switch kind {
	case "remote_utilities_html":
		return parseRUTHTMLFile(absPath, evPath)
	case "remote_utilities_install":
		return parseRUTInstallLogFile(absPath, evPath, ctx.TimeBasis)
	case "quick_assist_leveldb":
		return parseQuickAssistLevelDBFile(absPath, evPath)
	}

	var res parsers.ParseResult
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)

	lineNo := 0
	for sc.Scan() && len(res.Events) < maxEvents && lineNo < maxLines {
		lineNo++
		line := strings.TrimSpace(strings.TrimRight(sc.Text(), "\r"))
		if line == "" {
			continue
		}

		var (
			ev  model.Event
			raw model.RawEvidence
			ok  bool
		)
		switch kind {
		case "anydesk_trace":
			ev, raw, ok = parseAnyDeskTraceLine(line, lineNo, evPath, ctx.TimeBasis)
		case "anydesk_conn_trace":
			ev, raw, ok = parseAnyDeskConnTraceLine(line, lineNo, evPath, ctx.TimeBasis)
		case "teamviewer_connections":
			ev, raw, ok = parseTVConnectionsLine(line, lineNo, evPath)
		case "teamviewer_log":
			ev, raw, ok = parseTVLogLine(line, lineNo, evPath, ctx.TimeBasis)
		case "screenconnect":
			ev, raw, ok = parseScreenConnectLine(line, lineNo, evPath, ctx.TimeBasis)
		case "ninjaone":
			ev, raw, ok = parseNinjaOneLine(line, lineNo, evPath, ctx.TimeBasis)
		default:
			// Auto-detect line format when path is generic.
			if ev, raw, ok = parseAnyDeskTraceLine(line, lineNo, evPath, ctx.TimeBasis); !ok {
				if ev, raw, ok = parseTVConnectionsLine(line, lineNo, evPath); !ok {
					if ev, raw, ok = parseTVLogLine(line, lineNo, evPath, ctx.TimeBasis); !ok {
						if ev, raw, ok = parseScreenConnectLine(line, lineNo, evPath, ctx.TimeBasis); !ok {
							ev, raw, ok = parseNinjaOneLine(line, lineNo, evPath, ctx.TimeBasis)
						}
					}
				}
			}
		}

		if ok {
			res.Events = append(res.Events, ev)
			res.Raw = append(res.Raw, raw)
		}
	}
	if err := sc.Err(); err != nil {
		return parsers.ParseResult{}, err
	}

	return res, nil
}

func classifyLogKind(p string) string {
	norm := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	base := filepath.Base(norm)
	switch {
	case base == "ad.trace" || base == "ad_svc.trace":
		return "anydesk_trace"
	case base == "connection_trace.txt":
		return "anydesk_conn_trace"
	case base == "connections_incoming.txt" || base == "connections.txt":
		return "teamviewer_connections"
	case strings.HasPrefix(base, "teamviewer"):
		return "teamviewer_log"
	case strings.Contains(norm, "screenconnect") || strings.Contains(norm, "connectwise"):
		return "screenconnect"
	case strings.Contains(norm, "ninjarmmagent"):
		return "ninjaone"
	case isRUTHTMLPath(norm, base):
		return "remote_utilities_html"
	case isRUTInstallLogPath(norm, base):
		return "remote_utilities_install"
	case isQuickAssistLevelDBPath(norm, base):
		return "quick_assist_leveldb"
	default:
		return "auto"
	}
}

func parseAnyDeskTraceLine(line string, lineNo int, evPath string, tb *parsers.TimeBasis) (model.Event, model.RawEvidence, bool) {
	m := reAnyDeskLine.FindStringSubmatch(line)
	if m == nil {
		return model.Event{}, model.RawEvidence{}, false
	}
	level := strings.ToLower(m[1])
	tsStr := m[2]
	msg := m[3]
	low := strings.ToLower(msg)

	var (
		action      string
		direction   string
		remoteID    string
		displayName string
		srcIP       string
		elevated    bool
	)

	if rm := reAnyDeskReq.FindStringSubmatch(msg); rm != nil {
		action = "session_request"
		direction = "incoming"
		displayName = strings.TrimSpace(rm[1])
		remoteID = strings.TrimSpace(rm[2])
	} else if ipm := reAnyDeskIP.FindStringSubmatch(msg); ipm != nil {
		action = "session_login"
		direction = "incoming"
		srcIP = cleanIP(ipm[1])
	} else if strings.Contains(low, "file transfer") || strings.Contains(low, "ft.") || strings.Contains(low, "uploading file") || strings.Contains(low, "downloading file") {
		action = "file_transfer"
		direction = "incoming"
	} else if strings.Contains(low, "elevation") || strings.Contains(low, "admin privileges") || strings.Contains(low, "elevated") {
		action = "elevation"
		direction = "incoming"
		elevated = true
	} else if strings.Contains(low, "session started") || strings.Contains(low, "accepting from") || strings.Contains(low, "remote session") {
		action = "session_start"
		direction = "incoming"
	} else if strings.Contains(low, "session closed") || strings.Contains(low, "session stopped") {
		action = "session_end"
		direction = "incoming"
	} else {
		return model.Event{}, model.RawEvidence{}, false
	}

	if remoteID == "" {
		if idm := reAnyDeskID.FindStringSubmatch(msg); idm != nil {
			remoteID = strings.TrimSpace(idm[1])
		}
	}
	if srcIP == "" {
		if ipm := reIPv4.FindStringSubmatch(msg); ipm != nil {
			srcIP = cleanIP(ipm[1])
		}
	}

	ts, localTS := parseLocalTimestamp(tsStr, []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05"}, tb)
	return buildRMMEvent(rmmRecord{
		LineNo:      lineNo,
		RawLine:     line,
		SourcePath:  evPath,
		Tool:        "anydesk",
		LogKind:     "anydesk_trace",
		Direction:   direction,
		Action:      action,
		RemoteID:    remoteID,
		DisplayName: displayName,
		SourceIP:    srcIP,
		User:        extractUserFromPath(evPath),
		Detail:      truncate(msg, 512),
		Level:       level,
		Elevated:    elevated,
		Timestamp:   ts,
		LocalTS:     localTS,
	})
}

func parseAnyDeskConnTraceLine(line string, lineNo int, evPath string, tb *parsers.TimeBasis) (model.Event, model.RawEvidence, bool) {
	m := reAnyDeskConnTrace.FindStringSubmatch(line)
	if m == nil {
		return model.Event{}, model.RawEvidence{}, false
	}
	dir := strings.ToLower(m[1])
	tsStr := strings.ReplaceAll(m[2], ",", "")
	remoteID := strings.TrimSpace(m[3])
	rest := strings.TrimSpace(m[4])

	ts, localTS := parseLocalTimestamp(tsStr, []string{"2006-01-02 15:04:05", "2006-01-02 15:04"}, tb)
	return buildRMMEvent(rmmRecord{
		LineNo:     lineNo,
		RawLine:    line,
		SourcePath: evPath,
		Tool:       "anydesk",
		LogKind:    "anydesk_connection_trace",
		Direction:  dir,
		Action:     "session_connection",
		RemoteID:   remoteID,
		User:       extractUserFromPath(evPath),
		Detail:     truncate(rest, 512),
		Timestamp:  ts,
		LocalTS:    localTS,
	})
}

func parseTVConnectionsLine(line string, lineNo int, evPath string) (model.Event, model.RawEvidence, bool) {
	cols := strings.Split(line, "\t")
	if len(cols) < 5 {
		return model.Event{}, model.RawEvidence{}, false
	}
	remoteID := strings.TrimSpace(cols[0])
	displayName := strings.TrimSpace(cols[1])
	startStr := strings.TrimSpace(cols[2])
	endStr := strings.TrimSpace(cols[3])
	localUser := strings.TrimSpace(cols[4])
	actionRaw := ""
	connID := ""
	if len(cols) >= 6 {
		actionRaw = strings.TrimSpace(cols[5])
	}
	if len(cols) >= 7 {
		connID = strings.TrimSpace(cols[6])
	}

	ts, err := time.Parse("02-01-2006 15:04:05", startStr)
	if err != nil {
		return model.Event{}, model.RawEvidence{}, false
	}
	ts = ts.UTC()

	action := "remote_control"
	actLow := strings.ToLower(actionRaw)
	switch {
	case strings.Contains(actLow, "file"):
		action = "file_transfer"
	case strings.Contains(actLow, "vpn"):
		action = "vpn"
	case strings.Contains(actLow, "meeting"):
		action = "meeting"
	case actionRaw != "":
		action = strings.ToLower(strings.ReplaceAll(actionRaw, " ", "_"))
	}

	dir := "incoming"
	if strings.EqualFold(filepath.Base(strings.ReplaceAll(evPath, `\`, "/")), "connections.txt") {
		dir = "outgoing"
	}

	return buildRMMEvent(rmmRecord{
		LineNo:       lineNo,
		RawLine:      line,
		SourcePath:   evPath,
		Tool:         "teamviewer",
		LogKind:      "teamviewer_connections",
		Direction:    dir,
		Action:       action,
		RemoteID:     remoteID,
		DisplayName:  displayName,
		User:         localUser,
		ConnectionID: connID,
		EndTime:      endStr,
		Detail:       actionRaw,
		Timestamp:    ts,
	})
}

func parseTVLogLine(line string, lineNo int, evPath string, tb *parsers.TimeBasis) (model.Event, model.RawEvidence, bool) {
	m := reTVLogLine.FindStringSubmatch(line)
	if m == nil {
		return model.Event{}, model.RawEvidence{}, false
	}
	tsStr := m[1]
	msg := m[2]
	low := strings.ToLower(msg)

	action := ""
	dir := "incoming"
	switch {
	case strings.Contains(low, "filetransfer") || strings.Contains(low, "file transfer"):
		action = "file_transfer"
	case strings.Contains(low, "incoming") && (strings.Contains(low, "session") || strings.Contains(low, "connection") || strings.Contains(low, "login")):
		action = "session_start"
	case strings.Contains(low, "startsession") || strings.Contains(low, "participant") || strings.Contains(low, "authenticat"):
		action = "session_start"
	default:
		return model.Event{}, model.RawEvidence{}, false
	}

	srcIP := ""
	if ipm := reIPv4.FindStringSubmatch(msg); ipm != nil {
		srcIP = cleanIP(ipm[1])
	}
	remoteID := ""
	if idm := reNumID.FindStringSubmatch(msg); idm != nil {
		remoteID = idm[1]
	}

	ts, localTS := parseLocalTimestamp(tsStr, []string{"2006/01/02 15:04:05.000", "2006/01/02 15:04:05"}, tb)
	return buildRMMEvent(rmmRecord{
		LineNo:     lineNo,
		RawLine:    line,
		SourcePath: evPath,
		Tool:       "teamviewer",
		LogKind:    "teamviewer_logfile",
		Direction:  dir,
		Action:     action,
		RemoteID:   remoteID,
		SourceIP:   srcIP,
		User:       extractUserFromPath(evPath),
		Detail:     truncate(msg, 512),
		Timestamp:  ts,
		LocalTS:    localTS,
	})
}

func parseScreenConnectLine(line string, lineNo int, evPath string, tb *parsers.TimeBasis) (model.Event, model.RawEvidence, bool) {
	m := reSCLine.FindStringSubmatch(line)
	if m == nil {
		return model.Event{}, model.RawEvidence{}, false
	}
	tsStr := m[1]
	msg := m[2]
	low := strings.ToLower(msg)

	action := ""
	elevated := false
	switch {
	case strings.Contains(low, "filetransfer") || strings.Contains(low, "file transfer") || strings.Contains(low, "transferring"):
		action = "file_transfer"
	case strings.Contains(low, "runcommand") || strings.Contains(low, "command executed") || strings.Contains(low, "cmd"):
		action = "remote_command"
		elevated = true
	case strings.Contains(low, "connected") || strings.Contains(low, "session started") || strings.Contains(low, "host joined"):
		action = "session_start"
	case strings.Contains(low, "disconnected") || strings.Contains(low, "session ended"):
		action = "session_end"
	default:
		return model.Event{}, model.RawEvidence{}, false
	}

	srcIP := ""
	if ipm := reIPv4.FindStringSubmatch(msg); ipm != nil {
		srcIP = cleanIP(ipm[1])
	}

	var ts time.Time
	var localTS string
	if parsed, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
		ts = parsed.UTC()
	} else {
		ts, localTS = parseLocalTimestamp(strings.ReplaceAll(tsStr, "T", " "), []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05"}, tb)
	}

	return buildRMMEvent(rmmRecord{
		LineNo:     lineNo,
		RawLine:    line,
		SourcePath: evPath,
		Tool:       "screenconnect",
		LogKind:    "screenconnect_log",
		Direction:  "incoming",
		Action:     action,
		SourceIP:   srcIP,
		User:       extractUserFromPath(evPath),
		Detail:     truncate(msg, 512),
		Elevated:   elevated,
		Timestamp:  ts,
		LocalTS:    localTS,
	})
}

func parseNinjaOneLine(line string, lineNo int, evPath string, tb *parsers.TimeBasis) (model.Event, model.RawEvidence, bool) {
	m := reNinjaLine.FindStringSubmatch(line)
	if m == nil {
		return model.Event{}, model.RawEvidence{}, false
	}
	tsStr := m[1]
	level := strings.ToLower(strings.TrimSpace(m[2]))
	msg := strings.TrimSpace(m[3])
	low := strings.ToLower(msg)

	action := ""
	elevated := false
	switch {
	case strings.Contains(low, "remote shell") || strings.Contains(low, "remoteshell") || strings.Contains(low, "interactive shell") || strings.Contains(low, "terminal session") || strings.Contains(low, "pty"):
		action = "remote_shell"
		elevated = true
	case strings.Contains(low, "script") && (strings.Contains(low, "exec") || strings.Contains(low, "run") || strings.Contains(low, "start") || strings.Contains(low, "launch") || strings.Contains(low, "complet") || strings.Contains(low, "powershell") || strings.Contains(low, "batch") || strings.Contains(low, "cmd")):
		action = "script_execution"
		elevated = true
	case strings.Contains(low, "file transfer") || strings.Contains(low, "uploading") || strings.Contains(low, "downloading"):
		action = "file_transfer"
	case strings.Contains(low, "action") && (strings.Contains(low, "exec") || strings.Contains(low, "run") || strings.Contains(low, "start") || strings.Contains(low, "dispatch") || strings.Contains(low, "trigger") || strings.Contains(low, "complet")):
		action = "remote_action"
		elevated = true
	case strings.Contains(low, "session started") || strings.Contains(low, "remote session") || strings.Contains(low, "remote control") || strings.Contains(low, "ncstreamer") || strings.Contains(low, "connected to") || strings.Contains(low, "connection established") || strings.Contains(low, "incoming connection"):
		action = "session_connection"
	case strings.Contains(low, "session ended") || strings.Contains(low, "disconnected"):
		action = "session_end"
	default:
		return model.Event{}, model.RawEvidence{}, false
	}

	srcIP := ""
	if ipm := reIPv4.FindStringSubmatch(msg); ipm != nil {
		srcIP = cleanIP(ipm[1])
	}

	var ts time.Time
	var localTS string
	if parsed, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
		ts = parsed.UTC()
	} else {
		normTS := strings.ReplaceAll(strings.ReplaceAll(tsStr, "/", "-"), "T", " ")
		ts, localTS = parseLocalTimestamp(normTS, []string{"2006-01-02 15:04:05.000", "2006-01-02 15:04:05"}, tb)
	}

	return buildRMMEvent(rmmRecord{
		LineNo:     lineNo,
		RawLine:    line,
		SourcePath: evPath,
		Tool:       "ninjaone",
		LogKind:    "ninjaone_agent_log",
		Direction:  "incoming",
		Action:     action,
		SourceIP:   srcIP,
		User:       extractUserFromPath(evPath),
		Detail:     truncate(msg, 512),
		Level:      level,
		Elevated:   elevated,
		Timestamp:  ts,
		LocalTS:    localTS,
	})
}

type rmmRecord struct {
	LineNo       int
	RawLine      string
	SourcePath   string
	Tool         string
	LogKind      string
	Direction    string
	Action       string
	RemoteID     string
	DisplayName  string
	SourceIP     string
	User         string
	ConnectionID string
	EndTime      string
	Detail       string
	Level        string
	Elevated     bool
	Timestamp    time.Time
	LocalTS      string
}

func buildRMMEvent(r rmmRecord) (model.Event, model.RawEvidence, bool) {
	extra := map[string]string{
		"rmm_tool":      r.Tool,
		"rmm_log_kind":  r.LogKind,
		"rmm_direction": r.Direction,
		"rmm_action":    r.Action,
	}
	if r.RemoteID != "" {
		extra["remote_id"] = r.RemoteID
	}
	if r.DisplayName != "" {
		extra["rmm_display_name"] = r.DisplayName
	}
	if r.ConnectionID != "" {
		extra["rmm_connection_id"] = r.ConnectionID
	}
	if r.EndTime != "" {
		extra["rmm_end_time"] = r.EndTime
	}
	if r.Detail != "" {
		extra["rmm_detail"] = r.Detail
	}
	if r.Level != "" {
		extra["log_level"] = r.Level
	}
	if r.Elevated {
		extra["rmm_elevated"] = "true"
	}
	if r.LocalTS != "" {
		extra["local_timestamp"] = r.LocalTS
	}

	rawObj := map[string]any{
		"source": r.SourcePath,
		"line":   r.LineNo,
		"tool":   r.Tool,
		"action": r.Action,
		"raw":    r.RawLine,
	}
	rawBytes, _ := json.Marshal(rawObj)
	ref := fmt.Sprintf("line:%d", r.LineNo)

	ev := model.Event{
		Timestamp:       r.Timestamp,
		User:            r.User,
		EventType:       model.EventRMMSession,
		Provider:        "RMM-" + r.Tool,
		FilePath:        r.SourcePath,
		NetworkSource:   r.SourceIP,
		ArtifactType:    model.ArtifactRMMLog,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.9,
		Extra:           extra,
	}
	return ev, model.RawEvidence{
		SourceReference: ref,
		Raw:             string(rawBytes),
	}, true
}

func parseLocalTimestamp(s string, layouts []string, tb *parsers.TimeBasis) (time.Time, string) {
	s = strings.TrimSpace(s)
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			if tb != nil {
				// Windows ActiveTimeBias: UTC = local + ActiveBiasMinutes.
				utc := t.Add(time.Duration(tb.ActiveBiasMinutes) * time.Minute).UTC()
				return utc, ""
			}
			return time.Time{}, s
		}
	}
	return time.Time{}, s
}

func cleanIP(raw string) string {
	raw = strings.Trim(raw, "[] ")
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return ""
}

func truncate(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func extractUserFromPath(p string) string {
	norm := strings.ReplaceAll(p, `\`, "/")
	parts := strings.Split(norm, "/")
	for i := 0; i+1 < len(parts); i++ {
		if strings.EqualFold(parts[i], "users") && parts[i+1] != "" {
			u := parts[i+1]
			if !strings.EqualFold(u, "public") && !strings.EqualFold(u, "default") && !strings.EqualFold(u, "all users") {
				return u
			}
		}
	}
	return ""
}
