// Package mongodblog parses MongoDB 4.4+ structured JSON log files
// (mongod.log, mongodb.log, and plain rotations).
//
// MongoDB structured logs emit one JSON object per line with an RFC 3339
// timestamp in t.$date, severity (s), component (c), numeric id, context
// (ctx), message (msg), and attributes (attr).
//
// To remain bounded and fast even on multi-hundred-megabyte exploit or scan
// floods, the parser streams line by line without loading the file into
// memory and summarizes high-volume per-IP connection activity into one
// bounded database_connection_burst event per source IP.
package mongodblog

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName          = "mongodblog@1"
	maxFileBytes        = 512 << 20 // 512 MiB ceiling
	maxLineBytes        = 1 << 20   // 1 MiB scanner token ceiling
	maxTrackedIPs       = 10_000    // cap unique IPs tracked in memory
	connectionBurstMin  = 25        // emit burst summary when accepted >= 25
	maxBurstEvents      = 50        // top 50 IPs by accepted count
	maxIndividualEvents = 100_000   // safety ceiling on lifecycle + auth events
	maxRawEvidenceBytes = 4096      // clip oversized raw JSON lines
)

var fileNameRe = regexp.MustCompile(`(?i)^mongod(?:b)?\.log(?:(?:\.[0-9]+)|(?:-[0-9]{8}))?$`)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentDetector, and parsers.ContentConfirmer.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentDetector  = Parser{}
	_ parsers.ContentConfirmer = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactMongoDBLog }

// Detect matches mongod.log, mongodb.log, and their uncompressed rotations
// (e.g. mongod.log.1, mongod.log-20251229). Compressed archives are not claimed.
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(relPath, `\`, "/"))
	return fileNameRe.MatchString(base)
}

// DetectContent returns false: MongoDB logs are JSON lines and should only be
// claimed when name-matched and confirmed via ConfirmContent.
func (Parser) DetectContent(header []byte) bool { return false }

// ConfirmContent verifies that leading non-empty lines look like MongoDB
// structured JSON log objects (start with '{', contain "$date" and "msg").
func (Parser) ConfirmContent(hdr []byte) bool {
	if len(hdr) == 0 || bytes.IndexByte(hdr, 0) >= 0 {
		return false
	}
	text := strings.TrimPrefix(string(hdr), "\xef\xbb\xbf")
	checked := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(raw, "\r"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") && strings.Contains(line, `"$date"`) && strings.Contains(line, `"msg"`) {
			return true
		}
		checked++
		if checked >= 8 {
			break
		}
	}
	return false
}

// Parse reads a MongoDB JSON log with no evidence path.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

type logEntry struct {
	T struct {
		Date string `json:"$date"`
	} `json:"t"`
	S    string          `json:"s"`
	C    string          `json:"c"`
	ID   int             `json:"id"`
	Ctx  string          `json:"ctx"`
	Msg  string          `json:"msg"`
	Attr json.RawMessage `json:"attr"`
}

type lifecycleAttr struct {
	Version   string `json:"version"`
	Host      string `json:"host"`
	PID       int64  `json:"pid"`
	Port      int    `json:"port"`
	DBPath    string `json:"dbPath"`
	BuildInfo struct {
		Version string `json:"version"`
	} `json:"buildInfo"`
}

type accessAttr struct {
	Remote        string `json:"remote"`
	Client        string `json:"client"`
	PrincipalName string `json:"principalName"`
	User          string `json:"user"`
	Mechanism     string `json:"mechanism"`
	AuthDB        string `json:"authenticationDatabase"`
	DB            string `json:"db"`
}

type networkAttr struct {
	Remote string `json:"remote"`
	Client string `json:"client"`
}

type ipConnStats struct {
	ip        string
	accepted  int
	ended     int
	authed    int
	firstSeen time.Time
	lastSeen  time.Time
	firstLine int
	lastLine  int
	sampleRaw string
}

func (s *ipConnStats) observeTime(ts time.Time, lineNum int) {
	if s.firstLine == 0 || lineNum < s.firstLine {
		s.firstLine = lineNum
	}
	if lineNum > s.lastLine {
		s.lastLine = lineNum
	}
	if ts.IsZero() {
		return
	}
	if s.firstSeen.IsZero() || ts.Before(s.firstSeen) {
		s.firstSeen = ts
	}
	if s.lastSeen.IsZero() || ts.After(s.lastSeen) {
		s.lastSeen = ts
	}
}

// ParseWithContext streams a MongoDB JSON log line by line.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if info.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("mongodblog: file exceeds %d bytes", maxFileBytes)
	}
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	sourceName := filepath.Base(absPath)
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), maxLineBytes)

	var out parsers.ParseResult
	var fileHost string
	ipStats := make(map[string]*ipConnStats)

	getOrCreateIP := func(ip string) *ipConnStats {
		if ip == "" {
			return nil
		}
		if st, ok := ipStats[ip]; ok {
			return st
		}
		if len(ipStats) >= maxTrackedIPs {
			return nil
		}
		st := &ipConnStats{ip: ip}
		ipStats[ip] = st
		return st
	}

	lineNum := 0
	for scanner.Scan() {
		lineNum++
		rawBytes := bytes.TrimSpace(scanner.Bytes())
		if lineNum == 1 {
			rawBytes = bytes.TrimPrefix(rawBytes, []byte{0xef, 0xbb, 0xbf})
		}
		if len(rawBytes) == 0 || rawBytes[0] != '{' {
			continue
		}

		var entry logEntry
		if err := json.Unmarshal(rawBytes, &entry); err != nil {
			continue
		}
		ts, hasTS := parseMongoTime(entry.T.Date)
		ref := "line:" + strconv.Itoa(lineNum)

		// 1. Server startup / build info lifecycle events.
		if entry.Msg == "Build Info" || entry.ID == 23403 || entry.Msg == "MongoDB starting" || entry.ID == 20722 {
			var attr lifecycleAttr
			if len(entry.Attr) > 0 {
				_ = json.Unmarshal(entry.Attr, &attr)
			}
			if attr.Host != "" && fileHost == "" {
				fileHost = normalize.Host(attr.Host)
			}
			if len(out.Events) < maxIndividualEvents {
				version := strings.TrimSpace(attr.BuildInfo.Version)
				if version == "" {
					version = strings.TrimSpace(attr.Version)
				}
				extra := map[string]string{
					"category":        "database_lifecycle",
					"service":         "mongodb",
					"message":         entry.Msg,
					"line_number":     strconv.Itoa(lineNum),
					"timestamp_known": strconv.FormatBool(hasTS),
					"timestamp_basis": "RFC 3339 timestamp in MongoDB JSON log",
				}
				if version != "" {
					extra["mongodb_version"] = version
				}
				if attr.Port > 0 {
					extra["port"] = strconv.Itoa(attr.Port)
				}
				ev := model.Event{
					Timestamp:       ts,
					EventType:       model.EventServiceMessage,
					Host:            fileHost,
					ProcessName:     "mongod",
					PID:             attr.PID,
					FilePath:        sourceName,
					ArtifactType:    model.ArtifactMongoDBLog,
					Parser:          parserName,
					Confidence:      0.9,
					SourceReference: ref,
					Extra:           extra,
				}
				out.Events = append(out.Events, ev)
				out.Raw = append(out.Raw, model.RawEvidence{
					SourceReference: ref,
					Raw:             clipRaw(rawBytes),
				})
			}
			continue
		}

		// 2. Authentication events (component ACCESS).
		if strings.EqualFold(entry.C, "ACCESS") {
			isFail := strings.Contains(entry.Msg, "Authentication failed") || strings.Contains(entry.Msg, "Failed to authenticate")
			isSuccess := strings.Contains(entry.Msg, "Successfully authenticated")
			if isFail || isSuccess {
				var attr accessAttr
				if len(entry.Attr) > 0 {
					_ = json.Unmarshal(entry.Attr, &attr)
				}
				remoteRaw := attr.Remote
				if remoteRaw == "" {
					remoteRaw = attr.Client
				}
				ip := extractRemoteIP(remoteRaw)
				user := strings.TrimSpace(attr.PrincipalName)
				if user == "" {
					user = strings.TrimSpace(attr.User)
				}
				if isSuccess && ip != "" {
					if st := getOrCreateIP(ip); st != nil {
						st.authed++
					}
				}
				if len(out.Events) < maxIndividualEvents {
					evType := model.EventLogonFailure
					outcome := "failure"
					if isSuccess {
						evType = model.EventLogonSuccess
						outcome = "success"
					}
					extra := map[string]string{
						"service":         "mongodb",
						"outcome":         outcome,
						"message":         entry.Msg,
						"line_number":     strconv.Itoa(lineNum),
						"timestamp_known": strconv.FormatBool(hasTS),
						"timestamp_basis": "RFC 3339 timestamp in MongoDB JSON log",
					}
					if attr.Mechanism != "" {
						extra["auth_method"] = attr.Mechanism
					}
					authDB := attr.AuthDB
					if authDB == "" {
						authDB = attr.DB
					}
					if authDB != "" {
						extra["database"] = authDB
					}
					ev := model.Event{
						Timestamp:       ts,
						EventType:       evType,
						Host:            fileHost,
						User:            user,
						ProcessName:     "mongod",
						NetworkSource:   ip,
						FilePath:        sourceName,
						ArtifactType:    model.ArtifactMongoDBLog,
						Parser:          parserName,
						Confidence:      0.9,
						SourceReference: ref,
						Extra:           extra,
					}
					out.Events = append(out.Events, ev)
					out.Raw = append(out.Raw, model.RawEvidence{
						SourceReference: ref,
						Raw:             clipRaw(rawBytes),
					})
				}
				continue
			}
		}

		// 3. Bounded per-IP connection tracking.
		isAccepted := entry.Msg == "Connection accepted" || entry.ID == 22943
		isEnded := entry.Msg == "Connection ended" || entry.ID == 22944
		if isAccepted || isEnded {
			var attr networkAttr
			if len(entry.Attr) > 0 {
				_ = json.Unmarshal(entry.Attr, &attr)
			}
			remoteRaw := attr.Remote
			if remoteRaw == "" {
				remoteRaw = attr.Client
			}
			ip := extractRemoteIP(remoteRaw)
			st := getOrCreateIP(ip)
			if st == nil {
				continue
			}
			st.observeTime(ts, lineNum)
			if isAccepted {
				st.accepted++
				if st.sampleRaw == "" {
					st.sampleRaw = clipRaw(rawBytes)
				}
			} else {
				st.ended++
				if st.sampleRaw == "" {
					st.sampleRaw = clipRaw(rawBytes)
				}
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("mongodblog: reading %s: %w", sourceName, err)
	}

	// Emit bounded per-IP connection burst summaries at EOF.
	var bursts []*ipConnStats
	for _, st := range ipStats {
		if st.accepted >= connectionBurstMin {
			bursts = append(bursts, st)
		}
	}
	sort.Slice(bursts, func(i, j int) bool {
		if bursts[i].accepted != bursts[j].accepted {
			return bursts[i].accepted > bursts[j].accepted
		}
		return bursts[i].ip < bursts[j].ip
	})
	if len(bursts) > maxBurstEvents {
		bursts = bursts[:maxBurstEvents]
	}
	for _, st := range bursts {
		ref := "line:" + strconv.Itoa(st.firstLine)
		extra := map[string]string{
			"category":            "database_connection_burst",
			"connection_count":    strconv.Itoa(st.accepted),
			"ended_count":         strconv.Itoa(st.ended),
			"authenticated_count": strconv.Itoa(st.authed),
			"first_line":          strconv.Itoa(st.firstLine),
			"last_line":           strconv.Itoa(st.lastLine),
			"service":             "mongodb",
			"timestamp_known":     strconv.FormatBool(!st.firstSeen.IsZero()),
			"timestamp_basis":     "RFC 3339 timestamp of first accepted connection in MongoDB JSON log",
		}
		if !st.firstSeen.IsZero() {
			extra["first_seen"] = st.firstSeen.UTC().Format(time.RFC3339)
		}
		if !st.lastSeen.IsZero() {
			extra["last_seen"] = st.lastSeen.UTC().Format(time.RFC3339)
		}
		ev := model.Event{
			Timestamp:       st.firstSeen,
			EventType:       model.EventServiceMessage,
			Host:            fileHost,
			ProcessName:     "mongod",
			NetworkSource:   st.ip,
			FilePath:        sourceName,
			ArtifactType:    model.ArtifactMongoDBLog,
			Parser:          parserName,
			Confidence:      0.9,
			SourceReference: ref,
			Extra:           extra,
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             st.sampleRaw,
		})
	}

	// Backfill discovered host onto any events emitted before "MongoDB starting".
	if fileHost != "" {
		for i := range out.Events {
			if out.Events[i].Host == "" {
				out.Events[i].Host = fileHost
			}
		}
	}

	return out, nil
}

func parseMongoTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC(), true
	}
	if ts, err := time.Parse("2006-01-02T15:04:05.999999999-0700", s); err == nil {
		return ts.UTC(), true
	}
	return time.Time{}, false
}

// extractRemoteIP cleanly strips :port from IPv4 ("198.51.100.10:54321") and
// bracketed IPv6 ("[2001:db8::1]:54321") endpoints, or returns bare IPs as-is.
func extractRemoteIP(remote string) string {
	s := strings.TrimSpace(remote)
	if s == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		return strings.Trim(host, "[]")
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		return s[1 : len(s)-1]
	}
	return s
}

func clipRaw(b []byte) string {
	s := strings.ToValidUTF8(string(b), "\uFFFD")
	if len(s) <= maxRawEvidenceBytes {
		return s
	}
	return s[:maxRawEvidenceBytes]
}
