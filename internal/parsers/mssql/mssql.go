// Package mssql reads SQL Server text logs without assigning a zone to local clocks.
package mssql

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const maxBytes = 64 << 20

var engineLine = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+(\S+)\s+(.*)$`)
var agentLine = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) - ([?!+]) \[(\d+)\] (.*)$`)
var errorFields = regexp.MustCompile(`Error: (\d+), Severity: (\d+), State: (\d+)`)
var login = regexp.MustCompile(`(?i)^(?:SQLServer Error: \d+,\s*)?Login (failed|succeeded) for user '([^']*)'`)
var serverName = regexp.MustCompile(`(?i)Server name is '([^']+)'`)
var errorNumber = regexp.MustCompile(`(?i)Error: (\d+)`)
var sqlState = regexp.MustCompile(`\[SQLSTATE ([^\]]+)\]`)
var client = regexp.MustCompile(`(?i)\[CLIENT: ([^\]]*)\]`)

var engineName = regexp.MustCompile(`(?i)^errorlog(?:\.[0-9]+)?$`)
var agentName = regexp.MustCompile(`(?i)^sqlagent\.(out|[0-9]+|out\.[0-9]+)$`)
var systemSpid = regexp.MustCompile(`(?i)^spid[0-9]+s$`)

// recordedServerName reports whether a record is the engine's recorded
// server-name line. A Windows ERRORLOG writes that line from a startup system
// session (for example spid17s), not only from the source token "Server" that
// an early fixture used. The message prefix is what distinguishes it from
// statement text; a normal session's spid is not accepted.
func recordedServerName(source, message string) bool {
	if !strings.HasPrefix(strings.ToLower(message), "server name is '") {
		return false
	}
	return strings.EqualFold(source, "Server") || systemSpid.MatchString(source)
}

// Parser selects engine or Agent text record layouts.
type Parser struct{ Agent bool }

func NewAgent() *Parser { return &Parser{Agent: true} }
func (p Parser) Detect(s string) bool {
	s = strings.ReplaceAll(s, `\`, "/")
	s = s[strings.LastIndex(s, "/")+1:]
	if p.Agent {
		return agentName.MatchString(s)
	}
	return engineName.MatchString(s)
}
func (p Parser) ConfirmContent(b []byte) bool {
	// A sniff may end halfway through a UTF-16 code unit.
	if len(b) > 2 && b[0] == 255 && b[1] == 254 && len(b)%2 != 0 {
		b = b[:len(b)-1]
	}
	s, err := decode(b)
	if err != nil {
		return false
	}
	for _, l := range strings.Split(s, "\n") {
		l = strings.TrimRight(l, "\r")
		if p.Agent {
			if agentLine.MatchString(l) {
				return true
			}
		} else if m := engineLine.FindStringSubmatch(l); m != nil {
			low := strings.ToLower(m[3])
			if errorFields.MatchString(m[3]) || login.MatchString(m[3]) || strings.Contains(low, "microsoft sql server") || strings.Contains(low, "sql server is") || strings.Contains(low, "server name is") {
				return true
			}
		}
	}
	return false
}
func New() *Parser { return &Parser{} }
func (p Parser) Name() string {
	if p.Agent {
		return "sqlagent@1"
	}
	return "mssql@1"
}
func (p Parser) ArtifactType() string {
	if p.Agent {
		return model.ArtifactSQLAgentLog
	}
	return model.ArtifactMSSQLLog
}
func (p Parser) Parse(path string) (parsers.ParseResult, error) {
	return p.ParseWithContext(path, parsers.ParseContext{})
}

// ApplyMessage extracts only fields explicitly present in an English SQL message.
// It does not turn insertion strings or a generic logon mention into an outcome.
func ApplyMessage(e *model.Event, message string) {
	if x := errorFields.FindStringSubmatch(message); x != nil {
		e.Extra["error_number"] = x[1]
		e.Extra["severity"] = x[2]
		e.Extra["state"] = x[3]
	}
	if x := login.FindStringSubmatch(message); x != nil {
		e.User = x[2]
		e.Extra["login"] = x[2]
		if strings.EqualFold(x[1], "failed") {
			e.EventType = model.EventSQLLoginFailed
			e.Extra["outcome"] = "failed"
		} else {
			e.EventType = model.EventSQLLoginSuccess
			e.Extra["outcome"] = "success"
		}
	}
	if x := client.FindStringSubmatch(message); x != nil {
		e.NetworkSource = x[1]
		e.Extra["client"] = x[1]
	}

	if x := errorNumber.FindStringSubmatch(message); x != nil {
		e.Extra["error_number"] = x[1]
	}
	if x := sqlState.FindStringSubmatch(message); x != nil {
		e.Extra["sqlstate"] = x[1]
	}
}

// ApplyHostTimeZone converts the local wall-clock reading of one SQL text-log
// event to UTC with the collection's recorded host zone. It is the one rule
// both the parser and the re-runnable enrichment use, so a record converted at
// import and the same record converted later cannot disagree.
//
// It converts only an undated reading that carries timestamp_local. An
// explicit offset is already an instant; other artifact types have their own
// time semantics. With no basis the reading stays local and the event stays
// undated: Tracefall never assigns a zone the evidence does not record.
func ApplyHostTimeZone(e *model.Event, basis *parsers.TimeBasis) bool {
	if e == nil || basis == nil || !e.Timestamp.IsZero() {
		return false
	}
	if e.ArtifactType != model.ArtifactMSSQLLog && e.ArtifactType != model.ArtifactSQLAgentLog {
		return false
	}
	local, ok := parseLocalTimestamp(e.Extra["timestamp_local"])
	if !ok {
		return false
	}
	e.Timestamp = local.Add(time.Duration(basis.ActiveBiasMinutes) * time.Minute).UTC()
	if e.Extra == nil {
		e.Extra = map[string]string{}
	}
	e.Extra["timestamp_basis"] = convertedBasis(basis)
	e.Extra["timestamp_zone_source"] = basis.Source
	return true
}

// localTimeLayouts are the wall-clock layouts the two SQL Server text logs
// write: the engine may add fractional seconds, the Agent does not.
var localTimeLayouts = []string{"2006-01-02 15:04:05.999999999", "2006-01-02 15:04:05"}

func parseLocalTimestamp(s string) (time.Time, bool) {
	for _, layout := range localTimeLayouts {
		if t, err := time.ParseInLocation(layout, s, time.UTC); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// convertedBasis states what was done and the mechanism's limit: the hive
// records one offset, not daylight-saving transitions, so a reading from the
// other side of a change can be an hour off.
func convertedBasis(basis *parsers.TimeBasis) string {
	zone := basis.KeyName
	if zone == "" {
		zone = "zone name not recorded"
	}
	return fmt.Sprintf(
		"local time converted with host zone from SYSTEM hive (%s, %s); one fixed offset, daylight-saving changes not applied",
		zone, utcOffsetText(basis.ActiveBiasMinutes))
}

// utcOffsetText renders the bias as the usual UTC offset. UTC = local + bias,
// so the offset from UTC is -bias.
func utcOffsetText(biasMinutes int) string {
	off := -biasMinutes
	sign := "+"
	if off < 0 {
		sign, off = "-", -off
	}
	return fmt.Sprintf("UTC%s%02d:%02d", sign, off/60, off%60)
}

func decode(b []byte) (string, error) {
	if len(b) >= 2 && b[0] == 255 && b[1] == 254 {
		if len(b)%2 != 0 {
			return "", fmt.Errorf("mssql: truncated UTF-16LE")
		}
		u := make([]uint16, (len(b)-2)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2+i*2:])
		}
		for i := 0; i < len(u); i++ {
			if u[i] >= 0xD800 && u[i] <= 0xDBFF {
				if i+1 >= len(u) || u[i+1] < 0xDC00 || u[i+1] > 0xDFFF {
					return "", fmt.Errorf("mssql: invalid UTF-16LE surrogate")
				}
				i++
			} else if u[i] >= 0xDC00 && u[i] <= 0xDFFF {
				return "", fmt.Errorf("mssql: invalid UTF-16LE surrogate")
			}
		}
		return string(utf16.Decode(u)), nil
	}
	s := strings.TrimPrefix(string(b), "\ufeff")
	if !utf8.ValidString(s) {
		return "", fmt.Errorf("mssql: invalid UTF-8")
	}
	return s, nil
}

func (p Parser) ParseWithContext(path string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if len(b) > maxBytes {
		return parsers.ParseResult{}, fmt.Errorf("mssql: file exceeds %d bytes", maxBytes)
	}
	text, err := decode(b)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	var out parsers.ParseResult
	recorded := ""
	ambiguous := false
	lines := strings.SplitAfter(text, "\n")
	for _, line := range lines {
		entry := engineLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
		if entry == nil || !recordedServerName(entry[2], entry[3]) {
			continue
		}
		m := serverName.FindStringSubmatch(entry[3])
		if m == nil {
			continue
		}
		if recorded != "" && !strings.EqualFold(recorded, m[1]) {
			ambiguous = true
		}
		recorded = m[1]
	}
	// Builders avoid quadratic concatenation on many continuation lines.
	var recordText, messageText strings.Builder
	var curEvent *model.Event
	var curRaw model.RawEvidence
	limiter := newLoginFloodLimiter()
	emitSummaries := func(summaries []floodSummary) {
		for _, s := range summaries {
			out.Events = append(out.Events, s.Event)
			out.Raw = append(out.Raw, s.Raw)
		}
	}
	finish := func() {
		if curEvent == nil {
			return
		}
		curRaw.Raw = recordText.String()
		curEvent.Extra["message"] = messageText.String()
		ApplyMessage(curEvent, messageText.String())
		emit, summaries := limiter.Observe(curEvent)
		emitSummaries(summaries)
		if emit {
			out.Events = append(out.Events, *curEvent)
			out.Raw = append(out.Raw, curRaw)
		}
		curEvent = nil
	}
	for n, line := range lines {
		m := engineLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
		var agentID string
		if p.Agent {
			a := agentLine.FindStringSubmatch(strings.TrimRight(line, "\r\n"))
			m = nil
			if a != nil {
				m = []string{a[0], a[1], a[2], a[4]}
				agentID = a[3]
			}
		}
		if m == nil {
			if curEvent != nil {
				recordText.WriteString(line)
				messageText.WriteString(strings.TrimRight(line, "\r\n") + "\n")
			}
			continue
		}
		finish()
		recordText.Reset()
		messageText.Reset()
		recordText.WriteString(line)
		messageText.WriteString(m[3])
		ref := "line:" + strconv.Itoa(n+1)
		e := model.Event{FilePath: ctx.EvidencePath, EventType: model.EventSQLMessage, ArtifactType: p.ArtifactType(), Parser: p.Name(), SourceReference: ref, Confidence: 0.95, Extra: map[string]string{"timestamp_local": m[1], "timestamp_basis": "local time; offset not recorded", "message": m[3], "sql_source": m[2]}}
		if recorded != "" && !ambiguous {
			e.Extra["server_name"] = recorded
			if i := strings.IndexByte(recorded, '\\'); i >= 0 {
				e.Extra["instance"] = recorded[i+1:]
			} else {
				e.Extra["instance"] = "MSSQLSERVER"
			}
			e.Extra["instance_basis"] = "recorded server name"
		}
		if p.Agent {
			e.EventType = model.EventSQLAgentMessage
			e.Extra["agent_message_id"] = agentID
		}
		if ts, err := time.Parse(time.RFC3339Nano, strings.Replace(m[1], " ", "T", 1)); err == nil {
			e.Timestamp = ts
			delete(e.Extra, "timestamp_local")
			e.Extra["timestamp_original"] = m[1]
			e.Extra["timestamp_basis"] = "explicit offset"
		} else {
			ApplyHostTimeZone(&e, ctx.TimeBasis)
		}
		curEvent = &e
		curRaw = model.RawEvidence{SourceReference: ref, Raw: line}
	}
	finish()
	emitSummaries(limiter.Flush())
	return out, nil
}
