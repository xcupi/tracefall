// Package authlog parses the syslog-style authentication log
// (/var/log/auth.log and its plain rotations auth.log.N).
//
// # Timestamps: partial on purpose
//
// Each line starts "Mon DD HH:MM:SS" with no year. The year is not in the
// file and cannot be recovered from the file's own content. So no event
// from this parser has a Timestamp. The month, day and time are kept
// verbatim in Extra["timestamp_partial"], so an examiner can filter by time
// of day (the usual question: "what happened at 11:26?") and read the
// order the lines were written in, without a year being invented.
//
// The file's modification time is never used to fill in the year: it is
// when the file was last written, not when a line was logged, and it can
// be changed.
//
// # What is emitted
//
//   - su: "Successful su for X by Y" and "FAILED su for X by Y" ->
//     privilege_switch, with the outcome in Extra.
//   - sudo: "<user> : ... COMMAND=<cmd>" -> sudo_command. sudo logs the
//     command it authorised; it does not prove the command ran.
//   - sshd: "Accepted <method> for U from IP port N" -> logon_success, and
//     "Failed <method> for [invalid user] U from IP port N" -> logon_failure.
//   - useradd, userdel, usermod, groupadd, groupdel, gpasswd, passwd and
//     chpasswd -> account_change. The log says the system applied the
//     change; it does not say who asked for it, so the event's User is
//     empty and the account or group changed is in Extra["object_name"].
//     The shadow-group twin of a group line is not emitted: it repeats
//     the line before it.
//
// # Relative time
//
// A year-less stamp still orders the lines of ONE file and measures the
// distance between them. Each event therefore also carries
// Extra["partial_ordinal"] (seconds from 1 January 00:00:00 of an
// unspecified year) and Extra["partial_calendar"]. See package partialtime
// for what that can and cannot support: it never yields a date, never
// compares two files, and gives no distance across a New Year.
//
// PAM session open/close lines and systemd or CRON noise are not emitted:
// they repeat the action lines above or describe nothing an examiner acts
// on. Lines of an unrecognised form produce no event, and their count is
// the difference between the file's lines and the events.
package authlog

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
	"tracefall/internal/partialtime"
)

const parserName = "authlog@1"

const maxFileBytes = 64 << 20 // a busy host's auth.log can be tens of MB

// syslogFacilityLevel matches an optional BusyBox/syslog "<facility>.<level> "
// token between host and program (e.g. "auth.info sshd-session[4852]: ...").
const syslogFacilityLevel = `(?:(?:kern|user|mail|daemon|auth|syslog|lpr|news|uucp|cron|authpriv|ftp|ntp|security|console|local[0-7])\.(?:emerg|alert|crit|err|warn|warning|notice|info|debug) )?`

// header is the syslog prefix: "Mar 20 11:26:22 host proc[pid]: message".
// The timestamp is one group so it is kept exactly as written, including the
// padding of single-digit days ("Mar  5").
var header = regexp.MustCompile(`^([A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}) (\S+) ` + syslogFacilityLevel + `([^:\[ ]+)(?:\[[0-9]+\])?: (.*)$`)

// isoHeader matches ISO-8601 / RFC 3339 syslog lines written by modern rsyslog
// configurations (e.g. "2025-12-29T05:40:03.123456+00:00 host proc[1]: msg").
var isoHeader = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})) (\S+) ` + syslogFacilityLevel + `([^:\[ ]+)(?:\[[0-9]+\])?: (.*)$`)

// bracketedISOHeader matches bracketed ISO timestamps without requiring a
// syslog hostname prefix (e.g. "[2024-05-01 12:34:56] Accepted publickey ..."
// or "[2024-05-01 12:34:56] sshd[1234]: Failed password ...").
var (
	bracketedISOHeader     = regexp.MustCompile(`^\[([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)\]\s+(.*)$`)
	bracketedProcPrefix    = regexp.MustCompile(`^` + syslogFacilityLevel + `([^:\[ ]+)(?:\[[0-9]+\])?: (.*)$`)
	bracketedHostProcPrefx = regexp.MustCompile(`^([A-Za-z0-9._-]+) ` + syslogFacilityLevel + `([^:\[ ]+)(?:\[[0-9]+\])?: (.*)$`)
)

var (
	suSuccess = regexp.MustCompile(`^Successful su for (\S+) by (\S+)$`)
	suFailed  = regexp.MustCompile(`^FAILED su for (\S+) by (\S+)$`)
	sudoCmd   = regexp.MustCompile(`^\s*(\S+) : .*?TTY=(\S+) ; PWD=(.*?) ; USER=(\S+) ; COMMAND=(.*)$`)
	sshAccept = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port ([0-9]+)`)
	sshFail   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S+) from (\S+) port ([0-9]+)`)
)

// Account-management lines. shadow-utils quotes names with a backtick and an
// apostrophe in older releases and with two apostrophes in newer ones.
const q = "[`']"

var (
	acctNewUser    = regexp.MustCompile(`^new user: name=([^,]+), UID=([0-9]+), GID=([0-9]+), home=([^,]*), shell=([^,]*)(?:,.*)?$`)
	acctNewGroup   = regexp.MustCompile(`^new group: name=([^,]+), GID=([0-9]+)`)
	acctDelUser    = regexp.MustCompile("^delete user " + q + "([^'`]+)" + q)
	acctDelGroupA  = regexp.MustCompile("^removed group " + q + "([^'`]+)" + q)
	acctDelGroupB  = regexp.MustCompile("^group " + q + "([^'`]+)" + q + " removed")
	acctAddMember  = regexp.MustCompile("^add " + q + "([^'`]+)" + q + " to group " + q + "([^'`]+)" + q)
	acctDelMember  = regexp.MustCompile("^delete " + q + "([^'`]+)" + q + " from group " + q + "([^'`]+)" + q)
	acctPwChanged  = regexp.MustCompile(`^pam_unix\((?:passwd|chpasswd):chauthtok\): password changed for (\S+)`)
	acctModPw      = regexp.MustCompile("^change user " + q + "([^'`]+)" + q + " password")
	acctLockUnlock = regexp.MustCompile("^(lock|unlock) user " + q + "([^'`]+)" + q + " password")
	acctModOther   = regexp.MustCompile("^change user " + q + "([^'`]+)" + q + " (.+)$")
)

var accountProcs = map[string]bool{
	"useradd": true, "userdel": true, "usermod": true, "groupadd": true, "groupdel": true,
	"groupmod": true, "gpasswd": true, "passwd": true, "chpasswd": true,
}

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
func (Parser) ArtifactType() string { return model.ArtifactAuthLog }

// Detect matches auth.log, its numbered plain rotations (auth.log.1), and
// SSH authentication logs (sshd.log, *sshd*.log, *ssh*.log and their plain
// numbered rotations). Compressed rotations (.gz) are not claimed: they are
// not readable as text and are reported as unsupported rather than guessed at.
// All matches are confirmed by ConfirmContent.
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(relPath, `\`, "/"))
	lower := strings.ToLower(base)
	if lower == "auth.log" || authRotation.MatchString(base) {
		return true
	}
	if strings.Contains(lower, "ssh") && (strings.HasSuffix(lower, ".log") || sshRotation.MatchString(base)) {
		return true
	}
	return false
}

// authRotation matches the numbered plain rotations. Red Hat's "secure" is
// the same log, but its name is too common to claim by name alone.
var (
	authRotation = regexp.MustCompile(`(?i)^auth\.log\.[0-9]+$`)
	sshRotation  = regexp.MustCompile(`(?i)^[^/]*ssh[^/]*\.log\.[0-9]+$`)
)

// DetectContent returns false: syslog text has no signature to sniff, and
// claiming any log that looks like one would misclassify other files.
func (Parser) DetectContent(header []byte) bool { return false }

// ConfirmContent confirms that a name-matched auth.log or *ssh*.log file
// actually contains plain-text syslog or bracketed-ISO authentication log
// lines rather than binary data, JSON, XML/HTML, or unrelated prose.
func (Parser) ConfirmContent(raw []byte) bool {
	if len(raw) == 0 || bytes.IndexByte(raw, 0) >= 0 {
		return false
	}
	for _, magic := range [][]byte{
		[]byte("\x7fELF"), []byte("MZ"), []byte("PK\x03\x04"), []byte("PK\x05\x06"),
		[]byte("%PDF-"), []byte("SQLite format 3"), []byte("regf"), []byte("ElfFile"),
		[]byte("\x1f\x8b"), []byte("BZh"), []byte("\xfd7zXZ"),
		[]byte("\x89PNG"), []byte("\xff\xd8\xff"), []byte("GIF8"),
	} {
		if bytes.HasPrefix(raw, magic) {
			return false
		}
	}
	text := strings.TrimPrefix(string(raw), "\xef\xbb\xbf")
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "<?xml") || strings.HasPrefix(strings.ToLower(trimmed), "<!doctype") || strings.HasPrefix(strings.ToLower(trimmed), "<html") {
		return false
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimRight(line, "\r"))
		if line == "" {
			continue
		}
		if header.MatchString(line) || isoHeader.MatchString(line) {
			return true
		}
		if m := bracketedISOHeader.FindStringSubmatch(line); m != nil {
			if _, ok := parseBracketedISOTime(m[1]); ok && looksLikeAuthLogMessage(m[2]) {
				return true
			}
		}
	}
	return false
}

func looksLikeAuthLogMessage(msg string) bool {
	if bracketedProcPrefix.MatchString(msg) || bracketedHostProcPrefx.MatchString(msg) {
		return true
	}
	for _, tok := range []string{
		"Accepted ", "Failed ", "Invalid user ", "Connection closed ",
		"Disconnected ", "Received disconnect ", "Server listening ",
		"Did not receive identification", "Successful su ", "FAILED su ",
		"pam_unix(", "sshd", "sudo", "useradd", "usermod", "userdel", "passwd",
	} {
		if strings.Contains(msg, tok) {
			return true
		}
	}
	return false
}

// Parse reads an auth log with no evidence path.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads the file in file order. The file's own line order is
// kept, since an auth log is written in the order things happened and carries
// no year to sort by.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if info.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("authlog: file exceeds %d bytes", maxFileBytes)
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	text := strings.ToValidUTF8(string(raw), "\uFFFD")

	sourceName := filepath.Base(absPath)
	var out parsers.ParseResult
	var stamps []string // every stamp in the file, so the calendar is the file's
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		var stamp, host, proc, msg string
		var parsedTS time.Time
		isISO := false
		isoBasis := ""
		if m := header.FindStringSubmatch(line); m != nil {
			stamp, host, proc, msg = m[1], m[2], m[3], m[4]
			stamps = append(stamps, stamp)
		} else if m := isoHeader.FindStringSubmatch(line); m != nil {
			stamp, host, proc, msg = m[1], m[2], m[3], m[4]
			ts, ok := parseISOSyslogTime(stamp)
			if !ok {
				continue
			}
			parsedTS = ts
			isISO = true
			isoBasis = "ISO-8601 timestamp with timezone offset in auth.log"
		} else if m := bracketedISOHeader.FindStringSubmatch(line); m != nil {
			ts, ok := parseBracketedISOTime(m[1])
			if !ok {
				continue
			}
			parsedTS = ts
			isISO = true
			isoBasis = "bracketed ISO timestamp in auth/ssh log"
			rest := strings.TrimSpace(m[2])
			if pm := bracketedProcPrefix.FindStringSubmatch(rest); pm != nil {
				proc, msg = pm[1], pm[2]
			} else if hpm := bracketedHostProcPrefx.FindStringSubmatch(rest); hpm != nil {
				host, proc, msg = hpm[1], hpm[2], hpm[3]
			} else {
				// Direct message without hostname/proc prefix (e.g. standalone sshd.log).
				msg = rest
			}
		} else {
			continue
		}
		ref := "line:" + strconv.Itoa(i+1)

		var ev *model.Event
		switch proc {
		case "su":
			ev = suEvent(msg)
		case "sudo":
			ev = sudoEvent(msg)
		case "sshd", "sshd-session":
			ev = sshEvent(proc, msg)
		case "":
			// Bracketed ISO line without explicit proc prefix: attempt SSH, su, sudo.
			if ev = sshEvent("sshd", msg); ev == nil {
				if ev = suEvent(msg); ev == nil {
					ev = sudoEvent(msg)
				}
			}
		default:
			if accountProcs[proc] {
				ev = accountEvent(proc, msg)
			}
		}
		if ev == nil {
			continue
		}

		if host != "" {
			ev.Host = normalize.Host(host)
		}
		ev.ArtifactType = model.ArtifactAuthLog
		ev.Parser = parserName
		ev.FilePath = sourceName
		ev.SourceReference = ref
		if isISO {
			ev.Timestamp = parsedTS
			ev.Extra["timestamp_known"] = "true"
			ev.Extra["timestamp_basis"] = isoBasis
		} else {
			// Zero time, always. The year is not in the file.
			ev.Extra["timestamp_known"] = "false"
			ev.Extra["timestamp_partial"] = stamp
			ev.Extra["timestamp_basis"] = "auth.log lines carry no year; month, day and time are kept as written, and the year is deliberately not inferred"
		}
		ev.Extra["line_number"] = strconv.Itoa(i + 1)
		ev.Extra["history_file"] = sourceName

		out.Events = append(out.Events, *ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: line})
	}
	// The calendar needs the whole file: one "Feb 29" anywhere makes it a
	// leap-year log, and every BSD-stamped event is read against the same
	// calendar. ISO-8601 events already carry a full UTC timestamp and must
	// not be overwritten with partialtime metadata.
	if len(stamps) > 0 {
		cal := partialtime.CalendarFor(stamps)
		for i := range out.Events {
			if tp := out.Events[i].Extra["timestamp_partial"]; tp != "" {
				partialtime.Annotate(out.Events[i].Extra, tp, cal)
			}
		}
	}
	return out, nil
}

func parseISOSyslogTime(s string) (time.Time, bool) {
	if ts, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return ts.UTC(), true
	}
	if ts, err := time.Parse("2006-01-02T15:04:05.999999999-0700", s); err == nil {
		return ts.UTC(), true
	}
	return time.Time{}, false
}

func parseBracketedISOTime(s string) (time.Time, bool) {
	for _, layout := range []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02 15:04:05.999999999-0700",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02T15:04:05.999999999",
	} {
		if ts, err := time.Parse(layout, s); err == nil {
			return ts.UTC(), true
		}
	}
	return time.Time{}, false
}

// accountEvent maps one shadow-utils or PAM account line to an
// account_change event, or nil for a line it does not recognise or one that
// only repeats the line before it (the shadow-group twin).
func accountEvent(proc, msg string) *model.Event {
	if strings.Contains(msg, "shadow group") {
		return nil
	}
	mk := func(action, objType, name string, extra map[string]string) *model.Event {
		if extra == nil {
			extra = map[string]string{}
		}
		extra["action"], extra["object_type"], extra["object_name"] = action, objType, name
		extra["actor_known"] = "false: the log records that the change was applied, not who requested it"
		return &model.Event{
			EventType: model.EventAccountChange, ProcessName: proc, Confidence: 0.9, Extra: extra,
		}
	}
	if m := acctNewUser.FindStringSubmatch(msg); m != nil {
		return mk("user_created", "user", m[1], map[string]string{"uid": m[2], "gid": m[3], "home": m[4], "shell": m[5]})
	}
	if m := acctNewGroup.FindStringSubmatch(msg); m != nil {
		return mk("group_created", "group", m[1], map[string]string{"gid": m[2]})
	}
	if m := acctDelUser.FindStringSubmatch(msg); m != nil {
		return mk("user_deleted", "user", m[1], nil)
	}
	if m := acctDelGroupA.FindStringSubmatch(msg); m != nil {
		return mk("group_deleted", "group", m[1], nil)
	}
	if m := acctDelGroupB.FindStringSubmatch(msg); m != nil {
		return mk("group_deleted", "group", m[1], nil)
	}
	if m := acctAddMember.FindStringSubmatch(msg); m != nil {
		return mk("group_member_added", "group", m[2], map[string]string{"member": m[1]})
	}
	if m := acctDelMember.FindStringSubmatch(msg); m != nil {
		return mk("group_member_removed", "group", m[2], map[string]string{"member": m[1]})
	}
	if m := acctPwChanged.FindStringSubmatch(msg); m != nil {
		return mk("password_changed", "user", m[1], nil)
	}
	if m := acctModPw.FindStringSubmatch(msg); m != nil {
		return mk("password_changed", "user", m[1], nil)
	}
	if m := acctLockUnlock.FindStringSubmatch(msg); m != nil {
		action := "password_locked"
		if m[1] == "unlock" {
			action = "password_unlocked"
		}
		return mk(action, "user", m[2], nil)
	}
	if m := acctModOther.FindStringSubmatch(msg); m != nil {
		return mk("user_modified", "user", m[1], map[string]string{"change": m[2]})
	}
	return nil
}

func suEvent(msg string) *model.Event {
	if m := suSuccess.FindStringSubmatch(msg); m != nil {
		return &model.Event{
			EventType: model.EventPrivilegeSwitch, User: m[2], ProcessName: "su",
			Confidence: 0.9, Extra: map[string]string{"outcome": "success", "target_user": m[1]},
		}
	}
	if m := suFailed.FindStringSubmatch(msg); m != nil {
		return &model.Event{
			EventType: model.EventPrivilegeSwitch, User: m[2], ProcessName: "su",
			Confidence: 0.9, Extra: map[string]string{"outcome": "failed", "target_user": m[1]},
		}
	}
	return nil
}

func sudoEvent(msg string) *model.Event {
	m := sudoCmd.FindStringSubmatch(msg)
	if m == nil {
		return nil
	}
	cmd := strings.TrimSpace(m[5])
	proc := cmd
	if fields := strings.Fields(cmd); len(fields) > 0 {
		proc = filepath.Base(fields[0])
	}
	return &model.Event{
		EventType: model.EventSudoCommand, User: m[1], ProcessName: proc,
		CommandLine: cmd, Confidence: 0.8,
		Extra: map[string]string{
			"target_user":       m[4],
			"tty":               m[2],
			"working_dir":       m[3],
			"records_execution": "false: sudo records the authorisation of the command, not that it ran or succeeded",
		},
	}
}

func sshEvent(proc, msg string) *model.Event {
	if m := sshAccept.FindStringSubmatch(msg); m != nil {
		return &model.Event{
			EventType: model.EventLogonSuccess, User: m[2], NetworkSource: m[3],
			ProcessName: proc, Confidence: 0.9,
			Extra: map[string]string{"auth_method": m[1], "source_port": m[4]},
		}
	}
	if m := sshFail.FindStringSubmatch(msg); m != nil {
		return &model.Event{
			EventType: model.EventLogonFailure, User: m[3], NetworkSource: m[4],
			ProcessName: proc, Confidence: 0.9,
			Extra: map[string]string{
				"auth_method":  m[1],
				"source_port":  m[5],
				"invalid_user": strconv.FormatBool(m[2] != ""),
			},
		}
	}
	return nil
}
