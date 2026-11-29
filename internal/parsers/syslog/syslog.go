// Package syslog parses the general system log (/var/log/syslog and its
// sibling daemon.log) for two things it records that are unambiguous
// evidence: scheduled jobs, and a short list of service messages that bear
// on security or integrity.
//
// # What is emitted, and what is not
//
// cron logs each job it starts as
//
//	Mar 21 16:25:01 host CRON[1705]: (root) CMD (<command>)
//
// That line becomes a scheduled_job_run: the account, the command text, and
// the time cron started it. cron does not record the job's result, so the
// event does not claim the command succeeded.
//
// A MySQL server and its helper scripts write service_message events for a
// fixed allow-list (see serviceRules): a passwordless administrator
// account, corrupt tables, an unclean shutdown and crash recovery, server
// errors, and start/stop. Each event keeps the line as written and says
// what the line does and does not show. The list is short on purpose: a
// log line that is not on it is not evidence that nothing happened.
//
// The rest of a system log is desktop, kernel, and daemon chatter. This
// parser does not interpret it. In particular it does not emit USB
// attachment events. A rule that matches the word "usb" cannot tell a
// removable drive from a virtual input device: both get the same "new USB
// device" kernel message, so until the parser can tell them apart it reports
// nothing rather than reporting the wrong thing.
//
// # Timestamps are partial
//
// Like auth.log, syslog lines carry "Mon DD HH:MM:SS" and no year. Events
// have a zero Timestamp; the month, day and time are kept as written in
// Extra["timestamp_partial"]. The year is not inferred, and the file's
// modification time is not used.
//
// Lines without a program name (for example "[1240]: gsd-media-keys: ...")
// are skipped; they cannot be attributed to a source.
//
// Each event also carries Extra["partial_ordinal"] and ["partial_calendar"],
// the position of the stamp relative to 1 January of an unspecified year, so
// lines of one file can be ordered and measured against each other. See
// package partialtime for the limits.
//
// mysqld stamps its own messages with a date ("100318 10:18:31", YYMMDD).
// That text is kept verbatim in Extra["embedded_stamp"]. It is the server's
// own clock and it is not used to date the syslog stamp, to fill in a
// year, or to date any other line.
package syslog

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

const parserName = "syslog@1"

const maxFileBytes = 256 << 20

// syslogFacilityLevel matches an optional BusyBox/Alpine "<facility>.<level> "
// token between host and program (e.g. "auth.info sshd-session[4852]: ...").
const syslogFacilityLevel = `(?:(?:kern|user|mail|daemon|auth|syslog|lpr|news|uucp|cron|authpriv|ftp|ntp|security|console|local[0-7])\.(?:emerg|alert|crit|err|warn|warning|notice|info|debug) )?`

// header is "Mon DD HH:MM:SS host [facility.level] program[pid]: message".
// The program is required; a line without one is not claimed.
var header = regexp.MustCompile(`^([A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}) (\S+) ` + syslogFacilityLevel + `([^:\[ ]+)(?:\[([0-9]+)\])?: (.*)$`)

// isoHeader matches ISO-8601 / RFC 3339 syslog lines written by modern rsyslog
// configurations (e.g. "2026-03-21T16:25:01.123456+00:00 host proc[1]: msg").
var isoHeader = regexp.MustCompile(`^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})) (\S+) ` + syslogFacilityLevel + `([^:\[ ]+)(?:\[([0-9]+)\])?: (.*)$`)

// headerLineSniff matches standard BSD or ISO-8601 syslog line prefixes in a
// file header (with optional BusyBox/Alpine facility.level token) so
// ConfirmContent can accept real syslog/kern.log/messages files while
// rejecting unrelated text or binary files sharing a generic name.
var headerLineSniff = regexp.MustCompile(`^(?:(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})) \S+ ` + syslogFacilityLevel + `[^:\n]+: `)

// cronCmd matches "(user) CMD (command)". The command is everything between
// the outer parentheses, greedily, because commands contain parentheses.
var cronCmd = regexp.MustCompile(`^\(([^)]+)\) CMD \((.*)\)$`)

// Authentication and account patterns for systems (Alpine, BusyBox, RHEL)
// that write auth messages into /var/log/messages or syslog.
var (
	sshAccept    = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port ([0-9]+)`)
	sshFail      = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S+) from (\S+) port ([0-9]+)`)
	passwdChange = regexp.MustCompile("^password for [`']?([^'`\\s]+)[`']? changed by [`']?([^'`\\s]+)[`']?")
	sudoCmd      = regexp.MustCompile(`^\s*(\S+) : .*?TTY=(\S+) ; PWD=(.*?) ; USER=(\S+) ; COMMAND=(.*)$`)
	suSuccess    = regexp.MustCompile(`^Successful su for (\S+) by (\S+)$`)
	suFailed     = regexp.MustCompile(`^FAILED su for (\S+) by (\S+)$`)

	kvSRC   = regexp.MustCompile(`\bSRC=([^\s]+)`)
	kvDST   = regexp.MustCompile(`\bDST=([^\s]+)`)
	kvDPT   = regexp.MustCompile(`\bDPT=([0-9]+)`)
	kvPROTO = regexp.MustCompile(`\bPROTO=([^\s]+)`)
)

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
func (Parser) ArtifactType() string { return model.ArtifactSyslog }

// Detect matches the plain system logs (syslog, daemon.log, kern.log, messages)
// and their uncompressed rotations. Compressed rotations (.gz, .bz2, .xz) are
// not claimed; ConfirmContent verifies the leading bytes match syslog lines.
func (Parser) Detect(relPath string) bool {
	base := filepath.Base(strings.ReplaceAll(relPath, `\`, "/"))
	switch strings.ToLower(base) {
	case "syslog", "daemon.log", "kern.log", "messages":
		return true
	}
	return syslogRotation.MatchString(base)
}

var syslogRotation = regexp.MustCompile(`(?i)^(?:syslog|daemon\.log|kern\.log|messages)(?:\.[0-9]+|-[0-9]{8})$`)

// DetectContent returns false: syslog has no unique file signature, so
// content-only sniffing would steal auth.log or other syslog-formatted logs.
func (Parser) DetectContent(header []byte) bool { return false }

// ConfirmContent verifies that a name-matched system log starts with standard
// BSD or ISO-8601 syslog lines rather than binary bytes or unrelated text.
func (Parser) ConfirmContent(hdr []byte) bool {
	if len(hdr) == 0 || bytes.IndexByte(hdr, 0) >= 0 {
		return false
	}
	text := strings.TrimPrefix(string(hdr), "\xef\xbb\xbf")
	checked := 0
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if headerLineSniff.MatchString(line) {
			return true
		}
		checked++
		if checked >= 8 {
			break
		}
	}
	return false
}

// Parse reads a system log with no evidence path.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext reads the file in file order.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if info.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("syslog: file exceeds %d bytes", maxFileBytes)
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	text := strings.ToValidUTF8(string(raw), "\uFFFD")

	sourceName := filepath.Base(absPath)
	var out parsers.ParseResult
	var stamps []string
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		var stamp, host, program, pid, msg string
		var parsedTS time.Time
		isISO := false
		if m := header.FindStringSubmatch(line); m != nil {
			stamp, host, program, pid, msg = m[1], m[2], m[3], m[4], m[5]
			stamps = append(stamps, stamp)
		} else if m := isoHeader.FindStringSubmatch(line); m != nil {
			stamp, host, program, pid, msg = m[1], m[2], m[3], m[4], m[5]
			if ts, ok := parseISOSyslogTime(stamp); ok {
				parsedTS = ts
				isISO = true
			} else {
				continue
			}
		} else {
			continue
		}
		ref := "line:" + strconv.Itoa(i+1)
		extra := map[string]string{
			"line_number":  strconv.Itoa(i + 1),
			"history_file": sourceName,
		}
		if isISO {
			extra["timestamp_known"] = "true"
			extra["timestamp_basis"] = "ISO-8601 timestamp with timezone offset in syslog"
		} else {
			extra["timestamp_known"] = "false"
			extra["timestamp_partial"] = stamp
			extra["timestamp_basis"] = "syslog lines carry no year; month, day and time are kept as written, and the year is deliberately not inferred"
		}
		var ev model.Event
		baseProg := baseProgram(program)
		switch baseProg {
		case "CRON":
			c := cronCmd.FindStringSubmatch(msg)
			if c == nil {
				continue
			}
			extra["cron_pid"] = pid
			extra["records_execution"] = "false: cron records that it started the job, not its result"
			ev = model.Event{
				EventType:   model.EventScheduledJobRun,
				User:        c[1],
				CommandLine: strings.TrimSpace(c[2]),
				Confidence:  0.9,
			}
		case "sshd", "sshd-session":
			parsed, ok := parseSSHEvent(baseProg, msg, extra)
			if !ok {
				continue
			}
			ev = parsed
		case "passwd":
			m := passwdChange.FindStringSubmatch(msg)
			if m == nil {
				continue
			}
			extra["action"] = "password_changed"
			extra["object_type"] = "user"
			extra["object_name"] = m[1]
			ev = model.Event{
				EventType:   model.EventAccountChange,
				User:        m[2],
				ProcessName: "passwd",
				Confidence:  0.9,
			}
		case "sudo":
			m := sudoCmd.FindStringSubmatch(msg)
			if m == nil {
				continue
			}
			extra["target_user"] = m[4]
			extra["tty"] = m[2]
			extra["working_dir"] = m[3]
			extra["records_execution"] = "false: sudo records the authorisation of the command, not that it ran or succeeded"
			ev = model.Event{
				EventType:   model.EventSudoCommand,
				User:        m[1],
				ProcessName: "sudo",
				CommandLine: strings.TrimSpace(m[5]),
				Confidence:  0.8,
			}
		case "su":
			if m := suSuccess.FindStringSubmatch(msg); m != nil {
				extra["outcome"] = "success"
				extra["target_user"] = m[1]
				ev = model.Event{
					EventType:   model.EventPrivilegeSwitch,
					User:        m[2],
					ProcessName: "su",
					Confidence:  0.9,
				}
			} else if m := suFailed.FindStringSubmatch(msg); m != nil {
				extra["outcome"] = "failed"
				extra["target_user"] = m[1]
				ev = model.Event{
					EventType:   model.EventPrivilegeSwitch,
					User:        m[2],
					ProcessName: "su",
					Confidence:  0.9,
				}
			} else {
				continue
			}
		default:
			rule, ok := matchServiceRule(program, msg)
			if !ok {
				continue
			}
			extra["category"] = rule.category
			extra["program"] = baseProg
			extra["message"] = clip(msg, 500)
			extra["meaning"] = rule.meaning
			if em := embeddedStamp.FindString(msg); em != "" {
				extra["embedded_stamp"] = em
			}
			ev = model.Event{
				EventType:   model.EventServiceMessage,
				ProcessName: baseProg,
				Confidence:  0.9,
			}
			if rule.category == "kernel_firewall_block" {
				populateFirewallFields(&ev, msg, extra)
			}
		}
		if isISO {
			ev.Timestamp = parsedTS
		}
		ev.Host = normalize.Host(host)
		ev.FilePath = sourceName
		ev.ArtifactType = model.ArtifactSyslog
		ev.Parser = parserName
		ev.SourceReference = ref
		ev.Extra = extra
		if pidNum, err := strconv.ParseInt(pid, 10, 64); err == nil {
			ev.PID = pidNum
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: line})
	}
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

// embeddedStamp is mysqld's own "YYMMDD HH:MM:SS" prefix, kept as text.
var embeddedStamp = regexp.MustCompile(`^[0-9]{6} +[0-9]{1,2}:[0-9]{2}:[0-9]{2}`)

// baseProgram turns "/etc/mysql/debian-start" into "debian-start".
func baseProgram(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// serviceRule is one allow-listed service message.
type serviceRule struct {
	category string
	programs []string // base names of the programs that write it
	pattern  *regexp.Regexp
	meaning  string
}

var mysqlPrograms = []string{"mysqld", "mysqld_safe", "mysqlcheck", "debian-start", "mysql"}
var kernelPrograms = []string{"kernel"}

// serviceRules is the whole allow-list. Order matters only for readability:
// a message matches at most one rule, the first.
var serviceRules = []serviceRule{
	{
		category: "database_insecure_account", programs: mysqlPrograms,
		pattern: regexp.MustCompile(`root accounts without password`),
		meaning: "The MySQL start-up check found administrator accounts with no password. It shows the weakness existed at that moment; it does not show anyone used it.",
	},
	{
		category: "database_integrity", programs: mysqlPrograms,
		pattern: regexp.MustCompile(`(?i)found corrupt tables|marked as crashed|Database was not shut down normally|Starting crash recovery`),
		meaning: "The database reported damaged tables or an unclean shutdown. Power loss, a crash and tampering all produce it; the line does not say which.",
	},
	{
		category: "database_error", programs: mysqlPrograms,
		pattern: regexp.MustCompile(`\[ERROR\]|^ERROR:`),
		meaning: "The database or its start-up script logged an error. The line does not say what the cause was.",
	},
	{
		category: "database_lifecycle", programs: mysqlPrograms,
		pattern: regexp.MustCompile(`Starting mysqld daemon|mysqld .*ended|Shutdown complete|ready for connections`),
		meaning: "The database server started or stopped. It dates a restart; it does not say who requested it.",
	},
	{
		category: "kernel_firewall_block", programs: kernelPrograms,
		pattern: regexp.MustCompile(`(?i)\[UFW (?:BLOCK|AUDIT)\]|\b(?:iptables|ip6tables|nftables|nft)\b[^\n]*\b(?:drop|dropped|reject|rejected|block|blocked)\b|\b(?:DROP|REJECT)\b[^\n]*\bSRC=\S+\s+DST=\S+`),
		meaning: "The kernel firewall logged a blocked, dropped, or audited packet. It records the network packet headers observed by the host firewall rule.",
	},
	{
		category: "kernel_promiscuous_mode", programs: kernelPrograms,
		pattern: regexp.MustCompile(`(?i)entered promiscuous mode`),
		meaning: "The kernel reported a network interface entering promiscuous mode. Packet capture utilities, container bridges, and network sniffers all produce this message.",
	},
	{
		category: "kernel_module_taint", programs: kernelPrograms,
		pattern: regexp.MustCompile(`(?i)taints kernel|loading out-of-tree module`),
		meaning: "The kernel logged an out-of-tree or unsigned module tainting the kernel. Proprietary drivers and kernel-mode rootkits can both produce this message.",
	},
	{
		category: "kernel_oom_kill", programs: kernelPrograms,
		pattern: regexp.MustCompile(`Out of memory: Killed process`),
		meaning: "The kernel out-of-memory killer terminated a process due to memory exhaustion.",
	},
}

func parseSSHEvent(proc, msg string, extra map[string]string) (model.Event, bool) {
	if m := sshAccept.FindStringSubmatch(msg); m != nil {
		extra["auth_method"] = m[1]
		extra["source_port"] = m[4]
		extra["outcome"] = "success"
		return model.Event{
			EventType:     model.EventLogonSuccess,
			User:          m[2],
			NetworkSource: m[3],
			ProcessName:   proc,
			Confidence:    0.9,
		}, true
	}
	if m := sshFail.FindStringSubmatch(msg); m != nil {
		extra["auth_method"] = m[1]
		extra["source_port"] = m[5]
		extra["invalid_user"] = strconv.FormatBool(m[2] != "")
		extra["outcome"] = "failure"
		return model.Event{
			EventType:     model.EventLogonFailure,
			User:          m[3],
			NetworkSource: m[4],
			ProcessName:   proc,
			Confidence:    0.9,
		}, true
	}
	return model.Event{}, false
}

func populateFirewallFields(ev *model.Event, msg string, extra map[string]string) {
	if m := kvSRC.FindStringSubmatch(msg); m != nil {
		ev.NetworkSource = m[1]
	}
	if m := kvDST.FindStringSubmatch(msg); m != nil {
		ev.NetworkDest = m[1]
	}
	if m := kvDPT.FindStringSubmatch(msg); m != nil {
		if p, err := strconv.Atoi(m[1]); err == nil && p > 0 {
			ev.NetworkDestPort = p
		}
	}
	if m := kvPROTO.FindStringSubmatch(msg); m != nil {
		extra["protocol"] = m[1]
	}
}

func matchServiceRule(program, msg string) (serviceRule, bool) {
	base := baseProgram(program)
	for _, r := range serviceRules {
		for _, p := range r.programs {
			if base == p && r.pattern.MatchString(msg) {
				return r, true
			}
		}
	}
	return serviceRule{}, false
}
