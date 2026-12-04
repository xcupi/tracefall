// Package bashhistory parses POSIX shell history files (~/.bash_history).
//
// # What this artifact is, and is not
//
// bash writes each command line to its history file when the session
// accepts it. That survives the session, is per-user, and is often the
// only record of what an operator typed on a Linux host after the logs
// were rotated.
//
// The file has no timestamps by default. When the shell runs with
// HISTTIMEFORMAT set, bash writes a "#<epoch-seconds>" line immediately
// before each command. This parser honours that line when it is present
// and leaves the event undated when it is not. The file's modification
// time is never used as an execution time, for the same reason
// pshistory refuses it: it is when the file was last written, not when
// any command ran.
//
// Like PSReadLine, bash records a line when it is accepted at the
// prompt. It does not prove the command ran or succeeded, and an
// unfinished or cleared session can leave gaps.
package bashhistory

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path"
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

const parserName = "bashhistory@1"

// ErrTooLarge means the history file exceeds the size ceiling.
var ErrTooLarge = errors.New("bashhistory: file exceeds the maximum size")

const (
	maxFileBytes   = 32 << 20 // 32 MiB: a shell history is normally a few KB
	maxCommands    = 200_000
	maxCommandRune = 8192
)

// epochLine matches the "#<epoch>" marker bash writes under HISTTIMEFORMAT.
// Anchored and digits-only, so a real command that starts with "#" (a
// comment someone typed) is never mistaken for a timestamp.
var epochLine = regexp.MustCompile(`^#([0-9]{1,12})$`)

// zshExtendedLine matches zsh extended_history entries:
// ": <epoch>:<elapsed>;<command>".
var zshExtendedLine = regexp.MustCompile(`^: ([0-9]{1,12}):([0-9]+);(.*)$`)

// bracketedISOLine matches history exports with a leading bracketed ISO
// timestamp: "[YYYY-MM-DD HH:MM:SS] <command>" (also accepting "T" separator,
// fractional seconds, and optional Z/±HH:MM timezone offset).
var bracketedISOLine = regexp.MustCompile(`^\[([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?)\]\s+(.*)$`)

// viminfoCmdPipeRe matches Vim 8/9 command-line history metadata records:
// "|2,0,<epoch>,[sep],<quoted-cmd>". Subtype 0 is strictly command-line history.
var viminfoCmdPipeRe = regexp.MustCompile(`^\|2,0,([0-9]{1,12}),[^,]*,(.*)$`)

var (
	redisAuthUserPassRe = regexp.MustCompile(`(?i)^(\s*AUTH\s+\S+\s+)("[^"]*"|'[^']*'|\S+)`)
	redisAuthPassRe     = regexp.MustCompile(`(?i)^(\s*AUTH\s+)("[^"]*"|'[^']*'|\S+)\s*$`)
	redisConfigPassRe   = regexp.MustCompile(`(?i)^(\s*CONFIG\s+SET\s+(?:requirepass|masterauth)\s+)("[^"]*"|'[^']*'|\S+)`)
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
func (Parser) ArtifactType() string { return model.ArtifactBashHistory }

// Detect matches POSIX shell history filenames (.bash_history, .ash_history,
// .zsh_history, .sh_history), macOS per-session zsh histories
// (.zsh_sessions/*.history and .zsh_sessions/*.historynew), interactive
// database/REPL histories (.psql_history, .mysql_history, .python_history,
// .rediscli_history, .sqlite_history), and editor/pager command histories
// (.viminfo, .lesshst), including dotless exported variants (e.g.
// Ubuntu/bash_history). Triage collections flatten and rename directories, so
// the filename is the reliable fast path.
func (Parser) Detect(relPath string) bool {
	if isMacOSZshSessionHistory(relPath) {
		return true
	}
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	switch base {
	case ".bash_history", "bash_history", "bash_history.txt", ".bash_history.txt",
		".ash_history", "ash_history", "ash_history.txt",
		".zsh_history", "zsh_history", "zsh_history.txt", ".zsh_history.txt",
		".sh_history", "sh_history", "sh_history.txt",
		".psql_history", "psql_history",
		".mysql_history", "mysql_history",
		".viminfo", "viminfo",
		".lesshst", "lesshst",
		".python_history", "python_history",
		".rediscli_history", "rediscli_history",
		".sqlite_history", "sqlite_history":
		return true
	}
	if strings.Contains(base, "bash_history") && !hasExcludedHistoryExt(base) {
		return true
	}
	return false
}

func hasExcludedHistoryExt(lowerBase string) bool {
	switch path.Ext(lowerBase) {
	case ".bak", ".old", ".orig", ".swp", ".tmp",
		".gz", ".bz2", ".xz", ".zip", ".7z", ".tar",
		".json", ".csv", ".xml", ".evtx":
		return true
	}
	return false
}

func isMacOSZshSessionHistory(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	norm = strings.TrimLeft(norm, "/")
	if norm == "" {
		return false
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" || strings.HasPrefix(base, "._") {
		return false
	}
	if !strings.HasSuffix(base, ".history") && !strings.HasSuffix(base, ".historynew") {
		return false
	}
	padded := "/" + norm
	return strings.Contains(padded, "/.zsh_sessions/") || strings.Contains(padded, "/zsh_sessions/")
}

func shellNameForPath(evidencePath, absPath, base string) string {
	if isMacOSZshSessionHistory(evidencePath) || isMacOSZshSessionHistory(absPath) {
		return "zsh"
	}
	return shellNameForFile(base)
}

func shellNameForFile(base string) string {
	lower := strings.ToLower(base)
	if strings.HasSuffix(lower, ".history") || strings.HasSuffix(lower, ".historynew") {
		return "zsh"
	}
	trimmed := strings.TrimSuffix(strings.TrimPrefix(lower, "."), ".txt")
	switch trimmed {
	case "ash_history":
		return "ash"
	case "zsh_history":
		return "zsh"
	case "sh_history":
		return "sh"
	case "psql_history":
		return "psql"
	case "mysql_history":
		return "mysql"
	case "viminfo":
		return "vim"
	case "lesshst":
		return "less"
	case "python_history":
		return "python"
	case "rediscli_history":
		return "redis-cli"
	case "sqlite_history":
		return "sqlite3"
	default:
		if strings.Contains(trimmed, "zsh_history") {
			return "zsh"
		}
		return "bash"
	}
}

// DetectContent returns false: a history file is plain text with no
// signature, so claiming any text file that looks like commands would
// misclassify scripts and notes. Recognition is by file name only.
func (Parser) DetectContent(header []byte) bool { return false }

var csvHeaderColRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_ .-]{0,40}$`)

// ConfirmContent ensures a name-matched history file (including dotless names
// like bash_history) holds plain-text command history rather than binary data,
// JSON, XML/HTML, or tabular CSV exports.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 || bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	for _, magic := range [][]byte{
		[]byte("\x7fELF"), []byte("MZ"), []byte("PK\x03\x04"), []byte("PK\x05\x06"),
		[]byte("%PDF-"), []byte("SQLite format 3"), []byte("regf"), []byte("ElfFile"),
		[]byte("\x1f\x8b"), []byte("BZh"), []byte("\xfd7zXZ"),
		[]byte("\x89PNG"), []byte("\xff\xd8\xff"), []byte("GIF8"),
	} {
		if bytes.HasPrefix(header, magic) {
			return false
		}
	}

	ctrl := 0
	printable := 0
	for _, b := range header {
		if b == '\t' || b == '\r' || b == '\n' || b == 0x1b {
			continue
		}
		if b < 0x20 || b == 0x7f {
			ctrl++
			continue
		}
		if b >= 0x21 && b <= 0x7e {
			printable++
		}
	}
	if printable == 0 || ctrl >= 3 || (ctrl > 0 && ctrl*50 > len(header)) {
		return false
	}

	text := strings.TrimPrefix(string(header), "\xef\xbb\xbf")
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false
	}

	// Reject JSON objects/arrays.
	if strings.HasPrefix(trimmed, "{") {
		after := strings.TrimSpace(trimmed[1:])
		if strings.HasPrefix(after, `"`) || strings.HasPrefix(after, "}") {
			return false
		}
	}
	if strings.HasPrefix(trimmed, "[") {
		after := strings.TrimSpace(trimmed[1:])
		if strings.HasPrefix(after, "{") || strings.HasPrefix(after, `"`) || strings.HasPrefix(after, "[") || strings.HasPrefix(after, "]") {
			return false
		}
	}

	// Reject XML / HTML documents.
	lowerTrimmed := strings.ToLower(trimmed)
	for _, prefix := range []string{"<?xml", "<!doctype", "<html", "<xml", "<plist", "<svg", "<head", "<body", "<configuration"} {
		if strings.HasPrefix(lowerTrimmed, prefix) {
			return false
		}
	}
	if strings.HasPrefix(trimmed, "<") {
		firstLine := trimmed
		if idx := strings.IndexByte(firstLine, '\n'); idx >= 0 {
			firstLine = strings.TrimSpace(firstLine[:idx])
		}
		if strings.HasSuffix(firstLine, ">") && len(firstLine) >= 3 && ((firstLine[1] >= 'A' && firstLine[1] <= 'Z') || (firstLine[1] >= 'a' && firstLine[1] <= 'z') || firstLine[1] == '!') {
			return false
		}
	}

	// Reject structured CSV exports (header row of >= 3 clean identifier
	// columns plus at least one comma-separated data row).
	var nonEmpty []string
	for _, ln := range strings.Split(text, "\n") {
		ln = strings.TrimSpace(strings.TrimRight(ln, "\r"))
		if ln != "" {
			nonEmpty = append(nonEmpty, ln)
			if len(nonEmpty) >= 2 {
				break
			}
		}
	}
	if len(nonEmpty) >= 2 && looksLikeCSVHeader(nonEmpty[0]) && strings.Count(nonEmpty[1], ",") >= 2 {
		return false
	}
	return true
}

func looksLikeCSVHeader(line string) bool {
	if strings.Count(line, ",") < 2 {
		return false
	}
	if strings.ContainsAny(line, `|;&$/=<>()[]{}`) {
		return false
	}
	cols := strings.Split(line, ",")
	if len(cols) < 3 {
		return false
	}
	for _, col := range cols {
		col = strings.Trim(strings.TrimSpace(col), `"`)
		if !csvHeaderColRe.MatchString(col) {
			return false
		}
	}
	return true
}

// Parse reads a history file with no evidence path, so no user is
// attributed from location.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext uses the evidence-relative path for user attribution.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	info, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if info.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, info.Size())
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	// Commands are kept as the bytes the file holds. Invalid UTF-8 is
	// replaced rather than dropped, so a line is never silently lost.
	text := strings.ToValidUTF8(string(raw), "\uFFFD")

	sourceName := filepath.Base(absPath)
	shellName := shellNameForPath(ctx.EvidencePath, absPath, sourceName)
	user := userFromHistoryEvidencePath(ctx.EvidencePath)

	switch shellName {
	case "vim":
		return parseViminfoLines(text, sourceName, shellName, user), nil
	case "less":
		return parseLesshstLines(text, sourceName, shellName, user), nil
	}

	isPosixShell := shellName == "bash" || shellName == "ash" || shellName == "zsh" || shellName == "sh"

	var out parsers.ParseResult
	var pending time.Time // timestamp from the "#<epoch>" line above, if any
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if isPosixShell {
			if m := epochLine.FindStringSubmatch(line); m != nil {
				sec, _ := strconv.ParseInt(m[1], 10, 64)
				pending = time.Unix(sec, 0).UTC()
				continue
			}
		}
		if strings.TrimSpace(line) == "" {
			pending = time.Time{}
			continue
		}
		if len(out.Events) >= maxCommands {
			break
		}

		rawLine := line
		cmd := line
		ts := pending
		pending = time.Time{}
		known := "false"
		basis := shellName + " history records no timestamps by default; the file's modification time is not an execution time and is deliberately not used"
		var elapsed string

		if isPosixShell {
			if m := zshExtendedLine.FindStringSubmatch(line); m != nil {
				sec, _ := strconv.ParseInt(m[1], 10, 64)
				ts = time.Unix(sec, 0).UTC()
				elapsed = m[2]
				cmd = strings.TrimRight(m[3], " \t\r")
				if strings.TrimSpace(cmd) == "" {
					continue
				}
				known = "true"
				basis = "epoch from zsh extended_history prefix ': <epoch>:<elapsed>;' on this line"
			} else if m := bracketedISOLine.FindStringSubmatch(line); m != nil {
				if parsed, ok := parseBracketedHistoryTime(m[1]); ok {
					cmd = strings.TrimRight(m[2], " \t\r")
					if strings.TrimSpace(cmd) == "" {
						continue
					}
					ts = parsed
					known = "true"
					basis = "bracketed ISO timestamp prefix '[YYYY-MM-DD HH:MM:SS]' on this line"
				}
			} else if !ts.IsZero() {
				known = "true"
				basis = "epoch from the '#<epoch>' line " + shellName + " writes under HISTTIMEFORMAT, immediately before this command"
			}
		}

		cmd = redactHistoryLine(shellName, cmd)
		rawLine = redactHistoryLine(shellName, rawLine)

		if utf8.RuneCountInString(cmd) > maxCommandRune {
			cmd = string([]rune(cmd)[:maxCommandRune]) + "..."
		}

		ev := buildHistoryEvent(ts, user, shellName, cmd, sourceName, i+1, known, basis, elapsed)
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             rawLine,
		})
	}
	return out, nil
}

func parseBracketedHistoryTime(s string) (time.Time, bool) {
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

func buildHistoryEvent(ts time.Time, user, shellName, cmd, sourceName string, lineNo int, known, basis, elapsed string) model.Event {
	ev := model.Event{
		// Zero unless the history carried an explicit epoch timestamp. An
		// unknown time stays zero, never the file's mtime.
		Timestamp:    ts,
		EventType:    model.EventBashHistoryCommand,
		User:         user,
		ProcessName:  shellName,
		CommandLine:  cmd,
		FilePath:     sourceName,
		ArtifactType: model.ArtifactBashHistory,
		Parser:       parserName,
		// Not a confidence in the command text, which is kept as recorded
		// (minus redacted secret tokens). It reflects that the artifact
		// cannot prove execution.
		Confidence:      0.5,
		SourceReference: "line:" + strconv.Itoa(lineNo),
		Extra: map[string]string{
			"timestamp_known":   known,
			"timestamp_basis":   basis,
			"history_file":      sourceName,
			"history_shell":     shellName,
			"line_number":       strconv.Itoa(lineNo),
			"records_execution": "false: " + shellName + " writes a line when it is accepted at the prompt, which does not prove it ran or succeeded",
		},
	}
	if elapsed != "" {
		ev.Extra["elapsed_seconds"] = elapsed
	}
	if user != "" {
		ev.Extra["user_from_path"] = user
	}
	return ev
}

// parseViminfoLines extracts ONLY Vim command-line history entries (":" lines
// under "# Command Line History" and "|2,0,<epoch>,..." command-line records),
// skipping search history, registers, marks, and jumplist noise.
func parseViminfoLines(text, sourceName, shellName, user string) parsers.ParseResult {
	var out parsers.ParseResult
	inCmdHistory := false
	lastCmdIdx := -1
	lastCmdLineNo := -1
	lastCmdBody := ""

	defaultBasis := shellName + " history records no timestamps by default; the file's modification time is not an execution time and is deliberately not used"

	for i, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimRight(rawLine, " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "#") {
			lower := strings.ToLower(trimmed)
			if strings.HasPrefix(lower, "# command line history") {
				inCmdHistory = true
			} else if strings.HasSuffix(trimmed, ":") {
				inCmdHistory = false
			}
			continue
		}

		// Vim 8/9 command-line history metadata: |2,0,<epoch>,,"<cmd>"
		if m := viminfoCmdPipeRe.FindStringSubmatch(trimmed); m != nil {
			sec, _ := strconv.ParseInt(m[1], 10, 64)
			var ts time.Time
			known := "false"
			basis := defaultBasis
			if sec > 0 {
				ts = time.Unix(sec, 0).UTC()
				known = "true"
				basis = "epoch from viminfo |2,0,<epoch> command-line history record"
			}
			cmdBody := unquoteVimString(strings.TrimSpace(m[2]))
			if strings.TrimSpace(cmdBody) == "" {
				continue
			}
			// If this immediately follows the matching ":" line, attach the
			// timestamp without duplicating the event.
			if lastCmdIdx >= 0 && lastCmdLineNo == i && lastCmdBody == cmdBody {
				if !ts.IsZero() {
					out.Events[lastCmdIdx].Timestamp = ts
					out.Events[lastCmdIdx].Extra["timestamp_known"] = known
					out.Events[lastCmdIdx].Extra["timestamp_basis"] = basis
				}
				continue
			}
			if len(out.Events) >= maxCommands {
				break
			}
			cmd := redactHistoryLine(shellName, ":"+cmdBody)
			if utf8.RuneCountInString(cmd) > maxCommandRune {
				cmd = string([]rune(cmd)[:maxCommandRune]) + "..."
			}
			ev := buildHistoryEvent(ts, user, shellName, cmd, sourceName, i+1, known, basis, "")
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, model.RawEvidence{
				SourceReference: ev.SourceReference,
				Raw:             redactHistoryLine(shellName, trimmed),
			})
			lastCmdIdx = -1
			continue
		}

		if inCmdHistory && strings.HasPrefix(line, ":") {
			body := strings.TrimPrefix(line, ":")
			if strings.TrimSpace(body) == "" {
				continue
			}
			if len(out.Events) >= maxCommands {
				break
			}
			cmd := redactHistoryLine(shellName, line)
			if utf8.RuneCountInString(cmd) > maxCommandRune {
				cmd = string([]rune(cmd)[:maxCommandRune]) + "..."
			}
			ev := buildHistoryEvent(time.Time{}, user, shellName, cmd, sourceName, i+1, "false", defaultBasis, "")
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, model.RawEvidence{
				SourceReference: ev.SourceReference,
				Raw:             redactHistoryLine(shellName, line),
			})
			lastCmdIdx = len(out.Events) - 1
			lastCmdLineNo = i + 1
			lastCmdBody = body
		}
	}
	return out
}

// parseLesshstLines extracts ONLY shell-escape commands under the ".shell"
// section of a .lesshst file, skipping ".search" and ".mark" sections.
func parseLesshstLines(text, sourceName, shellName, user string) parsers.ParseResult {
	var out parsers.ParseResult
	inShell := false
	basis := shellName + " history records no timestamps by default; the file's modification time is not an execution time and is deliberately not used"

	for i, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimRight(rawLine, " \t\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if trimmed == ".shell" {
			inShell = true
			continue
		}
		if trimmed == ".search" || trimmed == ".mark" || trimmed == ".less-history-file:" ||
			(strings.HasPrefix(trimmed, ".") && !strings.ContainsAny(trimmed, " \t/")) {
			inShell = false
			continue
		}
		if !inShell {
			continue
		}

		var cmd string
		switch {
		case strings.HasPrefix(line, "!"):
			cmd = strings.TrimSpace(line)
		case strings.HasPrefix(line, "\""):
			cmd = strings.TrimSpace(line[1:])
		default:
			continue
		}
		if cmd == "" {
			continue
		}
		if len(out.Events) >= maxCommands {
			break
		}

		cmd = redactHistoryLine(shellName, cmd)
		if utf8.RuneCountInString(cmd) > maxCommandRune {
			cmd = string([]rune(cmd)[:maxCommandRune]) + "..."
		}
		ev := buildHistoryEvent(time.Time{}, user, shellName, cmd, sourceName, i+1, "false", basis, "")
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{
			SourceReference: ev.SourceReference,
			Raw:             redactHistoryLine(shellName, line),
		})
	}
	return out
}

func unquoteVimString(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		inner := s[1 : len(s)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' && i+1 < len(inner) {
				i++
			}
			b.WriteByte(inner[i])
		}
		return b.String()
	}
	return s
}

func redactHistoryLine(shellName, s string) string {
	out := cmdsem.Redact(s)
	if shellName == "redis-cli" {
		if redisConfigPassRe.MatchString(out) {
			out = redisConfigPassRe.ReplaceAllString(out, `${1}<redacted>`)
		} else if redisAuthUserPassRe.MatchString(out) {
			out = redisAuthUserPassRe.ReplaceAllString(out, `${1}<redacted>`)
		} else if redisAuthPassRe.MatchString(out) {
			out = redisAuthPassRe.ReplaceAllString(out, `${1}<redacted>`)
		}
	}
	return out
}

func userFromHistoryEvidencePath(evidencePath string) string {
	if u := linuxUserFromEvidencePath(evidencePath); u != "" {
		return u
	}
	return macOSUserFromEvidencePath(evidencePath)
}

// macOSUserFromEvidencePath attributes macOS user history files under
// Users/<name>/... (or canonical /Users/<name>/...) while ignoring Windows
// drive-letter paths, arbitrary absolute host paths, and shared/system dirs.
func macOSUserFromEvidencePath(evidencePath string) string {
	p := strings.ReplaceAll(strings.TrimSpace(evidencePath), `\`, "/")
	if p == "" || (len(p) >= 2 && p[1] == ':') {
		return ""
	}
	if strings.HasPrefix(p, "/") {
		if !strings.HasPrefix(strings.ToLower(p), "/users/") {
			return ""
		}
		p = strings.TrimLeft(p, "/")
	}
	parts := strings.Split(p, "/")
	last := len(parts) - 1 // the file name itself is never a directory
	for i := 0; i < last; i++ {
		if strings.EqualFold(parts[i], "Users") && i+2 <= last {
			name := strings.TrimSpace(parts[i+1])
			if name == "" ||
				strings.EqualFold(name, "Shared") ||
				strings.EqualFold(name, "Guest") ||
				strings.EqualFold(name, "Public") ||
				strings.EqualFold(name, "Default") {
				return ""
			}
			return name
		}
	}
	return ""
}

// linuxUserFromEvidencePath attributes a history file to an account from
// where it sits: "<...>/home/<name>/..." or "<...>/root/...". The shared
// normalize.UserFromEvidencePath only recognises a "home" in the first
// segment and knows nothing about /root, so Linux paths need their own
// rule; it is kept here so the Windows rule is not changed.
func linuxUserFromEvidencePath(evidencePath string) string {
	p := strings.ReplaceAll(strings.TrimSpace(evidencePath), `\`, "/")
	if p == "" || strings.HasPrefix(p, "/") {
		return ""
	}
	parts := strings.Split(p, "/")
	last := len(parts) - 1 // the file name itself is never a directory
	for i := 0; i < last; i++ {
		switch {
		case parts[i] == "home" && i+2 <= last:
			if name := strings.TrimSpace(parts[i+1]); name != "" {
				return name
			}
		case parts[i] == "root":
			return "root"
		case (parts[i] == "postgresql" || parts[i] == "pgsql") && i+1 == last && strings.TrimPrefix(strings.ToLower(parts[last]), ".") == "psql_history":
			return "postgres"
		}
	}
	return ""
}
