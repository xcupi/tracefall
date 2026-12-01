// Package linuxconfig parses static Linux host and account configuration
// artifacts into normalized forensic events:
//
//  1. /etc/passwd             -> model.EventLinuxPasswdEntry
//  2. /etc/shadow             -> model.EventLinuxShadowPosture (hashes redacted at read time)
//  3. /etc/group              -> model.EventLinuxGroupEntry
//  4. /etc/sudoers(.d/*)      -> model.EventLinuxSudoersRule
//  5. /etc/ssh/sshd_config(.d/*.conf) -> model.EventLinuxSSHDConfig
//  6. /etc/localtime (RFC 8536 TZif v1/v2/v3) & /etc/timezone -> model.EventLinuxTimezone
//
// # Forensic and security invariants
//
//   - All emitted events carry a zero Timestamp (static configuration snapshots;
//     filesystem mtimes are never fabricated as change times).
//   - Raw password hashes from /etc/shadow are NEVER stored, logged, or emitted
//     in Event.Extra or RawEvidence. Field 2 is classified in memory and replaced
//     with "[REDACTED]" before any RawEvidence record is constructed.
package linuxconfig

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	parserName     = "linuxconfig@1"
	maxFileBytes   = 8 << 20 // 8 MiB ceiling for static configuration files
	maxGroupEvents = 2000
	maxEvents      = 50_000
)

// ErrTooLarge indicates a configuration file exceeded the bounded size ceiling.
var ErrTooLarge = errors.New("linuxconfig: file exceeds maximum supported size")

// ErrInvalidTZif indicates a file does not conform to RFC 8536 TZif format.
var ErrInvalidTZif = errors.New("linuxconfig: invalid RFC 8536 TZif binary")

type configKind int

const (
	kindUnknown configKind = iota
	kindPasswd
	kindShadow
	kindGroup
	kindSudoers
	kindSSHDConfig
	kindLocaltime
	kindTimezone
)

var privilegedGroups = map[string]bool{
	"root":    true,
	"sudo":    true,
	"wheel":   true,
	"admin":   true,
	"adm":     true,
	"docker":  true,
	"lxd":     true,
	"libvirt": true,
	"shadow":  true,
	"disk":    true,
	"kvm":     true,
	"staff":   true,
}

// sshdTrackedDirectives maps lowercase OpenSSH sshd_config directive names to
// their canonical casing for security-relevant configuration extraction.
var sshdTrackedDirectives = map[string]string{
	"permitrootlogin":                 "PermitRootLogin",
	"passwordauthentication":          "PasswordAuthentication",
	"permitemptypasswords":            "PermitEmptyPasswords",
	"pubkeyauthentication":            "PubkeyAuthentication",
	"authorizedkeyscommand":           "AuthorizedKeysCommand",
	"authorizedkeyscommanduser":       "AuthorizedKeysCommandUser",
	"authorizedkeysfile":              "AuthorizedKeysFile",
	"port":                            "Port",
	"listenaddress":                   "ListenAddress",
	"allowusers":                      "AllowUsers",
	"allowgroups":                     "AllowGroups",
	"subsystem":                       "Subsystem",
	"usepam":                          "UsePAM",
	"challengeresponseauthentication": "ChallengeResponseAuthentication",
	"kbdinteractiveauthentication":    "KbdInteractiveAuthentication",
	"allowtcpforwarding":              "AllowTcpForwarding",
	"gatewayports":                    "GatewayPorts",
	"x11forwarding":                   "X11Forwarding",
}

// sshdConfirmDirectives includes additional common stock sshd_config keywords
// so ContentConfirmer recognizes legitimate sshd_config files whose first 512
// bytes contain general OpenSSH directives.
var sshdConfirmDirectives = map[string]bool{
	"addressfamily":       true,
	"hostkey":             true,
	"include":             true,
	"match":               true,
	"syslogfacility":      true,
	"loglevel":            true,
	"logingracetime":      true,
	"strictmodes":         true,
	"maxauthtries":        true,
	"maxsessions":         true,
	"ciphers":             true,
	"macs":                true,
	"kexalgorithms":       true,
	"banner":              true,
	"printmotd":           true,
	"acceptenv":           true,
	"clientaliveinterval": true,
	"denyusers":           true,
	"denygroups":          true,
}

var ianaZonePrefixes = []string{
	"Africa/", "America/", "Antarctica/", "Arctic/", "Asia/",
	"Atlantic/", "Australia/", "Brazil/", "Canada/", "Chile/",
	"Etc/", "Europe/", "Indian/", "Mexico/", "Pacific/", "US/",
}

var ianaSingleZones = map[string]bool{
	"UTC": true, "GMT": true, "UCT": true, "Universal": true, "Zulu": true,
	"EST": true, "MST": true, "HST": true, "CET": true, "MET": true,
	"WET": true, "EET": true, "EST5EDT": true, "CST6CDT": true,
	"MST7MDT": true, "PST8PDT": true, "GB": true, "NZ": true, "PRC": true,
	"ROC": true, "ROK": true, "Japan": true, "Poland": true, "Portugal": true,
	"Turkey": true, "Israel": true, "Iceland": true, "Iran": true,
	"Hongkong": true, "Singapore": true, "Egypt": true, "Cuba": true,
	"Jamaica": true, "Navajo": true, "Libya": true, "Eire": true,
	"Factory": true, "posixrules": true,
}

// TZInfo describes timezone metadata parsed from an RFC 8536 TZif binary file.
// Exported so downstream enrichment (e.g., collection timezone resolution) can
// decode /etc/localtime directly without duplicating binary parsing logic.
type TZInfo struct {
	Version          byte   // 0x00 (v1), '2' (v2), '3' (v3), '4' (v4)
	VersionString    string // "1", "2", "3", "4"
	POSIXTZ          string // footer POSIX TZ string from v2/v3/v4 (empty for v1)
	Abbreviation     string // representative standard-time abbreviation (e.g. "WIB", "UTC", "EST")
	UTCOffsetSeconds int    // representative standard UTC offset in seconds (east of UTC positive)
	UTCOffsetString  string // formatted offset (e.g. "+07:00", "-05:00", "+00:00")
	IsDST            bool   // whether the selected ttinfo entry has isdst=1
	TransitionCount  int    // number of transitions in the active data block
	TypeCount        int    // number of local time type (ttinfo) records
}

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentConfirmer, and parsers.ContentDetector.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContentDetector  = Parser{}
)

// New returns a new linuxconfig@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactLinuxSystemConfig }

// Detect strictly matches Linux system configuration paths and filenames.
func (Parser) Detect(relPath string) bool {
	return classifyPath(relPath) != kindUnknown
}

// DetectContent recognizes RFC 8536 TZif binary magic unambiguously so a
// renamed /etc/localtime is still discovered, while returning false for all
// generic text files so unrelated text files are never misclassified.
func (Parser) DetectContent(header []byte) bool {
	return isTZifHeader(header)
}

// ConfirmContent verifies that a name-matched file's leading bytes match one
// of the supported Linux configuration formats (passwd, shadow, group,
// sudoers, sshd_config, TZif localtime, or /etc/timezone).
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	if isTZifHeader(header) {
		return true
	}
	if bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	body := bytes.TrimPrefix(header, []byte{0xEF, 0xBB, 0xBF})
	validUTF8 := false
	for trim := 0; trim <= 3 && trim <= len(body); trim++ {
		if utf8.Valid(body[:len(body)-trim]) {
			body = body[:len(body)-trim]
			validUTF8 = true
			break
		}
	}
	if !validUTF8 {
		return false
	}
	text := string(body)
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return false
	}
	if strings.HasPrefix(trimmed, "<") || strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return false
	}

	rawLines := strings.Split(text, "\n")
	nonEmpty := make([]string, 0, len(rawLines))
	for _, rl := range rawLines {
		line := strings.TrimSpace(strings.TrimRight(rl, "\r"))
		if line != "" {
			nonEmpty = append(nonEmpty, line)
		}
	}
	if len(nonEmpty) == 0 {
		return false
	}

	// Single-line IANA timezone file (/etc/timezone).
	if len(nonEmpty) == 1 && isValidIANAZoneName(nonEmpty[0]) {
		return true
	}

	for _, line := range nonEmpty {
		if looksLikePasswdLine(line) || looksLikeShadowLine(line) || looksLikeGroupLine(line) {
			return true
		}
		if looksLikeSudoersLine(line) || looksLikeSSHDConfigLine(line) {
			return true
		}
	}
	return false
}

func classifyPath(relPath string) configKind {
	norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(relPath, `\`, "/"), "/"))
	if norm == "" {
		return kindUnknown
	}
	base := path.Base(norm)
	if base == "" || base == "." || base == "/" {
		return kindUnknown
	}
	p := "/" + norm

	switch {
	case strings.HasSuffix(p, "/etc/passwd") || base == "passwd":
		return kindPasswd
	case strings.HasSuffix(p, "/etc/shadow") || base == "shadow":
		return kindShadow
	case strings.HasSuffix(p, "/etc/group") || base == "group":
		return kindGroup
	case strings.HasSuffix(p, "/etc/sudoers") || base == "sudoers":
		return kindSudoers
	case strings.Contains(p, "/etc/sudoers.d/"):
		if base == "readme" || strings.HasPrefix(base, ".") ||
			strings.HasSuffix(base, "~") || strings.HasSuffix(base, ".dpkg-old") ||
			strings.HasSuffix(base, ".dpkg-dist") {
			return kindUnknown
		}
		return kindSudoers
	case strings.HasSuffix(p, "/etc/ssh/sshd_config") || base == "sshd_config":
		return kindSSHDConfig
	case strings.Contains(p, "/etc/ssh/sshd_config.d/") && strings.HasSuffix(base, ".conf"):
		return kindSSHDConfig
	case strings.HasSuffix(p, "/etc/localtime") || base == "localtime":
		return kindLocaltime
	case strings.HasSuffix(p, "/etc/timezone"):
		// Strictly require etc/timezone so arbitrary files named "timezone" are never claimed.
		return kindTimezone
	default:
		return kindUnknown
	}
}

// Parse parses a Linux system configuration file without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a Linux system configuration file using EvidencePath
// (when supplied) for format selection and provenance.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	st, err := os.Stat(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, st.Size())
	}
	raw, err := os.ReadFile(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	sourcePath := ctx.EvidencePath
	if sourcePath == "" {
		sourcePath = filepath.ToSlash(absPath)
	}

	kind := classifyPath(sourcePath)
	if kind == kindUnknown {
		kind = classifyPath(absPath)
	}
	if kind == kindUnknown && isTZifHeader(raw) {
		kind = kindLocaltime
	}
	if kind == kindUnknown {
		return parsers.ParseResult{}, fmt.Errorf("linuxconfig: unrecognized configuration path %q", sourcePath)
	}

	switch kind {
	case kindPasswd:
		return parsePasswd(raw, sourcePath)
	case kindShadow:
		return parseShadow(raw, sourcePath)
	case kindGroup:
		return parseGroup(raw, sourcePath)
	case kindSudoers:
		return parseSudoers(raw, sourcePath)
	case kindSSHDConfig:
		return parseSSHDConfig(raw, sourcePath)
	case kindLocaltime:
		return parseLocaltime(raw, sourcePath)
	case kindTimezone:
		return parseTimezoneText(raw, sourcePath)
	default:
		return parsers.ParseResult{}, fmt.Errorf("linuxconfig: unsupported configuration kind for %q", sourcePath)
	}
}

// ---------- 1. /etc/passwd ----------

func parsePasswd(raw []byte, sourcePath string) (parsers.ParseResult, error) {
	text := stripBOM(raw)
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	for idx, rawLine := range strings.Split(text, "\n") {
		lineNo := idx + 1
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 7 || !isValidUnixIdent(parts[0]) {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		uid, errUID := strconv.ParseInt(parts[2], 10, 64)
		gid, errGID := strconv.ParseInt(parts[3], 10, 64)
		if errUID != nil || errGID != nil {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		username := parts[0]
		gecos := parts[4]
		homeDir := parts[5]
		shell := parts[6]
		isUID0 := uid == 0
		interactive := isInteractiveShell(shell)

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       model.EventLinuxPasswdEntry,
			User:            username,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxSystemConfig,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra: map[string]string{
				"username":          username,
				"uid":               strconv.FormatInt(uid, 10),
				"gid":               strconv.FormatInt(gid, 10),
				"gecos":             gecos,
				"home_dir":          homeDir,
				"shell":             shell,
				"is_uid0":           strconv.FormatBool(isUID0),
				"interactive_shell": strconv.FormatBool(interactive),
				"config_file":       sourcePath,
				"claim_note":        "Static /etc/passwd account snapshot; records configured account attributes without creation or logon timestamps.",
				"timestamp_known":   "false",
			},
		}

		// Defense-in-depth: if legacy /etc/passwd holds an inline password hash
		// in field 2 instead of x/*, redact it before storing raw evidence.
		rawParts := append([]string(nil), parts...)
		if rawParts[1] != "" && rawParts[1] != "x" && rawParts[1] != "*" && rawParts[1] != "!" && rawParts[1] != "!!" {
			rawParts[1] = "[REDACTED]"
		}

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: strings.Join(rawParts, ":")})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

func isInteractiveShell(shell string) bool {
	s := strings.ToLower(strings.TrimSpace(shell))
	if s == "" {
		return false
	}
	if strings.HasSuffix(s, "nologin") ||
		strings.HasSuffix(s, "/false") || s == "false" ||
		strings.HasSuffix(s, "/sync") || s == "sync" ||
		strings.HasSuffix(s, "/halt") || s == "halt" ||
		strings.HasSuffix(s, "/shutdown") || s == "shutdown" {
		return false
	}
	return true
}

// ---------- 2. /etc/shadow (strict zero-hash-leakage) ----------

func parseShadow(raw []byte, sourcePath string) (parsers.ParseResult, error) {
	text := stripBOM(raw)
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	for idx, rawLine := range strings.Split(text, "\n") {
		lineNo := idx + 1
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) < 8 || !isValidUnixIdent(parts[0]) {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		username := parts[0]
		passwordStatus, hashScheme := classifyShadowPassword(parts[1])
		lastChangedDay := strings.TrimSpace(parts[2])

		// Sanitize raw line: ALWAYS replace field 2 with [REDACTED] before emitting.
		sanitized := append([]string(nil), parts...)
		sanitized[1] = "[REDACTED]"
		sanitizedLine := strings.Join(sanitized, ":")

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       model.EventLinuxShadowPosture,
			User:            username,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxSystemConfig,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra: map[string]string{
				"username":         username,
				"password_status":  passwordStatus,
				"hash_scheme":      hashScheme,
				"last_changed_day": lastChangedDay,
				"hashes_redacted":  "true",
				"config_file":      sourcePath,
				"claim_note":       "Static /etc/shadow authentication posture snapshot; raw password hash field classified and redacted at read time.",
				"timestamp_known":  "false",
			},
		}

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: sanitizedLine})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

// classifyShadowPassword inspects field 2 of /etc/shadow strictly in memory
// and returns coarse posture metadata without retaining any hash bytes.
func classifyShadowPassword(field string) (status, scheme string) {
	switch {
	case field == "":
		return "empty", "none"
	case field == "*" || field == "!!" || field == "!*":
		return "disabled", "none"
	case strings.HasPrefix(field, "!") || strings.HasPrefix(field, "*") || field == "x":
		return "locked", "none"
	case strings.HasPrefix(field, "$y$"):
		return "hashed", "yescrypt"
	case strings.HasPrefix(field, "$6$"):
		return "hashed", "sha512"
	case strings.HasPrefix(field, "$5$"):
		return "hashed", "sha256"
	case strings.HasPrefix(field, "$1$"):
		return "hashed", "md5"
	case strings.HasPrefix(field, "$2a$") || strings.HasPrefix(field, "$2b$") || strings.HasPrefix(field, "$2y$"):
		return "hashed", "bcrypt"
	case len(field) == 13 && isDESCryptAlphabet(field):
		return "hashed", "des"
	default:
		return "hashed", "unknown"
	}
}

func isDESCryptAlphabet(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '/') {
			return false
		}
	}
	return true
}

// ---------- 3. /etc/group ----------

func parseGroup(raw []byte, sourcePath string) (parsers.ParseResult, error) {
	text := stripBOM(raw)
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	for idx, rawLine := range strings.Split(text, "\n") {
		lineNo := idx + 1
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ":")
		if len(parts) != 4 || !isValidUnixIdent(parts[0]) {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		gid, errGID := strconv.ParseInt(parts[2], 10, 64)
		if errGID != nil {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}

		groupName := parts[0]
		members := strings.TrimSpace(parts[3])
		isPriv := privilegedGroups[strings.ToLower(groupName)]
		if !isPriv && members == "" {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxGroupEvents {
			cov.LimitReached = true
			break
		}

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       model.EventLinuxGroupEntry,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxSystemConfig,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra: map[string]string{
				"group_name":       groupName,
				"gid":              strconv.FormatInt(gid, 10),
				"members":          members,
				"privileged_group": strconv.FormatBool(isPriv),
				"config_file":      sourcePath,
				"claim_note":       "Static /etc/group membership snapshot; records configured group memberships without grant timestamps.",
				"timestamp_known":  "false",
			},
		}

		rawParts := append([]string(nil), parts...)
		if rawParts[1] != "" && rawParts[1] != "x" && rawParts[1] != "*" && rawParts[1] != "!" {
			rawParts[1] = "[REDACTED]"
		}

		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: strings.Join(rawParts, ":")})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

// ---------- 4. /etc/sudoers and /etc/sudoers.d/* ----------

type logicalLine struct {
	lineNo int
	text   string
}

func joinContinuedLines(text string) []logicalLine {
	rawLines := strings.Split(text, "\n")
	out := make([]logicalLine, 0, len(rawLines))
	var cur strings.Builder
	startLine := 0

	for idx, rl := range rawLines {
		lineNo := idx + 1
		line := strings.TrimRight(rl, "\r")
		trimmed := strings.TrimSpace(line)
		if cur.Len() == 0 {
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			startLine = lineNo
		}
		if strings.HasSuffix(line, `\`) {
			cur.WriteString(strings.TrimSuffix(line, `\`))
			cur.WriteByte(' ')
			continue
		}
		cur.WriteString(line)
		out = append(out, logicalLine{lineNo: startLine, text: strings.TrimSpace(cur.String())})
		cur.Reset()
	}
	if cur.Len() > 0 {
		out = append(out, logicalLine{lineNo: startLine, text: strings.TrimSpace(cur.String())})
	}
	return out
}

func parseSudoers(raw []byte, sourcePath string) (parsers.ParseResult, error) {
	text := stripBOM(raw)
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	for _, ll := range joinContinuedLines(text) {
		line := stripInlineComment(ll.text)
		if line == "" {
			continue
		}
		if isSudoersDirectiveIgnored(line) {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		ref := "line:" + strconv.Itoa(ll.lineNo)
		if isDefaultsLine(line) {
			redacted := cmdsem.Redact(line)
			principal := extractDefaultsTarget(line)
			nopasswd := strings.Contains(strings.ToLower(line), "!authenticate")
			ev := model.Event{
				EventType:       model.EventLinuxSudoersRule,
				User:            sudoersEventUser(principal),
				CommandLine:     redacted,
				FilePath:        sourcePath,
				ArtifactType:    model.ArtifactLinuxSystemConfig,
				Parser:          parserName,
				SourceReference: ref,
				Confidence:      0.95,
				Extra: map[string]string{
					"rule_type":       "defaults",
					"principal":       principal,
					"nopasswd":        strconv.FormatBool(nopasswd),
					"all_commands":    "false",
					"config_file":     sourcePath,
					"claim_note":      "Static sudoers Defaults directive; records configured sudo policy, not observed execution.",
					"timestamp_known": "false",
				},
			}
			out.Events = append(out.Events, ev)
			out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: redacted})
			cov.RecordsRead++
			cov.Mapped++
			cov.Undated++
			continue
		}

		spec, ok := parseSudoersPrivilegeSpec(line)
		if !ok {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}

		redactedCmd := cmdsem.Redact(spec.commands)
		redactedRaw := cmdsem.Redact(line)
		ev := model.Event{
			EventType:       model.EventLinuxSudoersRule,
			User:            sudoersEventUser(spec.principal),
			CommandLine:     redactedCmd,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxSystemConfig,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra: map[string]string{
				"rule_type":       "privilege_spec",
				"principal":       spec.principal,
				"hosts":           spec.hosts,
				"runas":           spec.runas,
				"commands":        redactedCmd,
				"nopasswd":        strconv.FormatBool(spec.nopasswd),
				"all_commands":    strconv.FormatBool(spec.allCommands),
				"config_file":     sourcePath,
				"claim_note":      "Static sudoers authorization rule; records configured privilege elevation policy, not observed execution.",
				"timestamp_known": "false",
			},
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: redactedRaw})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

type sudoersSpec struct {
	principal   string
	hosts       string
	runas       string
	commands    string
	nopasswd    bool
	allCommands bool
}

func parseSudoersPrivilegeSpec(line string) (sudoersSpec, bool) {
	sp := strings.IndexAny(line, " \t")
	if sp <= 0 {
		return sudoersSpec{}, false
	}
	principal := strings.TrimSpace(line[:sp])
	rest := strings.TrimSpace(line[sp+1:])
	eq := strings.IndexByte(rest, '=')
	if eq <= 0 {
		return sudoersSpec{}, false
	}
	hosts := strings.TrimSpace(rest[:eq])
	rhs := strings.TrimSpace(rest[eq+1:])
	if principal == "" || hosts == "" || rhs == "" {
		return sudoersSpec{}, false
	}

	runas := ""
	cmdPart := rhs
	if strings.HasPrefix(rhs, "(") {
		closeIdx := strings.IndexByte(rhs, ')')
		if closeIdx > 0 {
			runas = strings.TrimSpace(rhs[1:closeIdx])
			cmdPart = strings.TrimSpace(rhs[closeIdx+1:])
		}
	}
	if cmdPart == "" {
		return sudoersSpec{}, false
	}

	nopasswd := strings.Contains(strings.ToUpper(rhs), "NOPASSWD:")
	allCommands := hasAllSudoCommands(cmdPart)
	return sudoersSpec{
		principal:   principal,
		hosts:       hosts,
		runas:       runas,
		commands:    cmdPart,
		nopasswd:    nopasswd,
		allCommands: allCommands,
	}, true
}

func hasAllSudoCommands(cmdSpec string) bool {
	// Split multiple host specs (':') and comma-separated command specs (',').
	for _, entry := range strings.Split(cmdSpec, ",") {
		s := strings.TrimSpace(entry)
		// Strip leading sudoers tags like NOPASSWD:, PASSWD:, SETENV:, NOEXEC:, etc.
		for {
			colon := strings.IndexByte(s, ':')
			if colon <= 0 {
				break
			}
			tag := s[:colon]
			if !isSudoersTag(tag) {
				break
			}
			s = strings.TrimSpace(s[colon+1:])
		}
		// Strip optional per-command runas specification "(...)".
		if strings.HasPrefix(s, "(") {
			if closeIdx := strings.IndexByte(s, ')'); closeIdx > 0 {
				s = strings.TrimSpace(s[closeIdx+1:])
			}
		}
		if s == "ALL" || strings.HasPrefix(s, "ALL ") || strings.HasPrefix(s, "ALL\t") {
			return true
		}
	}
	return false
}

func isSudoersTag(tag string) bool {
	switch strings.ToUpper(strings.TrimSpace(tag)) {
	case "NOPASSWD", "PASSWD", "NOEXEC", "EXEC", "SETENV", "NOSETENV",
		"LOG_INPUT", "NOLOG_INPUT", "LOG_OUTPUT", "NOLOG_OUTPUT",
		"MAIL", "NOMAIL", "FOLLOW", "NOFOLLOW", "INTERCEPT", "NOINTERCEPT":
		return true
	default:
		return false
	}
}

func isDefaultsLine(line string) bool {
	if !strings.HasPrefix(line, "Defaults") {
		return false
	}
	if len(line) == len("Defaults") {
		return false
	}
	next := line[len("Defaults")]
	return next == ' ' || next == '\t' || next == ':' || next == '@' || next == '>' || next == '!'
}

func extractDefaultsTarget(line string) string {
	rest := line[len("Defaults"):]
	if len(rest) == 0 || rest[0] == ' ' || rest[0] == '\t' {
		return ""
	}
	sp := strings.IndexAny(rest, " \t")
	if sp <= 1 {
		return ""
	}
	return strings.TrimSpace(rest[1:sp])
}

func isSudoersDirectiveIgnored(line string) bool {
	return strings.HasPrefix(line, "User_Alias") ||
		strings.HasPrefix(line, "Runas_Alias") ||
		strings.HasPrefix(line, "Host_Alias") ||
		strings.HasPrefix(line, "Cmnd_Alias") ||
		strings.HasPrefix(line, "@include") ||
		strings.HasPrefix(line, "@includedir")
}

func sudoersEventUser(principal string) string {
	if principal == "" || strings.HasPrefix(principal, "%") || strings.HasPrefix(principal, "+") || strings.HasPrefix(principal, "#") {
		return ""
	}
	return principal
}

func stripInlineComment(line string) string {
	inQuote := false
	for i := 0; i < len(line); i++ {
		if line[i] == '"' {
			inQuote = !inQuote
		}
		if !inQuote && line[i] == '#' {
			// Preserve UID syntax like #1000 when '#' is not preceded by whitespace.
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return strings.TrimSpace(line[:i])
			}
		}
	}
	return strings.TrimSpace(line)
}

// ---------- 5. /etc/ssh/sshd_config and sshd_config.d/*.conf ----------

func parseSSHDConfig(raw []byte, sourcePath string) (parsers.ParseResult, error) {
	text := stripBOM(raw)
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	matchBlock := ""
	for idx, rawLine := range strings.Split(text, "\n") {
		lineNo := idx + 1
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := splitSSHDDirective(line)
		if !ok {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		lowerKey := strings.ToLower(key)
		if lowerKey == "match" {
			matchBlock = val
			cov.RecordsRead++
			continue
		}
		canonical, tracked := sshdTrackedDirectives[lowerKey]
		if !tracked {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		displayVal := val
		cmdLine := ""
		if lowerKey == "authorizedkeyscommand" || lowerKey == "subsystem" {
			displayVal = cmdsem.Redact(val)
			cmdLine = displayVal
		}

		ref := "line:" + strconv.Itoa(lineNo)
		extra := map[string]string{
			"directive":       canonical,
			"value":           displayVal,
			"config_file":     sourcePath,
			"claim_note":      "Static OpenSSH daemon configuration directive; records configured sshd policy, not runtime state.",
			"timestamp_known": "false",
		}
		if matchBlock != "" {
			extra["match_block"] = matchBlock
		}

		ev := model.Event{
			EventType:       model.EventLinuxSSHDConfig,
			CommandLine:     cmdLine,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxSystemConfig,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: cmdsem.Redact(line)})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
	}

	out.Coverage = cov
	return out, nil
}

func splitSSHDDirective(line string) (key, val string, ok bool) {
	// OpenSSH sshd_config(5): arguments separated by whitespace or optional
	// whitespace and exactly one '='.
	i := 0
	for i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '=' {
		i++
	}
	if i == 0 || i >= len(line) {
		return "", "", false
	}
	key = line[:i]
	rest := strings.TrimLeft(line[i:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	// Strip unquoted trailing comments.
	rest = stripInlineComment(rest)
	if rest == "" {
		return "", "", false
	}
	return key, rest, true
}

// ---------- 6. /etc/localtime (RFC 8536 TZif v1/v2/v3) & /etc/timezone ----------

// ParseTZif parses an RFC 8536 TZif v1, v2, v3, or v4 binary file and returns
// its version, POSIX TZ footer string (when present), standard UTC offset, and
// zone abbreviation.
func ParseTZif(data []byte) (TZInfo, error) {
	if !isTZifHeader(data) {
		return TZInfo{}, ErrInvalidTZif
	}

	v1Hdr, err := parseTZifHeader(data[0:44])
	if err != nil {
		return TZInfo{}, err
	}
	v1End, err := tzifDataEnd(44, v1Hdr, 4, len(data))
	if err != nil {
		return TZInfo{}, err
	}

	activeHdr := v1Hdr
	activeDataStart := 44
	activeTimeSize := 4
	posixTZ := ""

	if v1Hdr.version == '2' || v1Hdr.version == '3' || v1Hdr.version == '4' {
		if v1End+44 > len(data) {
			return TZInfo{}, fmt.Errorf("%w: truncated v%c second header", ErrInvalidTZif, v1Hdr.version)
		}
		v2Hdr, err := parseTZifHeader(data[v1End : v1End+44])
		if err != nil {
			return TZInfo{}, fmt.Errorf("%w: invalid v%c second header: %v", ErrInvalidTZif, v1Hdr.version, err)
		}
		v2DataStart := v1End + 44
		v2End, err := tzifDataEnd(v2DataStart, v2Hdr, 8, len(data))
		if err != nil {
			return TZInfo{}, err
		}
		activeHdr = v2Hdr
		activeDataStart = v2DataStart
		activeTimeSize = 8

		// Parse RFC 8536 footer: '\n' <TZ-string> '\n'.
		footer := data[v2End:]
		if len(footer) >= 2 && footer[0] == '\n' {
			if nl := bytes.IndexByte(footer[1:], '\n'); nl >= 0 {
				posixTZ = strings.TrimSpace(string(footer[1 : 1+nl]))
			}
		}
	}

	ttinfo, err := selectStandardTTInfo(data[activeDataStart:], activeHdr, activeTimeSize)
	if err != nil {
		return TZInfo{}, err
	}

	verStr := "1"
	if v1Hdr.version != 0 {
		verStr = string(v1Hdr.version)
	}

	return TZInfo{
		Version:          v1Hdr.version,
		VersionString:    verStr,
		POSIXTZ:          posixTZ,
		Abbreviation:     ttinfo.abbrev,
		UTCOffsetSeconds: int(ttinfo.utoff),
		UTCOffsetString:  formatUTCOffset(int(ttinfo.utoff)),
		IsDST:            ttinfo.isDST,
		TransitionCount:  int(activeHdr.timecnt),
		TypeCount:        int(activeHdr.typecnt),
	}, nil
}

type tzifHeader struct {
	version  byte
	isutcnt  uint32
	isstdcnt uint32
	leapcnt  uint32
	timecnt  uint32
	typecnt  uint32
	charcnt  uint32
}

type tzifTTInfo struct {
	utoff  int32
	isDST  bool
	abbrev string
}

func isTZifHeader(header []byte) bool {
	if len(header) < 44 {
		return false
	}
	if string(header[:4]) != "TZif" {
		return false
	}
	v := header[4]
	if v != 0 && v != '2' && v != '3' && v != '4' {
		return false
	}
	for i := 5; i < 20; i++ {
		if header[i] != 0 {
			return false
		}
	}
	return true
}

func parseTZifHeader(b []byte) (tzifHeader, error) {
	if !isTZifHeader(b) {
		return tzifHeader{}, ErrInvalidTZif
	}
	h := tzifHeader{
		version:  b[4],
		isutcnt:  binary.BigEndian.Uint32(b[20:24]),
		isstdcnt: binary.BigEndian.Uint32(b[24:28]),
		leapcnt:  binary.BigEndian.Uint32(b[28:32]),
		timecnt:  binary.BigEndian.Uint32(b[32:36]),
		typecnt:  binary.BigEndian.Uint32(b[36:40]),
		charcnt:  binary.BigEndian.Uint32(b[40:44]),
	}
	if h.typecnt == 0 || h.charcnt == 0 {
		return tzifHeader{}, fmt.Errorf("%w: typecnt=%d charcnt=%d", ErrInvalidTZif, h.typecnt, h.charcnt)
	}
	return h, nil
}

func tzifDataEnd(start int, h tzifHeader, timeSize int, totalLen int) (int, error) {
	// Compute block size in uint64 to guard against 32-bit overflow.
	blockLen := uint64(h.timecnt)*uint64(timeSize) +
		uint64(h.timecnt) +
		uint64(h.typecnt)*6 +
		uint64(h.charcnt) +
		uint64(h.leapcnt)*uint64(timeSize+4) +
		uint64(h.isstdcnt) +
		uint64(h.isutcnt)

	end := uint64(start) + blockLen
	if end > uint64(totalLen) || end < uint64(start) {
		return 0, fmt.Errorf("%w: data block exceeds file size (%d > %d)", ErrInvalidTZif, end, totalLen)
	}
	return int(end), nil
}

func selectStandardTTInfo(block []byte, h tzifHeader, timeSize int) (tzifTTInfo, error) {
	transTimesLen := int(h.timecnt) * timeSize
	transTypesStart := transTimesLen
	transTypesEnd := transTypesStart + int(h.timecnt)
	ttinfoStart := transTypesEnd
	ttinfoEnd := ttinfoStart + int(h.typecnt)*6
	charsStart := ttinfoEnd
	charsEnd := charsStart + int(h.charcnt)
	if charsEnd > len(block) {
		return tzifTTInfo{}, ErrInvalidTZif
	}

	transTypes := block[transTypesStart:transTypesEnd]
	ttinfoBytes := block[ttinfoStart:ttinfoEnd]
	chars := block[charsStart:charsEnd]

	types := make([]tzifTTInfo, h.typecnt)
	for i := 0; i < int(h.typecnt); i++ {
		off := i * 6
		utoff := int32(binary.BigEndian.Uint32(ttinfoBytes[off : off+4]))
		isDST := ttinfoBytes[off+4] != 0
		idx := int(ttinfoBytes[off+5])
		abbrev := ""
		if idx < len(chars) {
			rem := chars[idx:]
			if nul := bytes.IndexByte(rem, 0); nul >= 0 {
				rem = rem[:nul]
			}
			abbrev = strings.ToValidUTF8(string(rem), "")
		}
		types[i] = tzifTTInfo{utoff: utoff, isDST: isDST, abbrev: abbrev}
	}

	// Prefer the most recent non-DST transition's ttinfo so historical LMT
	// entries at index 0 do not shadow the modern standard offset.
	for i := len(transTypes) - 1; i >= 0; i-- {
		ti := int(transTypes[i])
		if ti < len(types) && !types[ti].isDST {
			return types[ti], nil
		}
	}
	// If no non-DST transition exists, pick the first non-DST ttinfo record.
	for _, t := range types {
		if !t.isDST {
			return t, nil
		}
	}
	// Fallback to the latest transition or index 0.
	if len(transTypes) > 0 {
		if ti := int(transTypes[len(transTypes)-1]); ti < len(types) {
			return types[ti], nil
		}
	}
	return types[0], nil
}

func formatUTCOffset(sec int) string {
	sign := "+"
	if sec < 0 {
		sign = "-"
		sec = -sec
	}
	h := sec / 3600
	m := (sec % 3600) / 60
	s := sec % 60
	if s != 0 {
		return fmt.Sprintf("%s%02d:%02d:%02d", sign, h, m, s)
	}
	return fmt.Sprintf("%s%02d:%02d", sign, h, m)
}

func parseLocaltime(raw []byte, sourcePath string) (parsers.ParseResult, error) {
	info, err := ParseTZif(raw)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	ref := "tzif:v" + info.VersionString
	extra := map[string]string{
		"tz_source":          "localtime_tzif",
		"tzif_version":       info.VersionString,
		"posix_tz":           info.POSIXTZ,
		"timezone_abbrev":    info.Abbreviation,
		"utc_offset":         info.UTCOffsetString,
		"utc_offset_seconds": strconv.Itoa(info.UTCOffsetSeconds),
		"config_file":        sourcePath,
		"claim_note":         "Static /etc/localtime RFC 8536 TZif configuration; records configured host timezone rules.",
		"timestamp_known":    "false",
	}

	ev := model.Event{
		EventType:       model.EventLinuxTimezone,
		FilePath:        sourcePath,
		ArtifactType:    model.ArtifactLinuxSystemConfig,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}
	rawSummary := fmt.Sprintf("tzif_version=%s abbrev=%q utc_offset=%s utc_offset_seconds=%d posix_tz=%q transitions=%d types=%d",
		info.VersionString, info.Abbreviation, info.UTCOffsetString, info.UTCOffsetSeconds,
		info.POSIXTZ, info.TransitionCount, info.TypeCount)

	cov := &model.ParseCoverage{RecordsRead: 1, Mapped: 1, Undated: 1}
	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw:      []model.RawEvidence{{SourceReference: ref, Raw: rawSummary}},
	}, nil
}

func parseTimezoneText(raw []byte, sourcePath string) (parsers.ParseResult, error) {
	text := stripBOM(raw)
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	for idx, rawLine := range strings.Split(text, "\n") {
		lineNo := idx + 1
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !isValidIANAZoneName(line) {
			cov.RecordsRead++
			cov.Unmapped++
			continue
		}

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       model.EventLinuxTimezone,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxSystemConfig,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra: map[string]string{
				"tz_source":       "etc_timezone",
				"timezone_name":   line,
				"config_file":     sourcePath,
				"claim_note":      "Static /etc/timezone configuration; records configured host IANA timezone name.",
				"timestamp_known": "false",
			},
		}
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: line})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++
		break
	}

	out.Coverage = cov
	return out, nil
}

// ---------- Content confirmation helpers ----------

func stripBOM(b []byte) string {
	return string(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}))
}

func isValidUnixIdent(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ':' || c < 0x20 {
			return false
		}
	}
	return true
}

func looksLikePasswdLine(line string) bool {
	if strings.HasPrefix(line, "#") {
		return false
	}
	parts := strings.Split(line, ":")
	if len(parts) != 7 || !isValidUnixIdent(parts[0]) {
		return false
	}
	if _, err := strconv.ParseInt(parts[2], 10, 64); err != nil {
		return false
	}
	if _, err := strconv.ParseInt(parts[3], 10, 64); err != nil {
		return false
	}
	return true
}

func looksLikeShadowLine(line string) bool {
	if strings.HasPrefix(line, "#") {
		return false
	}
	parts := strings.Split(line, ":")
	if len(parts) < 8 || !isValidUnixIdent(parts[0]) {
		return false
	}
	// Fields 2..7 (lastchg, min, max, warn, inactive, expire) must each be
	// empty or an integer.
	for i := 2; i < 8 && i < len(parts); i++ {
		if parts[i] == "" {
			continue
		}
		if _, err := strconv.ParseInt(parts[i], 10, 64); err != nil {
			return false
		}
	}
	return true
}

func looksLikeGroupLine(line string) bool {
	if strings.HasPrefix(line, "#") {
		return false
	}
	parts := strings.Split(line, ":")
	if len(parts) != 4 || !isValidUnixIdent(parts[0]) {
		return false
	}
	if _, err := strconv.ParseInt(parts[2], 10, 64); err != nil {
		return false
	}
	return true
}

func looksLikeSudoersLine(line string) bool {
	if strings.HasPrefix(line, "#includedir ") || strings.HasPrefix(line, "#include ") ||
		strings.HasPrefix(line, "@includedir ") || strings.HasPrefix(line, "@include ") {
		return true
	}
	if strings.HasPrefix(line, "#") {
		low := strings.ToLower(line)
		return strings.Contains(low, "visudo") || strings.Contains(low, "/etc/sudoers") || strings.Contains(low, "sudoers(5)")
	}
	if isDefaultsLine(line) ||
		strings.HasPrefix(line, "User_Alias") ||
		strings.HasPrefix(line, "Runas_Alias") ||
		strings.HasPrefix(line, "Host_Alias") ||
		strings.HasPrefix(line, "Cmnd_Alias") {
		return true
	}
	if _, ok := parseSudoersPrivilegeSpec(line); ok {
		return strings.Contains(line, "ALL=") || strings.Contains(line, "=(") || strings.HasPrefix(line, "%")
	}
	return false
}

func looksLikeSSHDConfigLine(line string) bool {
	if strings.HasPrefix(line, "#") {
		low := strings.ToLower(line)
		if strings.Contains(low, "sshd_config") {
			return true
		}
		// Match commented stock directives like "#Port 22" or "#PermitRootLogin prohibit-password".
		uncommented := strings.TrimSpace(strings.TrimLeft(line, "#"))
		key, _, ok := splitSSHDDirective(uncommented)
		if ok {
			lk := strings.ToLower(key)
			if _, tracked := sshdTrackedDirectives[lk]; tracked {
				return true
			}
			if sshdConfirmDirectives[lk] {
				return true
			}
		}
		return false
	}
	key, _, ok := splitSSHDDirective(line)
	if !ok {
		return false
	}
	lk := strings.ToLower(key)
	if _, tracked := sshdTrackedDirectives[lk]; tracked {
		return true
	}
	return sshdConfirmDirectives[lk]
}

func isValidIANAZoneName(s string) bool {
	if s == "" || len(s) > 64 || strings.ContainsAny(s, " \t\r\n:") {
		return false
	}
	if ianaSingleZones[s] {
		return true
	}
	hasPrefix := false
	for _, p := range ianaZonePrefixes {
		if strings.HasPrefix(s, p) {
			hasPrefix = true
			break
		}
	}
	if !hasPrefix {
		return false
	}
	segs := strings.Split(s, "/")
	if len(segs) < 2 || len(segs) > 3 {
		return false
	}
	for _, seg := range segs {
		if seg == "" {
			return false
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '+') {
				return false
			}
		}
	}
	return true
}
