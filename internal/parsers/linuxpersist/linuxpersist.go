// Package linuxpersist parses Linux persistence configuration artifacts:
//
//  1. Cron schedules: /etc/crontab, /etc/cron.d/*, /var/spool/cron/crontabs/*,
//     and /var/spool/cron/*.
//  2. Systemd service and timer unit files: /etc/systemd/system/*.service,
//     /etc/systemd/system/*.timer, /lib/systemd/system/*.service,
//     /usr/lib/systemd/system/*.service, and ~/.config/systemd/user/*.service.
//  3. SSH authorized_keys files: */.ssh/authorized_keys and authorized_keys2.
//
// # Forensic semantics
//
// All three are static configuration files. Emitted events carry a zero
// Timestamp (filesystem mtimes are deliberately not treated as creation or
// execution times) and record what was configured, not when or whether it ran.
package linuxpersist

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const parserName = "linuxpersist@1"

const (
	maxFileBytes = 8 << 20 // persistence config files are small text files
	maxLineBytes = 32 << 10
	maxEvents    = 50_000
)

// ErrTooLarge indicates a persistence file exceeded the size ceiling.
var ErrTooLarge = errors.New("linuxpersist: file exceeds maximum supported size")

type artifactKind int

const (
	kindUnknown artifactKind = iota
	kindSystemCron
	kindUserCron
	kindSystemdService
	kindSystemdTimer
	kindSSHAuthorizedKeys
	kindRCLocal
	kindPAMConfig
	kindUdevRule
	kindLDPreload
	kindShellProfile
	kindXinetd
	kindSystemdGenerator
	kindSSHRC
	kindAPTHook
)

var (
	cronFieldRe = regexp.MustCompile(`^[0-9*,/\-A-Za-z]+$`)
	rcExitZero  = regexp.MustCompile(`^exit(?:\s+0)?\s*;?\s*(?:#.*)?$`)
	sshKeyTypes = map[string]bool{
		"ssh-rsa":                                  true,
		"ssh-ed25519":                              true,
		"ssh-dss":                                  true,
		"ecdsa-sha2-nistp256":                      true,
		"ecdsa-sha2-nistp384":                      true,
		"ecdsa-sha2-nistp521":                      true,
		"sk-ssh-ed25519@openssh.com":               true,
		"sk-ecdsa-sha2-nistp256@openssh.com":       true,
		"ssh-rsa-cert-v01@openssh.com":             true,
		"ssh-ed25519-cert-v01@openssh.com":         true,
		"ecdsa-sha2-nistp256-cert-v01@openssh.com": true,
		"ecdsa-sha2-nistp384-cert-v01@openssh.com": true,
		"ecdsa-sha2-nistp521-cert-v01@openssh.com": true,
	}
	cronSpecials = map[string]bool{
		"@reboot": true, "@yearly": true, "@annually": true,
		"@monthly": true, "@weekly": true, "@daily": true,
		"@midnight": true, "@hourly": true,
	}
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentConfirmer, and parsers.EventArtifactTypeSource.
type Parser struct{}

var (
	_ parsers.ArtifactParser          = Parser{}
	_ parsers.ContextualParser        = Parser{}
	_ parsers.ContentDetector         = Parser{}
	_ parsers.ContentConfirmer        = Parser{}
	_ parsers.EventArtifactTypeSource = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactLinuxPersistence }

// EventArtifactTypes declares the specific artifact types emitted on events.
func (Parser) EventArtifactTypes() []string {
	return []string{
		model.ArtifactLinuxCron,
		model.ArtifactLinuxSystemdUnit,
		model.ArtifactLinuxSSHAuthorizedKeys,
	}
}

// Detect matches Linux persistence configuration paths strictly to avoid
// colliding with unrelated .ini files, scripts, or generic text documents.
func (Parser) Detect(relPath string) bool {
	return classifyPath(relPath) != kindUnknown
}

// DetectContent matches standalone or renamed APT configuration files that
// declare DPkg/APT hook directives (e.g. DPkg::Post-Invoke).
func (p Parser) DetectContent(header []byte) bool {
	if !p.ConfirmContent(header) {
		return false
	}
	return looksLikeAPTHookConfig(header)
}

// ConfirmContent rejects binary or invalid UTF-8 files that happen to live
// under a persistence directory.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	if bytes.IndexByte(header, 0) >= 0 {
		return false
	}
	body := bytes.TrimPrefix(header, []byte{0xEF, 0xBB, 0xBF})
	for trim := 0; trim <= 3 && trim <= len(body); trim++ {
		if utf8.Valid(body[:len(body)-trim]) {
			return true
		}
	}
	return false
}

func classifyPath(relPath string) artifactKind {
	norm := strings.ToLower(strings.TrimLeft(strings.ReplaceAll(relPath, `\`, "/"), "/"))
	if norm == "" {
		return kindUnknown
	}
	base := filepath.Base(norm)
	if base == "" || base == "." || base == "/" {
		return kindUnknown
	}

	// 1. SSH authorized_keys (under .ssh directory).
	if (base == "authorized_keys" || base == "authorized_keys2") &&
		(strings.Contains("/"+norm, "/.ssh/") || strings.HasPrefix(norm, ".ssh/")) {
		return kindSSHAuthorizedKeys
	}

	// 2. Systemd service & timer units under standard systemd unit paths.
	if strings.HasSuffix(base, ".service") || strings.HasSuffix(base, ".timer") {
		p := "/" + norm
		isSystemdDir := strings.Contains(p, "/etc/systemd/system/") ||
			strings.Contains(p, "/lib/systemd/system/") ||
			strings.Contains(p, "/usr/lib/systemd/system/") ||
			strings.Contains(p, "/run/systemd/system/") ||
			strings.Contains(p, "/.config/systemd/user/") ||
			strings.Contains(p, "/etc/systemd/user/") ||
			strings.Contains(p, "/usr/lib/systemd/user/")
		if isSystemdDir {
			if strings.HasSuffix(base, ".timer") {
				return kindSystemdTimer
			}
			return kindSystemdService
		}
		return kindUnknown
	}

	// 3. Cron files.
	p := "/" + norm
	if strings.HasSuffix(p, "/etc/crontab") {
		return kindSystemCron
	}
	if strings.Contains(p, "/etc/cron.d/") {
		if strings.HasPrefix(base, ".") || strings.HasSuffix(base, ".dpkg-dist") || strings.HasSuffix(base, ".dpkg-old") || base == "readme" {
			return kindUnknown
		}
		return kindSystemCron
	}
	if strings.Contains(p, "/var/spool/cron/crontabs/") || strings.Contains(p, "/var/spool/cron/") {
		if strings.HasPrefix(base, ".") || strings.HasPrefix(base, "tmp.") {
			return kindUnknown
		}
		// Avoid claiming files nested under /var/spool/cron/atjobs or atspool.
		if strings.Contains(p, "/var/spool/cron/atjobs/") || strings.Contains(p, "/var/spool/cron/atspool/") {
			return kindUnknown
		}
		return kindUserCron
	}

	// 4. SysV /etc/rc.local and /etc/rc.d/rc.local.
	if strings.HasSuffix(p, "/etc/rc.local") || strings.HasSuffix(p, "/etc/rc.d/rc.local") {
		return kindRCLocal
	}

	// 5. APT hook configuration files (/etc/apt/apt.conf and /etc/apt/apt.conf.d/*).
	if strings.HasSuffix(p, "/etc/apt/apt.conf") {
		return kindAPTHook
	}
	if strings.Contains(p, "/etc/apt/apt.conf.d/") {
		if isIgnoredConfigName(base) {
			return kindUnknown
		}
		return kindAPTHook
	}

	// 6. Wave 2 advanced persistence mechanisms (PAM, udev, ld.so.preload,
	// shell profiles, xinetd/inetd, systemd generators, SSH rc).
	return classifyWave2Path(p, base)
}

// Parse parses a Linux persistence file using its path to determine format.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext parses a Linux persistence file using EvidencePath (when
// supplied) for format classification and user attribution.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	sourcePath := pc.EvidencePath
	if sourcePath == "" {
		sourcePath = filepath.ToSlash(absPath)
	}
	kind := classifyPath(sourcePath)
	if kind == kindUnknown {
		kind = classifyPath(absPath)
	}

	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: %d bytes", ErrTooLarge, st.Size())
	}

	if kind == kindUnknown {
		var sniff [4096]byte
		n, readErr := f.Read(sniff[:])
		if readErr != nil && readErr != io.EOF {
			return parsers.ParseResult{}, readErr
		}
		if p.DetectContent(sniff[:n]) {
			kind = kindAPTHook
		}
		if _, seekErr := f.Seek(0, io.SeekStart); seekErr != nil {
			return parsers.ParseResult{}, seekErr
		}
	}
	if kind == kindUnknown {
		return parsers.ParseResult{}, fmt.Errorf("linuxpersist: unrecognized persistence path %q", sourcePath)
	}

	switch kind {
	case kindSystemCron:
		return parseCron(f, sourcePath, true)
	case kindUserCron:
		return parseCron(f, sourcePath, false)
	case kindSystemdService:
		return parseSystemdUnit(f, sourcePath, "service")
	case kindSystemdTimer:
		return parseSystemdUnit(f, sourcePath, "timer")
	case kindSSHAuthorizedKeys:
		return parseAuthorizedKeys(f, sourcePath)
	case kindRCLocal:
		return parseRCLocal(f, sourcePath)
	case kindPAMConfig:
		return parsePAMConfig(f, sourcePath)
	case kindUdevRule:
		return parseUdevRules(f, sourcePath)
	case kindLDPreload:
		return parseLDPreload(f, sourcePath)
	case kindShellProfile:
		return parseShellProfile(f, sourcePath)
	case kindXinetd:
		return parseXinetd(f, sourcePath)
	case kindSystemdGenerator:
		return parseSystemdGenerator(f, sourcePath)
	case kindSSHRC:
		return parseSSHRC(f, sourcePath)
	case kindAPTHook:
		return parseAPTHookConfig(f, sourcePath)
	default:
		return parsers.ParseResult{}, fmt.Errorf("linuxpersist: unsupported kind for %q", sourcePath)
	}
}

// ---------- 1. Cron parser ----------

func parseCron(r io.Reader, sourcePath string, systemFlavor bool) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)

	spoolUser := ""
	if !systemFlavor {
		spoolUser = filepath.Base(strings.ReplaceAll(sourcePath, `\`, "/"))
	}
	flavor := "user_spool"
	if systemFlavor {
		flavor = "system"
	}

	envVars := map[string]string{}
	lineNo := 0
	for {
		line, tooLong, err := readLine(rd)
		if err == io.EOF && line == "" && !tooLong {
			break
		}
		if err != nil && err != io.EOF {
			cov.RecordsFailed++
			out.Coverage = cov
			return out, err
		}
		lineNo++
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		if tooLong {
			cov.RecordsRead++
			cov.Unmapped++
			if err == io.EOF {
				break
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if err == io.EOF {
				break
			}
			continue
		}
		if isEnvAssignment(trimmed) {
			eq := strings.IndexByte(trimmed, '=')
			envVars[strings.TrimSpace(trimmed[:eq])] = strings.TrimSpace(trimmed[eq+1:])
			if err == io.EOF {
				break
			}
			continue
		}

		schedule, user, cmd, ok := parseCronLine(trimmed, systemFlavor, spoolUser)
		if !ok {
			cov.RecordsRead++
			cov.Unmapped++
			if err == io.EOF {
				break
			}
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		extra := map[string]string{
			"schedule":        schedule,
			"cron_user":       user,
			"cron_flavor":     flavor,
			"source_path":     sourcePath,
			"line_number":     strconv.Itoa(lineNo),
			"timestamp_known": "false",
			"timestamp_basis": "cron configuration files record schedule definitions, not execution timestamps",
		}
		if sh := envVars["SHELL"]; sh != "" {
			extra["cron_shell"] = sh
		}
		if p := envVars["PATH"]; p != "" {
			extra["cron_path"] = p
		}

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       model.EventLinuxCronEntry,
			User:            user,
			CommandLine:     cmd,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxCron,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"source_path": sourcePath,
			"line_number": lineNo,
			"flavor":      flavor,
			"schedule":    schedule,
			"user":        user,
			"command":     cmd,
			"raw_line":    trimmed,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++

		if err == io.EOF {
			break
		}
	}
	out.Coverage = cov
	return out, nil
}

func isEnvAssignment(trimmed string) bool {
	if strings.HasPrefix(trimmed, "@") {
		return false
	}
	eq := strings.IndexByte(trimmed, '=')
	if eq <= 0 {
		return false
	}
	key := strings.TrimSpace(trimmed[:eq])
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func parseCronLine(trimmed string, systemFlavor bool, defaultUser string) (schedule, user, cmd string, ok bool) {
	if strings.HasPrefix(trimmed, "@") {
		toks, rest := splitLeadingTokens(trimmed, func() int {
			if systemFlavor {
				return 2
			}
			return 1
		}())
		if len(toks) == 0 || !cronSpecials[strings.ToLower(toks[0])] || strings.TrimSpace(rest) == "" {
			return "", "", "", false
		}
		schedule = strings.ToLower(toks[0])
		if systemFlavor {
			if len(toks) < 2 {
				return "", "", "", false
			}
			user = toks[1]
		} else {
			user = defaultUser
		}
		return schedule, user, strings.TrimSpace(rest), true
	}

	needTokens := 5
	if systemFlavor {
		needTokens = 6
	}
	toks, rest := splitLeadingTokens(trimmed, needTokens)
	if len(toks) < needTokens || strings.TrimSpace(rest) == "" {
		return "", "", "", false
	}
	for i := 0; i < 5; i++ {
		if !cronFieldRe.MatchString(toks[i]) {
			return "", "", "", false
		}
	}
	schedule = strings.Join(toks[:5], " ")
	if systemFlavor {
		user = toks[5]
	} else {
		user = defaultUser
	}
	return schedule, user, strings.TrimSpace(rest), true
}

func splitLeadingTokens(s string, count int) ([]string, string) {
	toks := make([]string, 0, count)
	rest := strings.TrimLeft(s, " \t")
	for i := 0; i < count; i++ {
		if rest == "" {
			return toks, ""
		}
		sp := strings.IndexAny(rest, " \t")
		if sp < 0 {
			toks = append(toks, rest)
			return toks, ""
		}
		toks = append(toks, rest[:sp])
		rest = strings.TrimLeft(rest[sp+1:], " \t")
	}
	return toks, rest
}

// ---------- 2. Systemd unit parser ----------

func parseSystemdUnit(r io.Reader, sourcePath, unitType string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)

	unitName := filepath.Base(strings.ReplaceAll(sourcePath, `\`, "/"))
	section := ""
	hasSection := false

	var (
		description    string
		serviceUser    string
		serviceType    string
		workingDir     string
		execStarts     []string
		execStartPres  []string
		execStartPosts []string
		wantedBy       []string
		onCalendar     []string
		onBootSec      string
		onUnitActive   string
		timerUnit      string
		rawLines       []string
		rawLen         int
		continuation   strings.Builder
		contKey        string
		contSection    string
	)

	applyDirective := func(sec, key, val string) {
		val = strings.TrimSpace(val)
		switch strings.ToLower(sec) {
		case "unit":
			if strings.EqualFold(key, "Description") {
				description = val
			}
		case "service":
			switch strings.ToLower(key) {
			case "execstart":
				if val == "" {
					execStarts = nil // systemd empty ExecStart= clears previous entries
				} else {
					execStarts = append(execStarts, val)
				}
			case "execstartpre":
				if val == "" {
					execStartPres = nil
				} else {
					execStartPres = append(execStartPres, val)
				}
			case "execstartpost":
				if val == "" {
					execStartPosts = nil
				} else {
					execStartPosts = append(execStartPosts, val)
				}
			case "user":
				serviceUser = val
			case "type":
				serviceType = val
			case "workingdirectory":
				workingDir = val
			}
		case "timer":
			switch strings.ToLower(key) {
			case "oncalendar":
				if val != "" {
					onCalendar = append(onCalendar, val)
				}
			case "onbootsec":
				onBootSec = val
			case "onunitactivesec":
				onUnitActive = val
			case "unit":
				timerUnit = val
			}
		case "install":
			if strings.EqualFold(key, "WantedBy") && val != "" {
				wantedBy = append(wantedBy, val)
			}
		}
	}

	flushContinuation := func() {
		if contKey != "" {
			applyDirective(contSection, contKey, continuation.String())
			continuation.Reset()
			contKey = ""
			contSection = ""
		}
	}

	lineNo := 0
	for {
		line, tooLong, err := readLine(rd)
		if err == io.EOF && line == "" && !tooLong {
			break
		}
		if err != nil && err != io.EOF {
			cov.RecordsFailed++
			out.Coverage = cov
			return out, err
		}
		lineNo++
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		if tooLong {
			cov.RecordsRead++
			cov.Unmapped++
			if err == io.EOF {
				break
			}
			continue
		}
		if rawLen < 8192 {
			rawLines = append(rawLines, line)
			rawLen += len(line) + 1
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			if err == io.EOF {
				break
			}
			continue
		}
		if contKey != "" {
			if strings.HasSuffix(trimmed, `\`) {
				continuation.WriteString(" ")
				continuation.WriteString(strings.TrimSuffix(trimmed, `\`))
			} else {
				continuation.WriteString(" ")
				continuation.WriteString(trimmed)
				flushContinuation()
			}
			if err == io.EOF {
				break
			}
			continue
		}
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			section = strings.TrimSpace(trimmed[1 : len(trimmed)-1])
			hasSection = true
			if err == io.EOF {
				break
			}
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			if err == io.EOF {
				break
			}
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		val := strings.TrimSpace(trimmed[eq+1:])
		if strings.HasSuffix(val, `\`) {
			contSection = section
			contKey = key
			continuation.WriteString(strings.TrimSuffix(val, `\`))
		} else {
			applyDirective(section, key, val)
		}
		if err == io.EOF {
			break
		}
	}
	flushContinuation()

	if !hasSection {
		cov.Notes = append(cov.Notes, "no systemd unit sections ([Unit]/[Service]/[Timer]/[Install]) found")
		out.Coverage = cov
		return out, nil
	}

	user := serviceUser
	if user == "" {
		user = userFromLinuxPath(sourcePath)
	}
	execStartJoined := strings.Join(execStarts, " ; ")
	execPreJoined := strings.Join(execStartPres, " ; ")
	execPostJoined := strings.Join(execStartPosts, " ; ")

	cmdLine := execStartJoined
	if cmdLine == "" && execPreJoined != "" {
		cmdLine = execPreJoined
	}
	if cmdLine == "" && unitType == "timer" {
		target := timerUnit
		if target == "" {
			target = strings.TrimSuffix(unitName, ".timer") + ".service"
		}
		if len(onCalendar) > 0 {
			cmdLine = target + " (OnCalendar=" + strings.Join(onCalendar, ",") + ")"
		} else if onBootSec != "" {
			cmdLine = target + " (OnBootSec=" + onBootSec + ")"
		} else {
			cmdLine = target
		}
	}

	procPath, procName := extractSystemdExec(execStarts, execStartPres)

	extra := map[string]string{
		"unit_name":         unitName,
		"unit_type":         unitType,
		"description":       description,
		"exec_start":        execStartJoined,
		"exec_start_pre":    execPreJoined,
		"exec_start_post":   execPostJoined,
		"service_user":      serviceUser,
		"service_type":      serviceType,
		"working_directory": workingDir,
		"wanted_by":         strings.Join(wantedBy, ", "),
		"on_calendar":       strings.Join(onCalendar, ", "),
		"on_boot_sec":       onBootSec,
		"on_unit_active":    onUnitActive,
		"timer_unit":        timerUnit,
		"source_path":       sourcePath,
		"timestamp_known":   "false",
		"timestamp_basis":   "systemd unit files record service/timer configuration, not installation or execution timestamps",
	}
	for k, v := range extra {
		if v == "" {
			delete(extra, k)
		}
	}

	ref := "unit:" + unitName
	ev := model.Event{
		EventType:       model.EventLinuxSystemdUnit,
		User:            user,
		ProcessName:     procName,
		ProcessPath:     procPath,
		CommandLine:     cmdLine,
		FilePath:        sourcePath,
		ArtifactType:    model.ArtifactLinuxSystemdUnit,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}
	out.Events = append(out.Events, ev)
	out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: strings.Join(rawLines, "\n")})
	cov.RecordsRead++
	cov.Mapped++
	cov.Undated++
	out.Coverage = cov
	return out, nil
}

func extractSystemdExec(execStarts, execPres []string) (procPath, procName string) {
	first := ""
	if len(execStarts) > 0 {
		first = execStarts[0]
	} else if len(execPres) > 0 {
		first = execPres[0]
	}
	first = strings.TrimSpace(first)
	if first == "" {
		return "", ""
	}
	// Strip systemd ExecStart prefixes: -, @, +, !, !!, :
	first = strings.TrimLeft(first, "-@+!:")
	fields := strings.Fields(first)
	if len(fields) == 0 {
		return "", ""
	}
	procPath = strings.Trim(fields[0], `"'`)
	if procPath == "" {
		return "", ""
	}
	procName = filepath.Base(procPath)
	return procPath, procName
}

// ---------- 3. SSH authorized_keys parser ----------

func parseAuthorizedKeys(r io.Reader, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)

	owner := userFromLinuxPath(sourcePath)
	lineNo := 0
	for {
		line, tooLong, err := readLine(rd)
		if err == io.EOF && line == "" && !tooLong {
			break
		}
		if err != nil && err != io.EOF {
			cov.RecordsFailed++
			out.Coverage = cov
			return out, err
		}
		lineNo++
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		if tooLong {
			cov.RecordsRead++
			cov.Unmapped++
			if err == io.EOF {
				break
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if err == io.EOF {
				break
			}
			continue
		}

		parsed, ok := parseAuthorizedKeyLine(trimmed)
		if !ok {
			cov.RecordsRead++
			cov.Unmapped++
			if err == io.EOF {
				break
			}
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		extra := map[string]string{
			"key_type":               parsed.keyType,
			"key_comment":            parsed.comment,
			"key_options":            parsed.rawOptions,
			"forced_command":         parsed.forcedCommand,
			"ssh_command":            cmdsem.Redact(parsed.forcedCommand),
			"from_restriction":       parsed.fromRestriction,
			"key_fingerprint_sha256": parsed.fingerprintSHA256,
			"key_blob_sha256_hex":    parsed.blobSHA256Hex,
			"source_path":            sourcePath,
			"line_number":            strconv.Itoa(lineNo),
			"timestamp_known":        "false",
			"timestamp_basis":        "SSH authorized_keys files record configured public keys, not insertion or authentication timestamps",
		}
		if parsed.blobInvalid {
			extra["key_blob_invalid"] = "true"
		}
		for k, v := range extra {
			if v == "" {
				delete(extra, k)
			}
		}

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       model.EventSSHAuthorizedKey,
			User:            owner,
			CommandLine:     parsed.forcedCommand,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxSSHAuthorizedKeys,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"source_path":            sourcePath,
			"line_number":            lineNo,
			"owner":                  owner,
			"key_type":               parsed.keyType,
			"key_fingerprint_sha256": parsed.fingerprintSHA256,
			"key_options":            parsed.rawOptions,
			"forced_command":         parsed.forcedCommand,
			"ssh_command":            cmdsem.Redact(parsed.forcedCommand),
			"from_restriction":       parsed.fromRestriction,
			"comment":                parsed.comment,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++

		if err == io.EOF {
			break
		}
	}
	out.Coverage = cov
	return out, nil
}

type authorizedKey struct {
	rawOptions        string
	forcedCommand     string
	fromRestriction   string
	keyType           string
	keyBlob           string
	comment           string
	fingerprintSHA256 string
	blobSHA256Hex     string
	blobInvalid       bool
}

func parseAuthorizedKeyLine(line string) (authorizedKey, bool) {
	// Tokenize respecting double quotes (used by options like command="..." and from="...").
	tok1, rest1 := nextQuotedToken(line)
	if tok1 == "" {
		return authorizedKey{}, false
	}

	var k authorizedKey
	var afterType string
	if sshKeyTypes[tok1] {
		k.keyType = tok1
		afterType = rest1
	} else {
		// First token is the comma-separated options block.
		k.rawOptions = tok1
		k.forcedCommand, k.fromRestriction = parseSSHOptions(tok1)
		tok2, rest2 := nextQuotedToken(rest1)
		if !sshKeyTypes[tok2] {
			return authorizedKey{}, false
		}
		k.keyType = tok2
		afterType = rest2
	}

	blob, comment := nextQuotedToken(afterType)
	if blob == "" {
		return authorizedKey{}, false
	}
	k.keyBlob = blob
	k.comment = strings.TrimSpace(comment)

	decoded, err := base64.StdEncoding.DecodeString(blob)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(blob)
	}
	if err != nil || len(decoded) == 0 {
		k.blobInvalid = true
	} else {
		sum := sha256.Sum256(decoded)
		k.fingerprintSHA256 = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		k.blobSHA256Hex = hex.EncodeToString(sum[:])
	}
	return k, true
}

// nextQuotedToken reads the next whitespace-delimited token while keeping
// double-quoted segments (with \" escapes) intact.
func nextQuotedToken(s string) (token, rest string) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", ""
	}
	inQuote := false
	escaped := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && inQuote {
			escaped = true
			continue
		}
		if c == '"' {
			inQuote = !inQuote
			continue
		}
		if !inQuote && (c == ' ' || c == '\t') {
			return s[:i], strings.TrimLeft(s[i+1:], " \t")
		}
	}
	return s, ""
}

// parseSSHOptions extracts command="..." and from="..." from an authorized_keys
// comma-separated option list.
func parseSSHOptions(opts string) (forcedCmd, fromVal string) {
	i, n := 0, len(opts)
	for i < n {
		start := i
		inQuote := false
		escaped := false
		for i < n {
			c := opts[i]
			if escaped {
				escaped = false
				i++
				continue
			}
			if c == '\\' && inQuote {
				escaped = true
				i++
				continue
			}
			if c == '"' {
				inQuote = !inQuote
				i++
				continue
			}
			if !inQuote && c == ',' {
				break
			}
			i++
		}
		item := strings.TrimSpace(opts[start:i])
		if i < n && opts[i] == ',' {
			i++
		}
		eq := strings.IndexByte(item, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(item[:eq]))
		val := unquoteSSHValue(strings.TrimSpace(item[eq+1:]))
		switch key {
		case "command":
			forcedCmd = val
		case "from":
			fromVal = val
		}
	}
	return forcedCmd, fromVal
}

func unquoteSSHValue(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	return strings.ReplaceAll(s, `\"`, `"`)
}

// ---------- 4. SysV /etc/rc.local parser ----------

func parseRCLocal(r io.Reader, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)

	unitName := filepath.Base(strings.ReplaceAll(sourcePath, `\`, "/"))
	lineNo := 0
	for {
		line, tooLong, err := readLine(rd)
		if err == io.EOF && line == "" && !tooLong {
			break
		}
		if err != nil && err != io.EOF {
			cov.RecordsFailed++
			out.Coverage = cov
			return out, err
		}
		lineNo++
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		if tooLong {
			cov.RecordsRead++
			cov.Unmapped++
			if err == io.EOF {
				break
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || rcExitZero.MatchString(trimmed) {
			if err == io.EOF {
				break
			}
			continue
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		procPath, procName := extractRCLocalExec(trimmed)
		extra := map[string]string{
			"unit_name":       unitName,
			"init_flavor":     "rc_local",
			"source_path":     sourcePath,
			"line_number":     strconv.Itoa(lineNo),
			"timestamp_known": "false",
			"timestamp_basis": "rc.local files record boot-time startup commands, not modification or execution timestamps",
		}

		ref := "line:" + strconv.Itoa(lineNo)
		ev := model.Event{
			EventType:       model.EventLinuxSystemdUnit,
			User:            "root",
			ProcessName:     procName,
			ProcessPath:     procPath,
			CommandLine:     trimmed,
			FilePath:        sourcePath,
			ArtifactType:    model.ArtifactLinuxPersistence,
			Parser:          parserName,
			SourceReference: ref,
			Confidence:      0.95,
			Extra:           extra,
		}
		rawJSON, _ := json.Marshal(map[string]any{
			"source_path": sourcePath,
			"line_number": lineNo,
			"init_flavor": "rc_local",
			"command":     trimmed,
		})
		out.Events = append(out.Events, ev)
		out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
		cov.RecordsRead++
		cov.Mapped++
		cov.Undated++

		if err == io.EOF {
			break
		}
	}
	out.Coverage = cov
	return out, nil
}

func extractRCLocalExec(cmd string) (procPath, procName string) {
	fields := strings.Fields(cmd)
	for _, f := range fields {
		tok := strings.Trim(f, `"'`)
		if tok == "" {
			continue
		}
		// Skip leading shell variable assignments like PATH=/usr/bin.
		if eq := strings.IndexByte(tok, '='); eq > 0 && !strings.Contains(tok[:eq], "/") {
			continue
		}
		return tok, filepath.Base(tok)
	}
	return "", ""
}

// userFromLinuxPath infers the owning account from standard Linux paths:
//
//	root/.ssh/authorized_keys            -> "root"
//	home/alice/.ssh/authorized_keys      -> "alice"
//	home/bob/.config/systemd/user/a.svc  -> "bob"
func userFromLinuxPath(p string) string {
	norm := "/" + strings.TrimLeft(strings.ReplaceAll(p, `\`, "/"), "/")
	parts := strings.Split(norm, "/")
	for i := 0; i < len(parts); i++ {
		seg := strings.ToLower(parts[i])
		if seg == "root" && i+1 < len(parts) && (parts[i+1] == ".ssh" || parts[i+1] == ".config") {
			return "root"
		}
		if (seg == "home" || seg == "users") && i+2 < len(parts) && (parts[i+2] == ".ssh" || parts[i+2] == ".config") {
			return parts[i+1]
		}
	}
	return ""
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
			return strings.ToValidUTF8(string(b), "\uFFFD"), tooLong, e
		}
		if !isPrefix {
			return strings.ToValidUTF8(string(b), "\uFFFD"), tooLong, nil
		}
	}
}
