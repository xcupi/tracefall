package linuxpersist

import (
	"bufio"
	"encoding/json"
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// eventLinuxPersistenceEntry is byte-identical to model.EventLinuxPersistenceEntry
// so this package builds and passes tests independently.
const eventLinuxPersistenceEntry = "linux_persistence_entry"

const (
	maxGeneratorLines = 50
	maxSSHRCLines     = 50
)

var (
	userShellDotfiles = map[string]bool{
		".bashrc":       true,
		".bash_profile": true,
		".bash_login":   true,
		".profile":      true,
		".zshrc":        true,
		".zprofile":     true,
	}

	// stockPAMModules are routine distribution-shipped Linux-PAM modules that
	// generate high noise when loaded from standard /lib*/security or
	// /usr/lib*/security directories. Any module loaded from a non-standard
	// absolute path, pam_exec.so, or any non-listed module is always emitted.
	stockPAMModules = map[string]bool{
		"pam_unix.so":          true,
		"pam_env.so":           true,
		"pam_limits.so":        true,
		"pam_deny.so":          true,
		"pam_permit.so":        true,
		"pam_systemd.so":       true,
		"pam_nologin.so":       true,
		"pam_faildelay.so":     true,
		"pam_mail.so":          true,
		"pam_motd.so":          true,
		"pam_keyinit.so":       true,
		"pam_selinux.so":       true,
		"pam_loginuid.so":      true,
		"pam_namespace.so":     true,
		"pam_umask.so":         true,
		"pam_succeed_if.so":    true,
		"pam_localuser.so":     true,
		"pam_cap.so":           true,
		"pam_gnome_keyring.so": true,
		"pam_sss.so":           true,
		"pam_krb5.so":          true,
		"pam_winbind.so":       true,
		"pam_rootok.so":        true,
		"pam_shells.so":        true,
		"pam_faillock.so":      true,
		"pam_pwquality.so":     true,
		"pam_lastlog.so":       true,
		"pam_securetty.so":     true,
		"pam_wheel.so":         true,
		"pam_xauth.so":         true,
		"pam_access.so":        true,
		"pam_mkhomedir.so":     true,
		"pam_group.so":         true,
		"pam_time.so":          true,
	}

	validPAMTypes = map[string]bool{
		"auth":     true,
		"account":  true,
		"password": true,
		"session":  true,
	}

	standardPAMDirRe = regexp.MustCompile(`^/(?:usr/)?lib(?:32|64|x32)?(?:/[a-z0-9_+-]+-linux-[a-z0-9_+-]+)?/security$`)

	pamExecOptionFlags = map[string]bool{
		"debug":          true,
		"expose_authtok": true,
		"quiet":          true,
		"quiet_fail":     true,
		"quiet_success":  true,
		"seteuid":        true,
		"stdout":         true,
	}

	// Shell profile high-signal persistence patterns.
	shellPromptCommandRe = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:export\s+)?PROMPT_COMMAND\s*\+?=`)
	shellTrapDebugRe     = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)trap\s+.+\bDEBUG\b`)
	shellLDPreloadRe     = regexp.MustCompile(`(?:^|[;&|]\s*)(?:export\s+)?LD_PRELOAD\s*=\s*(\S+)`)
	shellSudoSSHAliasRe  = regexp.MustCompile(`(?:^|[;&|]\s*)alias\s+(?:sudo|ssh|su)\s*=`)
	shellCurlWgetPipeRe  = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^#\n]*\|\s*(?:sudo\s+)?(?:(?:/usr)?/bin/)?(?:ba|da|z|k)?sh\b`)
	shellDevTCPRe        = regexp.MustCompile(`/dev/(?:tcp|udp)/`)
	shellNetcatSocatRe   = regexp.MustCompile(`(?:^|[;&|\s(])(?:(?:/usr)?/bin/)?(?:nc|ncat|socat)\s+`)
	shellPythonCRe       = regexp.MustCompile(`(?i)(?:^|[;&|\s(])(?:(?:/usr)?/bin/)?python[23]?(?:\.[0-9]+)?\s+(?:-[a-zA-Z]+\s+)*-c\b`)
	shellBase64DecodeRe  = regexp.MustCompile(`(?i)\bbase64\s+(?:-[a-zA-Z]*d|-D|--decode)\b`)
	shellNohupSetsidRe   = regexp.MustCompile(`(?:^|[;&|\s(])(?:(?:/usr)?/bin/)?(?:nohup|setsid)\s+`)
	shellTmpExecRe       = regexp.MustCompile(`(?:^|[;&|(` + "`" + `]\s*|\b(?:sh|bash|zsh|dash|source|exec|python[23]?|perl|php|ruby)\s+|\.\s+)((?:/tmp/|/dev/shm/|/var/tmp/)\S+)`)
)

// classifyWave2Path matches Wave 2 Linux persistence paths.
// Input p is already normalized as "/" + lowercased forward-slash path,
// and base is filepath.Base(norm).
func classifyWave2Path(p, base string) artifactKind {
	// 1. PAM configuration files under /etc/pam.d/.
	if strings.Contains(p, "/etc/pam.d/") {
		if isIgnoredConfigName(base) {
			return kindUnknown
		}
		return kindPAMConfig
	}

	// 2. udev rules under /etc/udev/rules.d/, /lib/udev/rules.d/, /usr/lib/udev/rules.d/.
	if strings.HasSuffix(base, ".rules") && !strings.HasPrefix(base, ".") {
		if strings.Contains(p, "/etc/udev/rules.d/") ||
			strings.Contains(p, "/lib/udev/rules.d/") ||
			strings.Contains(p, "/usr/lib/udev/rules.d/") {
			return kindUdevRule
		}
	}

	// 3. Dynamic linker preload & conf.d files.
	if strings.HasSuffix(p, "/etc/ld.so.preload") {
		return kindLDPreload
	}
	if strings.Contains(p, "/etc/ld.so.conf.d/") && strings.HasSuffix(base, ".conf") && !strings.HasPrefix(base, ".") {
		return kindLDPreload
	}

	// 4. Shell initialization profiles (system-wide and user dotfiles).
	if strings.HasSuffix(p, "/etc/profile") ||
		strings.HasSuffix(p, "/etc/bash.bashrc") ||
		strings.HasSuffix(p, "/etc/bashrc") ||
		strings.HasSuffix(p, "/etc/zsh/zshrc") {
		return kindShellProfile
	}
	if strings.Contains(p, "/etc/profile.d/") && strings.HasSuffix(base, ".sh") && !strings.HasPrefix(base, ".") {
		return kindShellProfile
	}
	if userShellDotfiles[base] && isUserHomeDotfilePath(p) {
		return kindShellProfile
	}

	// 5. xinetd and inetd service configs.
	if strings.HasSuffix(p, "/etc/inetd.conf") {
		return kindXinetd
	}
	if strings.Contains(p, "/etc/xinetd.d/") {
		if isIgnoredConfigName(base) {
			return kindUnknown
		}
		return kindXinetd
	}

	// 6. Systemd generators (text scripts only; ConfirmContent filters ELF/binary).
	if strings.Contains(p, "/etc/systemd/system-generators/") ||
		strings.Contains(p, "/usr/lib/systemd/system-generators/") ||
		strings.Contains(p, "/lib/systemd/system-generators/") ||
		strings.Contains(p, "/run/systemd/system-generators/") {
		if isIgnoredConfigName(base) {
			return kindUnknown
		}
		return kindSystemdGenerator
	}

	// 7. SSH rc scripts (/etc/ssh/sshrc or */.ssh/rc).
	if strings.HasSuffix(p, "/etc/ssh/sshrc") || strings.HasSuffix(p, "/.ssh/rc") {
		return kindSSHRC
	}

	return kindUnknown
}

func isIgnoredConfigName(base string) bool {
	return strings.HasPrefix(base, ".") ||
		strings.Contains(base, ".dpkg-") ||
		base == "readme" ||
		strings.HasPrefix(base, "readme.")
}

func isUserHomeDotfilePath(p string) bool {
	parts := strings.Split(p, "/")
	n := len(parts)
	// /root/<dotfile> or <prefix>/root/<dotfile>
	if n >= 2 && parts[n-2] == "root" {
		return true
	}
	// /home/<user>/<dotfile> or <prefix>/home/<user>/<dotfile>
	if n >= 3 && parts[n-3] == "home" && parts[n-2] != "" {
		return true
	}
	return false
}

func normalizeConfigPath(sourcePath string) string {
	return strings.ReplaceAll(strings.TrimSpace(sourcePath), `\`, "/")
}

// inferPersistenceUser returns "root" for /root/<dot*>, "<user>" for
// /home/<user>/<dot*>, and "" otherwise.
func inferPersistenceUser(sourcePath string) string {
	norm := "/" + strings.TrimLeft(normalizeConfigPath(sourcePath), "/")
	parts := strings.Split(norm, "/")
	for i := 0; i < len(parts); i++ {
		seg := strings.ToLower(parts[i])
		if seg == "root" && i+1 < len(parts) && strings.HasPrefix(parts[i+1], ".") {
			return "root"
		}
		if seg == "home" && i+2 < len(parts) && parts[i+1] != "" && strings.HasPrefix(parts[i+2], ".") {
			return parts[i+1]
		}
	}
	return ""
}

type wave2Entry struct {
	kind       string
	configFile string
	modulePath string
	command    string
	directive  string
	trigger    string
	user       string
	claimNote  string
	procPath   string
	procName   string
	destPort   int
	lineNo     int
	ref        string
	extraKV    map[string]string
}

func appendWave2Event(out *parsers.ParseResult, cov *model.ParseCoverage, e wave2Entry) {
	redactedCmd := cmdsem.Redact(strings.TrimSpace(e.command))
	redactedModule := cmdsem.Redact(strings.TrimSpace(e.modulePath))
	redactedDirective := cmdsem.Redact(strings.TrimSpace(e.directive))
	redactedTrigger := cmdsem.Redact(strings.TrimSpace(e.trigger))

	extra := map[string]string{
		"persistence_kind": e.kind,
		"config_file":      e.configFile,
		"module_path":      redactedModule,
		"command":          redactedCmd,
		"directive":        redactedDirective,
		"trigger":          redactedTrigger,
		"user":             e.user,
		"claim_note":       e.claimNote,
		"timestamp_known":  "false",
		"timestamp_basis":  e.claimNote,
	}
	if e.lineNo > 0 {
		extra["line_number"] = strconv.Itoa(e.lineNo)
	}
	for k, v := range e.extraKV {
		if v != "" {
			extra[k] = cmdsem.Redact(v)
		}
	}
	for k, v := range extra {
		if v == "" {
			delete(extra, k)
		}
	}

	ref := e.ref
	if ref == "" && e.lineNo > 0 {
		ref = "line:" + strconv.Itoa(e.lineNo)
	}

	ev := model.Event{
		EventType:       eventLinuxPersistenceEntry,
		User:            e.user,
		ProcessName:     e.procName,
		ProcessPath:     cmdsem.Redact(e.procPath),
		CommandLine:     redactedCmd,
		FilePath:        e.configFile,
		NetworkDestPort: e.destPort,
		ArtifactType:    model.ArtifactLinuxPersistence,
		Parser:          parserName,
		SourceReference: ref,
		Confidence:      0.95,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"persistence_kind": e.kind,
		"config_file":      e.configFile,
		"module_path":      redactedModule,
		"command":          redactedCmd,
		"directive":        redactedDirective,
		"trigger":          redactedTrigger,
		"user":             e.user,
	}
	if e.lineNo > 0 {
		rawObj["line_number"] = e.lineNo
	}
	rawJSON, _ := json.Marshal(rawObj)

	out.Events = append(out.Events, ev)
	out.Raw = append(out.Raw, model.RawEvidence{SourceReference: ref, Raw: string(rawJSON)})
	cov.RecordsRead++
	cov.Mapped++
	cov.Undated++
}

// ---------- 5. PAM config parser (/etc/pam.d/*) ----------

func parsePAMConfig(r io.Reader, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)

	configFile := normalizeConfigPath(sourcePath)
	serviceName := path.Base(configFile)
	const claimNote = "Static PAM configuration snapshot; records configured authentication/session module rule, not installation or execution timestamps."

	lineNo := 0
	var contBuf strings.Builder
	contStartLine := 0

	processLine := func(fullLine string, startLine int) bool {
		trimmed := strings.TrimSpace(fullLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "@") {
			return true
		}
		pamType, control, modulePath, args, ok := parsePAMRuleLine(trimmed)
		if !ok {
			return true
		}
		// Skip include/substack directives referencing other PAM config files.
		ctrlLower := strings.ToLower(control)
		if ctrlLower == "include" || ctrlLower == "substack" {
			return true
		}
		if !shouldEmitPAMModule(modulePath) {
			return true
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			return false
		}

		procPath, procName := extractPAMExec(modulePath, args)
		appendWave2Event(&out, cov, wave2Entry{
			kind:       "pam",
			configFile: configFile,
			modulePath: modulePath,
			command:    trimmed,
			directive:  pamType + " " + control,
			trigger:    serviceName,
			claimNote:  claimNote,
			procPath:   procPath,
			procName:   procName,
			lineNo:     startLine,
		})
		return true
	}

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
			contBuf.Reset()
			contStartLine = 0
			if err == io.EOF {
				break
			}
			continue
		}

		trimmedRight := strings.TrimRight(line, " \t")
		if contStartLine == 0 {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				if err == io.EOF {
					break
				}
				continue
			}
		}
		if strings.HasSuffix(trimmedRight, `\`) {
			if contStartLine == 0 {
				contStartLine = lineNo
			}
			if contBuf.Len() > 0 {
				contBuf.WriteByte(' ')
			}
			contBuf.WriteString(strings.TrimSpace(strings.TrimSuffix(trimmedRight, `\`)))
			if err == io.EOF {
				break
			}
			continue
		}

		fullLine := line
		startLine := lineNo
		if contStartLine > 0 {
			if contBuf.Len() > 0 {
				contBuf.WriteByte(' ')
			}
			contBuf.WriteString(strings.TrimSpace(line))
			fullLine = contBuf.String()
			startLine = contStartLine
			contBuf.Reset()
			contStartLine = 0
		}
		if !processLine(fullLine, startLine) {
			break
		}
		if err == io.EOF {
			break
		}
	}
	if contStartLine > 0 && !cov.LimitReached {
		processLine(contBuf.String(), contStartLine)
	}

	out.Coverage = cov
	return out, nil
}

func parsePAMRuleLine(line string) (pamType, control, modulePath, args string, ok bool) {
	// Token 1: [-]<type>
	t1, rest := nextWhitespaceToken(line)
	if t1 == "" || rest == "" {
		return "", "", "", "", false
	}
	cleanType := strings.ToLower(strings.TrimPrefix(t1, "-"))
	if !validPAMTypes[cleanType] {
		return "", "", "", "", false
	}
	pamType = t1

	// Token 2: control (either single word or bracketed [...]).
	rest = strings.TrimLeft(rest, " \t")
	if strings.HasPrefix(rest, "[") {
		closeIdx := strings.IndexByte(rest, ']')
		if closeIdx < 0 {
			return "", "", "", "", false
		}
		control = rest[:closeIdx+1]
		rest = strings.TrimLeft(rest[closeIdx+1:], " \t")
	} else {
		control, rest = nextWhitespaceToken(rest)
	}
	if control == "" || rest == "" {
		return "", "", "", "", false
	}

	// Token 3: module path.
	modulePath, rest = nextWhitespaceToken(rest)
	if modulePath == "" {
		return "", "", "", "", false
	}
	args = strings.TrimSpace(rest)
	return pamType, control, modulePath, args, true
}

func nextWhitespaceToken(s string) (tok, rest string) {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return "", ""
	}
	sp := strings.IndexAny(s, " \t")
	if sp < 0 {
		return s, ""
	}
	return s[:sp], strings.TrimLeft(s[sp+1:], " \t")
}

func isStandardPAMDir(modulePath string) bool {
	if !strings.HasPrefix(modulePath, "/") {
		return true
	}
	dir := path.Dir(path.Clean(modulePath))
	return standardPAMDirRe.MatchString(strings.ToLower(dir))
}

func shouldEmitPAMModule(modulePath string) bool {
	modBase := strings.ToLower(path.Base(modulePath))
	if modBase == "pam_exec.so" {
		return true
	}
	if strings.HasPrefix(modulePath, "/") && !isStandardPAMDir(modulePath) {
		return true
	}
	return !stockPAMModules[modBase]
}

func extractPAMExec(modulePath, args string) (procPath, procName string) {
	if strings.EqualFold(path.Base(modulePath), "pam_exec.so") && args != "" {
		for _, tok := range strings.Fields(args) {
			low := strings.ToLower(tok)
			if pamExecOptionFlags[low] || strings.HasPrefix(low, "log=") || strings.HasPrefix(low, "type=") {
				continue
			}
			clean := strings.Trim(tok, `"'`)
			if clean != "" {
				return clean, path.Base(clean)
			}
		}
	}
	return modulePath, path.Base(modulePath)
}

// ---------- 6. udev rules parser ----------

type udevItem struct {
	key string
	op  string
	val string
	raw string
}

func parseUdevRules(r io.Reader, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)

	configFile := normalizeConfigPath(sourcePath)
	const claimNote = "Static udev rule snapshot; records configured device-event execution hook, not installation or trigger timestamps."

	lineNo := 0
	var contBuf strings.Builder
	contStartLine := 0

	processLine := func(fullLine string, startLine int) bool {
		trimmed := strings.TrimSpace(fullLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			return true
		}
		items := parseUdevRuleItems(trimmed)
		if len(items) == 0 {
			return true
		}

		var matchKeys []string
		var execItems []udevItem
		for _, it := range items {
			keyUpper := strings.ToUpper(it.key)
			isRun := (keyUpper == "RUN" || strings.HasPrefix(keyUpper, "RUN{")) && (it.op == "+=" || it.op == "=")
			isProgram := keyUpper == "PROGRAM" && (it.op == "=" || it.op == "==")
			if isRun || isProgram {
				execItems = append(execItems, it)
				continue
			}
			if it.op == "==" || it.op == "!=" {
				matchKeys = append(matchKeys, it.raw)
			}
		}
		if len(execItems) == 0 {
			return true
		}

		trigger := strings.Join(matchKeys, ", ")
		for idx, ex := range execItems {
			if len(out.Events) >= maxEvents {
				cov.LimitReached = true
				return false
			}
			ref := "line:" + strconv.Itoa(startLine)
			if len(execItems) > 1 {
				ref += "#" + strconv.Itoa(idx+1)
			}
			procPath, procName := extractRCLocalExec(ex.val)
			appendWave2Event(&out, cov, wave2Entry{
				kind:       "udev",
				configFile: configFile,
				modulePath: procPath,
				command:    ex.val,
				directive:  strings.ToUpper(ex.key) + ex.op,
				trigger:    trigger,
				claimNote:  claimNote,
				procPath:   procPath,
				procName:   procName,
				lineNo:     startLine,
				ref:        ref,
			})
		}
		return true
	}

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
			contBuf.Reset()
			contStartLine = 0
			if err == io.EOF {
				break
			}
			continue
		}

		trimmedRight := strings.TrimRight(line, " \t")
		if contStartLine == 0 {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				if err == io.EOF {
					break
				}
				continue
			}
		}
		if strings.HasSuffix(trimmedRight, `\`) {
			if contStartLine == 0 {
				contStartLine = lineNo
			}
			contBuf.WriteString(strings.TrimSuffix(trimmedRight, `\`))
			if err == io.EOF {
				break
			}
			continue
		}

		fullLine := line
		startLine := lineNo
		if contStartLine > 0 {
			contBuf.WriteString(line)
			fullLine = contBuf.String()
			startLine = contStartLine
			contBuf.Reset()
			contStartLine = 0
		}
		if !processLine(fullLine, startLine) {
			break
		}
		if err == io.EOF {
			break
		}
	}
	if contStartLine > 0 && !cov.LimitReached {
		processLine(contBuf.String(), contStartLine)
	}

	out.Coverage = cov
	return out, nil
}

func parseUdevRuleItems(line string) []udevItem {
	var items []udevItem
	n := len(line)
	i := 0
	for i < n {
		start := i
		inDouble := false
		escaped := false
		for i < n {
			c := line[i]
			if escaped {
				escaped = false
				i++
				continue
			}
			if c == '\\' && inDouble {
				escaped = true
				i++
				continue
			}
			if c == '"' {
				inDouble = !inDouble
				i++
				continue
			}
			if !inDouble && c == ',' {
				break
			}
			i++
		}
		part := strings.TrimSpace(line[start:i])
		if i < n && line[i] == ',' {
			i++
		}
		if part == "" {
			continue
		}
		if it, ok := splitUdevKeyOpVal(part); ok {
			items = append(items, it)
		}
	}
	return items
}

func splitUdevKeyOpVal(part string) (udevItem, bool) {
	// Operators in udev rules: ==, !=, +=, -=, :=, =
	// Check two-character operators first before single '='.
	inDouble := false
	for i := 0; i < len(part); i++ {
		c := part[i]
		if c == '"' {
			inDouble = !inDouble
			continue
		}
		if inDouble {
			continue
		}
		if i+1 < len(part) {
			two := part[i : i+2]
			if two == "==" || two == "!=" || two == "+=" || two == "-=" || two == ":=" {
				key := strings.TrimSpace(part[:i])
				val := unquoteUdevValue(strings.TrimSpace(part[i+2:]))
				if key == "" {
					return udevItem{}, false
				}
				return udevItem{key: key, op: two, val: val, raw: part}, true
			}
		}
		if c == '=' {
			key := strings.TrimSpace(part[:i])
			val := unquoteUdevValue(strings.TrimSpace(part[i+1:]))
			if key == "" {
				return udevItem{}, false
			}
			return udevItem{key: key, op: "=", val: val, raw: part}, true
		}
	}
	return udevItem{}, false
}

func unquoteUdevValue(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	return strings.ReplaceAll(s, `\"`, `"`)
}

// ---------- 7. Dynamic linker preload / conf.d parser ----------

func parseLDPreload(r io.Reader, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)

	configFile := normalizeConfigPath(sourcePath)
	isPreloadFile := strings.HasSuffix(strings.ToLower("/"+strings.TrimLeft(configFile, "/")), "/etc/ld.so.preload")
	confBase := path.Base(configFile)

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

		// Strip inline comments.
		if hashIdx := strings.IndexByte(line, '#'); hashIdx >= 0 {
			line = line[:hashIdx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if err == io.EOF {
				break
			}
			continue
		}

		if isPreloadFile {
			// /etc/ld.so.preload supports whitespace-separated shared objects;
			// emit every non-empty entry.
			entries := strings.Fields(trimmed)
			for idx, entry := range entries {
				if len(out.Events) >= maxEvents {
					cov.LimitReached = true
					break
				}
				ref := "line:" + strconv.Itoa(lineNo)
				if len(entries) > 1 {
					ref += "#" + strconv.Itoa(idx+1)
				}
				appendWave2Event(&out, cov, wave2Entry{
					kind:       "ld_preload",
					configFile: configFile,
					modulePath: entry,
					command:    entry,
					directive:  "ld.so.preload",
					trigger:    "dynamic_linker_preload",
					claimNote:  "Static dynamic linker preload configuration (/etc/ld.so.preload); records library injected into dynamically linked processes, not installation or load timestamps.",
					procPath:   entry,
					procName:   path.Base(entry),
					lineNo:     lineNo,
					ref:        ref,
				})
			}
			if cov.LimitReached {
				break
			}
		} else {
			// /etc/ld.so.conf.d/*.conf: skip include directives and standard library paths.
			low := strings.ToLower(trimmed)
			if strings.HasPrefix(low, "include ") || strings.HasPrefix(low, "include\t") {
				if err == io.EOF {
					break
				}
				continue
			}
			if !isSuspiciousLDConfDir(trimmed) {
				if err == io.EOF {
					break
				}
				continue
			}
			if len(out.Events) >= maxEvents {
				cov.LimitReached = true
				break
			}
			appendWave2Event(&out, cov, wave2Entry{
				kind:       "ld_preload",
				configFile: configFile,
				modulePath: trimmed,
				command:    trimmed,
				directive:  "ld.so.conf.d",
				trigger:    confBase,
				claimNote:  "Static dynamic linker search-path configuration (/etc/ld.so.conf.d); records non-standard library search directory, not installation or load timestamps.",
				lineNo:     lineNo,
			})
		}

		if err == io.EOF {
			break
		}
	}

	out.Coverage = cov
	return out, nil
}

func isSuspiciousLDConfDir(dirPath string) bool {
	cleaned := path.Clean(strings.ReplaceAll(strings.TrimSpace(dirPath), `\`, "/"))
	low := strings.ToLower(cleaned)
	for _, prefix := range []string{"/tmp", "/var/tmp", "/dev/shm", "/home", "/root"} {
		if low == prefix || strings.HasPrefix(low, prefix+"/") {
			return true
		}
	}
	// Hidden dot directory segment anywhere in the path (e.g. /opt/.hidden/lib).
	for _, seg := range strings.Split(cleaned, "/") {
		if len(seg) > 1 && strings.HasPrefix(seg, ".") && seg != ".." {
			return true
		}
	}
	return false
}

// ---------- 8. Shell profile parser ----------

func parseShellProfile(r io.Reader, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)

	configFile := normalizeConfigPath(sourcePath)
	user := inferPersistenceUser(sourcePath)
	trigger := path.Base(configFile)
	const claimNote = "Static shell initialization profile snapshot; records configured shell hook or startup command, not installation or execution timestamps."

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

		directive, modulePath, ok := classifyShellProfileLine(trimmed)
		if !ok {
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
		if modulePath != "" && procPath == "" {
			procPath = modulePath
			procName = path.Base(modulePath)
		}

		appendWave2Event(&out, cov, wave2Entry{
			kind:       "shell_profile",
			configFile: configFile,
			modulePath: modulePath,
			command:    trimmed,
			directive:  directive,
			trigger:    trigger,
			user:       user,
			claimNote:  claimNote,
			procPath:   procPath,
			procName:   procName,
			lineNo:     lineNo,
		})

		if err == io.EOF {
			break
		}
	}

	out.Coverage = cov
	return out, nil
}

func classifyShellProfileLine(trimmed string) (directive, modulePath string, ok bool) {
	if shellPromptCommandRe.MatchString(trimmed) {
		return "PROMPT_COMMAND", extractShellTmpPath(trimmed), true
	}
	if shellTrapDebugRe.MatchString(trimmed) {
		return "trap_debug", extractShellTmpPath(trimmed), true
	}
	if m := shellLDPreloadRe.FindStringSubmatch(trimmed); len(m) >= 2 {
		val := strings.Trim(m[1], `"'`+`;`)
		return "ld_preload_export", val, true
	}
	if shellSudoSSHAliasRe.MatchString(trimmed) {
		return "sudo_ssh_alias", extractShellTmpPath(trimmed), true
	}
	if m := shellTmpExecRe.FindStringSubmatch(trimmed); len(m) >= 2 {
		return "exec_hook", strings.Trim(m[1], `"'`+`;)`), true
	}
	if shellCurlWgetPipeRe.MatchString(trimmed) ||
		shellDevTCPRe.MatchString(trimmed) ||
		shellNetcatSocatRe.MatchString(trimmed) ||
		shellPythonCRe.MatchString(trimmed) ||
		shellBase64DecodeRe.MatchString(trimmed) ||
		shellNohupSetsidRe.MatchString(trimmed) {
		return "exec_hook", "", true
	}
	return "", "", false
}

func extractShellTmpPath(s string) string {
	if m := shellTmpExecRe.FindStringSubmatch(s); len(m) >= 2 {
		return strings.Trim(m[1], `"'`+`;)`)
	}
	return ""
}

// ---------- 9. xinetd / inetd parser ----------

func parseXinetd(r io.Reader, sourcePath string) (parsers.ParseResult, error) {
	configFile := normalizeConfigPath(sourcePath)
	if strings.HasSuffix(strings.ToLower("/"+strings.TrimLeft(configFile, "/")), "/etc/inetd.conf") {
		return parseInetdConf(r, configFile)
	}
	return parseXinetdServiceFile(r, configFile)
}

func parseInetdConf(r io.Reader, configFile string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)
	const claimNote = "Static inetd.conf service snapshot; records configured network-activated service, not installation or connection timestamps."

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
		fields := strings.Fields(trimmed)
		if len(fields) < 6 {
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

		svcName := fields[0]
		proto := fields[2]
		userField := fields[4]
		if idx := strings.IndexAny(userField, ":."); idx >= 0 {
			userField = userField[:idx]
		}
		server := fields[5]
		serverArgs := strings.Join(fields[6:], " ")
		fullCmd := strings.TrimSpace(server + " " + serverArgs)

		portStr := ""
		destPort := 0
		if p, pErr := strconv.Atoi(svcName); pErr == nil && p > 0 && p <= 65535 {
			portStr = svcName
			destPort = p
		}
		trigger := proto + "/" + svcName

		appendWave2Event(&out, cov, wave2Entry{
			kind:       "xinetd",
			configFile: configFile,
			modulePath: server,
			command:    fullCmd,
			directive:  svcName,
			trigger:    trigger,
			user:       userField,
			claimNote:  claimNote,
			procPath:   server,
			procName:   path.Base(server),
			destPort:   destPort,
			lineNo:     lineNo,
			extraKV: map[string]string{
				"service":     svcName,
				"server":      server,
				"server_args": serverArgs,
				"port":        portStr,
			},
		})

		if err == io.EOF {
			break
		}
	}

	out.Coverage = cov
	return out, nil
}

type xinetdServiceBlock struct {
	name       string
	startLine  int
	disable    string
	server     string
	serverArgs string
	user       string
	port       string
	protocol   string
}

func parseXinetdServiceFile(r io.Reader, configFile string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)
	const claimNote = "Static xinetd service configuration snapshot; records configured network-activated service, not installation or connection timestamps."

	var current *xinetdServiceBlock
	inBrace := false
	skipDefaults := false

	flushBlock := func(b *xinetdServiceBlock) {
		if b == nil || b.name == "" {
			return
		}
		if strings.EqualFold(strings.TrimSpace(b.disable), "yes") {
			return
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			return
		}

		fullCmd := strings.TrimSpace(b.server + " " + b.serverArgs)
		destPort := 0
		if b.port != "" {
			if p, pErr := strconv.Atoi(b.port); pErr == nil && p > 0 && p <= 65535 {
				destPort = p
			}
		}
		trigger := "xinetd:" + b.name
		if b.port != "" && b.protocol != "" {
			trigger = b.protocol + "/" + b.port
		} else if b.port != "" {
			trigger = "port=" + b.port
		}

		procPath := b.server
		procName := ""
		if procPath != "" {
			procName = path.Base(procPath)
		}

		appendWave2Event(&out, cov, wave2Entry{
			kind:       "xinetd",
			configFile: configFile,
			modulePath: b.server,
			command:    fullCmd,
			directive:  b.name,
			trigger:    trigger,
			user:       b.user,
			claimNote:  claimNote,
			procPath:   procPath,
			procName:   procName,
			destPort:   destPort,
			lineNo:     b.startLine,
			ref:        "service:" + b.name + ":line:" + strconv.Itoa(b.startLine),
			extraKV: map[string]string{
				"service":     b.name,
				"server":      b.server,
				"server_args": b.serverArgs,
				"port":        b.port,
			},
		})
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

		// Strip comments starting with '#'.
		if hashIdx := strings.IndexByte(line, '#'); hashIdx >= 0 {
			line = line[:hashIdx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			if err == io.EOF {
				break
			}
			continue
		}

		if skipDefaults {
			if strings.Contains(trimmed, "}") {
				skipDefaults = false
			}
			if err == io.EOF {
				break
			}
			continue
		}

		if current == nil {
			fields := strings.Fields(trimmed)
			if len(fields) >= 1 && strings.EqualFold(fields[0], "defaults") {
				if !strings.Contains(trimmed, "}") {
					skipDefaults = true
				}
				if err == io.EOF {
					break
				}
				continue
			}
			if len(fields) >= 2 && strings.EqualFold(fields[0], "service") {
				svcName := strings.TrimSuffix(fields[1], "{")
				current = &xinetdServiceBlock{
					name:      svcName,
					startLine: lineNo,
				}
				if strings.Contains(trimmed, "{") {
					inBrace = true
				}
				if strings.Contains(trimmed, "}") {
					flushBlock(current)
					current = nil
					inBrace = false
				}
			}
			if err == io.EOF {
				break
			}
			continue
		}

		if !inBrace {
			if strings.Contains(trimmed, "{") {
				inBrace = true
				trimmed = strings.TrimSpace(strings.TrimPrefix(trimmed, "{"))
			}
			if trimmed == "" {
				if err == io.EOF {
					break
				}
				continue
			}
		}

		closing := false
		if idx := strings.IndexByte(trimmed, '}'); idx >= 0 {
			closing = true
			trimmed = strings.TrimSpace(trimmed[:idx])
		}

		if trimmed != "" {
			applyXinetdDirective(current, trimmed)
		}

		if closing {
			flushBlock(current)
			current = nil
			inBrace = false
			if cov.LimitReached {
				break
			}
		}

		if err == io.EOF {
			break
		}
	}
	if current != nil && !cov.LimitReached {
		flushBlock(current)
	}

	out.Coverage = cov
	return out, nil
}

func applyXinetdDirective(b *xinetdServiceBlock, line string) {
	op := "="
	idx := -1
	if p := strings.Index(line, "+="); p > 0 {
		op = "+="
		idx = p
	} else if p := strings.Index(line, "-="); p > 0 {
		op = "-="
		idx = p
	} else if p := strings.IndexByte(line, '='); p > 0 {
		idx = p
	}
	if idx <= 0 {
		return
	}
	key := strings.ToLower(strings.TrimSpace(line[:idx]))
	val := strings.TrimSpace(line[idx+len(op):])

	switch key {
	case "disable":
		b.disable = val
	case "server":
		b.server = val
	case "server_args":
		if op == "+=" && b.serverArgs != "" {
			b.serverArgs = b.serverArgs + " " + val
		} else {
			b.serverArgs = val
		}
	case "user":
		b.user = val
	case "port":
		b.port = val
	case "protocol":
		b.protocol = val
	}
}

// ---------- 10. Systemd generator script parser ----------

func parseSystemdGenerator(r io.Reader, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)

	configFile := normalizeConfigPath(sourcePath)
	genName := path.Base(configFile)
	const claimNote = "Static systemd generator script snapshot; records commands configured to run during systemd boot or daemon-reload, not installation or execution timestamps."

	// Defensive binary/ELF guard if ParseWithContext is invoked without ConfirmContent.
	peek, _ := rd.Peek(64)
	if len(peek) >= 4 && string(peek[:4]) == "\x7fELF" || strings.IndexByte(string(peek), 0) >= 0 {
		cov.Notes = append(cov.Notes, "binary systemd generator skipped; only text scripts are parsed")
		out.Coverage = cov
		return out, nil
	}

	lineNo := 0
	emitted := 0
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
		if emitted >= maxGeneratorLines {
			cov.Notes = append(cov.Notes, "systemd generator script truncated at 50 command lines")
			break
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		procPath, procName := extractRCLocalExec(trimmed)
		appendWave2Event(&out, cov, wave2Entry{
			kind:       "systemd_generator",
			configFile: configFile,
			modulePath: procPath,
			command:    trimmed,
			directive:  "generator_command",
			trigger:    genName,
			claimNote:  claimNote,
			procPath:   procPath,
			procName:   procName,
			lineNo:     lineNo,
		})
		emitted++

		if err == io.EOF {
			break
		}
	}

	out.Coverage = cov
	return out, nil
}

// ---------- 11. SSH rc parser (/etc/ssh/sshrc, */.ssh/rc) ----------

func parseSSHRC(r io.Reader, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult
	rd := bufio.NewReaderSize(r, 32<<10)

	configFile := normalizeConfigPath(sourcePath)
	user := inferPersistenceUser(sourcePath)
	const claimNote = "Static SSH rc script snapshot; records commands configured to run on SSH login before shell startup, not installation or execution timestamps."

	lineNo := 0
	emitted := 0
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
		if emitted >= maxSSHRCLines {
			cov.Notes = append(cov.Notes, "SSH rc script truncated at 50 command lines")
			break
		}
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}

		procPath, procName := extractRCLocalExec(trimmed)
		appendWave2Event(&out, cov, wave2Entry{
			kind:       "ssh_rc",
			configFile: configFile,
			modulePath: procPath,
			command:    trimmed,
			directive:  "ssh_rc",
			trigger:    "ssh_login",
			user:       user,
			claimNote:  claimNote,
			procPath:   procPath,
			procName:   procName,
			lineNo:     lineNo,
		})
		emitted++

		if err == io.EOF {
			break
		}
	}

	out.Coverage = cov
	return out, nil
}
