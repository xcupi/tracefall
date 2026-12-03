package linuxpersist

import (
	"io"
	"path"
	"regexp"
	"strconv"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// canonicalAPTHookDirectives maps lowercased APT/DPkg hook directive paths
// (with trailing "::" stripped) to their canonical directive names.
var canonicalAPTHookDirectives = map[string]string{
	"dpkg::post-invoke":                 "DPkg::Post-Invoke",
	"dpkg::pre-invoke":                  "DPkg::Pre-Invoke",
	"dpkg::post-invoke-success":         "DPkg::Post-Invoke-Success",
	"dpkg::pre-install-pkgs":            "DPkg::Pre-Install-Pkgs",
	"apt::update::post-invoke":          "APT::Update::Post-Invoke",
	"apt::update::post-invoke-success":  "APT::Update::Post-Invoke-Success",
	"apt::update::pre-invoke":           "APT::Update::Pre-Invoke",
}

var (
	aptHookDirectiveSniffRe = regexp.MustCompile(`(?i)\b(?:dpkg::(?:post-invoke|pre-invoke|post-invoke-success|pre-install-pkgs)|apt::update::(?:post-invoke-success|post-invoke|pre-invoke))(?:::)?\s*(?:\{|")`)

	aptShellExecRe     = regexp.MustCompile(`(?i)(?:^|[\s;&|('"` + "`" + `])(?:(?:/usr)?/bin/)?(?:ba|da|z|k)?sh\s+-[a-zA-Z]*[ci]\b`)
	aptNohupSetsidRe   = regexp.MustCompile(`(?i)(?:^|[\s;&|('"` + "`" + `])(?:(?:/usr)?/bin/)?(?:nohup|setsid)\b`)
	aptDevNullBgRe     = regexp.MustCompile(`(?i)/dev/null\s*2>&1\s*&`)
	aptBackgroundAmpRe = regexp.MustCompile(`(?:^|[^&>])&\s*(?:['";}]|$)`)
	aptNetToolRe       = regexp.MustCompile(`(?i)(?:^|[\s;&|('"` + "`" + `])(?:(?:/usr)?/bin/)?(?:curl|wget|nc|ncat|netcat|socat)\b`)
	aptDevTCPRedirRe   = regexp.MustCompile(`/dev/(?:tcp|udp)/`)
	aptScriptInterpRe  = regexp.MustCompile(`(?i)(?:^|[\s;&|('"` + "`" + `])(?:(?:/usr)?/bin/)?(?:python[23]?(?:\.[0-9]+)?|perl|ruby|php)\b`)
	aptStagingPathRe   = regexp.MustCompile(`(?:/tmp/|/dev/shm/|/var/tmp/)`)
	aptSystemBinPathRe = regexp.MustCompile(`(?:^|[\s;&|('"` + "`" + `=])(/(?:usr/(?:local/)?)?s?bin/([A-Za-z0-9._+-]+))`)

	standardUbuntuAPTHookBins = map[string]bool{
		"test":                    true,
		"touch":                   true,
		"rm":                      true,
		"mkdir":                   true,
		"true":                    true,
		"false":                   true,
		"echo":                    true,
		"cat":                     true,
		"grep":                    true,
		"sed":                     true,
		"awk":                     true,
		"find":                    true,
		"xargs":                   true,
		"chmod":                   true,
		"chown":                   true,
		"systemctl":               true,
		"service":                 true,
		"invoke-rc.d":             true,
		"dbus-send":               true,
		"gdbus":                   true,
		"appstreamcli":            true,
		"etckeeper":               true,
		"needrestart":             true,
		"snap":                    true,
		"snapd":                   true,
		"unattended-upgrade":      true,
		"unattended-upgrades":     true,
		"mandb":                   true,
		"fc-cache":                true,
		"update-desktop-database": true,
		"update-mime-database":    true,
		"update-icon-caches":      true,
		"update-initramfs":        true,
		"update-grub":             true,
		"update-ca-certificates":  true,
		"update-notifier":         true,
		"deb-systemd-helper":      true,
		"deb-systemd-invoke":      true,
		"localepurge":             true,
		"debsums":                 true,
		"rkhunter":                true,
		"aide":                    true,
		"popularity-contest":      true,
		"how-can-i-help":          true,
		"command-not-found":       true,
		"cnf-update-db":           true,
		"packagekit":              true,
		"pkcon":                   true,
		"systemd-tmpfiles":        true,
		"ldconfig":                true,
	}

	standardUbuntuAPTHookBinPrefixes = []string{
		"dpkg",
		"apt",
		"update-notifier",
		"appstream",
		"dbus",
		"packagekit",
		"snap",
		"unattended-upgrade",
	}
)

// looksLikeAPTHookConfig reports whether header contains an APT/DPkg invoke
// hook directive outside comments.
func looksLikeAPTHookConfig(header []byte) bool {
	if len(header) == 0 {
		return false
	}
	lower := strings.ToLower(string(header))
	if !strings.Contains(lower, "invoke") && !strings.Contains(lower, "pre-install-pkgs") {
		return false
	}
	stripped := stripAPTComments(string(header))
	if aptHookDirectiveSniffRe.MatchString(stripped) {
		return true
	}
	return len(extractAPTHooks(stripped)) > 0
}

type aptTokenKind int

const (
	tokWord aptTokenKind = iota
	tokString
	tokLBrace
	tokRBrace
	tokSemi
)

type aptToken struct {
	kind aptTokenKind
	val  string
	line int
}

type aptHookRecord struct {
	directive string
	command   string
	lineNo    int
}

// stripAPTComments removes //, #, and /* ... */ comments outside double quotes
// while preserving newlines so line numbers stay accurate.
func stripAPTComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	inQuote := false
	for i := 0; i < n; i++ {
		c := src[i]
		if inQuote {
			b.WriteByte(c)
			if c == '\\' && i+1 < n {
				i++
				b.WriteByte(src[i])
				continue
			}
			if c == '"' {
				inQuote = false
			}
			continue
		}
		if c == '"' {
			inQuote = true
			b.WriteByte(c)
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '/' {
			for i < n && src[i] != '\n' {
				i++
			}
			if i < n && src[i] == '\n' {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '#' {
			for i < n && src[i] != '\n' {
				i++
			}
			if i < n && src[i] == '\n' {
				b.WriteByte('\n')
			}
			continue
		}
		if c == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				if src[i] == '\n' {
					b.WriteByte('\n')
				}
				i++
			}
			if i+1 < n {
				i++ // skip '/'
			}
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func tokenizeAPTConfig(src string) []aptToken {
	clean := stripAPTComments(strings.TrimPrefix(src, "\xef\xbb\xbf"))
	var toks []aptToken
	line := 1
	n := len(clean)
	for i := 0; i < n; {
		c := clean[i]
		switch c {
		case ' ', '\t', '\r':
			i++
		case '\n':
			line++
			i++
		case '{':
			toks = append(toks, aptToken{kind: tokLBrace, val: "{", line: line})
			i++
		case '}':
			toks = append(toks, aptToken{kind: tokRBrace, val: "}", line: line})
			i++
		case ';':
			toks = append(toks, aptToken{kind: tokSemi, val: ";", line: line})
			i++
		case '"':
			startLine := line
			i++ // skip opening quote
			var sb strings.Builder
			for i < n {
				ch := clean[i]
				if ch == '\\' && i+1 < n {
					next := clean[i+1]
					switch next {
					case '"', '\\':
						sb.WriteByte(next)
					case 'n':
						sb.WriteByte('\n')
					case 't':
						sb.WriteByte('\t')
					default:
						sb.WriteByte('\\')
						sb.WriteByte(next)
					}
					if next == '\n' {
						line++
					}
					i += 2
					continue
				}
				if ch == '"' {
					i++
					break
				}
				if ch == '\n' {
					line++
				}
				sb.WriteByte(ch)
				i++
			}
			toks = append(toks, aptToken{kind: tokString, val: sb.String(), line: startLine})
		default:
			startLine := line
			start := i
			for i < n {
				ch := clean[i]
				if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' || ch == '{' || ch == '}' || ch == ';' || ch == '"' {
					break
				}
				i++
			}
			toks = append(toks, aptToken{kind: tokWord, val: clean[start:i], line: startLine})
		}
	}
	return toks
}

func canonicalHookDirective(scopeStack []string, name string) (string, bool) {
	parts := make([]string, 0, len(scopeStack)+1)
	for _, s := range scopeStack {
		s = strings.Trim(s, ":")
		if s != "" {
			parts = append(parts, s)
		}
	}
	name = strings.Trim(name, ":")
	if name != "" {
		parts = append(parts, name)
	}
	joined := strings.ToLower(strings.Join(parts, "::"))
	canon, ok := canonicalAPTHookDirectives[joined]
	return canon, ok
}

// extractAPTHooks parses tokenized apt.conf content and returns all hook
// commands declared under recognized DPkg/APT invoke directives.
func extractAPTHooks(src string) []aptHookRecord {
	toks := tokenizeAPTConfig(src)
	var hooks []aptHookRecord
	var scope []string

	i := 0
	for i < len(toks) {
		tk := toks[i]
		switch tk.kind {
		case tokSemi:
			i++
		case tokRBrace:
			if len(scope) > 0 {
				scope = scope[:len(scope)-1]
			}
			i++
		case tokWord:
			name := tk.val
			i++
			if i >= len(toks) {
				break
			}
			next := toks[i]
			switch next.kind {
			case tokLBrace:
				// Check if this block itself is a hook directive (e.g. DPkg::Post-Invoke { "cmd"; };).
				if canon, ok := canonicalHookDirective(scope, name); ok {
					i++ // consume '{'
					depth := 1
					for i < len(toks) && depth > 0 {
						switch toks[i].kind {
						case tokLBrace:
							depth++
						case tokRBrace:
							depth--
						case tokString:
							if depth == 1 {
								cmd := strings.TrimSpace(toks[i].val)
								if cmd != "" {
									hooks = append(hooks, aptHookRecord{
										directive: canon,
										command:   cmd,
										lineNo:    toks[i].line,
									})
								}
							}
						}
						i++
					}
				} else {
					// Nested scope (e.g. DPkg { Post-Invoke { ... }; };).
					scope = append(scope, strings.Trim(name, ":"))
					i++ // consume '{'
				}
			case tokString:
				// Single-line form: Directive "cmd"; or Directive:: "cmd";
				if canon, ok := canonicalHookDirective(scope, name); ok {
					cmd := strings.TrimSpace(next.val)
					if cmd != "" {
						hooks = append(hooks, aptHookRecord{
							directive: canon,
							command:   cmd,
							lineNo:    next.line,
						})
					}
				}
				i++
			default:
				// Other APT setting (e.g. key value;), advance past optional value.
				if next.kind == tokWord {
					i++
				}
			}
		default:
			i++
		}
	}
	return hooks
}

func isStandardUbuntuAPTHookBin(binName string) bool {
	lower := strings.ToLower(binName)
	if standardUbuntuAPTHookBins[lower] {
		return true
	}
	for _, pref := range standardUbuntuAPTHookBinPrefixes {
		if strings.HasPrefix(lower, pref) {
			return true
		}
	}
	return false
}

// assessAPTHookSuspicious evaluates an APT hook command for persistence/abuse
// indicators while avoiding false positives on standard Ubuntu APT helpers.
func assessAPTHookSuspicious(cmd string) (bool, []string) {
	var reasons []string
	add := func(r string) {
		for _, existing := range reasons {
			if existing == r {
				return
			}
		}
		reasons = append(reasons, r)
	}

	if aptShellExecRe.MatchString(cmd) {
		add("shell_exec")
	}
	if aptNohupSetsidRe.MatchString(cmd) {
		add("nohup_background")
	}
	if aptDevNullBgRe.MatchString(cmd) || aptBackgroundAmpRe.MatchString(cmd) {
		add("background_exec")
	}
	if aptNetToolRe.MatchString(cmd) || aptDevTCPRedirRe.MatchString(cmd) {
		add("network_tool")
	}
	if aptScriptInterpRe.MatchString(cmd) {
		add("script_interpreter")
	}
	if aptStagingPathRe.MatchString(cmd) {
		add("staging_path")
	}

	for _, m := range aptSystemBinPathRe.FindAllStringSubmatch(cmd, -1) {
		if len(m) < 3 {
			continue
		}
		binName := m[2]
		if !isStandardUbuntuAPTHookBin(binName) {
			add("unrecognized_binary:" + m[1])
		}
	}

	return len(reasons) > 0, reasons
}

func extractAPTHookExec(cmd string) (procPath, procName string) {
	fields := strings.Fields(cmd)
	for _, f := range fields {
		tok := strings.Trim(f, `"'();`)
		if tok == "" {
			continue
		}
		if eq := strings.IndexByte(tok, '='); eq > 0 && !strings.Contains(tok[:eq], "/") {
			continue
		}
		return tok, path.Base(tok)
	}
	return "", ""
}

func parseAPTHookConfig(r io.Reader, sourcePath string) (parsers.ParseResult, error) {
	cov := &model.ParseCoverage{}
	var out parsers.ParseResult

	data, err := io.ReadAll(io.LimitReader(r, maxFileBytes+1))
	if err != nil {
		cov.RecordsFailed++
		out.Coverage = cov
		return out, err
	}
	if len(data) > maxFileBytes {
		return parsers.ParseResult{}, ErrTooLarge
	}

	configFile := normalizeConfigPath(sourcePath)
	const claimNote = "Static APT configuration snapshot; records configured APT/DPkg hook command, not installation or execution timestamps."

	hooks := extractAPTHooks(string(data))
	lineCounts := make(map[int]int, len(hooks))
	for _, h := range hooks {
		if len(out.Events) >= maxEvents {
			cov.LimitReached = true
			break
		}
		lineCounts[h.lineNo]++
		ref := "line:" + strconv.Itoa(h.lineNo)
		if lineCounts[h.lineNo] > 1 {
			ref = ref + ":" + strconv.Itoa(lineCounts[h.lineNo])
		}

		procPath, procName := extractAPTHookExec(h.command)
		extraKV := map[string]string{
			"persistence_type":   "apt_hook",
			"apt_hook_directive": h.directive,
			"source_path":        configFile,
		}
		if suspicious, reasons := assessAPTHookSuspicious(h.command); suspicious {
			extraKV["suspicious_apt_hook"] = "true"
			extraKV["suspicious_apt_hook_reasons"] = strings.Join(reasons, ",")
		}

		appendWave2Event(&out, cov, wave2Entry{
			kind:       "apt_hook",
			configFile: configFile,
			command:    h.command,
			directive:  h.directive,
			trigger:    h.directive,
			user:       "root",
			claimNote:  claimNote,
			procPath:   procPath,
			procName:   procName,
			lineNo:     h.lineNo,
			ref:        ref,
			extraKV:    extraKV,
		})
	}

	out.Coverage = cov
	return out, nil
}
