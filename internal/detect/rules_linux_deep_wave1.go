package detect

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Linux Deep Forensics Wave 1 (L4) local event type constants matching the
// shared parser/ingestion contract byte-for-byte so internal/detect remains
// decoupled from parser packages.
const (
	eventLinuxPasswdEntry    = "linux_passwd_entry"
	eventLinuxShadowPosture  = "linux_shadow_posture"
	eventLinuxGroupEntry     = "linux_group_entry"
	eventLinuxSudoersRule    = "linux_sudoers_rule"
	eventLinuxSSHDConfig     = "linux_sshd_config"
	eventLinuxExt4Capability = "linux_ext4_capability"
	eventLinuxInodeAnomaly   = "linux_inode_anomaly"
)

func linuxDeepWave1Rules() []Rule {
	return []Rule{
		linuxUID0BackdoorAccount{},
		linuxShadowPostureAnomaly{},
		linuxSudoersDangerousRule{},
		linuxSSHDBackdoorConfig{},
		linuxExt4HiddenFileCapability{},
		linuxExt4OutOfSequenceInode{},
		linuxBTMPBruteforceBurst{},
	}
}

func linuxWave1HostKey(e model.Event) string {
	h := strings.ToLower(strings.TrimSpace(e.Host))
	if h == "" {
		return "\x00" + e.CollectionID
	}
	return h
}

func isLinuxWave1True(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), "true")
}

func sanitizeTimestampMeta(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || strings.HasPrefix(s, "0001-01-01") {
		return ""
	}
	return s
}

// ---------- 1. Linux UID 0 Backdoor Account ----------

type linuxUID0BackdoorAccount struct{}

func (linuxUID0BackdoorAccount) ID() string { return "linux-uid0-backdoor-account" }

func (linuxUID0BackdoorAccount) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxPasswdEntry}}
}

func (r linuxUID0BackdoorAccount) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventLinuxPasswdEntry) {
		username := strings.TrimSpace(firstNonEmptyStr(e.Extra["username"], e.User))
		userLower := strings.ToLower(username)
		if userLower == "" || userLower == "root" || userLower == "toor" {
			continue
		}
		uid := strings.TrimSpace(e.Extra["uid"])
		if uid != "0" && !isLinuxWave1True(e.Extra["is_uid0"]) {
			continue
		}

		cfg := strings.TrimSpace(firstNonEmptyStr(e.Extra["config_file"], e.FilePath, "/etc/passwd"))
		shell := strings.TrimSpace(e.Extra["shell"])
		homeDir := strings.TrimSpace(e.Extra["home_dir"])
		gid := strings.TrimSpace(e.Extra["gid"])

		title := fmt.Sprintf("Non-root Linux account %q assigned UID 0 (root equivalent)", username)
		desc := fmt.Sprintf(
			"Host %q%s contains account %q in %s with UID 0 (GID %s, home %q, shell %q, interactive_shell=%s). "+
				"Any non-root account with UID 0 receives unrestricted superuser privileges equivalent to root, "+
				"a classic Linux persistence and backdoor account indicator.",
			orUnknown(e.Host), formatEventSpan(e, e), username, clipText(cmdsem.Redact(cfg), 160),
			orUnknown(gid), clipText(cmdsem.Redact(orUnknown(homeDir)), 120),
			clipText(cmdsem.Redact(orUnknown(shell)), 120), orUnknown(e.Extra["interactive_shell"]),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1136.001", "T1098"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. Linux Shadow Password Posture Anomaly ----------

type linuxShadowPostureAnomaly struct{}

func (linuxShadowPostureAnomaly) ID() string { return "linux-shadow-posture-anomaly" }

func (linuxShadowPostureAnomaly) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxShadowPosture, eventLinuxPasswdEntry}}
}

var linuxShadowServiceAccounts = map[string]bool{
	"www-data":        true,
	"apache":          true,
	"nginx":           true,
	"mysql":           true,
	"mariadb":         true,
	"postgres":        true,
	"nobody":          true,
	"daemon":          true,
	"bin":             true,
	"sys":             true,
	"sync":            true,
	"mail":            true,
	"proxy":           true,
	"backup":          true,
	"list":            true,
	"irc":             true,
	"gnats":           true,
	"sshd":            true,
	"systemd-network": true,
	"messagebus":      true,
}

func (r linuxShadowPostureAnomaly) Evaluate(events []model.Event) []model.Finding {
	type acctKey struct {
		caseID, host, colID, user string
	}
	passwdByAcct := map[acctKey]model.Event{}
	for _, pe := range byType(events, eventLinuxPasswdEntry) {
		u := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(pe.Extra["username"], pe.User)))
		if u == "" {
			continue
		}
		k := acctKey{
			caseID: pe.CaseID,
			host:   linuxWave1HostKey(pe),
			colID:  pe.CollectionID,
			user:   u,
		}
		if _, exists := passwdByAcct[k]; !exists {
			passwdByAcct[k] = pe
		}
	}

	var out []model.Finding
	for _, e := range byType(events, eventLinuxShadowPosture) {
		username := strings.TrimSpace(firstNonEmptyStr(e.Extra["username"], e.User))
		userLower := strings.ToLower(username)
		if userLower == "" {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(e.Extra["password_status"]))
		if status == "locked" || status == "disabled" {
			continue
		}
		scheme := strings.ToLower(strings.TrimSpace(e.Extra["hash_scheme"]))

		pw, hasPasswd := passwdByAcct[acctKey{
			caseID: e.CaseID,
			host:   linuxWave1HostKey(e),
			colID:  e.CollectionID,
			user:   userLower,
		}]
		interactiveShell := hasPasswd && isLinuxWave1True(pw.Extra["interactive_shell"])

		var reasons []string
		if status == "empty" {
			reasons = append(reasons, "empty password field permitting passwordless authentication")
		}
		if status == "hashed" && (scheme == "des" || scheme == "md5") {
			reasons = append(reasons, fmt.Sprintf("legacy weak password hash scheme (%s)", scheme))
		}
		if status == "hashed" && linuxShadowServiceAccounts[userLower] {
			if interactiveShell {
				reasons = append(reasons, "system service account has an active password hash paired with an interactive login shell")
			} else {
				reasons = append(reasons, "system service account has an active password hash")
			}
		}
		if len(reasons) == 0 {
			continue
		}

		cfg := strings.TrimSpace(firstNonEmptyStr(e.Extra["config_file"], e.FilePath, "/etc/shadow"))
		supporting := []model.Event{e}
		passwdDetail := ""
		if hasPasswd {
			supporting = append(supporting, pw)
			passwdDetail = fmt.Sprintf(" Matching passwd entry lists shell %q (interactive_shell=%s).",
				clipText(cmdsem.Redact(orUnknown(pw.Extra["shell"])), 120),
				orUnknown(pw.Extra["interactive_shell"]))
		}

		title := fmt.Sprintf("Linux shadow password posture anomaly for account %q", username)
		desc := fmt.Sprintf(
			"Host %q%s reported shadow posture anomaly in %s for account %q (password_status=%s, hash_scheme=%s): %s.%s "+
				"Shadow password hashes were redacted at read time and are never recorded in findings.",
			orUnknown(e.Host), formatEventSpan(e, e), clipText(cmdsem.Redact(cfg), 160),
			username, orUnknown(status), orUnknown(scheme),
			strings.Join(reasons, "; "), passwdDetail,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1078", "T1098"}, supporting,
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. Linux Dangerous Sudoers Rule ----------

type linuxSudoersDangerousRule struct{}

func (linuxSudoersDangerousRule) ID() string { return "linux-sudoers-dangerous-rule" }

func (linuxSudoersDangerousRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxSudoersRule}}
}

var linuxCloudDefaultUsers = map[string]bool{
	"ubuntu":               true,
	"ec2-user":             true,
	"admin":                true,
	"azureuser":            true,
	"centos":               true,
	"rocky":                true,
	"almalinux":            true,
	"opc":                  true,
	"ec2-instance-connect": true,
}

var linuxSudoersServiceAccounts = map[string]bool{
	"www-data": true,
	"nginx":    true,
	"apache":   true,
	"httpd":    true,
	"mysql":    true,
	"mariadb":  true,
	"postgres": true,
	"nobody":   true,
	"daemon":   true,
	"tomcat":   true,
	"redis":    true,
	"mongo":    true,
	"mongodb":  true,
	"mail":     true,
	"sshd":     true,
	"bin":      true,
	"sys":      true,
}

var linuxSudoersGTFOBinsExact = map[string]string{
	"bash":      "bash",
	"sh":        "sh",
	"dash":      "sh",
	"zsh":       "sh",
	"ksh":       "sh",
	"ash":       "sh",
	"python":    "python",
	"python2":   "python",
	"python3":   "python",
	"perl":      "perl",
	"vim":       "vim",
	"vi":        "vim",
	"nvim":      "vim",
	"vim.basic": "vim",
	"vim.tiny":  "vim",
	"find":      "find",
	"awk":       "awk",
	"gawk":      "awk",
	"mawk":      "awk",
	"nawk":      "awk",
	"env":       "env",
	"tar":       "tar",
	"nc":        "nc",
	"ncat":      "nc",
	"netcat":    "nc",
	"socat":     "socat",
	"chmod":     "chmod",
	"chown":     "chown",
}

var (
	sudoersVersionedPythonRe = regexp.MustCompile(`^python(?:2|3)?(?:\.[0-9]+)+$`)
	sudoersVersionedPerlRe   = regexp.MustCompile(`^perl[0-9]+(?:\.[0-9]+)*$`)
	sudoersTagPrefixRe       = regexp.MustCompile(`^[A-Z_]+:\s*`)
)

func isCloudInitSudoersFile(cfg string) bool {
	lower := strings.ToLower(strings.TrimSpace(cfg))
	return strings.Contains(lower, "90-cloud-init-users") || strings.Contains(lower, "waagent")
}

func isSudoersAllCommand(commands string) bool {
	for _, entry := range strings.Split(commands, ",") {
		s := strings.TrimSpace(entry)
		for sudoersTagPrefixRe.MatchString(s) {
			s = strings.TrimSpace(sudoersTagPrefixRe.ReplaceAllString(s, ""))
		}
		if strings.HasPrefix(s, "!") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) > 0 && strings.EqualFold(fields[0], "ALL") {
			return true
		}
	}
	return false
}

func findSudoersGTFOBins(commands string) []string {
	matched := map[string]bool{}
	for _, entry := range strings.Split(commands, ",") {
		s := strings.TrimSpace(entry)
		for sudoersTagPrefixRe.MatchString(s) {
			s = strings.TrimSpace(sudoersTagPrefixRe.ReplaceAllString(s, ""))
		}
		if s == "" || strings.HasPrefix(s, "!") {
			continue
		}
		fields := strings.Fields(s)
		if len(fields) == 0 {
			continue
		}
		base := strings.ToLower(lastPathToken(strings.Trim(fields[0], `"'`)))
		if canonical, ok := linuxSudoersGTFOBinsExact[base]; ok {
			matched[canonical] = true
			continue
		}
		if sudoersVersionedPythonRe.MatchString(base) {
			matched["python"] = true
			continue
		}
		if sudoersVersionedPerlRe.MatchString(base) {
			matched["perl"] = true
		}
	}
	return sortedKeys(matched)
}

func (r linuxSudoersDangerousRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventLinuxSudoersRule) {
		principal := strings.TrimSpace(firstNonEmptyStr(e.Extra["principal"], e.User))
		principalLower := strings.ToLower(principal)
		if principalLower == "" || strings.HasPrefix(principalLower, "#") || strings.HasPrefix(principalLower, "defaults") {
			continue
		}
		if principalLower == "root" || principalLower == "%root" {
			continue
		}

		cfg := strings.TrimSpace(firstNonEmptyStr(e.Extra["config_file"], e.FilePath, "/etc/sudoers"))
		tags := strings.TrimSpace(e.Extra["tags"])
		commands := strings.TrimSpace(e.Extra["commands"])
		runas := strings.TrimSpace(e.Extra["runas"])

		nopasswd := isLinuxWave1True(e.Extra["nopasswd"]) || strings.Contains(strings.ToUpper(tags), "NOPASSWD")
		allCmds := isLinuxWave1True(e.Extra["all_commands"]) || isSudoersAllCommand(commands)
		gtfoBins := findSudoersGTFOBins(commands)

		barePrincipal := strings.TrimPrefix(principalLower, "%")
		isServiceAcct := linuxSudoersServiceAccounts[barePrincipal]
		isWildcardAll := principalLower == "all"

		// Enterprise anti-FP: skip default cloud-init / waagent provisioning rules for known cloud admin users.
		if !isServiceAcct && !isWildcardAll && isCloudInitSudoersFile(cfg) && linuxCloudDefaultUsers[principalLower] {
			continue
		}

		var reasons []string
		if isWildcardAll && (nopasswd || allCmds || len(gtfoBins) > 0 || commands != "") {
			reasons = append(reasons, "wildcard ALL principal grants sudo privileges to every local account")
		}
		if isServiceAcct && (nopasswd || allCmds || len(gtfoBins) > 0) {
			reasons = append(reasons, fmt.Sprintf("service account %q granted elevated sudo privileges", principal))
		}
		if nopasswd && allCmds {
			reasons = append(reasons, "unrestricted passwordless sudo execution (NOPASSWD: ALL)")
		}
		if len(gtfoBins) > 0 {
			qual := "GTFOBins-capable executable(s)"
			if nopasswd {
				qual = "passwordless GTFOBins-capable executable(s)"
			}
			reasons = append(reasons, fmt.Sprintf("%s permitted via sudo: %s", qual, strings.Join(gtfoBins, ", ")))
		}
		if len(reasons) == 0 {
			continue
		}

		title := fmt.Sprintf("Dangerous Linux sudoers rule for principal %q", principal)
		desc := fmt.Sprintf(
			"Host %q%s defines a high-risk sudoers rule in %s for principal %q (runas=%s, nopasswd=%t, all_commands=%t): %s. "+
				"Commands: %s. Overly permissive or GTFOBins sudoers entries enable immediate privilege escalation to root.",
			orUnknown(e.Host), formatEventSpan(e, e), clipText(cmdsem.Redact(cfg), 160),
			principal, orUnknown(runas), nopasswd, allCmds,
			strings.Join(reasons, "; "), clipText(cmdsem.Redact(orUnknown(commands)), 240),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1548.003"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 4. Linux SSHD Backdoor or Dangerous Configuration ----------

type linuxSSHDBackdoorConfig struct{}

func (linuxSSHDBackdoorConfig) ID() string { return "linux-sshd-backdoor-config" }

func (linuxSSHDBackdoorConfig) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxSSHDConfig}}
}

var sshdAllowlistedAuthorizedKeysCommands = map[string]bool{
	"/usr/bin/sss_ssh_authorizedkeys":                         true,
	"/usr/sbin/sss_ssh_authorizedkeys":                        true,
	"/opt/aws/bin/eic_run_authorized_keys":                    true,
	"/usr/share/ec2-instance-connect/eic_run_authorized_keys": true,
	"/usr/bin/google_authorized_keys":                         true,
	"/usr/bin/google_authorized_keys_sk":                      true,
}

var sshdSuspiciousCmdScriptRe = regexp.MustCompile(`(?i)(?:\.(?:sh|py|pl|rb|php)\b|(?:^|[\s/'"=])(?:ba|da|a|z|k)?sh\b|(?:^|[\s/'"=])(?:python(?:2|3)?(?:\.[0-9]+)?|perl|ruby|php|curl|wget|nc|ncat|netcat|socat)\b|[;|` + "`" + `&]|\$\()`)

func isSuspiciousAuthorizedKeysCommand(val string) (bool, string) {
	fields := strings.Fields(val)
	if len(fields) == 0 {
		return false, ""
	}
	exe := strings.Trim(fields[0], `"'`)
	exeLower := strings.ToLower(exe)

	// Allowlist verified cloud/LDAP helpers when no shell metacharacters are chained.
	if sshdAllowlistedAuthorizedKeysCommands[exeLower] && !strings.ContainsAny(val, ";|`&<>") && !strings.Contains(val, "$(") {
		return false, ""
	}

	for _, prefix := range []string{"/tmp/", "/dev/shm/", "/var/tmp/", "/home/", "/root/"} {
		if strings.HasPrefix(exeLower, prefix) || strings.Contains(strings.ToLower(val), " "+prefix) {
			return true, fmt.Sprintf("AuthorizedKeysCommand points to user-writable or temporary path (%s)", prefix)
		}
	}
	if strings.Contains(exeLower, "/.") {
		return true, "AuthorizedKeysCommand references a hidden dot-prefixed path"
	}
	if sshdSuspiciousCmdScriptRe.MatchString(val) {
		return true, "AuthorizedKeysCommand invokes a shell script, scripting interpreter, or network download tool"
	}
	return false, ""
}

func isSuspiciousAuthorizedKeysFile(val string) (bool, string) {
	for _, tok := range strings.Fields(val) {
		p := strings.Trim(tok, `"'`)
		pLower := strings.ToLower(p)
		if pLower == "" || pLower == "none" {
			continue
		}
		for _, prefix := range []string{"/tmp/", "/dev/shm/", "/var/tmp/"} {
			if strings.HasPrefix(pLower, prefix) {
				return true, fmt.Sprintf("AuthorizedKeysFile references temporary directory (%s)", prefix)
			}
		}
		if strings.HasPrefix(pLower, "/etc/") && strings.Contains(pLower, "/.") {
			return true, "AuthorizedKeysFile references a hidden path under /etc/"
		}
		// An absolute AuthorizedKeysFile without per-user expansion (%u or %h)
		// acts as a global key file authenticating every account on the host.
		if strings.HasPrefix(p, "/") && !strings.Contains(p, "%u") && !strings.Contains(p, "%h") {
			return true, "AuthorizedKeysFile specifies a global static key file without per-user (%u/%h) scoping"
		}
	}
	return false, ""
}

func (r linuxSSHDBackdoorConfig) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventLinuxSSHDConfig) {
		directive := strings.TrimSpace(e.Extra["directive"])
		dirLower := strings.ToLower(directive)
		value := strings.TrimSpace(e.Extra["value"])
		valLower := strings.ToLower(value)
		matchBlock := strings.TrimSpace(e.Extra["match_block"])
		cfg := strings.TrimSpace(firstNonEmptyStr(e.Extra["config_file"], e.FilePath, "/etc/ssh/sshd_config"))

		if dirLower == "" || valLower == "" || valLower == "none" {
			continue
		}

		var sev, reason string
		switch dirLower {
		case "authorizedkeyscommand":
			if ok, why := isSuspiciousAuthorizedKeysCommand(value); ok {
				sev = model.SeverityCritical
				reason = why
			}
		case "permitemptypasswords":
			if valLower == "yes" {
				sev = model.SeverityCritical
				reason = "PermitEmptyPasswords yes permits SSH authentication without a password"
			}
		case "authorizedkeysfile":
			if ok, why := isSuspiciousAuthorizedKeysFile(value); ok {
				sev = model.SeverityHigh
				reason = why
			}
		case "permitrootlogin":
			mbLower := strings.ToLower(matchBlock)
			isUnrestricted := mbLower == "" || mbLower == "all" || mbLower == "match all"
			if valLower == "yes" && isUnrestricted {
				sev = model.SeverityHigh
				reason = "PermitRootLogin yes permits direct password-based SSH login as root in unrestricted sshd configuration"
			}
		}

		if sev == "" {
			continue
		}

		matchDetail := ""
		if matchBlock != "" {
			matchDetail = fmt.Sprintf(" (match_block=%q)", clipText(cmdsem.Redact(matchBlock), 120))
		}

		title := fmt.Sprintf("Suspicious SSH daemon configuration: %s", directive)
		desc := fmt.Sprintf(
			"Host %q%s configures %q in %s%s: %s. Directive value: %s. "+
				"Backdoored or weakened OpenSSH directives provide covert persistent remote access.",
			orUnknown(e.Host), formatEventSpan(e, e), directive, clipText(cmdsem.Redact(cfg), 160),
			matchDetail, reason, clipText(cmdsem.Redact(value), 240),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			[]string{"T1098.004", "T1546"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 5. Linux ext4 Hidden / Dangerous File Capability ----------

type linuxExt4HiddenFileCapability struct{}

func (linuxExt4HiddenFileCapability) ID() string { return "linux-ext4-hidden-file-capability" }

func (linuxExt4HiddenFileCapability) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxExt4Capability}}
}

var dangerousExt4Capabilities = map[string]bool{
	"cap_setuid":          true,
	"cap_setgid":          true,
	"cap_dac_override":    true,
	"cap_dac_read_search": true,
	"cap_sys_admin":       true,
	"cap_sys_ptrace":      true,
	"cap_sys_module":      true,
	"cap_bpf":             true,
	"cap_chown":           true,
	"cap_fowner":          true,
}

var ext4CapNetOnlyAllowlist = map[string]bool{
	"/usr/bin/ping":                 true,
	"/bin/ping":                     true,
	"/usr/bin/arping":               true,
	"/bin/arping":                   true,
	"/usr/bin/mtr-packet":           true,
	"/usr/bin/gnome-keyring-daemon": true,
	"/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper": true,
	"/usr/sbin/tcpdump": true,
	"/usr/bin/tcpdump":  true,
}

var ext4NeverAllowlistInterpreterRe = regexp.MustCompile(`^(?:python(?:2|3)?(?:\.[0-9]+)*|perl[0-9.]*|ruby[0-9.]*|vim(?:\.[a-z0-9]+)?|vi|nvim|tar|find|node|nodejs|bash|sh|dash|zsh|ksh|ash|php[0-9.]*|lua[0-9.]*|awk|gawk|mawk|env|nc|ncat|netcat|socat|busybox|gdb|strace)$`)

func parseExt4CapabilityTokens(raw string) []string {
	seen := map[string]bool{}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	for _, f := range fields {
		tok := strings.ToLower(strings.TrimSpace(f))
		if idx := strings.IndexAny(tok, "=+-"); idx >= 0 {
			tok = tok[:idx]
		}
		if tok != "" {
			seen[tok] = true
		}
	}
	return sortedKeys(seen)
}

func isAllowlistedExt4CapabilityBinary(filePath string, allCaps, dangerousCaps []string) bool {
	norm := strings.ToLower(strings.TrimSpace(filePath))
	if norm == "" {
		return false
	}
	for _, prefix := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/home/", "/root/"} {
		if strings.HasPrefix(norm, prefix) {
			return false
		}
	}
	base := strings.ToLower(lastPathToken(norm))
	if ext4NeverAllowlistInterpreterRe.MatchString(base) {
		return false
	}

	// Standard uidmap package binaries carry strictly cap_setuid (newuidmap) or cap_setgid (newgidmap).
	if (norm == "/usr/bin/newuidmap" || norm == "/bin/newuidmap") && len(dangerousCaps) == 1 && dangerousCaps[0] == "cap_setuid" {
		return true
	}
	if (norm == "/usr/bin/newgidmap" || norm == "/bin/newgidmap") && len(dangerousCaps) == 1 && dangerousCaps[0] == "cap_setgid" {
		return true
	}

	// Standard network/helper binaries are only allowlisted when carrying non-dangerous net/ipc caps.
	if ext4CapNetOnlyAllowlist[norm] && len(dangerousCaps) == 0 {
		for _, c := range allCaps {
			if c != "cap_net_raw" && c != "cap_net_admin" && c != "cap_net_bind_service" && c != "cap_ipc_lock" {
				return false
			}
		}
		return true
	}
	return false
}

func (r linuxExt4HiddenFileCapability) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventLinuxExt4Capability) {
		rawCaps := strings.TrimSpace(e.Extra["capabilities"])
		if rawCaps == "" {
			continue
		}
		allCaps := parseExt4CapabilityTokens(rawCaps)
		var dangerous []string
		for _, c := range allCaps {
			if dangerousExt4Capabilities[c] {
				dangerous = append(dangerous, c)
			}
		}
		if len(dangerous) == 0 {
			continue
		}

		filePath := strings.TrimSpace(firstNonEmptyStr(e.Extra["file_path"], e.FilePath))
		if isAllowlistedExt4CapabilityBinary(filePath, allCaps, dangerous) {
			continue
		}

		inode := strings.TrimSpace(e.Extra["inode"])
		capVer := strings.TrimSpace(e.Extra["cap_version"])
		rootID := strings.TrimSpace(e.Extra["rootid"])
		selinux := strings.TrimSpace(e.Extra["selinux_context"])

		var meta []string
		if inode != "" {
			meta = append(meta, "inode="+inode)
		}
		if capVer != "" {
			meta = append(meta, "cap_version="+capVer)
		}
		if rootID != "" {
			meta = append(meta, "rootid="+rootID)
		}
		if selinux != "" {
			meta = append(meta, "selinux_context="+clipText(cmdsem.Redact(selinux), 80))
		}
		metaStr := ""
		if len(meta) > 0 {
			metaStr = " (" + strings.Join(meta, ", ") + ")"
		}

		title := fmt.Sprintf("Dangerous ext4 file capability on %s", orUnknown(lastPathToken(filePath)))
		desc := fmt.Sprintf(
			"Host %q%s carries dangerous POSIX file capability xattr(s) [%s] on %q%s. "+
				"Raw capability set: %s. Non-standard binaries or interpreters granted privilege-escalation capabilities "+
				"bypass traditional setuid audits and provide stealthy root escalation.",
			orUnknown(e.Host), formatEventSpan(e, e), strings.Join(dangerous, ", "),
			clipText(cmdsem.Redact(orUnknown(filePath)), 200), metaStr,
			clipText(cmdsem.Redact(rawCaps), 200),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1548.001"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 6. Linux ext4 Out-of-Sequence System Binary Inode ----------

type linuxExt4OutOfSequenceInode struct{}

func (linuxExt4OutOfSequenceInode) ID() string { return "linux-ext4-out-of-sequence-inode" }

func (linuxExt4OutOfSequenceInode) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxInodeAnomaly}}
}

const ext4InodeAnomalyMinDelta int64 = 1000

func isLinuxSystemBinaryDir(dir, filePath string) bool {
	check := func(p string) bool {
		norm := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(p)), "/")
		if norm == "" {
			return false
		}
		for _, sysDir := range []string{"/bin", "/sbin", "/usr/bin", "/usr/sbin", "/lib", "/lib64", "/usr/lib", "/usr/lib64"} {
			if norm == sysDir || strings.HasPrefix(norm, sysDir+"/") {
				return true
			}
		}
		return false
	}
	if check(dir) {
		return true
	}
	if filePath != "" {
		return check(path.Dir(filePath))
	}
	return false
}

func (r linuxExt4OutOfSequenceInode) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventLinuxInodeAnomaly) {
		filePath := strings.TrimSpace(firstNonEmptyStr(e.Extra["file_path"], e.FilePath))
		dir := strings.TrimSpace(e.Extra["directory"])
		if dir == "" && filePath != "" {
			dir = path.Dir(filePath)
		}
		timestomp := isLinuxWave1True(e.Extra["timestomp_suspect"])
		delta, err := strconv.ParseInt(strings.TrimSpace(e.Extra["inode_delta"]), 10, 64)
		hasLargeDelta := err == nil && delta >= ext4InodeAnomalyMinDelta && isLinuxSystemBinaryDir(dir, filePath)

		if !timestomp && !hasLargeDelta {
			continue
		}

		inode := strings.TrimSpace(e.Extra["inode"])
		median := strings.TrimSpace(e.Extra["dir_median_inode"])
		deltaStr := strings.TrimSpace(e.Extra["inode_delta"])
		mtime := sanitizeTimestampMeta(e.Extra["mtime"])
		ctime := sanitizeTimestampMeta(e.Extra["ctime"])

		var reasons []string
		if hasLargeDelta {
			reasons = append(reasons, fmt.Sprintf("inode %s jumps +%s above directory median %s in system directory %s",
				orUnknown(inode), orUnknown(deltaStr), orUnknown(median), clipText(cmdsem.Redact(orUnknown(dir)), 120)))
		} else if inode != "" || median != "" {
			reasons = append(reasons, fmt.Sprintf("inode %s deviates from directory median %s (delta %s)",
				orUnknown(inode), orUnknown(median), orUnknown(deltaStr)))
		}
		if timestomp {
			if mtime != "" && ctime != "" {
				reasons = append(reasons, fmt.Sprintf("timestomping suspected due to mtime (%s) vs ctime (%s) discrepancy", mtime, ctime))
			} else {
				reasons = append(reasons, "timestomping suspected based on ext4 mtime/ctime discrepancy")
			}
		} else if mtime != "" && ctime != "" {
			reasons = append(reasons, fmt.Sprintf("recorded mtime=%s, ctime=%s", mtime, ctime))
		}

		title := fmt.Sprintf("Out-of-sequence ext4 inode for %s", orUnknown(lastPathToken(filePath)))
		desc := fmt.Sprintf(
			"Host %q%s detected an ext4 inode anomaly on %q: %s. "+
				"System binaries installed together share tightly clustered inode numbers; a large positive inode jump "+
				"or backdated mtime relative to ctime strongly indicates binary replacement, trojanization, or timestomping.",
			orUnknown(e.Host), formatEventSpan(e, e), clipText(cmdsem.Redact(orUnknown(filePath)), 200),
			strings.Join(reasons, "; "),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1070.006", "T1036"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 7. Linux btmp Brute-Force Burst ----------

type linuxBTMPBruteforceBurst struct{}

func (linuxBTMPBruteforceBurst) ID() string { return "linux-btmp-bruteforce-burst" }

func (linuxBTMPBruteforceBurst) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLogonFailure, model.EventLogonSuccess}}
}

const (
	btmpBurstWindow         = 10 * time.Minute
	btmpBurstMinFailures    = 10
	btmpBurstHighFailures   = 50
	btmpSuccessFollowWindow = 30 * time.Minute
)

func btmpSourceIP(e model.Event) string {
	return strings.TrimSpace(firstNonEmptyStr(e.NetworkSource, e.Extra["source_ip"], e.Extra["rhost"]))
}

func (r linuxBTMPBruteforceBurst) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct {
		caseID, hostKey, srcIP string
	}
	failures := map[groupKey][]model.Event{}
	successes := map[groupKey][]model.Event{}

	for _, e := range events {
		if e.Timestamp.IsZero() {
			continue
		}
		srcIP := btmpSourceIP(e)
		if srcIP == "" {
			continue
		}
		k := groupKey{
			caseID:  e.CaseID,
			hostKey: linuxWave1HostKey(e),
			srcIP:   srcIP,
		}
		switch e.EventType {
		case model.EventLogonFailure:
			if strings.EqualFold(strings.TrimSpace(e.Extra["login_source"]), "btmp") {
				failures[k] = append(failures[k], e)
			}
		case model.EventLogonSuccess:
			successes[k] = append(successes[k], e)
		}
	}

	keys := make([]groupKey, 0, len(failures))
	for k, list := range failures {
		if len(list) >= btmpBurstMinFailures {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.hostKey != b.hostKey {
			return a.hostKey < b.hostKey
		}
		return a.srcIP < b.srcIP
	})

	sortEventsByTimeID := func(list []model.Event) {
		sort.SliceStable(list, func(i, j int) bool {
			if !list[i].Timestamp.Equal(list[j].Timestamp) {
				return list[i].Timestamp.Before(list[j].Timestamp)
			}
			return list[i].ID < list[j].ID
		})
	}

	var out []model.Finding
	for _, k := range keys {
		fails := failures[k]
		sortEventsByTimeID(fails)
		succs := successes[k]
		sortEventsByTimeID(succs)

		for i := 0; i < len(fails); {
			j := i
			for j < len(fails) && fails[j].Timestamp.Sub(fails[i].Timestamp) <= btmpBurstWindow {
				j++
			}
			if j-i < btmpBurstMinFailures {
				i++
				continue
			}

			// Select the peak 10-minute window overlapping this burst so a continuous
			// ramp-up is captured cleanly without splitting into duplicate findings.
			bestI, bestJ := i, j
			for cand := i + 1; cand < j; cand++ {
				end := bestJ
				if end < cand {
					end = cand
				}
				for end < len(fails) && fails[end].Timestamp.Sub(fails[cand].Timestamp) <= btmpBurstWindow {
					end++
				}
				if end-cand > bestJ-bestI {
					bestI, bestJ = cand, end
				}
			}

			burst := fails[bestI:bestJ]
			burstFirst := burst[0].Timestamp
			burstLast := burst[len(burst)-1].Timestamp

			// Look for a matching logon success from the same source IP on the same host
			// during or within 30 minutes after the burst.
			var matchedSuccess *model.Event
			for idx := range succs {
				s := succs[idx]
				if !s.Timestamp.Before(burstFirst) && s.Timestamp.Sub(burstLast) <= btmpSuccessFollowWindow {
					matchedSuccess = &succs[idx]
					break
				}
			}

			sev := model.SeverityMedium
			var escReasons []string
			if len(burst) >= btmpBurstHighFailures {
				sev = model.SeverityHigh
				escReasons = append(escReasons, fmt.Sprintf("high-volume burst (%d >= %d failed logins)", len(burst), btmpBurstHighFailures))
			}
			if matchedSuccess != nil {
				sev = model.SeverityHigh
				escReasons = append(escReasons, fmt.Sprintf("matching successful logon for %q at %s within 30 minutes",
					orUnknown(matchedSuccess.User), fmtTime(matchedSuccess.Timestamp)))
			}

			usersSet := map[string]bool{}
			for _, fe := range burst {
				if u := strings.TrimSpace(fe.User); u != "" {
					usersSet[u] = true
				}
			}
			users := sortedKeys(usersSet)
			if len(users) > 8 {
				users = append(users[:8], fmt.Sprintf("(+%d more)", len(users)-8))
			}
			usersDesc := "unknown"
			if len(users) > 0 {
				usersDesc = strings.Join(users, ", ")
			}

			supporting := capEvents(burst)
			if matchedSuccess != nil {
				supporting = append(supporting, *matchedSuccess)
			}

			hostDisplay := orUnknown(burst[0].Host)
			title := fmt.Sprintf("Linux btmp brute-force burst: %d failed logins from %s", len(burst), k.srcIP)
			escText := ""
			if len(escReasons) > 0 {
				escText = " Escalated to HIGH severity: " + strings.Join(escReasons, "; ") + "."
			}
			desc := fmt.Sprintf(
				"Host %q recorded %d failed authentication attempts in /var/log/btmp from %s between %s and %s "+
					"(within a 10-minute window) targeting account(s): %s.%s",
				hostDisplay, len(burst), k.srcIP, fmtTime(burstFirst), fmtTime(burstLast),
				clipText(cmdsem.Redact(usersDesc), 200), escText,
			)

			out = append(out, newFinding(
				k.caseID, r.ID(), title,
				sev, model.ConfidenceHigh, desc,
				[]string{"T1110.001"}, supporting,
			))

			i = bestJ
		}
	}
	sortFindingsDeterministic(out)
	return out
}
