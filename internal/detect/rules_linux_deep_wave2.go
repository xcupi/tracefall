package detect

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Linux Deep Forensics Wave 2 (L8) local event type constants matching the
// shared parser/ingestion contract byte-for-byte so internal/detect remains
// decoupled from parser packages.
const (
	eventLinuxPersistenceEntry = "linux_persistence_entry"
	eventLinuxAuditTTY         = "linux_audit_tty"
	eventLinuxAuditKernel      = "linux_audit_kernel"
)

func linuxDeepWave2Rules() []Rule {
	return []Rule{
		linuxPAMBackdoorPersistence{},
		linuxUdevOrLDPreloadPersistence{},
		linuxShellProfilePersistence{},
		linuxAuditdTTYSuspiciousInput{},
		linuxLogTamperingOrDevNullSymlink{},
		linuxSUIDOrDevHiddenFile{},
	}
}

func linuxWave2HostKey(e model.Event) string {
	h := strings.ToLower(strings.TrimSpace(e.Host))
	if h == "" {
		return "\x00" + e.CollectionID
	}
	return h
}

func normalizeLinuxWave2Path(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	if strings.HasPrefix(s, "/") {
		return path.Clean(s)
	}
	return path.Clean(s)
}

func hasAntiForensicFlag(raw, target string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '|'
	}) {
		if strings.EqualFold(strings.TrimSpace(part), target) {
			return true
		}
	}
	return false
}

func formatWave2GroupSpan(evs []model.Event) string {
	var first, last model.Event
	for _, e := range evs {
		if e.Timestamp.IsZero() {
			continue
		}
		if first.Timestamp.IsZero() || e.Timestamp.Before(first.Timestamp) {
			first = e
		}
		if last.Timestamp.IsZero() || e.Timestamp.After(last.Timestamp) {
			last = e
		}
	}
	if !first.Timestamp.IsZero() {
		return formatEventSpan(first, last)
	}
	if len(evs) > 0 {
		return formatEventSpan(evs[0], evs[len(evs)-1])
	}
	return ""
}

func sortWave2EventsDeterministic(evs []model.Event) {
	sort.SliceStable(evs, func(i, j int) bool {
		ti, tj := evs[i].Timestamp, evs[j].Timestamp
		if !ti.Equal(tj) {
			if ti.IsZero() {
				return false
			}
			if tj.IsZero() {
				return true
			}
			return ti.Before(tj)
		}
		return evs[i].ID < evs[j].ID
	})
}

// ---------- 1. Linux PAM Backdoor Persistence ----------

type linuxPAMBackdoorPersistence struct{}

func (linuxPAMBackdoorPersistence) ID() string { return "linux-pam-backdoor-persistence" }

func (linuxPAMBackdoorPersistence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxPersistenceEntry}}
}

var standardPAMSecurityDirs = []string{
	"/lib/security/",
	"/lib64/security/",
	"/lib/x86_64-linux-gnu/security/",
	"/lib/aarch64-linux-gnu/security/",
	"/usr/lib/security/",
	"/usr/lib64/security/",
	"/usr/lib/x86_64-linux-gnu/security/",
	"/usr/lib/aarch64-linux-gnu/security/",
}

func isStandardPAMModulePath(raw string) bool {
	s := strings.TrimSpace(raw)
	if !strings.HasPrefix(s, "/") {
		return true
	}
	cleaned := path.Clean(s)
	for _, prefix := range standardPAMSecurityDirs {
		if strings.HasPrefix(cleaned, prefix) {
			return true
		}
	}
	return false
}

func (r linuxPAMBackdoorPersistence) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventLinuxPersistenceEntry) {
		if !strings.EqualFold(strings.TrimSpace(e.Extra["persistence_kind"]), "pam") {
			continue
		}
		modulePath := strings.TrimSpace(firstNonEmptyStr(e.Extra["module_path"], e.FilePath))
		if modulePath == "" {
			continue
		}
		isPamExec := strings.Contains(strings.ToLower(modulePath), "pam_exec.so")
		isNonStdAbs := strings.HasPrefix(modulePath, "/") && !isStandardPAMModulePath(modulePath)
		if !isPamExec && !isNonStdAbs {
			continue
		}

		var reasons []string
		if isPamExec {
			reasons = append(reasons, "invokes pam_exec.so to execute an external command during authentication")
		}
		if isNonStdAbs {
			reasons = append(reasons, "loads a PAM shared object from an absolute path outside standard system security directories")
		}

		cfg := strings.TrimSpace(firstNonEmptyStr(e.Extra["config_file"], e.FilePath, "/etc/pam.d"))
		directive := strings.TrimSpace(e.Extra["directive"])
		cmd := strings.TrimSpace(firstNonEmptyStr(e.Extra["command"], e.CommandLine))

		extraDetail := ""
		if directive != "" {
			extraDetail += fmt.Sprintf(" Directive: %q.", clipText(cmdsem.Redact(directive), 120))
		}
		if cmd != "" {
			extraDetail += fmt.Sprintf(" Command: %q.", clipText(cmdsem.Redact(cmd), 200))
		}

		title := fmt.Sprintf("Suspicious Linux PAM persistence module %s", orUnknown(lastPathToken(modulePath)))
		desc := fmt.Sprintf(
			"Host %q%s contains a suspicious PAM configuration entry in %s referencing %q (%s).%s "+
				"Malicious PAM modules and pam_exec.so hooks can harvest plaintext credentials or grant backdoor authentication.",
			orUnknown(e.Host), formatEventSpan(e, e),
			clipText(cmdsem.Redact(cfg), 160),
			clipText(cmdsem.Redact(modulePath), 180),
			strings.Join(reasons, "; "),
			extraDetail,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1556.003"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. Linux Udev, LD_PRELOAD, Xinetd, or Systemd Generator Persistence ----------

type linuxUdevOrLDPreloadPersistence struct{}

func (linuxUdevOrLDPreloadPersistence) ID() string { return "linux-udev-or-ldpreload-persistence" }

func (linuxUdevOrLDPreloadPersistence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxPersistenceEntry}}
}

var (
	wave2ShellExecRe   = regexp.MustCompile(`(?i)(?:^|[\s"'=;&|(])(?:/(?:usr/)?bin/)?(?:ba|da|a|z|k)?sh\b`)
	wave2DownloaderRe  = regexp.MustCompile(`(?i)(?:^|[\s"'=;&|(])(?:/(?:usr/(?:local/)?)?s?bin/)?(?:curl|wget|fetch|tftp)\b`)
	wave2NetUtilRe     = regexp.MustCompile(`(?i)(?:^|[\s"'=;&|(])(?:/(?:usr/(?:local/)?)?s?bin/)?(?:nc|ncat|netcat|socat)\b`)
	wave2DevTCPRe      = regexp.MustCompile(`(?i)/dev/(?:tcp|udp)/`)
	wave2ScriptLangRe  = regexp.MustCompile(`(?i)(?:^|[\s"'=;&|(])(?:/(?:usr/(?:local/)?)?s?bin/)?(?:python(?:2|3)?(?:\.[0-9]+)?|perl|ruby|php|lua|node)\b`)
	wave2TempOrHomeRe  = regexp.MustCompile(`(?i)(?:^|[\s"'=:(])(?:/tmp/|/var/tmp/|/dev/shm/|/home/)`)
	wave2Base64Re      = regexp.MustCompile(`(?i)(?:^|[\s"'=;&|(])(?:/(?:usr/(?:local/)?)?s?bin/)?base64\b`)
	wave2MkfifoRe      = regexp.MustCompile(`(?i)(?:^|[\s"'=;&|(])(?:/(?:usr/(?:local/)?)?s?bin/)?mkfifo\b`)
	wave2StdLDConfDirs = []string{
		"/lib",
		"/lib64",
		"/usr/lib",
		"/usr/lib64",
		"/usr/local/lib",
		"/usr/local/lib64",
	}
)

func matchSuspiciousPersistenceCommand(cmd string) []string {
	var hits []string
	if wave2ShellExecRe.MatchString(cmd) {
		hits = append(hits, "shell interpreter")
	}
	if wave2DownloaderRe.MatchString(cmd) {
		hits = append(hits, "network downloader")
	}
	if wave2NetUtilRe.MatchString(cmd) || wave2DevTCPRe.MatchString(cmd) || wave2MkfifoRe.MatchString(cmd) {
		hits = append(hits, "network/reverse-shell utility")
	}
	if wave2ScriptLangRe.MatchString(cmd) {
		hits = append(hits, "scripting interpreter")
	}
	if wave2TempOrHomeRe.MatchString(cmd) {
		hits = append(hits, "temporary or user-writable path")
	}
	if wave2Base64Re.MatchString(cmd) {
		hits = append(hits, "base64 decoding")
	}
	return hits
}

func isStandardLDConfDir(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "/") {
		return false
	}
	cleaned := path.Clean(s)
	for _, std := range wave2StdLDConfDirs {
		if cleaned == std || strings.HasPrefix(cleaned, std+"/") {
			return true
		}
	}
	return false
}

func isStandardUdevHelperPrefix(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	firstTok := strings.Fields(trimmed)[0]
	firstTok = strings.Trim(firstTok, `"'`)
	switch firstTok {
	case "/sbin/modprobe", "/usr/sbin/modprobe", "modprobe",
		"/bin/systemd-escape", "/usr/bin/systemd-escape",
		"/bin/systemd-run", "/usr/bin/systemd-run":
		return true
	}
	return strings.HasPrefix(firstTok, "/lib/udev/") || strings.HasPrefix(firstTok, "/usr/lib/udev/")
}

var (
	wave2VendorUdevMaliciousRe = regexp.MustCompile(`(?i)(?:/tmp/|/var/tmp/|/dev/shm/|/home/|/dev/(?:tcp|udp)/|\b(?:curl|wget|fetch|tftp|nc|ncat|netcat|socat|python(?:2|3)?(?:\.[0-9]+)?|perl|ruby|php|lua|node|base64|mkfifo|crontab)\b|\bbash\s+-c\b|https?://|/root/|authorized_keys)`)
	wave2VTEMaliciousRe        = regexp.MustCompile(`(?i)(?:/tmp/|/var/tmp/|/dev/shm/|/dev/(?:tcp|udp)/|\b(?:curl|wget|nc|ncat|netcat|socat|python(?:2|3)?(?:\.[0-9]+)?|perl|ruby|php|base64|mkfifo|nohup|chmod)\b|https?://)`)
)

func isStockVendorUdevFilename(base string) bool {
	if strings.HasPrefix(base, "56-hpmud") ||
		strings.HasPrefix(base, "70-libfprint-2") ||
		strings.HasPrefix(base, "73-special-net-names") ||
		strings.HasPrefix(base, "84-nm-drivers") {
		return true
	}
	for _, pref := range []string{"60-", "70-", "80-", "90-"} {
		if strings.HasPrefix(base, pref) {
			return true
		}
	}
	return false
}

// isStockVendorUdevRule suppresses package-managed vendor hardware rules under
// /usr/lib/udev/rules.d/ or /lib/udev/rules.d/ when they contain no malicious
// staging, downloader, reverse-shell, bash -c, or interpreter indicators.
// Custom admin/attacker rules in /etc/udev/rules.d/ are never suppressed.
func isStockVendorUdevRule(cfg, cmd string, hits []string) bool {
	normCfg := strings.ToLower(normalizeLinuxWave2Path(cfg))
	if !strings.HasPrefix(normCfg, "/usr/lib/udev/rules.d/") && !strings.HasPrefix(normCfg, "/lib/udev/rules.d/") {
		return false
	}
	if wave2VendorUdevMaliciousRe.MatchString(cmd) {
		return false
	}
	base := path.Base(normCfg)
	if isStockVendorUdevFilename(base) {
		return true
	}
	if len(hits) != 1 || hits[0] != "shell interpreter" {
		return false
	}
	lowCmd := strings.ToLower(cmd)
	for _, bad := range []string{"http://", "https://", "chmod", "chown", "eval", "exec ", "nohup", "crontab", "/etc/", "/root/", "ssh"} {
		if strings.Contains(lowCmd, bad) {
			return false
		}
	}
	return true
}

func (r linuxUdevOrLDPreloadPersistence) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventLinuxPersistenceEntry) {
		kind := strings.ToLower(strings.TrimSpace(e.Extra["persistence_kind"]))
		cfg := strings.TrimSpace(firstNonEmptyStr(e.Extra["config_file"], e.FilePath))
		modPath := strings.TrimSpace(e.Extra["module_path"])
		cmd := strings.TrimSpace(firstNonEmptyStr(e.Extra["command"], e.CommandLine))
		trigger := strings.TrimSpace(e.Extra["trigger"])

		switch kind {
		case "ld_preload":
			target := firstNonEmptyStr(modPath, cmd)
			if target == "" {
				continue
			}
			cfgLower := strings.ToLower(normalizeLinuxWave2Path(cfg))
			isLDConf := strings.Contains(cfgLower, "ld.so.conf")
			if isLDConf && !strings.HasSuffix(cfgLower, "ld.so.preload") && isStandardLDConfDir(target) {
				continue
			}

			reason := "preload shared library registered in /etc/ld.so.preload"
			if isLDConf && !strings.HasSuffix(cfgLower, "ld.so.preload") {
				reason = "non-standard dynamic linker search directory registered in /etc/ld.so.conf.d"
			}
			title := fmt.Sprintf("Linux dynamic linker persistence (%s)", orUnknown(lastPathToken(target)))
			desc := fmt.Sprintf(
				"Host %q%s defines %s via %s targeting %q. "+
					"Dynamic linker hijacking injects attacker-controlled libraries into every dynamically linked process.",
				orUnknown(e.Host), formatEventSpan(e, e),
				reason,
				clipText(cmdsem.Redact(firstNonEmptyStr(cfg, "/etc/ld.so.preload")), 160),
				clipText(cmdsem.Redact(target), 180),
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1574.006"}, []model.Event{e},
			))

		case "udev":
			if cmd == "" {
				continue
			}
			hits := matchSuspiciousPersistenceCommand(cmd)
			if len(hits) == 0 {
				continue
			}
			if isStockVendorUdevRule(cfg, cmd, hits) {
				continue
			}
			// Standard OS udev helpers are only allowed when they do NOT invoke suspicious commands;
			// reaching here means hits > 0, so even wrapped helpers (e.g. systemd-run /bin/bash ...) fire.
			wrappedNote := ""
			if isStandardUdevHelperPrefix(cmd) {
				wrappedNote = " (invoked through an OS udev helper wrapper)"
			}
			triggerNote := ""
			if trigger != "" {
				triggerNote = fmt.Sprintf(" Trigger: %q.", clipText(cmdsem.Redact(trigger), 120))
			}
			title := fmt.Sprintf("Suspicious Linux udev persistence rule in %s", orUnknown(lastPathToken(firstNonEmptyStr(cfg, "udev"))))
			desc := fmt.Sprintf(
				"Host %q%s contains a udev rule in %s executing a suspicious command%s (%s): %q.%s "+
					"Adversaries abuse udev RUN+= rules to maintain root-level event-triggered persistence.",
				orUnknown(e.Host), formatEventSpan(e, e),
				clipText(cmdsem.Redact(firstNonEmptyStr(cfg, "/etc/udev/rules.d")), 160),
				wrappedNote,
				strings.Join(hits, ", "),
				clipText(cmdsem.Redact(cmd), 220),
				triggerNote,
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1546.017"}, []model.Event{e},
			))

		case "xinetd", "systemd_generator":
			combined := strings.TrimSpace(strings.TrimSpace(modPath) + " " + strings.TrimSpace(cmd))
			if combined == "" {
				continue
			}
			hits := matchSuspiciousPersistenceCommand(combined)
			if len(hits) == 0 {
				continue
			}
			label := "xinetd service"
			if kind == "systemd_generator" {
				label = "systemd generator"
			}
			title := fmt.Sprintf("Suspicious Linux %s persistence in %s", label, orUnknown(lastPathToken(firstNonEmptyStr(cfg, kind))))
			desc := fmt.Sprintf(
				"Host %q%s contains a suspicious %s entry in %s invoking %s: %q. "+
					"Malicious %s configurations provide covert root-level persistence on boot or inbound connections.",
				orUnknown(e.Host), formatEventSpan(e, e),
				label,
				clipText(cmdsem.Redact(firstNonEmptyStr(cfg, kind)), 160),
				strings.Join(hits, ", "),
				clipText(cmdsem.Redact(combined), 220),
				label,
			)
			out = append(out, newFinding(
				e.CaseID, r.ID(), title,
				model.SeverityCritical, model.ConfidenceHigh, desc,
				[]string{"T1546.017"}, []model.Event{e},
			))
		}
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. Linux Shell Profile, SSH RC, and SSH Command Persistence ----------

type linuxShellProfilePersistence struct{}

func (linuxShellProfilePersistence) ID() string { return "linux-shell-profile-persistence" }

func (linuxShellProfilePersistence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxPersistenceEntry, model.EventSSHAuthorizedKey}}
}

var (
	wave2SSHRCSuspiciousRe = regexp.MustCompile(`(?i)(?:\b(?:curl|wget|nc|ncat|netcat|socat|python(?:2|3)?|perl|ruby|php|base64|mkfifo|nohup|eval|chmod)\b|/dev/(?:tcp|udp)/|/tmp/|/var/tmp/|/dev/shm/|\b(?:ba|da|a|z|k)?sh\s+-[ic])`)
	wave2XauthBoilerRe     = regexp.MustCompile(`(?i)(?:\bxauth\b|\bread\s+proto\s+cookie\b|\$display\b|\bcut\s+-c1-10\b|\bcut\s+-c11-\b|^\s*(?:fi|else|then)\s*$)`)
	wave2SSHBenignCmdRe    = regexp.MustCompile(`(?i)^(?:/(?:usr/)?(?:s?bin|libexec)/)?(?:rrsync|rsync\s+--server|git-shell|git-upload-pack|git-receive-pack|gitolite-shell|gitlab-shell|gitea\s+serv|internal-sftp|sftp-server|false|nologin)(?:\s|$)`)
	wave2ShellMetaRe       = regexp.MustCompile(`[;&|` + "`" + `]|\$\(`)
)

func isBenignSSHRCLine(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return true
	}
	if wave2SSHRCSuspiciousRe.MatchString(trimmed) {
		return false
	}
	// Standard OpenSSH xauth boilerplate in ~/.ssh/rc or /etc/ssh/sshrc.
	if wave2XauthBoilerRe.MatchString(trimmed) {
		return true
	}
	return false
}

func isBenignSSHForcedCommand(sshCmd string) bool {
	trimmed := strings.TrimSpace(sshCmd)
	if trimmed == "" {
		return true
	}
	lower := strings.ToLower(trimmed)
	if strings.Contains(lower, "please login as the user") {
		return true
	}
	// Plain echo lockout banner without pipes or command substitution.
	if strings.HasPrefix(lower, "echo ") && !strings.Contains(lower, "|") && !strings.Contains(lower, "$(") && !strings.Contains(lower, "`") {
		if len(matchSuspiciousPersistenceCommand(trimmed)) == 0 {
			return true
		}
	}
	// Restricted rsync, git-shell, sftp, or nologin commands without shell metacharacters or suspicious payloads.
	if !wave2ShellMetaRe.MatchString(trimmed) && len(matchSuspiciousPersistenceCommand(trimmed)) == 0 {
		if wave2SSHBenignCmdRe.MatchString(trimmed) {
			return true
		}
		if strings.Contains(lower, "no-port-forwarding") || strings.Contains(lower, "exit 142") {
			return true
		}
	}
	return false
}

func isStockBenignShellProfile(cfg, cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	normCfg := strings.ToLower(normalizeLinuxWave2Path(cfg))
	base := path.Base(normCfg)
	lowCmd := strings.ToLower(trimmed)

	// Stock GNOME VTE working-directory/title integration shipped in /etc/profile.d/vte-2.91.sh (and vte*.sh).
	// Checked before the broad shell-token filter so stock bash/zsh/eval prompt hooks
	// (__vte_osc7, __vte_prompt_command) do not false-positive, while still firing if
	// backdoored with network/temp/interpreter payloads.
	if strings.HasPrefix(normCfg, "/etc/profile.d/") && strings.HasPrefix(base, "vte") && strings.HasSuffix(base, ".sh") {
		if !wave2VTEMaliciousRe.MatchString(trimmed) &&
			(strings.Contains(lowCmd, "__vte_osc7") ||
				strings.Contains(lowCmd, "__vte_prompt_command") ||
				strings.Contains(lowCmd, "__vte_") ||
				strings.Contains(lowCmd, "prompt_command") ||
				strings.Contains(lowCmd, "vte_version")) {
			return true
		}
	}

	if wave2SSHRCSuspiciousRe.MatchString(trimmed) || len(matchSuspiciousPersistenceCommand(trimmed)) > 0 {
		return false
	}
	// Stock Debian/Ubuntu/RHEL terminal window title or history sync snippets in .bashrc / bash.bashrc.
	if base == ".bashrc" || base == "bash.bashrc" || base == "bashrc" {
		if strings.Contains(lowCmd, `\033]0;`) || strings.Contains(lowCmd, `\e]0;`) || strings.Contains(lowCmd, `\x1b]0;`) ||
			strings.Contains(lowCmd, "__vte_prompt_command") || strings.Contains(lowCmd, "history -a") {
			return true
		}
	}
	return false
}

func (r linuxShellProfilePersistence) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding

	for _, e := range byType(events, eventLinuxPersistenceEntry) {
		kind := strings.ToLower(strings.TrimSpace(e.Extra["persistence_kind"]))
		if kind != "shell_profile" && kind != "ssh_rc" {
			continue
		}
		cmd := strings.TrimSpace(firstNonEmptyStr(e.Extra["command"], e.CommandLine, e.Extra["module_path"]))
		if cmd == "" || strings.HasPrefix(cmd, "#") {
			continue
		}
		cfg := strings.TrimSpace(firstNonEmptyStr(e.Extra["config_file"], e.FilePath))
		if kind == "ssh_rc" && isBenignSSHRCLine(cmd) {
			continue
		}
		if kind == "shell_profile" && isStockBenignShellProfile(cfg, cmd) {
			continue
		}
		user := strings.TrimSpace(firstNonEmptyStr(e.Extra["user"], e.User))
		label := "shell initialization profile"
		if kind == "ssh_rc" {
			label = "SSH rc script"
		}

		title := fmt.Sprintf("Suspicious Linux %s persistence in %s", label, orUnknown(lastPathToken(firstNonEmptyStr(cfg, kind))))
		desc := fmt.Sprintf(
			"Host %q%s (account %q) contains a suspicious %s persistence entry in %s: %q. "+
				"Commands planted in shell startup profiles or SSH rc files execute automatically whenever a user establishes an interactive or SSH session.",
			orUnknown(e.Host), formatEventSpan(e, e),
			orUnknown(user),
			label,
			clipText(cmdsem.Redact(firstNonEmptyStr(cfg, kind)), 160),
			clipText(cmdsem.Redact(cmd), 220),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1546.004"}, []model.Event{e},
		))
	}

	for _, e := range byType(events, model.EventSSHAuthorizedKey) {
		sshCmd := strings.TrimSpace(e.Extra["ssh_command"])
		if sshCmd == "" {
			continue
		}
		if isBenignSSHForcedCommand(sshCmd) {
			continue
		}
		hits := matchSuspiciousPersistenceCommand(sshCmd)
		if len(hits) == 0 {
			continue
		}

		cfg := strings.TrimSpace(firstNonEmptyStr(e.FilePath, e.Extra["config_file"], "authorized_keys"))
		user := strings.TrimSpace(firstNonEmptyStr(e.User, e.Extra["user"]))
		title := fmt.Sprintf("Suspicious SSH authorized_keys command option for account %q", orUnknown(user))
		desc := fmt.Sprintf(
			"Host %q%s (account %q) defines a suspicious command= option in %s matching %s: %q. "+
				"Adversaries abuse SSH authorized_keys forced commands to trigger covert shells or payload downloads upon key authentication.",
			orUnknown(e.Host), formatEventSpan(e, e),
			orUnknown(user),
			clipText(cmdsem.Redact(cfg), 160),
			strings.Join(hits, ", "),
			clipText(cmdsem.Redact(sshCmd), 220),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1546.004"}, []model.Event{e},
		))
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 4. Linux Auditd TTY Suspicious Input ----------

type linuxAuditdTTYSuspiciousInput struct{}

func (linuxAuditdTTYSuspiciousInput) ID() string { return "linux-auditd-tty-suspicious-input" }

func (linuxAuditdTTYSuspiciousInput) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxAuditTTY}}
}

var (
	ttyDownloadCradleRe = regexp.MustCompile(`(?i)(?:\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:ba|da|a|z|k)?sh\b|(?:/(?:usr/)?bin/)?(?:ba|da|a|z|k)?sh\s+(?:-[a-z]+\s+)*<\(\s*(?:curl|wget)\b)`)
	ttyRevShellRe       = regexp.MustCompile(`(?i)(?:/dev/(?:tcp|udp)/|\b(?:nc|ncat|netcat)\b[^\n;&|]*\s-[a-zA-Z]*[ec]\b|\bsocat\s+|\bmkfifo\b)`)
	ttyCredTheftRe      = regexp.MustCompile(`(?i)(?:(?:^|[\s"'=:/])/etc/g?shadow\b|(?:^|[\s"'=/])id_(?:rsa|dsa|ecdsa|ed25519)(?:$|[\s"'&;|<>])|169\.254\.169\.254|/latest/meta-data\b|metadata\.google\.internal\b|\bimds\b)`)
	ttyPrivEscPersistRe = regexp.MustCompile(`(?i)(?:\bsetcap\s+|\bchmod\b[^\n;&|]*\s(?:[ugoa]*\+s|[246][0-7]{3})\b|ld\.so\.preload\b|\bvisudo\b|\busermod\b[^\n;&|]*\s-(?:[a-zA-Z]*a[a-zA-Z]*G|G)\s+[^\n;&|]*\b(?:sudo|wheel|root|admin|docker)\b)`)
	ttyLogClearRe       = regexp.MustCompile(`(?i)(?:\brm\b[^\n;&|]*/var/log\b|>\s*/var/log\b|\btruncate\b[^\n;&|]*/var/log\b|\bshred\s+|\bhistory\s+-[a-zA-Z]*c\b|\bunset\s+[^\n;&|]*\bHISTFILE\b|\bHIST(?:FILE=/dev/null|SIZE=0|FILESIZE=0)\b)`)
)

func classifyAuditTTYInput(input string) []string {
	var cats []string
	if ttyDownloadCradleRe.MatchString(input) {
		cats = append(cats, "download cradle")
	}
	if ttyRevShellRe.MatchString(input) {
		cats = append(cats, "reverse shell / socket relay")
	}
	if ttyCredTheftRe.MatchString(input) {
		cats = append(cats, "credential or cloud IMDS access")
	}
	if ttyPrivEscPersistRe.MatchString(input) {
		cats = append(cats, "privilege escalation or persistence")
	}
	if ttyLogClearRe.MatchString(input) {
		cats = append(cats, "log or history clearing")
	}
	return cats
}

func (r linuxAuditdTTYSuspiciousInput) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventLinuxAuditTTY) {
		input := strings.TrimSpace(firstNonEmptyStr(e.Extra["tty_input"], e.CommandLine))
		if input == "" {
			continue
		}
		cats := classifyAuditTTYInput(input)
		if len(cats) == 0 {
			continue
		}

		comm := strings.TrimSpace(firstNonEmptyStr(e.Extra["comm"], e.ProcessName))
		auid := strings.TrimSpace(e.Extra["auid"])
		uid := strings.TrimSpace(e.Extra["uid"])
		ses := strings.TrimSpace(e.Extra["ses"])

		title := fmt.Sprintf("Suspicious auditd TTY keystroke activity (%s)", cats[0])
		desc := fmt.Sprintf(
			"Host %q%s recorded high-signal interactive TTY input via Linux auditd (comm=%q, auid=%s, uid=%s, ses=%s) matching %s: %q.",
			orUnknown(e.Host), formatEventSpan(e, e),
			orUnknown(comm), orUnknown(auid), orUnknown(uid), orUnknown(ses),
			strings.Join(cats, "; "),
			clipText(cmdsem.Redact(input), 240),
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1059.004"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 5. Linux Log Tampering, /dev/null Symlink, or Audit Disruption ----------

type linuxLogTamperingOrDevNullSymlink struct{}

func (linuxLogTamperingOrDevNullSymlink) ID() string {
	return "linux-log-tampering-or-devnull-symlink"
}

func (linuxLogTamperingOrDevNullSymlink) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventFilesystemCreated,
		model.EventFilesystemModified,
		model.EventFilesystemChanged,
		model.EventFilesystemAccessed,
		eventLinuxAuditKernel,
	}}
}

var criticalLoggingServices = map[string]bool{
	"auditd":           true,
	"rsyslog":          true,
	"syslog-ng":        true,
	"systemd-journald": true,
}

func normalizeSystemdUnit(raw string) string {
	u := strings.ToLower(strings.TrimSpace(raw))
	u = strings.TrimSuffix(u, ".service")
	return u
}

func (r linuxLogTamperingOrDevNullSymlink) Evaluate(events []model.Event) []model.Finding {
	type fileGroupKey struct {
		caseID, hostKey, filePath string
	}
	type fileGroup struct {
		displayPath string
		events      []model.Event
		reasons     map[string]bool
		eventTypes  map[string]bool
		symlinkDest string
	}

	fsGroups := map[fileGroupKey]*fileGroup{}
	// Track rotated log siblings (e.g. /var/log/btmp.1, /var/log/wtmp.1.gz, /var/log/btmp-20260101)
	// so fresh 0-byte log files created by logrotate are not misclassified as attacker log wiping.
	type hostPathKey struct{ caseID, hostKey, basePath string }
	rotatedSiblings := map[hostPathKey][]time.Time{}
	var out []model.Finding

	rotatedBasePath := func(normPath string) (string, bool) {
		low := strings.ToLower(normPath)
		if !strings.HasPrefix(low, "/var/log/") {
			return "", false
		}
		for _, suf := range []string{".1", ".0", ".1.gz", ".0.gz", ".1.xz", ".1.bz2", ".old"} {
			if strings.HasSuffix(low, suf) {
				return normPath[:len(normPath)-len(suf)], true
			}
		}
		// Date-stamped logrotate sibling: /var/log/btmp-20260101(.gz)
		trim := strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(low, ".gz"), ".xz"), ".bz2")
		if idx := strings.LastIndexByte(trim, '-'); idx > len("/var/log/") {
			suffix := trim[idx+1:]
			if len(suffix) == 8 {
				allDigits := true
				for i := 0; i < len(suffix); i++ {
					if suffix[i] < '0' || suffix[i] > '9' {
						allDigits = false
						break
					}
				}
				if allDigits {
					return normPath[:idx], true
				}
			}
		}
		return "", false
	}

	for _, e := range events {
		switch e.EventType {
		case model.EventFilesystemCreated, model.EventFilesystemModified,
			model.EventFilesystemChanged, model.EventFilesystemAccessed:
			rawPath := strings.TrimSpace(firstNonEmptyStr(e.FilePath, e.Extra["file_path"]))
			normPath := normalizeLinuxWave2Path(rawPath)
			if base, ok := rotatedBasePath(normPath); ok && !e.Timestamp.IsZero() {
				hk := hostPathKey{caseID: e.CaseID, hostKey: linuxWave2HostKey(e), basePath: strings.ToLower(base)}
				rotatedSiblings[hk] = append(rotatedSiblings[hk], e.Timestamp)
			}
			flagsRaw := e.Extra["anti_forensic_flag"]
			symTarget := strings.TrimSpace(e.Extra["symlink_target"])

			isDevNullFlag := hasAntiForensicFlag(flagsRaw, "log_devnull_symlink")
			isZeroedFlag := hasAntiForensicFlag(flagsRaw, "zeroed_log_file")
			isVarLogDevNull := strings.EqualFold(symTarget, "/dev/null") &&
				strings.HasPrefix(strings.ToLower(normPath), "/var/log/")

			if !isDevNullFlag && !isZeroedFlag && !isVarLogDevNull {
				continue
			}

			keyPath := normPath
			if keyPath == "" {
				keyPath = "\x00" + e.ID
			}
			k := fileGroupKey{
				caseID:   e.CaseID,
				hostKey:  linuxWave2HostKey(e),
				filePath: keyPath,
			}
			g := fsGroups[k]
			if g == nil {
				g = &fileGroup{
					displayPath: firstNonEmptyStr(normPath, rawPath),
					reasons:     map[string]bool{},
					eventTypes:  map[string]bool{},
				}
				fsGroups[k] = g
			}
			g.events = append(g.events, e)
			g.eventTypes[e.EventType] = true
			if isDevNullFlag || isVarLogDevNull {
				g.reasons["log file symlinked to /dev/null"] = true
			}
			if isZeroedFlag {
				g.reasons["zeroed/truncated log file"] = true
			}
			if symTarget != "" && g.symlinkDest == "" {
				g.symlinkDest = symTarget
			}

		case eventLinuxAuditKernel:
			auditType := strings.ToUpper(strings.TrimSpace(e.Extra["audit_type"]))
			switch auditType {
			case "SERVICE_STOP":
				unit := strings.TrimSpace(e.Extra["unit"])
				if !criticalLoggingServices[normalizeSystemdUnit(unit)] {
					continue
				}
				title := fmt.Sprintf("Linux logging/audit service stopped (%s)", unit)
				desc := fmt.Sprintf(
					"Host %q%s recorded an auditd SERVICE_STOP event for critical logging service %q (auid=%s, uid=%s, comm=%q, res=%s). "+
						"Stopping audit or syslog daemons impairs forensic visibility and is a strong defense-evasion indicator.",
					orUnknown(e.Host), formatEventSpan(e, e),
					clipText(cmdsem.Redact(unit), 120),
					orUnknown(e.Extra["auid"]), orUnknown(e.Extra["uid"]),
					orUnknown(firstNonEmptyStr(e.Extra["comm"], e.ProcessName)),
					orUnknown(e.Extra["res"]),
				)
				out = append(out, newFinding(
					e.CaseID, r.ID(), title,
					model.SeverityCritical, model.ConfidenceHigh, desc,
					[]string{"T1562.001"}, []model.Event{e},
				))

			case "CONFIG_CHANGE":
				if strings.TrimSpace(e.Extra["audit_enabled"]) != "0" {
					continue
				}
				title := "Linux kernel audit subsystem disabled (audit_enabled=0)"
				desc := fmt.Sprintf(
					"Host %q%s recorded an auditd CONFIG_CHANGE setting audit_enabled=0 (auid=%s, uid=%s, comm=%q, op=%q, res=%s). "+
						"Disabling the kernel audit subsystem blinds syscall and security telemetry.",
					orUnknown(e.Host), formatEventSpan(e, e),
					orUnknown(e.Extra["auid"]), orUnknown(e.Extra["uid"]),
					orUnknown(firstNonEmptyStr(e.Extra["comm"], e.ProcessName)),
					clipText(cmdsem.Redact(orUnknown(e.Extra["op"])), 120),
					orUnknown(e.Extra["res"]),
				)
				out = append(out, newFinding(
					e.CaseID, r.ID(), title,
					model.SeverityCritical, model.ConfidenceHigh, desc,
					[]string{"T1562.001"}, []model.Event{e},
				))
			}
		}
	}

	keys := make([]fileGroupKey, 0, len(fsGroups))
	for k := range fsGroups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.hostKey != b.hostKey {
			return a.hostKey < b.hostKey
		}
		return a.filePath < b.filePath
	})

	for _, k := range keys {
		g := fsGroups[k]
		sortWave2EventsDeterministic(g.events)
		// Suppress benign logrotate rotation: a zeroed-only /var/log/* file (not symlinked to /dev/null)
		// that has a rotated sibling (e.g. btmp.1, wtmp.1) on the same host within ±60 seconds.
		if len(g.reasons) == 1 && g.reasons["zeroed/truncated log file"] {
			// Default stock Ubuntu/Debian hosts often have a 0-byte /var/log/btmp when no
			// failed logins have occurred since install or monthly rotation. Do not flag
			// a zero-byte /var/log/btmp unless evidence shows active truncation or mtime mismatch.
			if strings.EqualFold(k.filePath, "/var/log/btmp") && !hasBTMPActiveTruncationEvidence(g.events) {
				continue
			}
			hk := hostPathKey{caseID: k.caseID, hostKey: k.hostKey, basePath: strings.ToLower(k.filePath)}
			if sibTimes := rotatedSiblings[hk]; len(sibTimes) > 0 {
				isRotated := false
				for _, ev := range g.events {
					if ev.Timestamp.IsZero() {
						continue
					}
					for _, st := range sibTimes {
						d := ev.Timestamp.Sub(st)
						if d < 0 {
							d = -d
						}
						if d <= 60*time.Second {
							isRotated = true
							break
						}
					}
					if isRotated {
						break
					}
				}
				if isRotated {
					continue
				}
			}
		}
		reasons := sortedKeys(g.reasons)
		evTypes := sortedKeys(g.eventTypes)
		first := g.events[0]

		symDetail := ""
		if g.symlinkDest != "" {
			symDetail = fmt.Sprintf(" (symlink_target=%q)", clipText(cmdsem.Redact(g.symlinkDest), 120))
		}

		title := fmt.Sprintf("Linux log tampering detected on %s", orUnknown(lastPathToken(g.displayPath)))
		desc := fmt.Sprintf(
			"Host %q%s exhibits anti-forensic log tampering on %q%s: %s (observed across %d filesystem record(s): %s). "+
				"Redirecting system logs to /dev/null or truncating active log files destroys audit trails.",
			orUnknown(first.Host), formatWave2GroupSpan(g.events),
			clipText(cmdsem.Redact(orUnknown(g.displayPath)), 200),
			symDetail,
			strings.Join(reasons, "; "),
			len(g.events),
			strings.Join(evTypes, ", "),
		)

		out = append(out, newFinding(
			k.caseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1070.002"}, capEvents(g.events),
		))
	}

	sortFindingsDeterministic(out)
	return out
}

// ---------- 6. Linux Suspicious SUID or /dev / Hidden System File ----------

type linuxSUIDOrDevHiddenFile struct{}

func (linuxSUIDOrDevHiddenFile) ID() string { return "linux-suid-or-dev-hidden-file" }

func (linuxSUIDOrDevHiddenFile) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{
		model.EventFilesystemCreated,
		model.EventFilesystemModified,
		model.EventFilesystemChanged,
		model.EventFilesystemAccessed,
	}}
}

var benignDotHiddenSystemBasenames = map[string]bool{
	".gitignore":                        true,
	".gitkeep":                          true,
	".gitattributes":                    true,
	".placeholder":                      true,
	".pwd.lock":                         true,
	".updated":                          true,
	".resolv.conf.systemd-resolved.bak": true,
	".resolv.conf.auto":                 true,
	".build-id":                         true,
}

var benignOpenJDKHiddenBasenames = map[string]bool{
	".java":              true,
	".systemprefs":       true,
	".systemrootmodfile": true,
	".system.lock":       true,
	".jinfo":             true,
}

func hasBTMPActiveTruncationEvidence(events []model.Event) bool {
	parseExtraTS := func(raw string) (time.Time, bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return time.Time{}, false
		}
		if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			return t.UTC(), true
		}
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			return t.UTC(), true
		}
		return time.Time{}, false
	}

	for _, ev := range events {
		if isLinuxWave1True(ev.Extra["truncated"]) ||
			isLinuxWave1True(ev.Extra["active_truncation"]) ||
			hasAntiForensicFlag(ev.Extra["anti_forensic_flag"], "log_truncated") {
			return true
		}
		mtime, hasM := parseExtraTS(ev.Extra["mtime"])
		ctime, hasC := parseExtraTS(ev.Extra["ctime"])
		crtime, hasB := parseExtraTS(ev.Extra["crtime"])

		// Active truncation of an existing btmp file advances mtime well past crtime.
		if hasM && hasB && mtime.After(crtime.Add(60*time.Second)) {
			return true
		}
		// Timestamp mismatch between mtime and ctime (>60s apart).
		if hasM && hasC {
			d := mtime.Sub(ctime)
			if d < 0 {
				d = -d
			}
			if d > 60*time.Second {
				return true
			}
		}
	}
	return false
}

// isLinuxDirectoryMode reports whether a filesystem/inventory event represents
// a directory (e.g. "drwxr-sr-x", "d/drwxr-sr-x"). SGID on a directory is
// standard Unix group inheritance, not an SUID/SGID executable binary.
func isLinuxDirectoryMode(e model.Event) bool {
	ft := strings.ToLower(strings.TrimSpace(e.Extra["file_type"]))
	if ft == "d" || ft == "dir" || ft == "directory" {
		return true
	}
	for _, raw := range []string{e.Extra["mode"], e.Extra["permissions"]} {
		m := strings.ToLower(strings.TrimSpace(raw))
		if m == "" {
			continue
		}
		if strings.HasPrefix(m, "d/") || (len(m) >= 10 && m[0] == 'd') {
			return true
		}
		if slash := strings.IndexByte(m, '/'); slash >= 0 {
			right := m[slash+1:]
			if len(right) >= 10 && right[0] == 'd' {
				return true
			}
		}
	}
	return false
}

func isBenignDotHiddenSystemPath(normPath string) bool {
	low := strings.ToLower(strings.TrimSpace(normPath))
	if low == "" {
		return false
	}
	trimmed := strings.TrimRight(low, "/")
	if strings.HasPrefix(low, "/etc/skel/") ||
		strings.HasPrefix(low, "/usr/lib/libreoffice/share/.registry/") ||
		strings.HasPrefix(low, "/tmp/snap-private-tmp/") ||
		strings.HasPrefix(low, "/etc/.java/.systemprefs/") {
		return true
	}
	// Stock X11/ICE IPC directories under /tmp/ (directory itself) and /tmp/.X*-lock lockfiles.
	// Suspicious archives/binaries placed inside /dev/shm/.X11-unix/ are NEVER allowlisted.
	if trimmed == "/tmp/.ice-unix" || trimmed == "/tmp/.x11-unix" {
		return true
	}
	if path.Dir(trimmed) == "/tmp" {
		base := path.Base(trimmed)
		if strings.HasPrefix(base, ".x") && strings.HasSuffix(base, "-lock") && len(base) > len(".x-lock") {
			return true
		}
	}
	base := path.Base(trimmed)
	// Standard OpenJDK / JVM metadata files (e.g. /usr/lib/jvm/.java-1.11.0-openjdk-amd64.jinfo,
	// /etc/.java/.systemPrefs/.system.lock). Never allowlist under /dev/shm/.
	if !strings.HasPrefix(trimmed, "/dev/shm/") {
		if benignOpenJDKHiddenBasenames[base] || strings.HasPrefix(base, ".java-") || strings.HasSuffix(base, ".jinfo") {
			return true
		}
	}
	return benignDotHiddenSystemBasenames[base]
}

func (r linuxSUIDOrDevHiddenFile) Evaluate(events []model.Event) []model.Finding {
	type fileGroupKey struct {
		caseID, hostKey, filePath string
	}
	type fileGroup struct {
		displayPath string
		events      []model.Event
		flags       map[string]bool
		reasons     map[string]bool
		techs       map[string]bool
		eventTypes  map[string]bool
		isSUID      bool
		isSGID      bool
	}

	groups := map[fileGroupKey]*fileGroup{}
	for _, e := range events {
		switch e.EventType {
		case model.EventFilesystemCreated, model.EventFilesystemModified,
			model.EventFilesystemChanged, model.EventFilesystemAccessed:
		default:
			continue
		}

		flagsRaw := e.Extra["anti_forensic_flag"]
		hasDevFile := hasAntiForensicFlag(flagsRaw, "dev_regular_file")
		hasDotHidden := hasAntiForensicFlag(flagsRaw, "dot_hidden_system_path")
		hasSuspSUID := hasAntiForensicFlag(flagsRaw, "suspicious_suid")
		if !hasDevFile && !hasDotHidden && !hasSuspSUID {
			continue
		}

		rawPath := strings.TrimSpace(firstNonEmptyStr(e.FilePath, e.Extra["file_path"]))
		normPath := normalizeLinuxWave2Path(rawPath)
		// SGID/SUID bit on directories (e.g. drwxr-sr-x) is standard Unix group
		// inheritance, not an SUID/SGID executable binary; also skip allowlisted
		// Ubuntu/Debian helper binaries.
		if hasSuspSUID && (isLinuxDirectoryMode(e) || isAllowlistedLinuxSUIDPath(normPath)) {
			hasSuspSUID = false
		}
		if hasDotHidden && isBenignDotHiddenSystemPath(normPath) {
			hasDotHidden = false
		}
		if !hasDevFile && !hasDotHidden && !hasSuspSUID {
			continue
		}
		keyPath := normPath
		if keyPath == "" {
			keyPath = "\x00" + e.ID
		}
		k := fileGroupKey{
			caseID:   e.CaseID,
			hostKey:  linuxWave2HostKey(e),
			filePath: keyPath,
		}
		g := groups[k]
		if g == nil {
			g = &fileGroup{
				displayPath: firstNonEmptyStr(normPath, rawPath),
				flags:       map[string]bool{},
				reasons:     map[string]bool{},
				techs:       map[string]bool{},
				eventTypes:  map[string]bool{},
			}
			groups[k] = g
		}
		g.events = append(g.events, e)
		g.eventTypes[e.EventType] = true
		if isLinuxWave1True(e.Extra["is_suid"]) {
			g.isSUID = true
		}
		if isLinuxWave1True(e.Extra["is_sgid"]) {
			g.isSGID = true
		}
		if hasDevFile {
			g.flags["dev_regular_file"] = true
			g.reasons["regular file hidden inside /dev device directory"] = true
			g.techs["T1564.001"] = true
		}
		if hasDotHidden {
			g.flags["dot_hidden_system_path"] = true
			g.reasons["dot-hidden file or directory inside a system path"] = true
			g.techs["T1564.001"] = true
		}
		if hasSuspSUID {
			g.flags["suspicious_suid"] = true
			g.reasons["suspicious SUID/SGID binary outside standard OS allowlist"] = true
			g.techs["T1548.001"] = true
		}
	}

	keys := make([]fileGroupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.caseID != b.caseID {
			return a.caseID < b.caseID
		}
		if a.hostKey != b.hostKey {
			return a.hostKey < b.hostKey
		}
		return a.filePath < b.filePath
	})

	var out []model.Finding
	for _, k := range keys {
		g := groups[k]
		sortWave2EventsDeterministic(g.events)
		reasons := sortedKeys(g.reasons)
		flags := sortedKeys(g.flags)
		techs := sortedKeys(g.techs)
		evTypes := sortedKeys(g.eventTypes)
		first := g.events[0]

		permNote := ""
		if g.isSUID || g.isSGID {
			permNote = fmt.Sprintf(" (is_suid=%t, is_sgid=%t)", g.isSUID, g.isSGID)
		}

		title := fmt.Sprintf("Suspicious SUID or hidden system file %s", orUnknown(lastPathToken(g.displayPath)))
		desc := fmt.Sprintf(
			"Host %q%s contains a suspicious filesystem artifact at %q%s flagged as [%s]: %s (observed across %d filesystem record(s): %s). "+
				"Regular files in /dev, dot-hidden entries in system directories, and non-standard SUID binaries are strong indicators of privilege escalation or covert staging.",
			orUnknown(first.Host), formatWave2GroupSpan(g.events),
			clipText(cmdsem.Redact(orUnknown(g.displayPath)), 200),
			permNote,
			strings.Join(flags, ", "),
			strings.Join(reasons, "; "),
			len(g.events),
			strings.Join(evTypes, ", "),
		)

		out = append(out, newFinding(
			k.caseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			techs, capEvents(g.events),
		))
	}

	sortFindingsDeterministic(out)
	return out
}
