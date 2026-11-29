package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"tracefall/internal/model"
)

func newArtifactRules() []Rule {
	return []Rule{
		psTranscriptSuspiciousCommand{},
		linuxCronSuspiciousPersistence{},
		linuxSystemdSuspiciousService{},
		linuxSSHAuthorizedKeyRule{},
		linuxAuditdSuspiciousExec{},
	}
}

// ---------- 1. PowerShell Transcript Suspicious Command ----------

type psTranscriptSuspiciousCommand struct{}

func (psTranscriptSuspiciousCommand) ID() string { return "powershell-transcript-suspicious-command" }

func (psTranscriptSuspiciousCommand) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventPowerShellTranscript}}
}

var (
	psEncodedFlagRe  = regexp.MustCompile(`(?i)(?:^|\s)-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+[A-Za-z0-9+/=]{16,}`)
	psBase64ExecRe   = regexp.MustCompile(`(?i)frombase64string`)
	psInvokeExprRe   = regexp.MustCompile(`(?i)(?:\biex\b|invoke-expression|reflection\.assembly)`)
	psDownloadSrcRe  = regexp.MustCompile(`(?i)(?:downloadstring|downloaddata|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|bitstransfer)`)
	psShadowDeleteRe = regexp.MustCompile(`(?i)(?:vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete|win32_shadowcopy[^\n]*delete|wbadmin(?:\.exe)?\s+delete\s+(?:catalog|systemstatebackup)|bcdedit(?:\.exe)?[^\n]*recoveryenabled\s+no)`)
	psLSASSDumpRe    = regexp.MustCompile(`(?i)(?:comsvcs\.dll[^\n]*minidump|procdump(?:\.exe)?[^\n]*lsass|out-minidump[^\n]*lsass|sekurlsa|invoke-mimikatz|mimikatz)`)
)

func (r psTranscriptSuspiciousCommand) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventPowerShellTranscript) {
		cmd := strings.TrimSpace(e.CommandLine)
		if cmd == "" {
			continue
		}

		var reasons []string
		techSet := map[string]bool{"T1059.001": true}
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium

		if psEncodedFlagRe.MatchString(cmd) || (psBase64ExecRe.MatchString(cmd) && psInvokeExprRe.MatchString(cmd)) {
			reasons = append(reasons, "encoded PowerShell execution")
			techSet["T1027"] = true
		}
		if psInvokeExprRe.MatchString(cmd) && psDownloadSrcRe.MatchString(cmd) {
			reasons = append(reasons, "in-memory download-and-execute cradle")
			techSet["T1105"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if psShadowDeleteRe.MatchString(cmd) {
			reasons = append(reasons, "Volume Shadow Copy or recovery inhibition command")
			techSet["T1490"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if psLSASSDumpRe.MatchString(cmd) {
			reasons = append(reasons, "LSASS memory dumping or credential extraction tooling")
			techSet["T1003.001"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if len(reasons) == 0 {
			continue
		}
		if len(reasons) >= 2 {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		techs := sortedKeys(techSet)
		when := fmtTime(e.Timestamp)
		if e.Timestamp.IsZero() && e.Extra["local_time_recorded"] != "" {
			when = e.Extra["local_time_recorded"] + " (local time, zone unrecorded)"
		}
		desc := fmt.Sprintf(
			"PowerShell transcript recorded command matching %s at %s on host %q (user %q). Review the linked transcript event and bounded output preview to confirm whether this was authorized administration or malicious execution.",
			strings.Join(reasons, "; "), when, orUnknown(e.Host), orUnknown(e.User))

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			"Suspicious command recorded in PowerShell transcript",
			sev, conf, desc, techs, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. Linux Cron Suspicious Persistence ----------

type linuxCronSuspiciousPersistence struct{}

func (linuxCronSuspiciousPersistence) ID() string { return "linux-cron-suspicious-persistence" }

func (linuxCronSuspiciousPersistence) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLinuxCronEntry}}
}

var (
	linuxDownloadPipeShellRe = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|\n;]*\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|a|k)?sh\b`)
	linuxDownloadChainExecRe = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n]*(?:&&|;)\s*(?:chmod\s+\+x|(?:/(?:usr/)?bin/)?(?:ba|da|z|a|k)?sh\b)`)
	linuxDevTCPRe            = regexp.MustCompile(`(?i)/dev/(?:tcp|udp)/[^\s/]+/[0-9]+`)
	linuxNetcatShellRe       = regexp.MustCompile(`(?i)\b(?:nc|ncat|netcat)\b[^\n]*(?:\s-[ec]\s|\s/bin/(?:ba)?sh\b)`)
	linuxInlineRevShellRe    = regexp.MustCompile(`(?i)(?:python[23]?\s+-c\s+[^\n]*socket|perl\s+-e\s+[^\n]*socket|php\s+-r\s+[^\n]*fsockopen|mkfifo\s+[^\n]*\b(?:nc|ncat|telnet)\b)`)
	linuxBase64PipeShellRe   = regexp.MustCompile(`(?i)\bbase64\b[^\n]*(?:-d|--decode)[^\n]*\|\s*(?:/(?:usr/)?bin/)?(?:ba|da|z|a|k)?sh\b`)
	linuxEphemeralExecRe     = regexp.MustCompile(`(?:^|[\s;&|])(?:/tmp/|/dev/shm/|/var/tmp/)(?:\.[^\s;&|]+|[^\s;&|]+)`)
	linuxCleanupCmdRe        = regexp.MustCompile(`(?i)^\s*(?:/(?:usr/)?bin/)?(?:find|rm|rmdir|tmpreaper|tmpwatch|systemd-tmpfiles)\b`)
)

func (r linuxCronSuspiciousPersistence) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventLinuxCronEntry) {
		cmd := strings.TrimSpace(e.CommandLine)
		if cmd == "" {
			continue
		}

		var reasons []string
		techSet := map[string]bool{"T1053.003": true, "T1059.004": true}
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium

		if linuxDownloadPipeShellRe.MatchString(cmd) || linuxDownloadChainExecRe.MatchString(cmd) {
			reasons = append(reasons, "download cradle piped or chained into shell execution")
			techSet["T1105"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if linuxDevTCPRe.MatchString(cmd) || linuxNetcatShellRe.MatchString(cmd) || linuxInlineRevShellRe.MatchString(cmd) {
			reasons = append(reasons, "reverse shell pattern")
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if linuxBase64PipeShellRe.MatchString(cmd) {
			reasons = append(reasons, "base64-decoded payload piped to shell")
			techSet["T1027"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if !linuxCleanupCmdRe.MatchString(cmd) && matchesEphemeralPayloadExec(cmd) {
			reasons = append(reasons, "payload execution from temporary or shared-memory directory (/tmp, /dev/shm, /var/tmp)")
			if strings.Contains(cmd, "/dev/shm/") || strings.Contains(cmd, "/tmp/.") {
				sev = model.SeverityHigh
				conf = model.ConfidenceHigh
			}
		}

		if len(reasons) == 0 {
			continue
		}

		desc := fmt.Sprintf(
			"Linux cron configuration (%q, schedule %q, user %q) defines a command matching %s. Cron files are static configuration and do not record execution timestamps; corroborate with syslog CRON entries or auditd records.",
			orUnknown(e.FilePath), orUnknown(e.Extra["schedule"]), orUnknown(e.User), strings.Join(reasons, "; "))

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			"Suspicious Linux cron persistence entry",
			sev, conf, desc, sortedKeys(techSet), []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// matchesEphemeralPayloadExec checks whether a command executes a binary or
// script in /tmp, /dev/shm, or /var/tmp (as opposed to benign cleanup or
// writing output logs to /tmp).
func matchesEphemeralPayloadExec(cmd string) bool {
	if !linuxEphemeralExecRe.MatchString(cmd) {
		return false
	}
	// Check each shell command segment separated by ; && || |
	segments := splitShellSegments(cmd)
	for _, seg := range segments {
		toks := strings.Fields(seg)
		if len(toks) == 0 {
			continue
		}
		first := strings.TrimLeft(toks[0], "-@+!:")
		if isEphemeralPath(first) {
			return true
		}
		base := lastPathToken(first)
		if isScriptRunner(base) {
			skipNext := false
			for _, arg := range toks[1:] {
				if skipNext {
					skipNext = false
					continue
				}
				if arg == ">" || arg == ">>" || arg == "1>" || arg == "1>>" || arg == "2>" || arg == "2>>" || arg == "&>" {
					skipNext = true
					continue
				}
				if strings.HasPrefix(arg, ">") || strings.HasPrefix(arg, "1>") || strings.HasPrefix(arg, "2>") || strings.HasPrefix(arg, "&>") {
					continue
				}
				if strings.HasPrefix(arg, "-") {
					continue
				}
				if isEphemeralPath(strings.Trim(arg, `"'`)) {
					return true
				}
			}
		}
		if base == "chmod" && len(toks) >= 3 {
			hasExecBit := false
			for _, arg := range toks[1:] {
				if strings.Contains(arg, "+x") || strings.Contains(arg, "755") || strings.Contains(arg, "777") {
					hasExecBit = true
				}
				if hasExecBit && isEphemeralPath(arg) {
					return true
				}
			}
		}
	}
	return false
}

// ---------- 3. Linux Systemd Suspicious Service ----------

type linuxSystemdSuspiciousService struct{}

func (linuxSystemdSuspiciousService) ID() string { return "linux-systemd-suspicious-service" }

func (linuxSystemdSuspiciousService) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventLinuxSystemdUnit}}
}

var systemdInlineShellRe = regexp.MustCompile(`(?i)\b(?:ba|da|z|a|k)?sh\s+-c\b|\bpython[23]?\s+-c\b|\bperl\s+-e\b`)

func (r linuxSystemdSuspiciousService) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventLinuxSystemdUnit) {
		var cmds []string
		if s := strings.TrimSpace(e.Extra["exec_start"]); s != "" {
			cmds = append(cmds, s)
		} else if s := strings.TrimSpace(e.CommandLine); s != "" {
			cmds = append(cmds, s)
		}
		if s := strings.TrimSpace(e.Extra["exec_start_pre"]); s != "" {
			cmds = append(cmds, s)
		}
		if len(cmds) == 0 {
			continue
		}

		combined := strings.Join(cmds, " ; ")
		var reasons []string
		techSet := map[string]bool{"T1543.002": true}
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium

		if isEphemeralPath(e.ProcessPath) || matchesEphemeralPayloadExec(combined) {
			reasons = append(reasons, "ExecStart/ExecStartPre launching binary or script from /tmp, /dev/shm, or /var/tmp")
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if linuxDownloadPipeShellRe.MatchString(combined) || linuxDownloadChainExecRe.MatchString(combined) {
			reasons = append(reasons, "download cradle (curl/wget) executing payload")
			techSet["T1059.004"] = true
			techSet["T1105"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if linuxDevTCPRe.MatchString(combined) || linuxNetcatShellRe.MatchString(combined) || linuxInlineRevShellRe.MatchString(combined) {
			reasons = append(reasons, "inline reverse shell execution")
			techSet["T1059.004"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if linuxBase64PipeShellRe.MatchString(combined) {
			reasons = append(reasons, "base64-decoded payload execution")
			techSet["T1059.004"] = true
			techSet["T1027"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		// Inline shell/python wrapper invoking curl/wget even without pipe.
		if systemdInlineShellRe.MatchString(combined) && (strings.Contains(strings.ToLower(combined), "curl ") || strings.Contains(strings.ToLower(combined), "wget ")) && !techSet["T1105"] {
			reasons = append(reasons, "inline interpreter downloading remote content")
			techSet["T1059.004"] = true
			techSet["T1105"] = true
		}

		if len(reasons) == 0 {
			continue
		}

		unitName := orUnknown(e.Extra["unit_name"])
		desc := fmt.Sprintf(
			"Systemd unit %q (%q, user %q) configures %s. Unit files are static configuration and do not prove execution; corroborate with systemd journal or auditd process records.",
			unitName, orUnknown(e.FilePath), orUnknown(e.User), strings.Join(reasons, "; "))

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			"Suspicious Linux systemd unit configuration",
			sev, conf, desc, sortedKeys(techSet), []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 4. Linux SSH authorized_keys Suspicious Command or Root Key ----------

type linuxSSHAuthorizedKeyRule struct{}

func (linuxSSHAuthorizedKeyRule) ID() string { return "linux-ssh-authorized-key-command-or-root" }

func (linuxSSHAuthorizedKeyRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventSSHAuthorizedKey}}
}

var sshCloudInitLockoutRe = regexp.MustCompile(`(?i)please login as the user|exit\s+142|no-port-forwarding`)

func (r linuxSSHAuthorizedKeyRule) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventSSHAuthorizedKey) {
		forcedCmd := strings.TrimSpace(e.Extra["forced_command"])
		if forcedCmd == "" {
			forcedCmd = strings.TrimSpace(e.CommandLine)
		}
		isRoot := strings.EqualFold(e.User, "root") || strings.Contains("/"+strings.ToLower(strings.ReplaceAll(e.FilePath, `\`, "/")), "/root/.ssh/")
		fromRestriction := strings.TrimSpace(e.Extra["from_restriction"])
		fp := orUnknown(e.Extra["key_fingerprint_sha256"])

		if forcedCmd != "" {
			// Skip standard cloud-init root lockout banners ("Please login as the user ...; exit 142").
			if isBenignLockoutBanner(forcedCmd) {
				continue
			}

			suspicious := linuxDownloadPipeShellRe.MatchString(forcedCmd) ||
				linuxDownloadChainExecRe.MatchString(forcedCmd) ||
				linuxDevTCPRe.MatchString(forcedCmd) ||
				linuxNetcatShellRe.MatchString(forcedCmd) ||
				linuxInlineRevShellRe.MatchString(forcedCmd) ||
				linuxBase64PipeShellRe.MatchString(forcedCmd) ||
				matchesEphemeralPayloadExec(forcedCmd) ||
				systemdInlineShellRe.MatchString(forcedCmd)

			if suspicious {
				techs := []string{"T1059.004", "T1098.004"}
				if linuxDownloadPipeShellRe.MatchString(forcedCmd) || linuxDownloadChainExecRe.MatchString(forcedCmd) {
					techs = append(techs, "T1105")
				}
				sort.Strings(techs)
				desc := fmt.Sprintf(
					"SSH authorized_keys entry (%q, account %q, fingerprint %s) specifies a forced command= option containing shell, download, or temporary-path execution. Review the linked key record and corroborate with SSH authentication logs.",
					orUnknown(e.FilePath), orUnknown(e.User), fp)
				out = append(out, newFinding(
					e.CaseID, r.ID(),
					"Suspicious forced command in SSH authorized_keys",
					model.SeverityHigh, model.ConfidenceHigh, desc, techs, []model.Event{e},
				))
				continue
			}
		}

		// Conservative root key documentation: only flag unrestricted root keys
		// (no from= source restriction and no benign lockout banner). Normal
		// non-root admin keys and source-restricted bastion keys do not fire.
		if isRoot && fromRestriction == "" && forcedCmd == "" {
			desc := fmt.Sprintf(
				"Unrestricted SSH public key (type %q, fingerprint %s) is present in root authorized_keys (%q) without a from= source restriction. Root SSH keys can be authorized automation or administration; corroborate with SSH login logs and approved key inventories.",
				orUnknown(e.Extra["key_type"]), fp, orUnknown(e.FilePath))
			out = append(out, newFinding(
				e.CaseID, r.ID(),
				"Unrestricted SSH key present in root authorized_keys",
				model.SeverityLow, model.ConfidenceLow, desc, []string{"T1098.004"}, []model.Event{e},
			))
		}
	}
	sortFindingsDeterministic(out)
	return out
}

func isBenignLockoutBanner(cmd string) bool {
	lower := strings.ToLower(strings.TrimSpace(cmd))
	if strings.Contains(lower, "please login as the user") {
		return true
	}
	if strings.HasPrefix(lower, "echo ") && !strings.Contains(lower, "|") && !strings.Contains(lower, "$(") && !strings.Contains(lower, "`") {
		return true
	}
	return false
}

// ---------- 5. Linux auditd Suspicious Execution ----------

type linuxAuditdSuspiciousExec struct{}

func (linuxAuditdSuspiciousExec) ID() string { return "linux-auditd-suspicious-exec" }

func (linuxAuditdSuspiciousExec) Inputs() model.EventFilter {
	return model.EventFilter{
		Types:  []string{model.EventProcessCreate},
		Within: []string{model.ArtifactLinuxAuditLog},
	}
}

var (
	auditShadowRe          = regexp.MustCompile(`(?i)(?:^|[\s"'=:])/etc/g?shadow\b`)
	auditLDPreloadRe       = regexp.MustCompile(`(?i)(?:\bld_preload=|/etc/ld\.so\.preload\b)`)
	auditChmodSuidRe       = regexp.MustCompile(`(?i)\bchmod\b[^\n]*\s(?:[ugoa]*\+s|[2467][0-7]{3})\b`)
	auditShadowBenignProcs = map[string]bool{
		"passwd": true, "chpasswd": true, "chage": true, "useradd": true,
		"usermod": true, "userdel": true, "groupadd": true, "groupmod": true,
		"pwck": true, "vipw": true, "unix_chkpwd": true, "sshd": true,
		"login": true, "su": true, "sudo": true, "gpasswd": true,
	}
)

func (r linuxAuditdSuspiciousExec) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, model.EventProcessCreate) {
		if e.ArtifactType != model.ArtifactLinuxAuditLog {
			continue
		}
		cmd := strings.TrimSpace(e.CommandLine)
		if cmd == "" {
			cmd = strings.TrimSpace(e.Extra["proctitle"])
		}
		if cmd == "" {
			continue
		}

		procBase := strings.ToLower(lastPathToken(e.ProcessName))
		if procBase == "" {
			procBase = strings.ToLower(lastPathToken(e.ProcessPath))
		}

		var reasons []string
		techSet := map[string]bool{}
		sev := model.SeverityMedium
		conf := model.ConfidenceMedium

		if auditShadowRe.MatchString(cmd) && !auditShadowBenignProcs[procBase] {
			reasons = append(reasons, "direct command-line access to /etc/shadow or /etc/gshadow")
			techSet["T1003.008"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if auditLDPreloadRe.MatchString(cmd) {
			reasons = append(reasons, "LD_PRELOAD or /etc/ld.so.preload dynamic linker hijacking")
			techSet["T1574.006"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}
		if auditChmodSuidRe.MatchString(cmd) {
			reasons = append(reasons, "SUID/SGID permission assignment via chmod")
			techSet["T1548.001"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceMedium
		}
		if linuxDevTCPRe.MatchString(cmd) || linuxNetcatShellRe.MatchString(cmd) || linuxInlineRevShellRe.MatchString(cmd) {
			reasons = append(reasons, "reverse shell execution")
			techSet["T1059.004"] = true
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		if len(reasons) == 0 {
			continue
		}
		if len(reasons) >= 2 {
			sev = model.SeverityHigh
			conf = model.ConfidenceHigh
		}

		desc := fmt.Sprintf(
			"Linux auditd recorded process execution (%q, PID %d, user %q) at %s matching %s. Review the linked auditd event (audit_id %q) and surrounding syscalls to confirm whether this activity was authorized.",
			orUnknown(e.ProcessName), e.PID, orUnknown(e.User), fmtTime(e.Timestamp),
			strings.Join(reasons, "; "), orUnknown(e.Extra["audit_id"]))

		out = append(out, newFinding(
			e.CaseID, r.ID(),
			"Suspicious process execution recorded in Linux auditd",
			sev, conf, desc, sortedKeys(techSet), []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- helpers ----------

func isEphemeralPath(p string) bool {
	p = strings.TrimLeft(strings.Trim(p, `"'`), "-@+!:")
	return strings.HasPrefix(p, "/tmp/") || strings.HasPrefix(p, "/dev/shm/") || strings.HasPrefix(p, "/var/tmp/")
}

func isScriptRunner(base string) bool {
	switch strings.ToLower(base) {
	case "sh", "bash", "dash", "zsh", "ash", "ksh", "python", "python2", "python3", "perl", "ruby", "php", "node", "nohup", "setsid", "env":
		return true
	default:
		return false
	}
}

func lastPathToken(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func splitShellSegments(cmd string) []string {
	repl := strings.NewReplacer("&&", "\n", "||", "\n", ";", "\n", "|", "\n")
	raw := strings.Split(repl.Replace(cmd), "\n")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unknown"
	}
	return s
}

func sortFindingsDeterministic(out []model.Finding) {
	sort.Slice(out, func(i, j int) bool {
		if !out[i].FirstSeen.Equal(out[j].FirstSeen) {
			return out[i].FirstSeen.Before(out[j].FirstSeen)
		}
		return out[i].SupportingEvents[0] < out[j].SupportingEvents[0]
	})
}

func init() {
	ruleDocs["powershell-transcript-suspicious-command"] = RuleDoc{
		Title:          "Suspicious command recorded in PowerShell transcript",
		Detects:        "Encoded commands, in-memory download cradles, shadow-copy deletion, or LSASS memory dump commands in PowerShell session transcripts.",
		BaseSeverity:   model.SeverityMedium,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Basis:          "Medium severity/confidence for standalone encoded PowerShell commands; escalates to high severity and high confidence for download-and-execute cradles, recovery inhibition, LSASS dumping, or combined indicators.",
		Escalates:      []string{"Download cradle piped to IEX/Invoke-Expression", "Volume Shadow Copy or backup deletion", "LSASS dumping / credential extraction tooling", "Multiple suspicious techniques in the same command"},
		Techniques:     []string{"T1059.001", "T1027", "T1105", "T1490", "T1003.001"},
	}
	ruleDocs["linux-cron-suspicious-persistence"] = RuleDoc{
		Title:          "Suspicious Linux cron persistence entry",
		Detects:        "Cron job definitions containing download-to-shell cradles, reverse shells, base64-decoded shell execution, or execution of payloads from /tmp, /dev/shm, or /var/tmp.",
		BaseSeverity:   model.SeverityMedium,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Basis:          "Medium severity/confidence for ephemeral-path script execution; escalates to high severity and high confidence for curl/wget piped to shell, reverse shells, base64 decode pipelines, or hidden /tmp and /dev/shm payloads.",
		Escalates:      []string{"Download piped or chained into shell", "Reverse shell pattern (/dev/tcp, nc -e, python socket)", "Base64 decode piped to shell", "Hidden /tmp/.* or /dev/shm/* payload"},
		Techniques:     []string{"T1053.003", "T1059.004", "T1105", "T1027"},
	}
	ruleDocs["linux-systemd-suspicious-service"] = RuleDoc{
		Title:          "Suspicious Linux systemd unit configuration",
		Detects:        "Systemd ExecStart or ExecStartPre directives launching binaries from /tmp, /dev/shm, or /var/tmp, inline reverse shells, or download cradles.",
		BaseSeverity:   model.SeverityMedium,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Basis:          "Medium severity/confidence for inline interpreter downloaders; escalates to high severity and high confidence when executing binaries from ephemeral directories or embedding reverse shells / download-to-shell cradles.",
		Escalates:      []string{"Binary executed from /tmp, /dev/shm, or /var/tmp", "Download cradle piped/chained into shell", "Inline reverse shell or base64-decoded payload"},
		Techniques:     []string{"T1543.002", "T1059.004", "T1105", "T1027"},
	}
	ruleDocs["linux-ssh-authorized-key-command-or-root"] = RuleDoc{
		Title:          "Suspicious forced command or unrestricted root key in SSH authorized_keys",
		Detects:        "SSH authorized_keys entries with suspicious forced command= options (shell/download/ephemeral-path execution), and conservatively documents unrestricted keys in root authorized_keys.",
		BaseSeverity:   model.SeverityLow,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceLow,
		MaxConfidence:  model.ConfidenceHigh,
		Basis:          "Low severity and low confidence for unrestricted root keys without source restrictions (which can be authorized administration); escalates to high severity and high confidence when a forced command= executes shell, download, or /tmp payloads.",
		Escalates:      []string{"Forced command= containing download cradle, reverse shell, inline interpreter, or /tmp execution"},
		Techniques:     []string{"T1098.004", "T1059.004", "T1105"},
	}
	ruleDocs["linux-auditd-suspicious-exec"] = RuleDoc{
		Title:          "Suspicious process execution recorded in Linux auditd",
		Detects:        "Linux auditd EXECVE/PROCTITLE executions accessing /etc/shadow, abusing LD_PRELOAD, setting SUID/SGID via chmod, or launching reverse shells.",
		BaseSeverity:   model.SeverityMedium,
		MaxSeverity:    model.SeverityHigh,
		BaseConfidence: model.ConfidenceMedium,
		MaxConfidence:  model.ConfidenceHigh,
		Basis:          "High severity for credential file access, dynamic linker hijacking, SUID assignment, or reverse shells; confidence is medium for standalone chmod +s (which can occur during software installation) and high for credential theft, LD_PRELOAD, or reverse shells.",
		Escalates:      []string{"Direct /etc/shadow access by non-standard process", "LD_PRELOAD or /etc/ld.so.preload reference", "Reverse shell execution (/dev/tcp, nc -e, python socket)", "Multiple indicators in one execution"},
		Techniques:     []string{"T1003.008", "T1574.006", "T1548.001", "T1059.004"},
	}
}
