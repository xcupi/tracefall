package correlate

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/hostid"
	"tracefall/internal/model"
	"tracefall/internal/webattack"
)

// Linux Deep Forensics Wave 4 (L14) correlation chain types and local event
// type literals matching Waves 1–3 byte-for-byte so internal/correlate compiles
// and tests independently without cross-package coupling.
const (
	corrLinuxSSHToPersistence   = "linux_ssh_to_persistence_chain"
	corrLinuxWebDBToRoot        = "linux_web_or_db_to_root_escalation_chain"
	corrLinuxTimestompOrLogWipe = "linux_timestomp_or_logwipe_chain"

	corrEventLinuxPersistenceEntry = "linux_persistence_entry"
	corrEventLinuxAuditTTY         = "linux_audit_tty"
	corrEventLinuxAuditKernel      = "linux_audit_kernel"
	corrEventLinuxPasswdEntry      = "linux_passwd_entry"
	corrEventLinuxSudoersRule      = "linux_sudoers_rule"
	corrEventLinuxExt4Capability   = "linux_ext4_capability"
	corrEventLinuxInodeAnomaly     = "linux_inode_anomaly"
	corrEventMySQLLogEntry         = "mysql_log_entry"
	corrEventLinuxELFTriage        = "linux_elf_triage"
	corrEventShellCommandFallback  = "shell_command"

	maxLinuxChainsPerType = 50
	maxLinuxChainEventIDs = 25

	linuxSSHExecLeadWindow      = 5 * time.Minute
	linuxSSHExecFollowWindow    = 4 * time.Hour
	linuxSSHPersistFollowWindow = 24 * time.Hour

	linuxWebEscLeadWindow   = 5 * time.Minute
	linuxWebEscFollowWindow = 2 * time.Hour
	linuxWebSUIDWindow      = 24 * time.Hour

	linuxAntiForensicWindow  = 2 * time.Hour
	linuxInodeJumpMinDelta   = 1000
	linuxSnippetDefaultLimit = 180
)

// BuildLinuxCrossArtifactChains constructs three deterministic, bounded
// cross-artifact correlation chains for Linux forensics:
//
//  1. linux_ssh_to_persistence_chain
//  2. linux_web_or_db_to_root_escalation_chain
//  3. linux_timestomp_or_logwipe_chain
//
// Every emitted correlation reports its exact host and temporal pivot basis,
// applies secret redaction to command/SQL/TTY snippets, handles undated static
// configuration or filesystem snapshots honestly without emitting year 0001,
// never invents missing evidence, and never mutates the input slice.
func BuildLinuxCrossArtifactChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	if len(events) == 0 {
		return nil
	}
	var out []model.Correlation
	out = append(out, buildLinuxSSHToPersistenceChains(caseID, events, reg)...)
	out = append(out, buildLinuxWebDBToRootChains(caseID, events, reg)...)
	out = append(out, buildLinuxTimestompOrLogWipeChains(caseID, events, reg)...)
	return out
}

// ---------- Shared deterministic grouping & helpers ----------

type linuxCorrGroup struct {
	key       string
	title     string
	desc      string
	events    []model.Event
	seenIDs   map[string]bool
	pinnedIDs map[string]bool
	firstSeen time.Time
	lastSeen  time.Time
}

func newLinuxCorrGroup(key string) *linuxCorrGroup {
	return &linuxCorrGroup{
		key:       key,
		seenIDs:   map[string]bool{},
		pinnedIDs: map[string]bool{},
	}
}

func (g *linuxCorrGroup) add(pinned bool, evs ...model.Event) {
	for _, ev := range evs {
		if ev.ID == "" {
			continue
		}
		if pinned {
			g.pinnedIDs[ev.ID] = true
		}
		if g.seenIDs[ev.ID] {
			continue
		}
		g.seenIDs[ev.ID] = true
		g.events = append(g.events, ev)
		if !ev.Timestamp.IsZero() {
			if g.firstSeen.IsZero() || ev.Timestamp.Before(g.firstSeen) {
				g.firstSeen = ev.Timestamp
			}
			if g.lastSeen.IsZero() || ev.Timestamp.After(g.lastSeen) {
				g.lastSeen = ev.Timestamp
			}
		}
	}
}

func sortLinuxCorrEvents(evs []model.Event) []model.Event {
	out := make([]model.Event, len(evs))
	copy(out, evs)
	sort.SliceStable(out, func(i, j int) bool {
		ai, aj := out[i], out[j]
		if ai.Timestamp.IsZero() != aj.Timestamp.IsZero() {
			return !ai.Timestamp.IsZero()
		}
		if !ai.Timestamp.Equal(aj.Timestamp) {
			return ai.Timestamp.Before(aj.Timestamp)
		}
		return ai.ID < aj.ID
	})
	return out
}

func finalizeLinuxCorrGroups(caseID, corrType string, groups map[string]*linuxCorrGroup) []model.Correlation {
	if len(groups) == 0 {
		return nil
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]model.Correlation, 0, len(keys))
	for _, k := range keys {
		if len(out) >= maxLinuxChainsPerType {
			break
		}
		g := groups[k]
		if len(g.events) < 2 {
			continue
		}
		sortedEvs := sortLinuxCorrEvents(g.events)
		selected := sortedEvs
		if len(sortedEvs) > maxLinuxChainEventIDs {
			selected = make([]model.Event, 0, maxLinuxChainEventIDs)
			used := make(map[string]bool, maxLinuxChainEventIDs)
			for _, ev := range sortedEvs {
				if g.pinnedIDs[ev.ID] && len(selected) < maxLinuxChainEventIDs {
					selected = append(selected, ev)
					used[ev.ID] = true
				}
			}
			for _, ev := range sortedEvs {
				if len(selected) >= maxLinuxChainEventIDs {
					break
				}
				if used[ev.ID] {
					continue
				}
				selected = append(selected, ev)
				used[ev.ID] = true
			}
			selected = sortLinuxCorrEvents(selected)
		}

		ids := make([]string, 0, len(selected))
		var firstSeen, lastSeen time.Time
		for _, ev := range selected {
			ids = append(ids, ev.ID)
			if !ev.Timestamp.IsZero() {
				if firstSeen.IsZero() || ev.Timestamp.Before(firstSeen) {
					firstSeen = ev.Timestamp
				}
				if lastSeen.IsZero() || ev.Timestamp.After(lastSeen) {
					lastSeen = ev.Timestamp
				}
			}
		}
		// Preserve overall group span if non-zero (selected may omit later non-pinned events).
		if !g.firstSeen.IsZero() {
			firstSeen = g.firstSeen
		}
		if !g.lastSeen.IsZero() {
			lastSeen = g.lastSeen
		}

		out = append(out, model.Correlation{
			CaseID:      caseID,
			Type:        corrType,
			Title:       g.title,
			Description: g.desc,
			EventIDs:    ids,
			FirstSeen:   firstSeen,
			LastSeen:    lastSeen,
		})
	}
	return out
}

var mysqlIdentifiedByRe = regexp.MustCompile(`(?i)(\bIDENTIFIED\s+(?:WITH\s+\S+\s+)?BY\s+)(?:'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*")`)

func redactLinuxSnippet(raw string, maxLen int) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = cmdsem.Redact(s)
	s = mysqlIdentifiedByRe.ReplaceAllString(s, `${1}'<redacted>'`)
	s = strings.Join(strings.Fields(s), " ")
	return truncateCorr(s, maxLen)
}

func isLinuxTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes":
		return true
	}
	return false
}

func hasLinuxCSVFlag(raw, target string) bool {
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

func resolveLinuxHost(e model.Event, reg *hostid.Registry) (key, display string) {
	key = canonicalHostKey(e.Host, reg)
	if key == "" {
		return "", ""
	}
	display = strings.TrimSpace(e.Host)
	if reg != nil {
		if id := reg.ByName(display); id != nil && strings.TrimSpace(id.Name) != "" {
			display = strings.TrimSpace(id.Name)
		}
	}
	return key, display
}

func normalizeLinuxPath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.ReplaceAll(s, `\`, "/")
	return path.Clean(s)
}

func normalizeLinuxServiceUnit(raw string) string {
	u := strings.ToLower(strings.TrimSpace(raw))
	u = strings.TrimSuffix(u, ".service")
	return u
}

func withinAsymmetricWindow(anchor, candidate time.Time, lead, follow time.Duration) (bool, time.Duration) {
	if anchor.IsZero() || candidate.IsZero() {
		return false, 0
	}
	delta := candidate.Sub(anchor)
	if delta < -lead || delta > follow {
		return false, delta
	}
	return true, delta
}

func formatSignedDelta(d time.Duration) string {
	r := d.Round(time.Second)
	if r >= 0 {
		return "+" + r.String()
	}
	return r.String()
}

// ---------- Chain 1: linux_ssh_to_persistence_chain ----------

var linuxAuthLoginSources = map[string]bool{
	"wtmp":     true,
	"btmp":     true,
	"utmp":     true,
	"authlog":  true,
	"auth_log": true,
	"sshd":     true,
	"ssh":      true,
}

func isLinuxSSHAuthAnchor(e model.Event) (isSuccess bool, label string, ok bool) {
	if e.ArtifactType == model.ArtifactWindowsEventLog {
		return false, "", false
	}
	switch e.EventType {
	case model.EventLogonSuccess:
		isSuccess = true
		label = "SSH/Linux logon success"
	case model.EventSessionStart:
		isSuccess = true
		label = "Linux login session"
	case model.EventLogonFailure:
		isSuccess = false
		label = "SSH/Linux logon failure"
	default:
		return false, "", false
	}

	isLinuxSource := false
	switch e.ArtifactType {
	case model.ArtifactAuthLog, model.ArtifactWtmp, model.ArtifactLinuxLoginHistory, model.ArtifactLinuxAuditLog:
		isLinuxSource = true
	}
	if !isLinuxSource {
		if linuxAuthLoginSources[strings.ToLower(strings.TrimSpace(e.Extra["login_source"]))] {
			isLinuxSource = true
		}
	}
	if !isLinuxSource {
		proc := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.ProcessName, e.Extra["service"])))
		authMethod := strings.ToLower(strings.TrimSpace(e.Extra["auth_method"]))
		tty := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["tty"], e.Extra["line"])))
		if strings.Contains(proc, "sshd") || strings.Contains(authMethod, "ssh") || authMethod == "publickey" ||
			strings.HasPrefix(tty, "pts/") || e.EventType == model.EventSessionStart {
			isLinuxSource = true
		}
	}
	if !isLinuxSource {
		return false, "", false
	}
	return isSuccess, label, true
}

func isLinuxExecAnchor(e model.Event) (isShellHistory bool, label string, snippet string, ok bool) {
	if e.ArtifactType == model.ArtifactWindowsEventLog {
		return false, "", "", false
	}
	switch e.EventType {
	case model.EventProcessCreate:
		snip := firstNonEmptyStr(e.CommandLine, e.ProcessPath, e.ProcessName)
		return false, "process execution", snip, true
	case model.EventBashHistoryCommand, corrEventShellCommandFallback:
		snip := firstNonEmptyStr(e.CommandLine, e.Extra["command"])
		return true, "shell history command", snip, true
	case corrEventLinuxAuditTTY:
		snip := firstNonEmptyStr(e.Extra["tty_input"], e.CommandLine)
		return false, "auditd TTY input", snip, true
	default:
		return false, "", "", false
	}
}

var linuxStandardPAMDirs = []string{
	"/lib/security/",
	"/lib64/security/",
	"/lib/x86_64-linux-gnu/security/",
	"/lib/aarch64-linux-gnu/security/",
	"/usr/lib/security/",
	"/usr/lib64/security/",
	"/usr/lib/x86_64-linux-gnu/security/",
	"/usr/lib/aarch64-linux-gnu/security/",
}

var linuxStandardLDDirs = []string{
	"/lib",
	"/lib64",
	"/usr/lib",
	"/usr/lib64",
	"/usr/local/lib",
	"/usr/local/lib64",
}

func isBenignLinuxPAMModule(modulePath string) bool {
	s := strings.TrimSpace(modulePath)
	if s == "" {
		return false
	}
	if strings.Contains(strings.ToLower(s), "pam_exec.so") {
		return false
	}
	if !strings.HasPrefix(s, "/") {
		return true
	}
	cleaned := normalizeLinuxPath(s)
	for _, prefix := range linuxStandardPAMDirs {
		if strings.HasPrefix(cleaned, prefix) {
			return true
		}
	}
	return false
}

func isBenignLinuxLDConfDir(cfgPath, target string) bool {
	cfgLower := strings.ToLower(normalizeLinuxPath(cfgPath))
	if !strings.Contains(cfgLower, "ld.so.conf") || strings.HasSuffix(cfgLower, "ld.so.preload") {
		return false
	}
	cleaned := normalizeLinuxPath(target)
	for _, std := range linuxStandardLDDirs {
		if cleaned == std || strings.HasPrefix(cleaned, std+"/") {
			return true
		}
	}
	return false
}

func isLinuxPersistenceAnchor(e model.Event) (kind string, highSignal bool, summary string, ok bool) {
	switch e.EventType {
	case model.EventLinuxCronEntry:
		return "cron", false, firstNonEmptyStr(e.CommandLine, e.Extra["command"], e.FilePath, e.Extra["config_file"]), true
	case model.EventLinuxSystemdUnit:
		return "systemd_unit", false, firstNonEmptyStr(e.CommandLine, e.Extra["exec_start"], e.FilePath, e.Extra["unit"]), true
	case model.EventSSHAuthorizedKey:
		return "authorized_keys", true, firstNonEmptyStr(e.Extra["command"], e.Extra["comment"], e.Extra["fingerprint"], e.FilePath), true
	case corrEventLinuxPersistenceEntry:
		pk := strings.ToLower(strings.TrimSpace(e.Extra["persistence_kind"]))
		cfg := firstNonEmptyStr(e.Extra["config_file"], e.FilePath)
		modPath := strings.TrimSpace(e.Extra["module_path"])
		cmd := firstNonEmptyStr(e.Extra["command"], e.CommandLine)
		switch pk {
		case "pam":
			if modPath != "" && isBenignLinuxPAMModule(modPath) && cmd == "" {
				return "", false, "", false
			}
			return "pam", true, firstNonEmptyStr(modPath, cmd, cfg), true
		case "ld_preload":
			target := firstNonEmptyStr(modPath, cmd)
			if target != "" && isBenignLinuxLDConfDir(cfg, target) {
				return "", false, "", false
			}
			return "ld_preload", true, firstNonEmptyStr(target, cfg), true
		case "udev":
			return "udev", true, firstNonEmptyStr(cmd, cfg), true
		case "shell_profile", "xinetd", "systemd_generator", "ssh_rc":
			return pk, false, firstNonEmptyStr(cmd, modPath, cfg), true
		default:
			return "", false, "", false
		}
	default:
		return "", false, "", false
	}
}

func buildLinuxSSHToPersistenceChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	type authRec struct {
		ev        model.Event
		isSuccess bool
		label     string
	}
	type execRec struct {
		ev             model.Event
		isShellHistory bool
		label          string
		snippet        string
	}
	type persistRec struct {
		ev         model.Event
		kind       string
		highSignal bool
		summary    string
	}
	type hostBucket struct {
		display  string
		auths    []authRec
		execs    []execRec
		persists []persistRec
	}

	buckets := map[string]*hostBucket{}
	getBucket := func(key, display string) *hostBucket {
		b := buckets[key]
		if b == nil {
			b = &hostBucket{display: display}
			buckets[key] = b
		}
		return b
	}

	sorted := sortLinuxCorrEvents(events)
	for _, e := range sorted {
		if e.ID == "" {
			continue
		}
		hk, disp := resolveLinuxHost(e, reg)
		if hk == "" {
			continue
		}
		if isSucc, lbl, ok := isLinuxSSHAuthAnchor(e); ok {
			b := getBucket(hk, disp)
			b.auths = append(b.auths, authRec{ev: e, isSuccess: isSucc, label: lbl})
		}
		if isHist, lbl, snip, ok := isLinuxExecAnchor(e); ok {
			b := getBucket(hk, disp)
			b.execs = append(b.execs, execRec{ev: e, isShellHistory: isHist, label: lbl, snippet: snip})
		}
		if kind, hs, summ, ok := isLinuxPersistenceAnchor(e); ok {
			b := getBucket(hk, disp)
			b.persists = append(b.persists, persistRec{ev: e, kind: kind, highSignal: hs, summary: summ})
		}
	}

	hostKeys := make([]string, 0, len(buckets))
	for hk := range buckets {
		hostKeys = append(hostKeys, hk)
	}
	sort.Strings(hostKeys)

	groups := map[string]*linuxCorrGroup{}
	for _, hk := range hostKeys {
		b := buckets[hk]
		if len(b.auths) == 0 || len(b.persists) == 0 {
			continue
		}

		// Match exec anchors against auth anchors.
		var matchedAuths []authRec
		matchedAuthSeen := map[string]bool{}
		var matchedExecs []execRec
		matchedExecSeen := map[string]bool{}
		execTimingNotes := map[string]bool{}

		for _, ar := range b.auths {
			for _, er := range b.execs {
				if er.ev.ID == ar.ev.ID {
					continue
				}
				matched := false
				note := ""
				if !ar.ev.Timestamp.IsZero() && !er.ev.Timestamp.IsZero() {
					if ok, delta := withinAsymmetricWindow(ar.ev.Timestamp, er.ev.Timestamp, linuxSSHExecLeadWindow, linuxSSHExecFollowWindow); ok {
						matched = true
						note = fmt.Sprintf("execution within [-5m, +4h] of auth (delta %s)", formatSignedDelta(delta))
					}
				} else if er.isShellHistory && er.ev.Timestamp.IsZero() {
					matched = true
					note = "undated shell history snapshot matched on resolved host"
				}
				if matched {
					if !matchedAuthSeen[ar.ev.ID] {
						matchedAuthSeen[ar.ev.ID] = true
						matchedAuths = append(matchedAuths, ar)
					}
					if !matchedExecSeen[er.ev.ID] {
						matchedExecSeen[er.ev.ID] = true
						matchedExecs = append(matchedExecs, er)
					}
					if note != "" {
						execTimingNotes[note] = true
					}
				}
			}
		}

		// Determine usable auths: for 3-way we use matchedAuths; for 2-way we also check SSH successes.
		var successAuths []authRec
		for _, ar := range b.auths {
			if ar.isSuccess {
				successAuths = append(successAuths, ar)
			}
		}

		candidateAuths := matchedAuths
		if len(candidateAuths) == 0 {
			candidateAuths = successAuths
		}
		if len(candidateAuths) == 0 {
			continue
		}

		// Match persistence anchors against candidate auths.
		var matchedPersists []persistRec
		var matchedHighSignalPersists []persistRec
		persistTimingNotes := map[string]bool{}
		hasStaticPersist := false
		for _, pr := range b.persists {
			matched := false
			if pr.ev.Timestamp.IsZero() {
				matched = true
				hasStaticPersist = true
				persistTimingNotes["static persistence configuration snapshot (undated; proves configured state on host, not installation time)"] = true
			} else {
				for _, ar := range candidateAuths {
					if ar.ev.Timestamp.IsZero() {
						matched = true
						persistTimingNotes["undated auth record paired with dated persistence on resolved host"] = true
						break
					}
					if ok, delta := withinAsymmetricWindow(ar.ev.Timestamp, pr.ev.Timestamp, linuxSSHExecLeadWindow, linuxSSHPersistFollowWindow); ok {
						matched = true
						persistTimingNotes[fmt.Sprintf("dated persistence within [-5m, +24h] of auth (delta %s)", formatSignedDelta(delta))] = true
						break
					}
				}
			}
			if matched {
				matchedPersists = append(matchedPersists, pr)
				if pr.highSignal {
					matchedHighSignalPersists = append(matchedHighSignalPersists, pr)
				}
			}
		}

		isThreeWay := len(matchedAuths) > 0 && len(matchedExecs) > 0 && len(matchedPersists) > 0
		isTwoWayHighSignal := len(successAuths) > 0 && len(matchedHighSignalPersists) > 0
		if !isThreeWay && !isTwoWayHighSignal {
			continue
		}

		g := newLinuxCorrGroup(hk)
		var authsToInclude []authRec
		var persistsToInclude []persistRec
		if isThreeWay {
			authsToInclude = matchedAuths
			persistsToInclude = matchedPersists
		} else {
			authsToInclude = successAuths
			persistsToInclude = matchedHighSignalPersists
		}

		// Pin primary representative from each present anchor layer so truncation never drops a layer.
		g.add(true, authsToInclude[0].ev)
		if isThreeWay {
			g.add(true, matchedExecs[0].ev)
		}
		g.add(true, persistsToInclude[0].ev)

		for _, ar := range authsToInclude[1:] {
			g.add(false, ar.ev)
		}
		if isThreeWay {
			for _, er := range matchedExecs[1:] {
				g.add(false, er.ev)
			}
		}
		for _, pr := range persistsToInclude[1:] {
			g.add(false, pr.ev)
		}

		persistKindSet := map[string]bool{}
		for _, pr := range persistsToInclude {
			persistKindSet[pr.kind] = true
		}
		persistKinds := sortedCorrKeys(persistKindSet)

		primaryAuth := authsToInclude[0]
		authUser := firstNonEmptyStr(primaryAuth.ev.User, primaryAuth.ev.Extra["username"])
		authSrc := firstNonEmptyStr(primaryAuth.ev.NetworkSource, primaryAuth.ev.Extra["source_ip"], primaryAuth.ev.Extra["rhost"])
		primaryPersist := persistsToInclude[0]
		persistSnip := redactLinuxSnippet(primaryPersist.summary, linuxSnippetDefaultLimit)

		var descParts []string
		authClause := fmt.Sprintf("Host %q recorded %d Linux/SSH authentication event(s) (earliest: %s at %s",
			b.display, len(authsToInclude), primaryAuth.label, fmtCorrTime(primaryAuth.ev.Timestamp))
		if authUser != "" {
			authClause += fmt.Sprintf(", user=%q", authUser)
		}
		if authSrc != "" {
			authClause += fmt.Sprintf(", source=%s", authSrc)
		}
		authClause += ")"
		descParts = append(descParts, authClause)

		if isThreeWay {
			execSnip := redactLinuxSnippet(matchedExecs[0].snippet, linuxSnippetDefaultLimit)
			execClause := fmt.Sprintf("followed by %d shell/audit execution event(s) (example %s at %s: %q)",
				len(matchedExecs), matchedExecs[0].label, fmtCorrTime(matchedExecs[0].ev.Timestamp), orDashCorr(execSnip))
			descParts = append(descParts, execClause)
		}

		persistClause := fmt.Sprintf("corroborated by %d Linux persistence artifact(s) [%s] (example: %q)",
			len(persistsToInclude), strings.Join(persistKinds, ", "), orDashCorr(persistSnip))
		descParts = append(descParts, persistClause)

		var basisNotes []string
		basisNotes = append(basisNotes, fmt.Sprintf("resolved host %q", b.display))
		if isThreeWay {
			basisNotes = append(basisNotes, sortedCorrKeys(execTimingNotes)...)
		} else {
			basisNotes = append(basisNotes, "2-way high-signal SSH success + backdoor persistence correlation")
		}
		if hasStaticPersist {
			basisNotes = append(basisNotes, "includes static configuration snapshot without an event timestamp (proves host persistence configuration, not exact write time)")
		} else {
			basisNotes = append(basisNotes, sortedCorrKeys(persistTimingNotes)...)
		}

		if isThreeWay {
			g.title = fmt.Sprintf("Linux SSH access to execution and persistence (%s) on %s",
				strings.Join(persistKinds, "/"), b.display)
		} else {
			g.title = fmt.Sprintf("Linux SSH login correlated with high-signal persistence (%s) on %s",
				strings.Join(persistKinds, "/"), b.display)
		}
		g.desc = strings.Join(descParts, ", ") + ". Pivot basis: " + strings.Join(basisNotes, "; ") + "."
		groups[hk] = g
	}

	return finalizeLinuxCorrGroups(caseID, corrLinuxSSHToPersistence, groups)
}

// ---------- Chain 2: linux_web_or_db_to_root_escalation_chain ----------

var linuxSuspiciousMySQLKinds = map[string]bool{
	"into_outfile": true,
	"udf_create":   true,
	"load_file":    true,
	"priv_grant":   true,
	"user_create":  true,
}

var linuxHighSignalWebAttackCats = map[string]bool{
	webattack.SQLInjection:       true,
	webattack.PathTraversal:      true,
	webattack.CommandInjection:   true,
	webattack.WebShell:           true,
	webattack.TemplateInjection:  true,
	webattack.MiddlewareBypass:   true,
	webattack.AuthBypassWebshell: true,
	webattack.Shellshock:         true,
	webattack.PHPCGIExploit:      true,
	webattack.RESTBatchAbuse:     true,
}

var linuxWebDBServiceUsers = map[string]bool{
	"www-data":    true,
	"nginx":       true,
	"apache":      true,
	"httpd":       true,
	"mysql":       true,
	"mariadb":     true,
	"postgres":    true,
	"postgresql":  true,
	"tomcat":      true,
	"tomcat9":     true,
	"nobody":      true,
	"exim":        true,
	"debian-exim": true,
	"php-fpm":     true,
}

var (
	linuxPGExploitRe        = regexp.MustCompile(`(?i)\bcopy\b[^\n;]*\b(?:to|from)\s+program\b|\b(?:alter|create)\s+(?:user|role)\s+\S+[^\n;]*\bsuperuser\b|\bpg_execute_server_program\b`)
	linuxEximExploitRe      = regexp.MustCompile(`(?i)\$\{\s*(?:run|dlfunc|readsocket|perl)\s*\{`)
	linuxPHPExploitRe       = regexp.MustCompile(`(?i)(?:union\s+(?:all\s+)?select\b|into\s+(?:out|dump)file\b|load_file\s*\(|information_schema\b|\b(?:eval|system|passthru|shell_exec|proc_open)\s*\()`)
	linuxWebURIFallbackRe   = regexp.MustCompile(`(?i)(?:webshell|shell\.php|cmd=|eval\s*\(|base64_decode|union[\s+]+select|into[\s+]+outfile|\.\./\.\./|upload\.php)`)
	linuxServiceExecShellRe = regexp.MustCompile(`(?i)(?:^|[\s"'=;&|(])(?:/(?:usr/(?:local/)?)?s?bin/)?(?:(?:ba|da|a|z|k)?sh|curl|wget|fetch|nc|ncat|netcat|socat|python(?:2|3)?(?:\.[0-9]+)?|perl|ruby|php|base64|mkfifo)\b|/dev/(?:tcp|udp)/`)
	linuxPrivEscCmdRe       = regexp.MustCompile(`(?i)(?:^|[\s"'=;&|(])(?:/(?:usr/(?:local/)?)?s?bin/)?(?:sudo|su|pkexec|setcap)\b|\bchmod\b[^\n;&|]*\s(?:[ugoa]*\+s|[246][0-7]{3})\b`)
	linuxSudoRootIntentRe   = regexp.MustCompile(`(?i)\b(?:sudo\s+(?:-[a-zA-Z]*[is]\b|-u\s*(?:root|#0)\b|su\b|/bin/|/usr/bin/|bash\b|sh\b|chmod\b|setcap\b|python|perl|vim|find|awk|env|tar)|su\s+(?:-\s*$|-\s+root\b|root\b)|pkexec\b|setcap\b|chmod\b[^\n;&|]*\s(?:[ugoa]*\+s|[246][0-7]{3})\b)`)
	linuxSudoersGTFOBinsRe  = regexp.MustCompile(`^(?:bash|sh|dash|zsh|ksh|ash|python(?:2|3)?(?:\.[0-9]+)*|perl[0-9.]*|ruby[0-9.]*|php[0-9.]*|lua[0-9.]*|node|nodejs|vim|vi|nvim|nano|less|more|find|awk|gawk|mawk|env|tar|zip|unzip|nmap|tee|cp|mv|chmod|chown|gdb|strace|docker|pkexec|su|sudo|busybox|socat|nc|ncat|netcat|curl|wget)$`)
	linuxDangerousCapSet    = map[string]bool{
		"cap_setuid":          true,
		"cap_setgid":          true,
		"cap_sys_admin":       true,
		"cap_dac_override":    true,
		"cap_dac_read_search": true,
		"cap_sys_module":      true,
		"cap_bpf":             true,
		"cap_sys_ptrace":      true,
		"cap_fowner":          true,
		"cap_chown":           true,
		"cap_setpcap":         true,
		"cap_sys_rawio":       true,
	}
)

func normalizeLinuxUser(raw string) string {
	u := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.LastIndexAny(u, `\/`); idx >= 0 {
		u = u[idx+1:]
	}
	return strings.TrimSpace(u)
}

func isLinuxWebOrDBCompromiseAnchor(e model.Event) (kind string, detail string, ok bool) {
	switch e.EventType {
	case corrEventMySQLLogEntry:
		susp := strings.ToLower(strings.TrimSpace(e.Extra["suspicious_sql"]))
		if !linuxSuspiciousMySQLKinds[susp] {
			return "", "", false
		}
		stmt := firstNonEmptyStr(e.Extra["statement"], e.CommandLine, susp)
		return "mysql:" + susp, stmt, true

	case model.EventWebRequest:
		uri := firstNonEmptyStr(e.Extra["uri"], e.Extra["url"], e.Extra["path"], e.FilePath)
		ua := e.Extra["user_agent"]
		ref := e.Extra["referer"]
		method := e.Extra["method"]
		status := strings.TrimSpace(e.Extra["status"])
		cats := webattack.ClassifyRequest(uri, ua, ref, e.Extra["headers"], e.Extra["raw"])
		for _, c := range cats {
			if linuxHighSignalWebAttackCats[c] {
				det := uri
				if status != "" {
					det = fmt.Sprintf("%s (HTTP %s)", uri, status)
				}
				return "web:" + c, det, true
			}
		}
		if webattack.IsTomcatManagerDeploy(method, uri, status) ||
			webattack.IsPluginUploadRequest(uri) ||
			webattack.IsPluginJSPExecution(uri) ||
			webattack.IsTemplateEndpointExploit(method, uri, ua) ||
			linuxWebURIFallbackRe.MatchString(webattack.Decode(uri)) {
			det := uri
			if status != "" {
				det = fmt.Sprintf("%s (HTTP %s)", uri, status)
			}
			return "web:exploit_request", det, true
		}
		return "", "", false

	case model.EventDatabaseQuery:
		text := firstNonEmptyStr(e.CommandLine, e.Extra["statement"], e.Extra["message"])
		if text != "" && linuxPGExploitRe.MatchString(text) {
			return "postgres:exploit_query", text, true
		}
		return "", "", false

	case model.EventServiceMessage:
		isExim := e.ArtifactType == model.ArtifactEximLog ||
			strings.EqualFold(e.Extra["service"], "exim4") ||
			strings.EqualFold(e.Extra["service"], "exim") ||
			strings.EqualFold(e.ProcessName, "exim4") ||
			strings.EqualFold(e.ProcessName, "exim")
		if !isExim {
			return "", "", false
		}
		hay := strings.Join([]string{
			e.CommandLine,
			e.Extra["exim_payload"],
			e.Extra["message"],
			e.Extra["recipient"],
			e.Extra["sender"],
		}, " ")
		if linuxEximExploitRe.MatchString(hay) {
			sample := firstNonEmptyStr(e.Extra["exim_payload"], e.CommandLine, e.Extra["message"])
			return "exim:command_injection", sample, true
		}
		return "", "", false

	case model.EventPHPError:
		hay := strings.TrimSpace(e.Extra["sql_query"] + " " + e.Extra["message"])
		if hay != "" && linuxPHPExploitRe.MatchString(hay) {
			return "php:backend_exploit", firstNonEmptyStr(e.Extra["sql_query"], e.Extra["message"]), true
		}
		return "", "", false

	case model.EventProcessCreate:
		if e.ArtifactType == model.ArtifactWindowsEventLog {
			return "", "", false
		}
		u := normalizeLinuxUser(firstNonEmptyStr(e.User, e.Extra["user"], e.Extra["uid_name"]))
		if !linuxWebDBServiceUsers[u] {
			return "", "", false
		}
		cmd := firstNonEmptyStr(e.CommandLine, e.ProcessPath, e.ProcessName)
		if cmd == "" || !linuxServiceExecShellRe.MatchString(cmd) {
			return "", "", false
		}
		return "service_exec:" + u, cmd, true
	}
	return "", "", false
}

func parseLinuxCaps(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '+' || r == '='
	}) {
		c := strings.ToLower(strings.TrimSpace(tok))
		if strings.HasPrefix(c, "cap_") && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func isDangerousLinuxSudoersCommand(commands string) bool {
	s := strings.TrimSpace(commands)
	if s == "" {
		return false
	}
	upper := strings.ToUpper(s)
	if upper == "ALL" || strings.Contains(upper, " ALL") || strings.Contains(upper, ",ALL") || strings.Contains(upper, ":ALL") {
		return true
	}
	for _, entry := range strings.Split(s, ",") {
		fields := strings.Fields(strings.TrimSpace(entry))
		if len(fields) == 0 {
			continue
		}
		tok := strings.TrimPrefix(fields[0], "!")
		base := corrBaseName(tok)
		if linuxSudoersGTFOBinsRe.MatchString(base) {
			return true
		}
	}
	return false
}

func isLinuxPrivEscAnchor(e model.Event) (kind string, isStaticConfig bool, isFilesystem bool, detail string, ok bool) {
	switch e.EventType {
	case corrEventLinuxExt4Capability:
		caps := parseLinuxCaps(e.Extra["capabilities"])
		var dangerous []string
		for _, c := range caps {
			if linuxDangerousCapSet[c] {
				dangerous = append(dangerous, c)
			}
		}
		if len(dangerous) == 0 {
			return "", false, false, "", false
		}
		fp := normalizeLinuxPath(firstNonEmptyStr(e.Extra["file_path"], e.FilePath))
		if (fp == "/usr/bin/newuidmap" || fp == "/bin/newuidmap") && len(dangerous) == 1 && dangerous[0] == "cap_setuid" {
			return "", false, false, "", false
		}
		if (fp == "/usr/bin/newgidmap" || fp == "/bin/newgidmap") && len(dangerous) == 1 && dangerous[0] == "cap_setgid" {
			return "", false, false, "", false
		}
		return "ext4_capability", true, false, fmt.Sprintf("%s [%s]", orDashCorr(fp), strings.Join(dangerous, ",")), true

	case corrEventLinuxSudoersRule:
		principal := strings.TrimSpace(firstNonEmptyStr(e.Extra["principal"], e.User))
		pLower := strings.ToLower(principal)
		if pLower == "" || strings.HasPrefix(pLower, "#") || strings.HasPrefix(pLower, "defaults") || pLower == "root" || pLower == "%root" {
			return "", false, false, "", false
		}
		tags := strings.ToUpper(strings.TrimSpace(e.Extra["tags"]))
		cmds := strings.TrimSpace(e.Extra["commands"])
		nopasswd := isLinuxTrue(e.Extra["nopasswd"]) || strings.Contains(tags, "NOPASSWD")
		allCmds := isLinuxTrue(e.Extra["all_commands"]) || strings.EqualFold(cmds, "ALL")
		bare := strings.TrimPrefix(pLower, "%")
		isSvc := linuxWebDBServiceUsers[bare]
		isAll := pLower == "all"
		if !(isAll || (nopasswd && allCmds) || (isSvc && (nopasswd || allCmds || cmds != "")) || isDangerousLinuxSudoersCommand(cmds)) {
			return "", false, false, "", false
		}
		return "sudoers_rule", true, false, fmt.Sprintf("%s (%s)", principal, firstNonEmptyStr(cmds, tags, "sudoers")), true

	case corrEventLinuxPasswdEntry:
		username := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(e.Extra["username"], e.User)))
		isUID0 := isLinuxTrue(e.Extra["is_uid0"]) || strings.TrimSpace(e.Extra["uid"]) == "0"
		if !isUID0 || username == "" || username == "root" {
			return "", false, false, "", false
		}
		return "uid0_passwd_entry", true, false, fmt.Sprintf("user %s (uid=0)", username), true

	case model.EventFilesystemCreated, model.EventFilesystemModified, model.EventFilesystemChanged, model.EventFilesystemAccessed:
		if !hasLinuxCSVFlag(e.Extra["anti_forensic_flag"], "suspicious_suid") {
			return "", false, false, "", false
		}
		fp := firstNonEmptyStr(e.FilePath, e.Extra["file_path"])
		return "suspicious_suid", false, true, fp, true

	case model.EventProcessCreate, corrEventLinuxAuditTTY, model.EventSudoCommand, model.EventPrivilegeSwitch:
		if e.ArtifactType == model.ArtifactWindowsEventLog {
			return "", false, false, "", false
		}
		cmd := firstNonEmptyStr(e.Extra["tty_input"], e.CommandLine, e.ProcessPath, e.ProcessName)
		targetRoot := strings.EqualFold(strings.TrimSpace(e.User), "root") ||
			strings.TrimSpace(e.Extra["uid"]) == "0" ||
			strings.TrimSpace(e.Extra["euid"]) == "0" ||
			strings.EqualFold(strings.TrimSpace(e.Extra["target_user"]), "root") ||
			strings.EqualFold(strings.TrimSpace(e.Extra["runas"]), "root")
		if e.EventType == model.EventSudoCommand || e.EventType == model.EventPrivilegeSwitch {
			if targetRoot || linuxSudoRootIntentRe.MatchString(cmd) {
				return "priv_esc_exec", false, false, firstNonEmptyStr(cmd, e.ProcessName), true
			}
			return "", false, false, "", false
		}
		if cmd == "" || !linuxPrivEscCmdRe.MatchString(cmd) {
			return "", false, false, "", false
		}
		if targetRoot || linuxSudoRootIntentRe.MatchString(cmd) {
			lbl := "priv_esc_exec"
			if e.EventType == corrEventLinuxAuditTTY {
				lbl = "priv_esc_tty"
			}
			return lbl, false, false, cmd, true
		}
		return "", false, false, "", false
	}
	return "", false, false, "", false
}

func buildLinuxWebDBToRootChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	type exploitRec struct {
		ev     model.Event
		kind   string
		detail string
	}
	type escRec struct {
		ev             model.Event
		kind           string
		isStaticConfig bool
		isFilesystem   bool
		detail         string
	}
	type hostBucket struct {
		display  string
		exploits []exploitRec
		escs     []escRec
	}

	buckets := map[string]*hostBucket{}
	getBucket := func(key, display string) *hostBucket {
		b := buckets[key]
		if b == nil {
			b = &hostBucket{display: display}
			buckets[key] = b
		}
		return b
	}

	sorted := sortLinuxCorrEvents(events)
	for _, e := range sorted {
		if e.ID == "" {
			continue
		}
		hk, disp := resolveLinuxHost(e, reg)
		if hk == "" {
			continue
		}
		if kind, det, ok := isLinuxWebOrDBCompromiseAnchor(e); ok {
			b := getBucket(hk, disp)
			b.exploits = append(b.exploits, exploitRec{ev: e, kind: kind, detail: det})
		}
		if kind, isStat, isFS, det, ok := isLinuxPrivEscAnchor(e); ok {
			b := getBucket(hk, disp)
			b.escs = append(b.escs, escRec{ev: e, kind: kind, isStaticConfig: isStat, isFilesystem: isFS, detail: det})
		}
	}

	hostKeys := make([]string, 0, len(buckets))
	for hk := range buckets {
		hostKeys = append(hostKeys, hk)
	}
	sort.Strings(hostKeys)

	groups := map[string]*linuxCorrGroup{}
	for _, hk := range hostKeys {
		b := buckets[hk]
		if len(b.exploits) == 0 || len(b.escs) == 0 {
			continue
		}

		var matchedExploits []exploitRec
		expSeen := map[string]bool{}
		var matchedEscs []escRec
		escSeen := map[string]bool{}
		basisSet := map[string]bool{}

		for _, ex := range b.exploits {
			for _, es := range b.escs {
				if ex.ev.ID == es.ev.ID {
					continue
				}
				matched := false
				basis := ""
				switch {
				case es.isStaticConfig && es.ev.Timestamp.IsZero():
					matched = true
					basis = "static host privilege-escalation configuration snapshot (undated; proves escalation vector present on host)"
				case es.isStaticConfig && !es.ev.Timestamp.IsZero():
					matched = true
					basis = fmt.Sprintf("host privilege-escalation configuration artifact (recorded %s) matched on resolved host", fmtCorrTime(es.ev.Timestamp))
				case es.isFilesystem && es.ev.Timestamp.IsZero():
					matched = true
					basis = "undated filesystem SUID artifact matched on resolved host"
				case es.isFilesystem && !es.ev.Timestamp.IsZero() && !ex.ev.Timestamp.IsZero():
					if ok, delta := withinAsymmetricWindow(ex.ev.Timestamp, es.ev.Timestamp, linuxWebEscLeadWindow, linuxWebSUIDWindow); ok {
						matched = true
						basis = fmt.Sprintf("suspicious SUID filesystem event within [-5m, +24h] of compromise (delta %s)", formatSignedDelta(delta))
					}
				case !ex.ev.Timestamp.IsZero() && !es.ev.Timestamp.IsZero():
					if ok, delta := withinAsymmetricWindow(ex.ev.Timestamp, es.ev.Timestamp, linuxWebEscLeadWindow, linuxWebEscFollowWindow); ok {
						matched = true
						basis = fmt.Sprintf("privilege-escalation execution within [-5m, +2h] of compromise (delta %s)", formatSignedDelta(delta))
					}
				}
				if matched {
					if !expSeen[ex.ev.ID] {
						expSeen[ex.ev.ID] = true
						matchedExploits = append(matchedExploits, ex)
					}
					if !escSeen[es.ev.ID] {
						escSeen[es.ev.ID] = true
						matchedEscs = append(matchedEscs, es)
					}
					if basis != "" {
						basisSet[basis] = true
					}
				}
			}
		}

		if len(matchedExploits) == 0 || len(matchedEscs) == 0 {
			continue
		}

		g := newLinuxCorrGroup(hk)
		g.add(true, matchedExploits[0].ev)
		g.add(true, matchedEscs[0].ev)
		for _, ex := range matchedExploits[1:] {
			g.add(false, ex.ev)
		}
		for _, es := range matchedEscs[1:] {
			g.add(false, es.ev)
		}

		expKinds := map[string]bool{}
		for _, ex := range matchedExploits {
			expKinds[ex.kind] = true
		}
		escKinds := map[string]bool{}
		for _, es := range matchedEscs {
			escKinds[es.kind] = true
		}

		expList := sortedCorrKeys(expKinds)
		escList := sortedCorrKeys(escKinds)
		expSnip := redactLinuxSnippet(matchedExploits[0].detail, linuxSnippetDefaultLimit)
		escSnip := redactLinuxSnippet(matchedEscs[0].detail, linuxSnippetDefaultLimit)

		g.title = fmt.Sprintf("Linux web/DB compromise (%s) to privilege escalation (%s) on %s",
			expList[0], escList[0], b.display)
		g.desc = fmt.Sprintf(
			"Host %q recorded %d web/database compromise indicator(s) [%s] (earliest at %s: %q) correlated with %d root privilege-escalation indicator(s) [%s] (example at %s: %q). Pivot basis: resolved host %q; %s.",
			b.display,
			len(matchedExploits), strings.Join(expList, ", "), fmtCorrTime(matchedExploits[0].ev.Timestamp), orDashCorr(expSnip),
			len(matchedEscs), strings.Join(escList, ", "), fmtCorrTime(matchedEscs[0].ev.Timestamp), orDashCorr(escSnip),
			b.display, strings.Join(sortedCorrKeys(basisSet), "; "),
		)
		groups[hk] = g
	}

	return finalizeLinuxCorrGroups(caseID, corrLinuxWebDBToRoot, groups)
}

// ---------- Chain 3: linux_timestomp_or_logwipe_chain ----------

var linuxCriticalLogUnits = map[string]bool{
	"auditd":           true,
	"rsyslog":          true,
	"syslog-ng":        true,
	"systemd-journald": true,
	"journald":         true,
}

var linuxAntiForensicBodyfileFlags = []string{
	"log_devnull_symlink",
	"zeroed_log_file",
	"dev_regular_file",
	"dot_hidden_system_path",
}

func isLinuxAntiForensicAnchor(e model.Event) (kind string, detail string, ok bool) {
	switch e.EventType {
	case corrEventLinuxInodeAnomaly:
		timestomp := isLinuxTrue(e.Extra["timestomp_suspect"])
		delta, err := strconv.ParseInt(strings.TrimSpace(e.Extra["inode_delta"]), 10, 64)
		largeJump := err == nil && (delta >= linuxInodeJumpMinDelta || delta <= -linuxInodeJumpMinDelta)
		if !timestomp && !largeJump {
			return "", "", false
		}
		fp := firstNonEmptyStr(e.Extra["file_path"], e.FilePath)
		if timestomp {
			return "inode_timestomp", fmt.Sprintf("%s (inode=%s, delta=%s)", orDashCorr(fp), orDashCorr(e.Extra["inode"]), orDashCorr(e.Extra["inode_delta"])), true
		}
		return "inode_jump", fmt.Sprintf("%s (inode=%s, delta=%s)", orDashCorr(fp), orDashCorr(e.Extra["inode"]), orDashCorr(e.Extra["inode_delta"])), true

	case model.EventFilesystemCreated, model.EventFilesystemModified, model.EventFilesystemChanged, model.EventFilesystemAccessed:
		flagsRaw := e.Extra["anti_forensic_flag"]
		fp := firstNonEmptyStr(e.FilePath, e.Extra["file_path"])
		symTarget := strings.TrimSpace(e.Extra["symlink_target"])
		var matched []string
		for _, f := range linuxAntiForensicBodyfileFlags {
			if hasLinuxCSVFlag(flagsRaw, f) {
				matched = append(matched, f)
			}
		}
		if len(matched) == 0 && strings.EqualFold(symTarget, "/dev/null") && strings.HasPrefix(strings.ToLower(normalizeLinuxPath(fp)), "/var/log/") {
			matched = append(matched, "log_devnull_symlink")
		}
		if len(matched) == 0 {
			return "", "", false
		}
		det := fp
		if symTarget != "" {
			det = fmt.Sprintf("%s -> %s", orDashCorr(fp), symTarget)
		}
		return strings.Join(matched, "+"), det, true

	case corrEventLinuxAuditKernel:
		auditType := strings.ToUpper(strings.TrimSpace(e.Extra["audit_type"]))
		if auditType == "SERVICE_STOP" {
			unit := normalizeLinuxServiceUnit(e.Extra["unit"])
			if linuxCriticalLogUnits[unit] {
				return "service_stop:" + unit, firstNonEmptyStr(e.Extra["unit"], unit), true
			}
		}
		if (auditType == "CONFIG_CHANGE" || auditType == "") && strings.TrimSpace(e.Extra["audit_enabled"]) == "0" {
			return "audit_disabled", firstNonEmptyStr(e.Extra["op"], "audit_enabled=0"), true
		}
		return "", "", false
	}
	return "", "", false
}

func isLinuxCorroboratingActivityAnchor(e model.Event) (kind string, detail string, ok bool) {
	if e.ArtifactType == model.ArtifactWindowsEventLog {
		return "", "", false
	}
	switch e.EventType {
	case model.EventLogonSuccess:
		det := firstNonEmptyStr(e.User, e.Extra["username"])
		if src := firstNonEmptyStr(e.NetworkSource, e.Extra["source_ip"], e.Extra["rhost"]); src != "" {
			det = fmt.Sprintf("%s from %s", orDashCorr(det), src)
		}
		return "logon_success", det, true
	case model.EventSessionStart:
		return "session_start", firstNonEmptyStr(e.User, e.Extra["username"], e.Extra["tty"]), true
	case model.EventProcessCreate:
		return "process_create", firstNonEmptyStr(e.CommandLine, e.ProcessPath, e.ProcessName), true
	case corrEventLinuxAuditTTY:
		return "audit_tty", firstNonEmptyStr(e.Extra["tty_input"], e.CommandLine), true
	case corrEventLinuxELFTriage:
		fp := firstNonEmptyStr(e.Extra["file_path"], e.FilePath)
		anom := strings.TrimSpace(e.Extra["anomalies"])
		if anom != "" {
			return "elf_triage", fmt.Sprintf("%s (%s)", orDashCorr(fp), anom), true
		}
		return "elf_triage", fp, true
	}
	return "", "", false
}

func buildLinuxTimestompOrLogWipeChains(caseID string, events []model.Event, reg *hostid.Registry) []model.Correlation {
	type afRec struct {
		ev     model.Event
		kind   string
		detail string
	}
	type actRec struct {
		ev     model.Event
		kind   string
		detail string
	}
	type hostBucket struct {
		display string
		tamper  []afRec
		acts    []actRec
	}

	buckets := map[string]*hostBucket{}
	getBucket := func(key, display string) *hostBucket {
		b := buckets[key]
		if b == nil {
			b = &hostBucket{display: display}
			buckets[key] = b
		}
		return b
	}

	sorted := sortLinuxCorrEvents(events)
	for _, e := range sorted {
		if e.ID == "" {
			continue
		}
		hk, disp := resolveLinuxHost(e, reg)
		if hk == "" {
			continue
		}
		if kind, det, ok := isLinuxAntiForensicAnchor(e); ok {
			b := getBucket(hk, disp)
			b.tamper = append(b.tamper, afRec{ev: e, kind: kind, detail: det})
		}
		if kind, det, ok := isLinuxCorroboratingActivityAnchor(e); ok {
			b := getBucket(hk, disp)
			b.acts = append(b.acts, actRec{ev: e, kind: kind, detail: det})
		}
	}

	hostKeys := make([]string, 0, len(buckets))
	for hk := range buckets {
		hostKeys = append(hostKeys, hk)
	}
	sort.Strings(hostKeys)

	groups := map[string]*linuxCorrGroup{}
	for _, hk := range hostKeys {
		b := buckets[hk]
		if len(b.tamper) == 0 || len(b.acts) == 0 {
			continue
		}

		var matchedTamper []afRec
		tamperSeen := map[string]bool{}
		var matchedActs []actRec
		actSeen := map[string]bool{}
		basisSet := map[string]bool{}
		hasDatedPair := false
		var minDatedDelta time.Duration

		for _, tr := range b.tamper {
			for _, ar := range b.acts {
				if tr.ev.ID == ar.ev.ID {
					continue
				}
				matched := false
				basis := ""
				switch {
				case !tr.ev.Timestamp.IsZero() && !ar.ev.Timestamp.IsZero():
					diff := absDur(ar.ev.Timestamp.Sub(tr.ev.Timestamp))
					if diff <= linuxAntiForensicWindow {
						matched = true
						if !hasDatedPair || diff < minDatedDelta {
							hasDatedPair = true
							minDatedDelta = diff
						}
					}
				case tr.ev.Timestamp.IsZero() && !ar.ev.Timestamp.IsZero():
					matched = true
					basis = "undated filesystem/inode anti-forensic artifact paired with dated host activity by resolved host identity"
				case !tr.ev.Timestamp.IsZero() && ar.ev.Timestamp.IsZero():
					matched = true
					basis = "dated anti-forensic event paired with undated static host artifact (e.g., ELF triage) by resolved host identity"
				default:
					matched = true
					basis = "undated anti-forensic and static host artifacts paired by resolved host identity (no event timestamps)"
				}
				if matched {
					if !tamperSeen[tr.ev.ID] {
						tamperSeen[tr.ev.ID] = true
						matchedTamper = append(matchedTamper, tr)
					}
					if !actSeen[ar.ev.ID] {
						actSeen[ar.ev.ID] = true
						matchedActs = append(matchedActs, ar)
					}
					if basis != "" {
						basisSet[basis] = true
					}
				}
			}
		}
		if hasDatedPair {
			basisSet[fmt.Sprintf("dated anti-forensic and activity events within ±2h (min delta %s)", minDatedDelta.Round(time.Second))] = true
		}

		if len(matchedTamper) == 0 || len(matchedActs) == 0 {
			continue
		}

		g := newLinuxCorrGroup(hk)
		g.add(true, matchedTamper[0].ev)
		g.add(true, matchedActs[0].ev)
		for _, tr := range matchedTamper[1:] {
			g.add(false, tr.ev)
		}
		for _, ar := range matchedActs[1:] {
			g.add(false, ar.ev)
		}

		tamperKinds := map[string]bool{}
		for _, tr := range matchedTamper {
			tamperKinds[tr.kind] = true
		}
		actKinds := map[string]bool{}
		for _, ar := range matchedActs {
			actKinds[ar.kind] = true
		}

		tamperList := sortedCorrKeys(tamperKinds)
		actList := sortedCorrKeys(actKinds)
		tamperSnip := redactLinuxSnippet(matchedTamper[0].detail, linuxSnippetDefaultLimit)
		actSnip := redactLinuxSnippet(matchedActs[0].detail, linuxSnippetDefaultLimit)

		g.title = fmt.Sprintf("Linux anti-forensic tampering (%s) with host activity (%s) on %s",
			tamperList[0], actList[0], b.display)
		g.desc = fmt.Sprintf(
			"Host %q exhibited %d anti-forensic tampering indicator(s) [%s] (example at %s: %q) corroborated by %d host activity artifact(s) [%s] (example at %s: %q). Pivot basis: resolved host %q; %s.",
			b.display,
			len(matchedTamper), strings.Join(tamperList, ", "), fmtCorrTime(matchedTamper[0].ev.Timestamp), orDashCorr(tamperSnip),
			len(matchedActs), strings.Join(actList, ", "), fmtCorrTime(matchedActs[0].ev.Timestamp), orDashCorr(actSnip),
			b.display, strings.Join(sortedCorrKeys(basisSet), "; "),
		)
		groups[hk] = g
	}

	return finalizeLinuxCorrGroups(caseID, corrLinuxTimestompOrLogWipe, groups)
}
