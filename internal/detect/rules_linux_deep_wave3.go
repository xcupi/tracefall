package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"tracefall/internal/cmdsem"
	"tracefall/internal/model"
)

// Linux Deep Forensics Wave 3 (L9 & L10) local event type constants matching
// the shared parser/ingestion contract byte-for-byte so internal/detect
// remains decoupled from parser packages.
const (
	eventMySQLLogEntry  = "mysql_log_entry"
	eventLinuxELFTriage = "linux_elf_triage"
)

func linuxDeepWave3Rules() []Rule {
	return []Rule{
		mysqlWebshellOrUDFRCE{},
		mysqlPrivilegeOrAccountAbuse{},
		mysqlAuthBruteforce{},
		linuxELFAnomalousBinary{},
	}
}

func linuxWave3HostKey(e model.Event) string {
	h := strings.ToLower(strings.TrimSpace(e.Host))
	if h == "" {
		return "\x00" + e.CollectionID
	}
	return h
}

func isLinuxWave3True(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), "true")
}

// SQL password literal redaction patterns applied before cmdsem.Redact so
// credential literals embedded in MySQL account/grant statements never leak
// into finding descriptions.
var (
	mysqlIdentifiedByRe = regexp.MustCompile(`(?i)\b(IDENTIFIED(?:\s+WITH\s+[^\s;]+)?\s+BY(?:\s+PASSWORD)?\s+)(?:'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*")`)
	mysqlPasswordFuncRe = regexp.MustCompile(`(?i)\b(PASSWORD\s*\(\s*)(?:'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*")(\s*\))`)
	mysqlSetPasswordRe  = regexp.MustCompile(`(?i)\b(SET\s+PASSWORD(?:\s+FOR\s+[^\s=]+)?\s*=\s*)(?:'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*")`)
	mysqlAuthStringRe   = regexp.MustCompile(`(?i)\b((?:authentication_string|password)\s*=\s*)(?:'(?:[^'\\]|\\.|'')*'|"(?:[^"\\]|\\.|"")*")`)
)

func redactMySQLStatement(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = mysqlIdentifiedByRe.ReplaceAllString(s, "${1}'<redacted>'")
	s = mysqlPasswordFuncRe.ReplaceAllString(s, "${1}'<redacted>'${2}")
	s = mysqlSetPasswordRe.ReplaceAllString(s, "${1}'<redacted>'")
	s = mysqlAuthStringRe.ReplaceAllString(s, "${1}'<redacted>'")
	return cmdsem.Redact(s)
}

// ---------- 1. MySQL Webshell Drop, UDF RCE, or Arbitrary File Read ----------

type mysqlWebshellOrUDFRCE struct{}

func (mysqlWebshellOrUDFRCE) ID() string { return "mysql-webshell-or-udf-rce" }

func (mysqlWebshellOrUDFRCE) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMySQLLogEntry}}
}

var (
	mysqlIntoOutfileRe      = regexp.MustCompile(`(?i)\bINTO\s+(?:OUTFILE|DUMPFILE)\b`)
	mysqlCreateFuncSonameRe = regexp.MustCompile(`(?i)\bCREATE\s+(?:AGGREGATE\s+)?FUNCTION\b[\s\S]*?\bSONAME\b`)
	mysqlLoadFileRe         = regexp.MustCompile(`(?i)\bLOAD_FILE\s*\(`)
	mysqlUDFExecRe          = regexp.MustCompile(`(?i)\b(?:sys_exec|sys_eval)\s*\(`)
)

func (r mysqlWebshellOrUDFRCE) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMySQLLogEntry) {
		suspKind := strings.ToLower(strings.TrimSpace(e.Extra["suspicious_sql"]))
		stmt := strings.TrimSpace(firstNonEmptyStr(e.Extra["statement"], e.CommandLine))

		hasOutfile := suspKind == "into_outfile" || (stmt != "" && mysqlIntoOutfileRe.MatchString(stmt))
		hasUDF := suspKind == "udf_create" || (stmt != "" && (mysqlCreateFuncSonameRe.MatchString(stmt) || mysqlUDFExecRe.MatchString(stmt)))
		hasLoadFile := suspKind == "load_file" || (stmt != "" && mysqlLoadFileRe.MatchString(stmt))

		if !hasOutfile && !hasUDF && !hasLoadFile {
			continue
		}

		var reasons []string
		var summaryTags []string
		if hasOutfile {
			reasons = append(reasons, "writes server-side file via INTO OUTFILE/DUMPFILE (potential webshell or binary drop)")
			summaryTags = append(summaryTags, "INTO OUTFILE/DUMPFILE")
		}
		if hasUDF {
			reasons = append(reasons, "creates or invokes a native MySQL UDF shared library (CREATE FUNCTION ... SONAME / sys_exec / sys_eval)")
			summaryTags = append(summaryTags, "UDF RCE")
		}
		if hasLoadFile {
			reasons = append(reasons, "reads arbitrary server filesystem content via LOAD_FILE()")
			summaryTags = append(summaryTags, "LOAD_FILE")
		}

		user := strings.TrimSpace(firstNonEmptyStr(e.Extra["mysql_user"], e.User))
		clientHost := strings.TrimSpace(firstNonEmptyStr(e.Extra["client_host"], e.NetworkSource))
		db := strings.TrimSpace(e.Extra["database"])
		logKind := strings.TrimSpace(e.Extra["log_kind"])

		var meta []string
		if user != "" {
			meta = append(meta, "user="+clipText(cmdsem.Redact(user), 64))
		}
		if clientHost != "" {
			meta = append(meta, "client="+clipText(cmdsem.Redact(clientHost), 80))
		}
		if db != "" {
			meta = append(meta, "db="+clipText(cmdsem.Redact(db), 64))
		}
		if logKind != "" {
			meta = append(meta, "log="+clipText(cmdsem.Redact(logKind), 32))
		}
		metaStr := ""
		if len(meta) > 0 {
			metaStr = " (" + strings.Join(meta, ", ") + ")"
		}

		stmtNote := ""
		if stmt != "" {
			stmtNote = fmt.Sprintf(" Statement: %q.", clipText(redactMySQLStatement(stmt), 240))
		}

		title := fmt.Sprintf("MySQL %s abuse on %s", strings.Join(summaryTags, " / "), orUnknown(e.Host))
		desc := fmt.Sprintf(
			"Host %q%s recorded high-risk MySQL SQL activity%s that %s.%s "+
				"Adversaries abuse MySQL file-write, file-read, and native UDF primitives to drop webshells, harvest credentials, or execute OS commands.",
			orUnknown(e.Host), formatEventSpan(e, e), metaStr,
			strings.Join(reasons, "; "), stmtNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityCritical, model.ConfidenceHigh, desc,
			[]string{"T1505.001", "T1505.003"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 2. MySQL Privilege Escalation or Account Manipulation ----------

type mysqlPrivilegeOrAccountAbuse struct{}

func (mysqlPrivilegeOrAccountAbuse) ID() string { return "mysql-privilege-or-account-abuse" }

func (mysqlPrivilegeOrAccountAbuse) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMySQLLogEntry}}
}

var (
	mysqlPrivGrantRe        = regexp.MustCompile(`(?i)\bGRANT\s+[A-Za-z0-9_,\s()]*?\b(?:ALL(?:\s+PRIVILEGES)?|SUPER|FILE)\b[A-Za-z0-9_,\s()]*?\bON\b`)
	mysqlCreateUserRe       = regexp.MustCompile(`(?i)\bCREATE\s+USER\b`)
	mysqlAlterUserIdentRe   = regexp.MustCompile(`(?i)\bALTER\s+USER\b[^;]*\bIDENTIFIED\b[^;]*\bBY\b`)
	mysqlInsertMysqlUserRe  = regexp.MustCompile("(?i)\\bINSERT\\s+(?:IGNORE\\s+)?INTO\\s+`?mysql`?\\s*\\.\\s*`?user`?\\b")
	mysqlGrantStructureRe   = regexp.MustCompile(`(?i)^\s*GRANT\s+([A-Za-z_,\s]+?)\s+ON\s+([^\s;]+)\s+TO\b`)
	mysqlWithGrantOptionRe  = regexp.MustCompile(`(?i)\bWITH\s+GRANT\s+OPTION\b`)
	mysqlGrantIdentifiedRe  = regexp.MustCompile(`(?i)\bIDENTIFIED\b`)
	mysqlBenignReadOnlyPriv = map[string]bool{
		"select":    true,
		"show view": true,
	}
	mysqlSystemSchemaNames = map[string]bool{
		"*":                  true,
		"mysql":              true,
		"sys":                true,
		"performance_schema": true,
		"information_schema": true,
	}
)

// isBenignReadOnlyAppGrant returns true when a GRANT statement grants solely
// read-only privileges (SELECT / SHOW VIEW) on a specific non-system database
// or table, without WITH GRANT OPTION or implicit account creation via
// IDENTIFIED BY.
func isBenignReadOnlyAppGrant(stmt string) bool {
	s := strings.TrimSpace(stmt)
	if s == "" {
		return false
	}
	if mysqlWithGrantOptionRe.MatchString(s) || mysqlGrantIdentifiedRe.MatchString(s) {
		return false
	}
	m := mysqlGrantStructureRe.FindStringSubmatch(s)
	if len(m) < 3 {
		return false
	}

	privRaw := strings.TrimSpace(m[1])
	targetRaw := strings.TrimSpace(m[2])
	if privRaw == "" || targetRaw == "" {
		return false
	}

	privParts := strings.Split(privRaw, ",")
	if len(privParts) == 0 {
		return false
	}
	for _, p := range privParts {
		norm := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(p)), " "))
		if !mysqlBenignReadOnlyPriv[norm] {
			return false
		}
	}

	// Scope must be a specific application schema (e.g. appdb.* or appdb.tbl),
	// never global (*.*) or a system schema (mysql.*, sys.*, etc.).
	dotIdx := strings.IndexByte(targetRaw, '.')
	if dotIdx <= 0 {
		return false
	}
	schema := strings.ToLower(strings.Trim(strings.TrimSpace(targetRaw[:dotIdx]), "`\"'"))
	if schema == "" || mysqlSystemSchemaNames[schema] {
		return false
	}
	return true
}

func (r mysqlPrivilegeOrAccountAbuse) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventMySQLLogEntry) {
		suspKind := strings.ToLower(strings.TrimSpace(e.Extra["suspicious_sql"]))
		stmt := strings.TrimSpace(firstNonEmptyStr(e.Extra["statement"], e.CommandLine))

		// Always suppress benign read-only application GRANT SELECT statements
		// (even if upstream log tagging flagged a generic priv_grant).
		if stmt != "" && isBenignReadOnlyAppGrant(stmt) {
			continue
		}

		hasPrivGrant := suspKind == "priv_grant" || (stmt != "" && mysqlPrivGrantRe.MatchString(stmt))
		hasCreateUser := suspKind == "user_create" || (stmt != "" && mysqlCreateUserRe.MatchString(stmt))
		hasAlterUser := stmt != "" && mysqlAlterUserIdentRe.MatchString(stmt)
		hasDirectInsert := stmt != "" && mysqlInsertMysqlUserRe.MatchString(stmt)

		if !hasPrivGrant && !hasCreateUser && !hasAlterUser && !hasDirectInsert {
			continue
		}

		var reasons []string
		var tags []string
		if hasPrivGrant {
			reasons = append(reasons, "grants high-risk database privileges (ALL/SUPER/FILE or administrative GRANT)")
			tags = append(tags, "privilege grant")
		}
		if hasCreateUser {
			reasons = append(reasons, "creates a MySQL database account (CREATE USER)")
			tags = append(tags, "account creation")
		}
		if hasAlterUser {
			reasons = append(reasons, "modifies account credentials via ALTER USER ... IDENTIFIED BY")
			tags = append(tags, "credential change")
		}
		if hasDirectInsert {
			reasons = append(reasons, "directly inserts into mysql.user system privilege table")
			tags = append(tags, "direct mysql.user insert")
		}

		user := strings.TrimSpace(firstNonEmptyStr(e.Extra["mysql_user"], e.User))
		clientHost := strings.TrimSpace(firstNonEmptyStr(e.Extra["client_host"], e.NetworkSource))
		db := strings.TrimSpace(e.Extra["database"])

		var meta []string
		if user != "" {
			meta = append(meta, "user="+clipText(cmdsem.Redact(user), 64))
		}
		if clientHost != "" {
			meta = append(meta, "client="+clipText(cmdsem.Redact(clientHost), 80))
		}
		if db != "" {
			meta = append(meta, "db="+clipText(cmdsem.Redact(db), 64))
		}
		metaStr := ""
		if len(meta) > 0 {
			metaStr = " (" + strings.Join(meta, ", ") + ")"
		}

		stmtNote := ""
		if stmt != "" {
			stmtNote = fmt.Sprintf(" Statement: %q.", clipText(redactMySQLStatement(stmt), 240))
		}

		title := fmt.Sprintf("MySQL %s observed on %s", strings.Join(tags, " / "), orUnknown(e.Host))
		desc := fmt.Sprintf(
			"Host %q%s recorded MySQL privilege or account manipulation%s that %s.%s "+
				"Unauthorized database account creation, password tampering, or ALL/SUPER/FILE grants establish persistent database access and enable filesystem/OS pivoting.",
			orUnknown(e.Host), formatEventSpan(e, e), metaStr,
			strings.Join(reasons, "; "), stmtNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			model.SeverityHigh, model.ConfidenceHigh, desc,
			[]string{"T1136", "T1098"}, []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}

// ---------- 3. MySQL Authentication Brute-Force Burst ----------

type mysqlAuthBruteforce struct{}

func (mysqlAuthBruteforce) ID() string { return "mysql-auth-bruteforce" }

func (mysqlAuthBruteforce) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventMySQLLogEntry}}
}

const (
	mysqlBruteWindow        = 10 * time.Minute
	mysqlBruteMinFailures   = 10
	mysqlBruteHighFailures  = 50
	mysqlBruteSuccessWindow = 30 * time.Minute
)

func (r mysqlAuthBruteforce) Evaluate(events []model.Event) []model.Finding {
	type groupKey struct {
		caseID, hostKey, clientHostKey string
	}

	failures := map[groupKey][]model.Event{}
	successes := map[groupKey][]model.Event{}
	clientDisplay := map[groupKey]string{}

	for _, e := range byType(events, eventMySQLLogEntry) {
		if e.Timestamp.IsZero() {
			continue
		}
		clientHost := strings.TrimSpace(firstNonEmptyStr(e.Extra["client_host"], e.NetworkSource))
		if clientHost == "" {
			continue
		}
		k := groupKey{
			caseID:        e.CaseID,
			hostKey:       linuxWave3HostKey(e),
			clientHostKey: strings.ToLower(clientHost),
		}
		if _, ok := clientDisplay[k]; !ok {
			clientDisplay[k] = clientHost
		}

		authFailed := isLinuxWave3True(e.Extra["auth_failed"])
		if authFailed {
			failures[k] = append(failures[k], e)
			continue
		}
		if strings.EqualFold(strings.TrimSpace(e.Extra["command_type"]), "Connect") {
			successes[k] = append(successes[k], e)
		}
	}

	keys := make([]groupKey, 0, len(failures))
	for k, list := range failures {
		if len(list) >= mysqlBruteMinFailures {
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
		return a.clientHostKey < b.clientHostKey
	})

	sortByTimeID := func(list []model.Event) {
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
		sortByTimeID(fails)
		succs := successes[k]
		sortByTimeID(succs)

		for i := 0; i < len(fails); {
			j := i
			for j < len(fails) && fails[j].Timestamp.Sub(fails[i].Timestamp) <= mysqlBruteWindow {
				j++
			}
			if j-i < mysqlBruteMinFailures {
				i++
				continue
			}

			// Select the densest overlapping 10-minute window so a continuous
			// ramp-up is reported once rather than split across multiple findings.
			bestI, bestJ := i, j
			for cand := i + 1; cand < j; cand++ {
				end := bestJ
				if end < cand {
					end = cand
				}
				for end < len(fails) && fails[end].Timestamp.Sub(fails[cand].Timestamp) <= mysqlBruteWindow {
					end++
				}
				if end-cand > bestJ-bestI {
					bestI, bestJ = cand, end
				}
			}

			burst := fails[bestI:bestJ]
			burstFirst := burst[0].Timestamp
			burstLast := burst[len(burst)-1].Timestamp

			// Correlate against any non-failed Connect from the same client_host
			// on the same host during or within 30 minutes after the burst.
			var matchedSuccess *model.Event
			for idx := range succs {
				s := succs[idx]
				if !s.Timestamp.Before(burstFirst) && s.Timestamp.Sub(burstLast) <= mysqlBruteSuccessWindow {
					matchedSuccess = &succs[idx]
					break
				}
			}

			sev := model.SeverityMedium
			var escReasons []string
			if len(burst) >= mysqlBruteHighFailures {
				sev = model.SeverityHigh
				escReasons = append(escReasons, fmt.Sprintf("high-volume burst (%d >= %d failed attempts)", len(burst), mysqlBruteHighFailures))
			}
			if matchedSuccess != nil {
				sev = model.SeverityHigh
				succUser := strings.TrimSpace(firstNonEmptyStr(matchedSuccess.Extra["mysql_user"], matchedSuccess.User))
				escReasons = append(escReasons, fmt.Sprintf("non-failed Connect for %q at %s within 30 minutes of the burst",
					orUnknown(cmdsem.Redact(succUser)), fmtTime(matchedSuccess.Timestamp)))
			}

			usersSet := map[string]bool{}
			for _, fe := range burst {
				if u := strings.TrimSpace(firstNonEmptyStr(fe.Extra["mysql_user"], fe.User)); u != "" {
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

			clientStr := clipText(cmdsem.Redact(clientDisplay[k]), 100)
			hostDisplay := orUnknown(burst[0].Host)
			title := fmt.Sprintf("MySQL authentication brute-force burst: %d failed logins from %s", len(burst), clientStr)
			escText := ""
			if len(escReasons) > 0 {
				escText = " Escalated to HIGH severity: " + strings.Join(escReasons, "; ") + "."
			}
			desc := fmt.Sprintf(
				"Host %q recorded %d failed MySQL authentication attempts from %s between %s and %s "+
					"(within a 10-minute window) targeting account(s): %s.%s",
				hostDisplay, len(burst), clientStr, fmtTime(burstFirst), fmtTime(burstLast),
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

// ---------- 4. Linux Anomalous ELF Binary Triage ----------

type linuxELFAnomalousBinary struct{}

func (linuxELFAnomalousBinary) ID() string { return "linux-elf-anomalous-binary" }

func (linuxELFAnomalousBinary) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{eventLinuxELFTriage}}
}

var recognizedELFAnomalies = map[string]string{
	"rwx_pt_load":              "writable and executable PT_LOAD segment (RWX memory mapping)",
	"upx_packed":               "UPX packer signature detected",
	"sectionless_elf":          "sectionless ELF binary (section header table stripped or zeroed)",
	"suspicious_rpath":         "suspicious DT_RPATH/DT_RUNPATH pointing to temporary, relative, or user-writable path",
	"temp_shared_object_ctor":  "shared object staged in a temporary path with .init_array constructor",
	"pam_network_implant_hint": "PAM shared object exhibiting network/socket implant indicators",
}

func parseELFAnomalies(e model.Event) map[string]bool {
	found := map[string]bool{}
	raw := strings.TrimSpace(e.Extra["anomalies"])
	if raw != "" {
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ';' || r == '|' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			norm := strings.ToLower(strings.TrimSpace(tok))
			if norm == "" || norm == "none" {
				continue
			}
			if _, ok := recognizedELFAnomalies[norm]; ok {
				found[norm] = true
			}
		}
	}
	if isLinuxWave3True(e.Extra["has_rwx_load"]) {
		found["rwx_pt_load"] = true
	}
	if isLinuxWave3True(e.Extra["is_upx_packed"]) {
		found["upx_packed"] = true
	}
	if isLinuxWave3True(e.Extra["is_sectionless"]) {
		found["sectionless_elf"] = true
	}
	return found
}

func elfAnomalyTechniques(anomalies map[string]bool) []string {
	techSet := map[string]bool{}
	if anomalies["rwx_pt_load"] || anomalies["upx_packed"] || anomalies["sectionless_elf"] {
		techSet["T1027.002"] = true
	}
	if anomalies["suspicious_rpath"] || anomalies["temp_shared_object_ctor"] {
		techSet["T1574.006"] = true
	}
	if anomalies["pam_network_implant_hint"] {
		techSet["T1556.003"] = true
	}
	return sortedKeys(techSet)
}

func (r linuxELFAnomalousBinary) Evaluate(events []model.Event) []model.Finding {
	var out []model.Finding
	for _, e := range byType(events, eventLinuxELFTriage) {
		anomalies := parseELFAnomalies(e)
		if len(anomalies) == 0 {
			continue
		}

		sev := model.SeverityHigh
		var escReasons []string
		if anomalies["pam_network_implant_hint"] {
			sev = model.SeverityCritical
			escReasons = append(escReasons, "PAM shared object carries network implant indicators")
		}
		if anomalies["temp_shared_object_ctor"] {
			sev = model.SeverityCritical
			escReasons = append(escReasons, "temporary shared object includes .init_array constructor for covert preload execution")
		}
		if anomalies["rwx_pt_load"] && (anomalies["upx_packed"] || anomalies["sectionless_elf"]) {
			sev = model.SeverityCritical
			escReasons = append(escReasons, "combines RWX PT_LOAD segment with UPX packing or stripped/sectionless ELF headers")
		}

		sortedAnom := sortedKeys(anomalies)
		reasons := make([]string, 0, len(sortedAnom))
		for _, a := range sortedAnom {
			reasons = append(reasons, recognizedELFAnomalies[a])
		}

		filePath := strings.TrimSpace(firstNonEmptyStr(e.Extra["file_path"], e.FilePath))
		sha256Hex := strings.TrimSpace(e.Extra["sha256"])
		elfClass := strings.TrimSpace(e.Extra["elf_class"])
		machine := strings.TrimSpace(e.Extra["machine"])
		elfType := strings.TrimSpace(e.Extra["elf_type"])
		rpath := strings.TrimSpace(e.Extra["rpath"])
		runpath := strings.TrimSpace(e.Extra["runpath"])
		neededLibs := strings.TrimSpace(e.Extra["needed_libs"])
		sectionCount := strings.TrimSpace(e.Extra["section_count"])

		var meta []string
		if elfClass != "" {
			meta = append(meta, "class="+clipText(cmdsem.Redact(elfClass), 32))
		}
		if machine != "" {
			meta = append(meta, "machine="+clipText(cmdsem.Redact(machine), 40))
		}
		if elfType != "" {
			meta = append(meta, "type="+clipText(cmdsem.Redact(elfType), 32))
		}
		if sectionCount != "" {
			meta = append(meta, "sections="+clipText(cmdsem.Redact(sectionCount), 16))
		}
		if sha256Hex != "" {
			meta = append(meta, "sha256="+clipText(cmdsem.Redact(sha256Hex), 64))
		}
		if rpath != "" {
			meta = append(meta, "rpath="+clipText(cmdsem.Redact(rpath), 120))
		}
		if runpath != "" {
			meta = append(meta, "runpath="+clipText(cmdsem.Redact(runpath), 120))
		}
		if neededLibs != "" {
			meta = append(meta, "needed="+clipText(cmdsem.Redact(neededLibs), 120))
		}
		metaStr := ""
		if len(meta) > 0 {
			metaStr = " (" + strings.Join(meta, ", ") + ")"
		}

		escNote := ""
		if len(escReasons) > 0 {
			escNote = " Escalated to CRITICAL severity: " + strings.Join(escReasons, "; ") + "."
		}

		title := fmt.Sprintf("Anomalous Linux ELF binary %s [%s]", orUnknown(lastPathToken(filePath)), strings.Join(sortedAnom, ", "))
		desc := fmt.Sprintf(
			"Host %q%s triaged an anomalous ELF binary at %q%s exhibiting [%s]: %s.%s "+
				"Packed, sectionless, RWX-mapped, RPATH-hijacked, or network-capable PAM ELF binaries are high-signal indicators of Linux implants, rootkits, or preload persistence.",
			orUnknown(e.Host), formatEventSpan(e, e),
			clipText(cmdsem.Redact(orUnknown(filePath)), 200),
			metaStr,
			strings.Join(sortedAnom, ", "),
			strings.Join(reasons, "; "),
			escNote,
		)

		out = append(out, newFinding(
			e.CaseID, r.ID(), title,
			sev, model.ConfidenceHigh, desc,
			elfAnomalyTechniques(anomalies), []model.Event{e},
		))
	}
	sortFindingsDeterministic(out)
	return out
}
