package detect

import (
	"fmt"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/procclass"
)

// ---------- Rule: sql-server-spawns-shell ----------

type sqlServerSpawnsShellRule struct{}

func (sqlServerSpawnsShellRule) ID() string { return "sql-server-spawns-shell" }

func (sqlServerSpawnsShellRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventProcessCreate}}
}

var (
	sqlServerEngineParents = map[string]bool{
		"sqlservr.exe":                 true,
		"launchpad.exe":                true,
		"sqlwriter.exe":                true,
		"reportingservicesservice.exe": true,
	}
	sqlServerAgentParents = map[string]bool{
		"sqlagent.exe":   true,
		"sqlagent90.exe": true,
	}
	sqlChildReconOrLOLBins = map[string]bool{
		"whoami.exe":      true,
		"net.exe":         true,
		"net1.exe":        true,
		"nltest.exe":      true,
		"curl.exe":        true,
		"wget.exe":        true,
		"ftp.exe":         true,
		"tftp.exe":        true,
		"sc.exe":          true,
		"schtasks.exe":    true,
		"vssadmin.exe":    true,
		"wmic.exe":        true,
		"msbuild.exe":     true,
		"installutil.exe": true,
		"csc.exe":         true,
		"python.exe":      true,
		"python3.exe":     true,
	}
	sqlSuspiciousCmdTokens = []string{
		"-enc", "-encodedcommand", "frombase64string", "downloadstring", "invoke-expression",
		"iex ", "http://", "https://", "whoami", "net user", "net localgroup", "certutil",
		"bitsadmin", "mimikatz", "procdump", "lsass", "ntds.dit", "vssadmin", "comsvcs.dll",
	}
)

func (r sqlServerSpawnsShellRule) Evaluate(events []model.Event) []model.Finding {
	var findings []model.Finding
	for _, e := range byType(events, model.EventProcessCreate) {
		parent := strings.ToLower(strings.TrimSpace(e.ParentProcessName))
		isEngine := sqlServerEngineParents[parent]
		isAgent := sqlServerAgentParents[parent]
		if !isEngine && !isAgent {
			continue
		}

		child := strings.ToLower(strings.TrimSpace(e.ProcessName))
		isShellOrLOLBin := procclass.IsPowerShell(child) || procclass.IsScriptHost(child) || sqlChildReconOrLOLBins[child]
		suspPath := procclass.HasSuspiciousPath(e.ProcessPath)
		if !isShellOrLOLBin && !suspPath {
			continue
		}

		cmdLow := strings.ToLower(e.CommandLine)
		hasSuspCmd := false
		for _, tok := range sqlSuspiciousCmdTokens {
			if strings.Contains(cmdLow, tok) {
				hasSuspCmd = true
				break
			}
		}

		var sev, conf string
		if isEngine {
			sev, conf = model.SeverityHigh, model.ConfidenceHigh
			if hasSuspCmd || suspPath {
				sev = model.SeverityCritical
			}
		} else {
			// SQL Agent legitimately runs maintenance jobs; keep routine cmd/ps at medium unless high-risk tokens appear.
			sev, conf = model.SeverityMedium, model.ConfidenceMedium
			if hasSuspCmd || suspPath {
				sev, conf = model.SeverityHigh, model.ConfidenceHigh
			}
		}

		title := fmt.Sprintf("SQL Server process %s spawned %s on %s", e.ParentProcessName, e.ProcessName, orDash(e.Host))
		desc := fmt.Sprintf(
			"SQL Server parent %s launched %s (PID %d, user %s, cmd: %s) on host %s at %s. "+
				"Database engine processes spawning command shells, PowerShell, or LOLBins is a primary indicator of xp_cmdshell, sp_OACreate, SQLCLR, or SQL Agent job abuse (T1505.001 / T1059).",
			e.ParentProcessName, e.ProcessName, e.PID, orDash(e.User), orDash(e.CommandLine), orDash(e.Host), fmtTime(e.Timestamp))
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
			[]string{"T1505.001", "T1059.003", "T1059.001"}, []model.Event{e}))
	}
	return findings
}

// ---------- Rule: sql-tds-suspicious-wire-command ----------

type sqlTDSSuspiciousWireCommandRule struct{}

func (sqlTDSSuspiciousWireCommandRule) ID() string { return "sql-tds-suspicious-wire-command" }

func (sqlTDSSuspiciousWireCommandRule) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{model.EventNetworkConnection}}
}

var (
	tdsHighRiskProcs = map[string]string{
		"xp_cmdshell":         "OS command execution via xp_cmdshell",
		"sp_oacreate":         "COM/OLE object execution via sp_OACreate",
		"sp_oamethod":         "COM/OLE method execution via sp_OAMethod",
		"sp_addextendedproc":  "extended stored procedure registration",
		"sp_addsrvrolemember": "server role privilege escalation (sysadmin)",
		"sp_addlogin":         "SQL login creation",
		"xp_dirtree":          "SMB/UNC coercion or directory enumeration via xp_dirtree",
		"xp_fileexist":        "SMB/UNC coercion or file probing via xp_fileexist",
		"xp_subdirs":          "SMB/UNC coercion via xp_subdirs",
		"sp_configure":        "SQL Server surface-area reconfiguration",
	}
	tdsHighRiskStmtTokens = []struct {
		token string
		label string
		high  bool
	}{
		{"xp_cmdshell", "xp_cmdshell execution/configuration", true},
		{"sp_oacreate", "OLE Automation sp_OACreate execution", true},
		{"ole automation procedures", "enabling Ole Automation Procedures", true},
		{"clr enabled", "enabling SQL CLR execution", true},
		{"sp_addsrvrolemember", "server role escalation (sp_addsrvrolemember)", true},
		{"alter server role", "server role modification", true},
		{"create login", "SQL login creation", false},
		{"openrowset", "ad-hoc OPENROWSET query", false},
		{"xp_dirtree", "xp_dirtree UNC/directory access", true},
	}
)

func (r sqlTDSSuspiciousWireCommandRule) Evaluate(events []model.Event) []model.Finding {
	seen := make(map[string]bool)
	var findings []model.Finding

	for _, e := range byType(events, model.EventNetworkConnection) {
		if strings.ToLower(e.Extra["application"]) != "mssql_tds" {
			continue
		}
		proc := strings.ToLower(strings.TrimSpace(e.Extra["tds_proc_name"]))
		stmt := strings.TrimSpace(e.Extra["tds_statement"])
		stmtLow := strings.ToLower(stmt)

		reason := ""
		sev := model.SeverityMedium
		conf := model.ConfidenceHigh

		if lbl, ok := tdsHighRiskProcs[proc]; ok {
			reason = lbl
			sev = model.SeverityHigh
		} else if stmtLow != "" {
			for _, t := range tdsHighRiskStmtTokens {
				if strings.Contains(stmtLow, t.token) {
					reason = t.label
					if t.high {
						sev = model.SeverityHigh
					}
					break
				}
			}
		}
		if reason == "" {
			continue
		}

		dk := fmt.Sprintf("%s|%s|%s|%s|%s", e.CaseID, e.NetworkSource, e.NetworkDest, proc, reason)
		if seen[dk] {
			continue
		}
		seen[dk] = true

		title := fmt.Sprintf("Suspicious SQL Server TDS wire command (%s) from %s to %s", reason, orDash(e.NetworkSource), orDash(e.NetworkDest))
		desc := fmt.Sprintf(
			"Packet capture [MS-TDS] stream from %s to %s:%d executed %s (packet: %s, proc: %s, statement: %q). "+
				"High-risk SQL commands observed over cleartext TDS indicate remote SQL post-exploitation, privilege escalation, or NTLM coercion (T1505.001 / T1059).",
			orDash(e.NetworkSource), orDash(e.NetworkDest), e.NetworkDestPort, reason, orDash(e.Extra["tds_packet_type"]), orDash(e.Extra["tds_proc_name"]), stmt)
		findings = append(findings, newFinding(e.CaseID, r.ID(), title, sev, conf, desc,
			[]string{"T1505.001", "T1059", "T1187"}, []model.Event{e}))
	}
	return findings
}
