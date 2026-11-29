// Package attck is Tracefall's MITRE ATT&CK mapping layer. It is the only
// place technique IDs, names, and tactics are defined; detection rules
// reference techniques by ID only (see internal/detect), and the UI never
// hard-codes technique metadata -- it always resolves through Lookup.
package attck

// Technique describes one MITRE ATT&CK technique or sub-technique.
type Technique struct {
	ID     string `json:"id"` // e.g. "T1059.001"
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
	URL    string `json:"url"`
}

// registry is the fixed set of techniques Tracefall Phase 1 knows how to
// map to. Expand this table (and the rules that reference it) to add
// coverage -- nothing outside this package needs to change.
var registry = map[string]Technique{
	"T1059": {
		ID: "T1059", Name: "Command and Scripting Interpreter",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1059/",
	},
	"T1059.001": {
		ID: "T1059.001", Name: "Command and Scripting Interpreter: PowerShell",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1059/001/",
	},
	"T1547.001": {
		ID: "T1547.001", Name: "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1547/001/",
	},
	"T1053.005": {
		ID: "T1053.005", Name: "Scheduled Task/Job: Scheduled Task",
		Tactic: "Execution, Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1053/005/",
	},
	"T1078": {
		ID: "T1078", Name: "Valid Accounts",
		Tactic: "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1078/",
	},
	"T1110": {
		ID: "T1110", Name: "Brute Force",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1110/",
	},
	"T1105": {
		ID: "T1105", Name: "Ingress Tool Transfer",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1105/",
	},
	"T1562": {
		ID: "T1562", Name: "Impair Defenses",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1562/",
	},
	"T1552": {
		ID: "T1552", Name: "Unsecured Credentials",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1552/",
	},
	"T1611": {
		ID: "T1611", Name: "Escape to Host",
		Tactic: "Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1611/",
	},
	"T1136": {
		ID: "T1136", Name: "Create Account",
		Tactic: "Persistence",
		URL:    "https://attack.mitre.org/techniques/T1136/",
	},
	"T1566.001": {
		ID: "T1566.001", Name: "Phishing: Spearphishing Attachment",
		Tactic: "Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1566/001/",
	},
	"T1204.002": {
		ID: "T1204.002", Name: "User Execution: Malicious File",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1204/002/",
	},
	"T1027": {
		ID: "T1027", Name: "Obfuscated Files or Information",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1027/",
	},
	"T1071": {
		ID: "T1071", Name: "Application Layer Protocol",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1071/",
	},

	// Phase 4 additions -- each backed by a specific new detection rule
	// (internal/detect/rules.go) that only assigns it when its own
	// deterministic logic actually supports it. See
	// docs/detection-engine.md.
	"T1059.003": {
		ID: "T1059.003", Name: "Command and Scripting Interpreter: Windows Command Shell",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1059/003/",
	},
	"T1059.005": {
		ID: "T1059.005", Name: "Command and Scripting Interpreter: Visual Basic",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1059/005/",
	},
	"T1059.007": {
		ID: "T1059.007", Name: "Command and Scripting Interpreter: JavaScript",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1059/007/",
	},
	"T1543.003": {
		ID: "T1543.003", Name: "Create or Modify System Process: Windows Service",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1543/003/",
	},
	"T1218.005": {
		ID: "T1218.005", Name: "System Binary Proxy Execution: Mshta",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1218/005/",
	},
	"T1547.004": {
		ID: "T1547.004", Name: "Boot or Logon Autostart Execution: Winlogon Helper DLL",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1547/004/",
	},
	"T1546.012": {
		ID: "T1546.012", Name: "Event Triggered Execution: Image File Execution Options Injection",
		Tactic: "Persistence, Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1546/012/",
	},
	"T1021.001": {
		ID: "T1021.001", Name: "Remote Services: Remote Desktop Protocol",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1021/001/",
	},

	// Windows Server 2016-2025 EVTX & detection rule additions.
	"T1070.001": {
		ID: "T1070.001", Name: "Indicator Removal: Clear Windows Event Logs",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1070/001/",
	},
	"T1070.006": {
		ID: "T1070.006", Name: "Indicator Removal: Timestomp",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1070/006/",
	},
	"T1562.002": {
		ID: "T1562.002", Name: "Impair Defenses: Disable Windows Event Logging",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1562/002/",
	},
	"T1490": {
		ID: "T1490", Name: "Inhibit System Recovery",
		Tactic: "Impact",
		URL:    "https://attack.mitre.org/techniques/T1490/",
	},
	"T1558.003": {
		ID: "T1558.003", Name: "Steal or Forge Kerberos Tickets: Kerberoasting",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1558/003/",
	},
	"T1558.004": {
		ID: "T1558.004", Name: "Steal or Forge Kerberos Tickets: AS-REP Roasting",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1558/004/",
	},
	"T1003.006": {
		ID: "T1003.006", Name: "OS Credential Dumping: DCSync",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1003/006/",
	},
	"T1021.006": {
		ID: "T1021.006", Name: "Remote Services: Windows Remote Management",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1021/006/",
	},
	"T1562.001": {
		ID: "T1562.001", Name: "Impair Defenses: Disable or Modify Tools",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1562/001/",
	},
	"T1505.003": {
		ID: "T1505.003", Name: "Server Software Component: Web Shell",
		Tactic: "Persistence",
		URL:    "https://attack.mitre.org/techniques/T1505/003/",
	},
	"T1649": {
		ID: "T1649", Name: "Steal or Forge Authentication Certificates",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1649/",
	},
	"T1574": {
		ID: "T1574", Name: "Hijack Execution Flow",
		Tactic: "Persistence, Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1574/",
	},

	// Windows Server & Linux Server artifact detection additions.
	"T1003.001": {
		ID: "T1003.001", Name: "OS Credential Dumping: LSASS Memory",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1003/001/",
	},
	"T1003.008": {
		ID: "T1003.008", Name: "OS Credential Dumping: /etc/passwd and /etc/shadow",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1003/008/",
	},
	"T1053.003": {
		ID: "T1053.003", Name: "Scheduled Task/Job: Cron",
		Tactic: "Execution, Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1053/003/",
	},
	"T1059.004": {
		ID: "T1059.004", Name: "Command and Scripting Interpreter: Unix Shell",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1059/004/",
	},
	"T1098.004": {
		ID: "T1098.004", Name: "Account Manipulation: SSH Authorized Keys",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1098/004/",
	},
	"T1543.002": {
		ID: "T1543.002", Name: "Create or Modify System Process: Systemd Service",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1543/002/",
	},
	"T1548.001": {
		ID: "T1548.001", Name: "Abuse Elevation Control Mechanism: Setuid and Setgid",
		Tactic: "Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1548/001/",
	},
	"T1574.006": {
		ID: "T1574.006", Name: "Hijack Execution Flow: Dynamic Linker Hijacking",
		Tactic: "Persistence, Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1574/006/",
	},
	"T1037.004": {
		ID: "T1037.004", Name: "Boot or Logon Initialization Scripts: RC Scripts",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1037/004/",
	},
	"T1110.001": {
		ID: "T1110.001", Name: "Brute Force: Password Guessing",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1110/001/",
	},
	"T1562.004": {
		ID: "T1562.004", Name: "Impair Defenses: Disable or Modify System Firewall",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1562/004/",
	},
	"T1082": {
		ID: "T1082", Name: "System Information Discovery",
		Tactic: "Discovery",
		URL:    "https://attack.mitre.org/techniques/T1082/",
	},
	"T1041": {
		ID: "T1041", Name: "Exfiltration Over C2 Channel",
		Tactic: "Exfiltration",
		URL:    "https://attack.mitre.org/techniques/T1041/",
	},
	"T1048": {
		ID: "T1048", Name: "Exfiltration Over Alternative Protocol",
		Tactic: "Exfiltration",
		URL:    "https://attack.mitre.org/techniques/T1048/",
	},
	"T1070.003": {
		ID: "T1070.003", Name: "Indicator Removal: Clear Command History",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1070/003/",
	},
	"T1070.004": {
		ID: "T1070.004", Name: "Indicator Removal: File Deletion",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1070/004/",
	},
	"T1046": {
		ID: "T1046", Name: "Network Service Discovery",
		Tactic: "Discovery",
		URL:    "https://attack.mitre.org/techniques/T1046/",
	},
	"T1190": {
		ID: "T1190", Name: "Exploit Public-Facing Application",
		Tactic: "Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1190/",
	},
	"T1499": {
		ID: "T1499", Name: "Endpoint Denial of Service",
		Tactic: "Impact",
		URL:    "https://attack.mitre.org/techniques/T1499/",
	},
	"T1003": {
		ID: "T1003", Name: "OS Credential Dumping",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1003/",
	},
	"T1003.002": {
		ID: "T1003.002", Name: "OS Credential Dumping: Security Account Manager",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1003/002/",
	},
	"T1003.003": {
		ID: "T1003.003", Name: "OS Credential Dumping: NTDS",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1003/003/",
	},
	"T1087.002": {
		ID: "T1087.002", Name: "Account Discovery: Domain Account",
		Tactic: "Discovery",
		URL:    "https://attack.mitre.org/techniques/T1087/002/",
	},
	"T1497.001": {
		ID: "T1497.001", Name: "Virtualization/Sandbox Evasion: System Checks",
		Tactic: "Defense Evasion, Discovery",
		URL:    "https://attack.mitre.org/techniques/T1497/001/",
	},
}

// Lookup returns the technique metadata for id, and whether it was found.
func Lookup(id string) (Technique, bool) {
	t, ok := registry[id]
	return t, ok
}

// All returns every technique Tracefall currently knows how to map to,
// used by the /cases/{id}/attack endpoint to describe coverage.
func All() []Technique {
	out := make([]Technique, 0, len(registry))
	for _, t := range registry {
		out = append(out, t)
	}
	return out
}

// Resolve maps a list of technique IDs to their full metadata, skipping
// any ID not present in the registry rather than failing -- a rule
// referencing an unregistered ID is a bug to fix in this file, not a
// reason to crash the pipeline.
func Resolve(ids []string) []Technique {
	out := make([]Technique, 0, len(ids))
	for _, id := range ids {
		if t, ok := registry[id]; ok {
			out = append(out, t)
		}
	}
	return out
}
