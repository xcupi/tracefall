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
	"T1090.001": {
		ID: "T1090.001", Name: "Proxy: Internal Proxy",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1090/001/",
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
	"T1205": {
		ID: "T1205", Name: "Traffic Signaling",
		Tactic: "Defense Evasion, Persistence, Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1205/",
	},
	"T1205.001": {
		ID: "T1205.001", Name: "Traffic Signaling: Port Knocking",
		Tactic: "Defense Evasion, Persistence, Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1205/001/",
	},
	"T1205.002": {
		ID: "T1205.002", Name: "Traffic Signaling: Socket Filters",
		Tactic: "Defense Evasion, Persistence, Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1205/002/",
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
	"T1485": {
		ID: "T1485", Name: "Data Destruction",
		Tactic: "Impact",
		URL:    "https://attack.mitre.org/techniques/T1485/",
	},
	"T1486": {
		ID: "T1486", Name: "Data Encrypted for Impact",
		Tactic: "Impact",
		URL:    "https://attack.mitre.org/techniques/T1486/",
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
	"T1200": {
		ID: "T1200", Name: "Hardware Additions",
		Tactic: "Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1200/",
	},
	"T1499": {
		ID: "T1499", Name: "Endpoint Denial of Service",
		Tactic: "Impact",
		URL:    "https://attack.mitre.org/techniques/T1499/",
	},
	"T1499.003": {
		ID: "T1499.003", Name: "Endpoint Denial of Service: Application Exhaustion Flood",
		Tactic: "Impact",
		URL:    "https://attack.mitre.org/techniques/T1499/003/",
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

	// Complete MITRE ATT&CK v16 coverage across Windows, Linux, Cloud/K8s, Network, Memory & Apple rules.
	"T1005": {
		ID: "T1005", Name: "Data from Local System",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1005/",
	},
	"T1014": {
		ID: "T1014", Name: "Rootkit",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1014/",
	},
	"T1021": {
		ID: "T1021", Name: "Remote Services",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1021/",
	},
	"T1021.002": {
		ID: "T1021.002", Name: "Remote Services: SMB/Windows Admin Shares",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1021/002/",
	},
	"T1021.004": {
		ID: "T1021.004", Name: "Remote Services: SSH",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1021/004/",
	},
	"T1021.005": {
		ID: "T1021.005", Name: "Remote Services: VNC",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1021/005/",
	},
	"T1027.002": {
		ID: "T1027.002", Name: "Obfuscated Files or Information: Software Packing",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1027/002/",
	},
	"T1036": {
		ID: "T1036", Name: "Masquerading",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1036/",
	},
	"T1036.005": {
		ID: "T1036.005", Name: "Masquerading: Match Legitimate Name or Location",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1036/005/",
	},
	"T1040": {
		ID: "T1040", Name: "Network Sniffing",
		Tactic: "Credential Access, Discovery",
		URL:    "https://attack.mitre.org/techniques/T1040/",
	},
	"T1048.003": {
		ID: "T1048.003", Name: "Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol",
		Tactic: "Exfiltration",
		URL:    "https://attack.mitre.org/techniques/T1048/003/",
	},
	"T1052.001": {
		ID: "T1052.001", Name: "Exfiltration Over Physical Medium: Exfiltration Over USB",
		Tactic: "Exfiltration",
		URL:    "https://attack.mitre.org/techniques/T1052/001/",
	},
	"T1055": {
		ID: "T1055", Name: "Process Injection",
		Tactic: "Defense Evasion, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1055/",
	},
	"T1055.001": {
		ID: "T1055.001", Name: "Process Injection: Dynamic-link Library Injection",
		Tactic: "Defense Evasion, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1055/001/",
	},
	"T1055.008": {
		ID: "T1055.008", Name: "Process Injection: Ptrace System Calls",
		Tactic: "Defense Evasion, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1055/008/",
	},
	"T1055.012": {
		ID: "T1055.012", Name: "Process Injection: Process Hollowing",
		Tactic: "Defense Evasion, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1055/012/",
	},
	"T1059.002": {
		ID: "T1059.002", Name: "Command and Scripting Interpreter: AppleScript",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1059/002/",
	},
	"T1068": {
		ID: "T1068", Name: "Exploitation for Privilege Escalation",
		Tactic: "Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1068/",
	},
	"T1070.002": {
		ID: "T1070.002", Name: "Indicator Removal: Clear Linux or Mac System Logs",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1070/002/",
	},
	"T1071.001": {
		ID: "T1071.001", Name: "Application Layer Protocol: Web Protocols",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1071/001/",
	},
	"T1071.004": {
		ID: "T1071.004", Name: "Application Layer Protocol: DNS",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1071/004/",
	},
	"T1078.001": {
		ID: "T1078.001", Name: "Valid Accounts: Default Accounts",
		Tactic: "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1078/001/",
	},
	"T1078.003": {
		ID: "T1078.003", Name: "Valid Accounts: Local Accounts",
		Tactic: "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1078/003/",
	},
	"T1078.004": {
		ID: "T1078.004", Name: "Valid Accounts: Cloud Accounts",
		Tactic: "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1078/004/",
	},
	"T1090": {
		ID: "T1090", Name: "Proxy",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1090/",
	},
	"T1095": {
		ID: "T1095", Name: "Non-Application Layer Protocol",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1095/",
	},
	"T1098": {
		ID: "T1098", Name: "Account Manipulation",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1098/",
	},
	"T1098.001": {
		ID: "T1098.001", Name: "Account Manipulation: Additional Cloud Credentials",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1098/001/",
	},
	"T1098.002": {
		ID: "T1098.002", Name: "Account Manipulation: Additional Email Delegate Permissions",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1098/002/",
	},
	"T1098.003": {
		ID: "T1098.003", Name: "Account Manipulation: Additional Cloud Roles",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1098/003/",
	},
	"T1106": {
		ID: "T1106", Name: "Native API",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1106/",
	},
	"T1110.002": {
		ID: "T1110.002", Name: "Brute Force: Offline Credential Recovery",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1110/002/",
	},
	"T1110.003": {
		ID: "T1110.003", Name: "Brute Force: Password Spraying",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1110/003/",
	},
	"T1112": {
		ID: "T1112", Name: "Modify Registry",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1112/",
	},
	"T1114.003": {
		ID: "T1114.003", Name: "Email Collection: Email Forwarding Rule",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1114/003/",
	},
	"T1134": {
		ID: "T1134", Name: "Access Token Manipulation",
		Tactic: "Defense Evasion, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1134/",
	},
	"T1134.001": {
		ID: "T1134.001", Name: "Access Token Manipulation: Token Impersonation/Theft",
		Tactic: "Defense Evasion, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1134/001/",
	},
	"T1134.005": {
		ID: "T1134.005", Name: "Access Token Manipulation: SID-History Injection",
		Tactic: "Defense Evasion, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1134/005/",
	},
	"T1136.001": {
		ID: "T1136.001", Name: "Create Account: Local Account",
		Tactic: "Persistence",
		URL:    "https://attack.mitre.org/techniques/T1136/001/",
	},
	"T1176": {
		ID: "T1176", Name: "Browser Extensions",
		Tactic: "Persistence",
		URL:    "https://attack.mitre.org/techniques/T1176/",
	},
	"T1187": {
		ID: "T1187", Name: "Forced Authentication",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1187/",
	},
	"T1197": {
		ID: "T1197", Name: "BITS Jobs",
		Tactic: "Defense Evasion, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1197/",
	},
	"T1203": {
		ID: "T1203", Name: "Exploitation for Client Execution",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1203/",
	},
	"T1204": {
		ID: "T1204", Name: "User Execution",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1204/",
	},
	"T1213.002": {
		ID: "T1213.002", Name: "Data from Information Repositories: Sharepoint",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1213/002/",
	},
	"T1219": {
		ID: "T1219", Name: "Remote Access Software",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1219/",
	},
	"T1400": {
		ID: "T1400", Name: "Modify System Partition",
		Tactic: "Persistence, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1400/",
	},
	"T1406": {
		ID: "T1406", Name: "Obfuscated Files or Information (Mobile)",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1406/",
	},
	"T1417": {
		ID: "T1417", Name: "Input Capture (Mobile)",
		Tactic: "Collection, Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1417/",
	},
	"T1429": {
		ID: "T1429", Name: "Audio Capture (Mobile)",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1429/",
	},
	"T1475": {
		ID: "T1475", Name: "Deliver Malicious App via Authorized App Store or Sideloading",
		Tactic: "Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1475/",
	},
	"T1533": {
		ID: "T1533", Name: "Data from Local System (Mobile)",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1533/",
	},
	"T1626": {
		ID: "T1626", Name: "Abuse Elevation Control Mechanism (Mobile)",
		Tactic: "Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1626/",
	},
	"T1628": {
		ID: "T1628", Name: "Hide Artifacts (Mobile)",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1628/",
	},
	"T1630": {
		ID: "T1630", Name: "Indicator Removal on Host (Mobile)",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1630/",
	},
	"T1630.002": {
		ID: "T1630.002", Name: "Indicator Removal on Host: File Deletion (Mobile)",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1630/002/",
	},
	"T1646": {
		ID: "T1646", Name: "Exfiltration Over C2 Channel (Mobile)",
		Tactic: "Exfiltration",
		URL:    "https://attack.mitre.org/techniques/T1646/",
	},
	"T1660": {
		ID: "T1660", Name: "Phishing (Mobile)",
		Tactic: "Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1660/",
	},
	"T1484": {
		ID: "T1484", Name: "Domain or Tenant Policy Modification",
		Tactic: "Defense Evasion, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1484/",
	},
	"T1484.001": {
		ID: "T1484.001", Name: "Domain or Tenant Policy Modification: Group Policy Modification",
		Tactic: "Defense Evasion, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1484/001/",
	},
	"T1496": {
		ID: "T1496", Name: "Resource Hijacking",
		Tactic: "Impact",
		URL:    "https://attack.mitre.org/techniques/T1496/",
	},
	"T1498": {
		ID: "T1498", Name: "Network Denial of Service",
		Tactic: "Impact",
		URL:    "https://attack.mitre.org/techniques/T1498/",
	},
	"T1505.001": {
		ID: "T1505.001", Name: "Server Software Component: SQL Stored Procedures",
		Tactic: "Persistence",
		URL:    "https://attack.mitre.org/techniques/T1505/001/",
	},
	"T1528": {
		ID: "T1528", Name: "Steal Application Access Token",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1528/",
	},
	"T1530": {
		ID: "T1530", Name: "Data from Cloud Storage",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1530/",
	},
	"T1543.001": {
		ID: "T1543.001", Name: "Create or Modify System Process: Launch Agent",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1543/001/",
	},
	"T1543.004": {
		ID: "T1543.004", Name: "Create or Modify System Process: Launch Daemon",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1543/004/",
	},
	"T1546": {
		ID: "T1546", Name: "Event Triggered Execution",
		Tactic: "Privilege Escalation, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1546/",
	},
	"T1546.002": {
		ID: "T1546.002", Name: "Event Triggered Execution: Screensaver",
		Tactic: "Privilege Escalation, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1546/002/",
	},
	"T1546.003": {
		ID: "T1546.003", Name: "Event Triggered Execution: Windows Management Instrumentation Event Subscription",
		Tactic: "Privilege Escalation, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1546/003/",
	},
	"T1546.004": {
		ID: "T1546.004", Name: "Event Triggered Execution: Unix Shell Configuration Modification",
		Tactic: "Privilege Escalation, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1546/004/",
	},
	"T1546.007": {
		ID: "T1546.007", Name: "Event Triggered Execution: Netsh Helper DLL",
		Tactic: "Privilege Escalation, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1546/007/",
	},
	"T1546.008": {
		ID: "T1546.008", Name: "Event Triggered Execution: Accessibility Features",
		Tactic: "Privilege Escalation, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1546/008/",
	},
	"T1546.009": {
		ID: "T1546.009", Name: "Event Triggered Execution: AppCert DLLs",
		Tactic: "Privilege Escalation, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1546/009/",
	},
	"T1546.011": {
		ID: "T1546.011", Name: "Event Triggered Execution: Application Shimming",
		Tactic: "Privilege Escalation, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1546/011/",
	},
	"T1546.015": {
		ID: "T1546.015", Name: "Event Triggered Execution: Component Object Model Hijacking",
		Tactic: "Privilege Escalation, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1546/015/",
	},
	"T1546.017": {
		ID: "T1546.017", Name: "Event Triggered Execution: Udev Rules",
		Tactic: "Privilege Escalation, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1546/017/",
	},
	"T1547": {
		ID: "T1547", Name: "Boot or Logon Autostart Execution",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1547/",
	},
	"T1547.005": {
		ID: "T1547.005", Name: "Boot or Logon Autostart Execution: Security Support Provider",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1547/005/",
	},
	"T1547.006": {
		ID: "T1547.006", Name: "Boot or Logon Autostart Execution: Kernel Modules and Extensions",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1547/006/",
	},
	"T1547.010": {
		ID: "T1547.010", Name: "Boot or Logon Autostart Execution: Port Monitors",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1547/010/",
	},
	"T1547.014": {
		ID: "T1547.014", Name: "Boot or Logon Autostart Execution: Active Setup",
		Tactic: "Persistence, Privilege Escalation",
		URL:    "https://attack.mitre.org/techniques/T1547/014/",
	},
	"T1548": {
		ID: "T1548", Name: "Abuse Elevation Control Mechanism",
		Tactic: "Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1548/",
	},
	"T1548.003": {
		ID: "T1548.003", Name: "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
		Tactic: "Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1548/003/",
	},
	"T1550.001": {
		ID: "T1550.001", Name: "Use Alternate Authentication Material: Application Access Token",
		Tactic: "Defense Evasion, Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1550/001/",
	},
	"T1552.005": {
		ID: "T1552.005", Name: "Unsecured Credentials: Cloud Instance Metadata API",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1552/005/",
	},
	"T1552.006": {
		ID: "T1552.006", Name: "Unsecured Credentials: Group Policy Preferences",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1552/006/",
	},
	"T1552.007": {
		ID: "T1552.007", Name: "Unsecured Credentials: Container API",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1552/007/",
	},
	"T1553.001": {
		ID: "T1553.001", Name: "Subvert Trust Controls: Gatekeeper Bypass",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1553/001/",
	},
	"T1553.004": {
		ID: "T1553.004", Name: "Subvert Trust Controls: Install Root Certificate",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1553/004/",
	},
	"T1555.001": {
		ID: "T1555.001", Name: "Credentials from Password Stores: Keychain",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1555/001/",
	},
	"T1556.002": {
		ID: "T1556.002", Name: "Modify Authentication Process: Password Filter DLL",
		Tactic: "Credential Access, Defense Evasion, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1556/002/",
	},
	"T1556.003": {
		ID: "T1556.003", Name: "Modify Authentication Process: Pluggable Authentication Modules",
		Tactic: "Credential Access, Defense Evasion, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1556/003/",
	},
	"T1556.006": {
		ID: "T1556.006", Name: "Modify Authentication Process: Multi-Factor Authentication",
		Tactic: "Credential Access, Defense Evasion, Persistence",
		URL:    "https://attack.mitre.org/techniques/T1556/006/",
	},
	"T1557": {
		ID: "T1557", Name: "Adversary-in-the-Middle",
		Tactic: "Credential Access, Collection",
		URL:    "https://attack.mitre.org/techniques/T1557/",
	},
	"T1557.001": {
		ID: "T1557.001", Name: "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
		Tactic: "Credential Access, Collection",
		URL:    "https://attack.mitre.org/techniques/T1557/001/",
	},
	"T1557.002": {
		ID: "T1557.002", Name: "Adversary-in-the-Middle: ARP Cache Poisoning",
		Tactic: "Credential Access, Collection",
		URL:    "https://attack.mitre.org/techniques/T1557/002/",
	},
	"T1560.001": {
		ID: "T1560.001", Name: "Archive Collected Data: Archive via Utility",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1560/001/",
	},
	"T1562.003": {
		ID: "T1562.003", Name: "Impair Defenses: Impair Command History Logging",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1562/003/",
	},
	"T1562.006": {
		ID: "T1562.006", Name: "Impair Defenses: Indicator Blocking",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1562/006/",
	},
	"T1562.008": {
		ID: "T1562.008", Name: "Impair Defenses: Disable or Modify Cloud Logs",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1562/008/",
	},
	"T1564.001": {
		ID: "T1564.001", Name: "Hide Artifacts: Hidden Files and Directories",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1564/001/",
	},
	"T1564.002": {
		ID: "T1564.002", Name: "Hide Artifacts: Hidden Users",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1564/002/",
	},
	"T1564.004": {
		ID: "T1564.004", Name: "Hide Artifacts: NTFS File Attributes",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1564/004/",
	},
	"T1565.001": {
		ID: "T1565.001", Name: "Data Manipulation: Stored Data Manipulation",
		Tactic: "Impact",
		URL:    "https://attack.mitre.org/techniques/T1565/001/",
	},
	"T1566": {
		ID: "T1566", Name: "Phishing",
		Tactic: "Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1566/",
	},
	"T1566.002": {
		ID: "T1566.002", Name: "Phishing: Spearphishing Link",
		Tactic: "Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1566/002/",
	},
	"T1195.002": {
		ID: "T1195.002", Name: "Supply Chain Compromise: Compromise Software Supply Chain",
		Tactic: "Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1195/002/",
	},
	"T1534": {
		ID: "T1534", Name: "Internal Spearphishing",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1534/",
	},
	"T1567": {
		ID: "T1567", Name: "Exfiltration Over Web Service",
		Tactic: "Exfiltration",
		URL:    "https://attack.mitre.org/techniques/T1567/",
	},
	"T1567.002": {
		ID: "T1567.002", Name: "Exfiltration Over Web Service: Exfiltration to Cloud Storage",
		Tactic: "Exfiltration",
		URL:    "https://attack.mitre.org/techniques/T1567/002/",
	},
	"T1568.002": {
		ID: "T1568.002", Name: "Dynamic Resolution: Domain Generation Algorithms",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1568/002/",
	},
	"T1569.002": {
		ID: "T1569.002", Name: "System Services: Service Execution",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1569/002/",
	},
	"T1570": {
		ID: "T1570", Name: "Lateral Tool Transfer",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1570/",
	},
	"T1572": {
		ID: "T1572", Name: "Protocol Tunneling",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1572/",
	},
	"T1573": {
		ID: "T1573", Name: "Encrypted Channel",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1573/",
	},
	"T1573.002": {
		ID: "T1573.002", Name: "Encrypted Channel: Asymmetric Cryptography",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1573/002/",
	},
	"T1574.001": {
		ID: "T1574.001", Name: "Hijack Execution Flow: DLL Search Order Hijacking",
		Tactic: "Persistence, Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1574/001/",
	},
	"T1574.002": {
		ID: "T1574.002", Name: "Hijack Execution Flow: DLL Side-Loading",
		Tactic: "Persistence, Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1574/002/",
	},
	"T1574.012": {
		ID: "T1574.012", Name: "Hijack Execution Flow: COR_PROFILER",
		Tactic: "Persistence, Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1574/012/",
	},
	"T1578.001": {
		ID: "T1578.001", Name: "Modify Cloud Compute Infrastructure: Create Snapshot",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1578/001/",
	},
	"T1587.003": {
		ID: "T1587.003", Name: "Develop Capabilities: Digital Certificates",
		Tactic: "Resource Development",
		URL:    "https://attack.mitre.org/techniques/T1587/003/",
	},
	"T1595.002": {
		ID: "T1595.002", Name: "Active Scanning: Vulnerability Scanning",
		Tactic: "Reconnaissance",
		URL:    "https://attack.mitre.org/techniques/T1595/002/",
	},
	"T1595.003": {
		ID: "T1595.003", Name: "Active Scanning: Wordlist Scanning",
		Tactic: "Reconnaissance",
		URL:    "https://attack.mitre.org/techniques/T1595/003/",
	},
	"T1609": {
		ID: "T1609", Name: "Container Administration Command",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1609/",
	},
	"T1610": {
		ID: "T1610", Name: "Deploy Container",
		Tactic: "Defense Evasion, Execution",
		URL:    "https://attack.mitre.org/techniques/T1610/",
	},
	"T1620": {
		ID: "T1620", Name: "Reflective Code Loading",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1620/",
	},
	"T1621": {
		ID: "T1621", Name: "Multi-Factor Authentication Request Generation",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1621/",
	},
	"T1053": {
		ID: "T1053", Name: "Scheduled Task/Job",
		Tactic: "Persistence",
		URL:    "https://attack.mitre.org/techniques/T1053/",
	},
	"T1074.001": {
		ID: "T1074.001", Name: "Data Staged: Local Data Staging",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1074/001/",
	},
	"T1102": {
		ID: "T1102", Name: "Web Service",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1102/",
	},
	"T1140": {
		ID: "T1140", Name: "Deobfuscate/Decode Files or Information",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1140/",
	},
	"T1204.004": {
		ID: "T1204.004", Name: "User Execution: Malicious Copy and Paste",
		Tactic: "Execution",
		URL:    "https://attack.mitre.org/techniques/T1204/004/",
	},
	"T1218.010": {
		ID: "T1218.010", Name: "System Binary Proxy Execution: Regsvr32",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1218/010/",
	},
	"T1550.004": {
		ID: "T1550.004", Name: "Use Alternate Authentication Material: Web Session Cookie",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1550/004/",
	},
	"T1560": {
		ID: "T1560", Name: "Archive Collected Data",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1560/",
	},
	"T1554": {
		ID: "T1554", Name: "Compromise Host Software Binary",
		Tactic: "Persistence",
		URL:    "https://attack.mitre.org/techniques/T1554/",
	},
	"T1571": {
		ID: "T1571", Name: "Non-Standard Port",
		Tactic: "Command and Control",
		URL:    "https://attack.mitre.org/techniques/T1571/",
	},
	"T1417.002": {
		ID: "T1417.002", Name: "Input Capture: GUI Input Capture",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1417/002/",
	},
	"T1218.014": {
		ID: "T1218.014", Name: "System Binary Proxy Execution: MMC",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1218/014/",
	},
	"T1036.007": {
		ID: "T1036.007", Name: "Masquerading: Double File Extension",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1036/007/",
	},
	"T1027.006": {
		ID: "T1027.006", Name: "Obfuscated Files or Information: HTML Smuggling",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1027/006/",
	},
	"T1505": {
		ID: "T1505", Name: "Server Software Component",
		Tactic: "Persistence",
		URL:    "https://attack.mitre.org/techniques/T1505/",
	},
	"T1550.002": {
		ID: "T1550.002", Name: "Use Alternate Authentication Material: Pass the Hash",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1550/002/",
	},
	"T1552.001": {
		ID: "T1552.001", Name: "Unsecured Credentials: Credentials In Files",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1552/001/",
	},
	"T1074.002": {
		ID: "T1074.002", Name: "Data Staged: Remote Data Staging",
		Tactic: "Collection",
		URL:    "https://attack.mitre.org/techniques/T1074/002/",
	},
	"T1539": {
		ID: "T1539", Name: "Steal Web Session Cookie",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1539/",
	},
	"T1003.005": {
		ID: "T1003.005", Name: "OS Credential Dumping: Cached Domain Credentials",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1003/005/",
	},
	"T1078.002": {
		ID: "T1078.002", Name: "Valid Accounts: Domain Accounts",
		Tactic: "Defense Evasion, Persistence, Privilege Escalation, Initial Access",
		URL:    "https://attack.mitre.org/techniques/T1078/002/",
	},
	"T1552.002": {
		ID: "T1552.002", Name: "Unsecured Credentials: Credentials in Registry",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1552/002/",
	},
	"T1210": {
		ID: "T1210", Name: "Exploitation of Remote Services",
		Tactic: "Lateral Movement",
		URL:    "https://attack.mitre.org/techniques/T1210/",
	},
	"T1222.002": {
		ID: "T1222.002", Name: "File and Directory Permissions Modification: Linux and Mac File and Directory Permissions Modification",
		Tactic: "Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1222/002/",
	},
	"T1548.002": {
		ID: "T1548.002", Name: "Abuse Elevation Control Mechanism: Bypass User Account Control",
		Tactic: "Privilege Escalation, Defense Evasion",
		URL:    "https://attack.mitre.org/techniques/T1548/002/",
	},
	"T1555": {
		ID: "T1555", Name: "Credentials from Password Stores",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1555/",
	},
	"T1555.004": {
		ID: "T1555.004", Name: "Credentials from Password Stores: Windows Credential Manager",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1555/004/",
	},
	"T1555.005": {
		ID: "T1555.005", Name: "Credentials from Password Stores: Password Managers",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1555/005/",
	},
	"T1558": {
		ID: "T1558", Name: "Steal or Forge Kerberos Tickets",
		Tactic: "Credential Access",
		URL:    "https://attack.mitre.org/techniques/T1558/",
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
