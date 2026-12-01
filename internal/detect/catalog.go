package detect

import "sort"

// The rule catalog: what each rule is, and on what basis it assigns the
// severity and confidence it does.
//
// Severity in Tracefall is RULE-DRIVEN, not scored. Each rule decides,
// from concrete conditions in the evidence, which level to assign --
// there is no points model at the finding level, and this file does not
// introduce one. What it adds is the missing half: an explanation of the
// reasoning, so a finding's severity can be justified to an investigator
// (and challenged by one) instead of appearing as a bare label.
//
// The catalog is DECLARATIVE and lives next to the rules it describes.
// It is not derived by inspecting rule code, because that would be a
// guess; and it cannot silently drift, because
// TestCatalog_CoversEveryRegisteredRule fails the build if a rule is
// added without an entry or an entry outlives its rule.
//
// Nothing here changes what any rule assigns. Removing this file would
// leave every finding's severity and confidence byte-for-byte identical.

const (
	// RuleSourceBuiltin identifies rules compiled into Tracefall.
	RuleSourceBuiltin = "builtin"
	// RuleSourceCustom identifies declarative rules loaded from an operator-supplied rule pack.
	RuleSourceCustom = "custom"
)

// RuleDoc describes one detection rule's severity reasoning.
type RuleDoc struct {
	ID     string `json:"rule_id"`
	Title  string `json:"title"`
	Source string `json:"source,omitempty"`
	// What the rule observes, in one sentence an investigator can read.
	Detects string `json:"detects"`
	// BaseSeverity/BaseConfidence are what the rule assigns when only its
	// minimum conditions are met.
	BaseSeverity   string `json:"base_severity"`
	BaseConfidence string `json:"base_confidence"`
	// MaxSeverity/MaxConfidence are what it assigns when every escalating
	// condition is present. Equal to the base values for a rule that does
	// not escalate.
	MaxSeverity   string `json:"max_severity"`
	MaxConfidence string `json:"max_confidence"`
	// Escalates lists the concrete, evidence-backed conditions that raise
	// this rule's severity above its base. Empty for a fixed-severity
	// rule.
	Escalates []string `json:"escalates,omitempty"`
	// Basis explains why the base level is what it is -- in particular
	// why a weak-on-its-own signal is deliberately NOT reported as high.
	Basis string `json:"basis"`
	// Techniques are the ATT&CK technique IDs this rule maps to.
	Techniques []string `json:"attack_techniques,omitempty"`
}

// ruleDocs is keyed by Rule.ID(). Values are the levels the rule code in
// rules.go actually assigns.
var ruleDocs = map[string]RuleDoc{
	"brute-force-then-success-sequence": {
		Title:        "Failed logons then success, ordered within a log that has no year",
		Detects:      "Three or more failed logons for one account from one address, each close to the one before it in the same log file, followed within thirty minutes by a successful logon for the same account from the same address.",
		BaseSeverity: "high", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "medium",
		Basis:      "Same shape as the dated brute-force rule, for logs that carry no year. Order comes from line numbers and the distance between stamps in ONE file; the date is unknown and no year is guessed. Confidence is medium, not high, because relative time cannot be checked against another source and the pattern is also a person mistyping a password. The account and the address must both match, so one source cannot be blamed for another's failures. Lines from different files, or across a New Year, are never joined.",
		Techniques: []string{"T1110", "T1078"},
	},
	"web-attack-indicators": {
		Title:        "Web requests that resemble an attack",
		Detects:      "Requests in a web server access log, grouped by source address and kind, whose URL, user agent, referrer, or logged headers resemble SQL injection, path traversal, command injection, cross-site scripting, Shellshock, server-side template injection / OGNL or JNDI lookup, authentication bypass / webshell upload, middleware authentication bypass, PHP/CGI exploitation, a web shell, a vulnerability scanner, or a probe of an administration interface.",
		BaseSeverity: "low", BaseConfidence: "low", MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"Five or more such requests from one source, or more than one kind from the same source (confidence to medium)", "A web-shell, path-traversal, command-injection, PHP/CGI-exploitation, or cross-site-scripting request answered with a 2xx status, or repeated cross-site-scripting probes (severity to high)", "Shellshock, server-side template injection / OGNL or JNDI lookup, authentication bypass / webshell upload, or middleware authentication bypass indicators (severity to high)"},
		Basis:      "The log shows what was asked and what status came back, never what the application did, so every finding is worded as an attempt. Single words are not matched, only constructs that do not occur in ordinary browsing (union select, ../../, php://, () {, ${jndi:, {{7*7}}, x-middleware-subrequest). A single hit on an administration URL is background noise on any public server, so that kind needs three requests. A scanner is identified by its self-declared user agent, which an attacker controls, so it is low severity.",
		Techniques: []string{"T1190", "T1059.004", "T1505.003", "T1595.002", "T1595.003"},
	},
	"account-change-observed": {
		Title:        "Local account created or added to a privileged group",
		Detects:      "A system log recording a new local account, or an account added to a group that grants administrative power or remote access.",
		BaseSeverity: "low", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Account added to an administrative or remote-access group (severity to high)", "Account created with user id 0 (severity and confidence to high)"},
		Basis:      "The record shows the change was applied, not who asked for it. Accounts with no login shell and a system-range id are skipped because package installs create them routinely. Deletions, password changes and other group changes stay on the timeline without a finding.",
		Techniques: []string{"T1136.001", "T1098"},
	},
	"database-insecure-account": {
		Title:        "Database server reported administrator accounts without a password",
		Detects:      "The database server's own start-up check logging that administrator accounts have no password.",
		BaseSeverity: "medium", BaseConfidence: "high", MaxSeverity: "medium", MaxConfidence: "high",
		Basis:      "The server itself reported it, so confidence in the observation is high. Severity is medium because the log shows the weakness existed, not that anyone used it. The log has no year, so duration is reported as a number of warnings, not a date range.",
		Techniques: []string{"T1078.001"},
	},
	"system-change-command": {
		Title:        "Command that changes the firewall, persistence or accounts",
		Detects:      "A command line that adds or removes a firewall rule, turns the firewall off, installs a scheduled task, service, Run key, cron entry or authorized key, or creates an account or adds one to a group.",
		BaseSeverity: "low", BaseConfidence: "low", MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"Firewall turned off or flushed, a persistence mechanism installed, or an account created (severity to medium)", "Membership of an administrative group, a root-equivalent account, an authorized key, an Image File Execution Options key or a WMI subscription (severity to high)", "The command line of a process that started, rather than a sudo or history line (confidence to medium)"},
		Basis:      "Administrators run these commands as often as attackers do, so the finding is a lead. Confidence follows what the source proves: a process record shows a start, sudo shows an authorisation, shell history shows typing; none shows the change took effect. Commands that only list state are not matched, and secrets typed on a command line are never copied into a finding. Repeats of the same action by the same account on the same host are one finding with a count.",
		Techniques: []string{"T1562.004", "T1053.005", "T1053.003", "T1543.003", "T1547.001", "T1098", "T1136.001"},
	},
	"rdp-connection-burst": {
		Title:        "Many Remote Desktop connections from one client",
		Detects:      "A packet capture showing at least fifty separate connections from one client to one server's Remote Desktop port.",
		BaseSeverity: "medium", BaseConfidence: "low", MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"A later connection from the same client carried real traffic, i.e. a session got past the handshake (severity to high, confidence to medium)"},
		Basis:      "The capture proves the connections were attempted, not that any logon failed or succeeded: Remote Desktop is encrypted. The same shape comes from password guessing, a scanner, a health check or a client with a stale saved credential, so confidence stays low until a session follows, and even then the server's own logon events decide.",
		Techniques: []string{"T1110.001", "T1021.001"},
	},
	"executable-over-http-from-address": {
		Title:        "Executable fetched over HTTP from a bare address",
		Detects:      "A packet capture showing a program (Windows executable, ELF, MSI, Java archive) delivered whole, with status 200, over unencrypted HTTP from a server addressed by IP rather than by name.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "medium", MaxConfidence: "medium",
		Basis:      "The capture proves the bytes reached the client and gives their hash, so the observation is solid. It does not show the file was saved or run, or what it does; internal tooling is also served from bare addresses. Severity stays medium and the finding is a lead to match against the client's own records.",
		Techniques: []string{"T1105"},
	},
	"network-port-scan": {
		Title:        "TCP port scan observed in packet capture",
		Detects:      "A packet capture showing one source contacting at least twenty-five distinct TCP destination ports on one target where at least seventy percent of those port conversations are unestablished or transfer fewer than 256 payload bytes.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"Two hundred or more distinct destination ports probed against a single target (severity to high)"},
		Basis:      "Requiring at least seventy percent of probed ports to be unestablished or carry minimal payload separates port scanning from routine multi-port client traffic. Vulnerability scanners and inventory tools produce a similar shape, so confidence stays medium.",
		Techniques: []string{"T1046"},
	},
	"ssh-connection-burst": {
		Title:        "Many SSH connections from one client",
		Detects:      "A packet capture showing at least twenty-five separate TCP connections from one client to one target's SSH port (22).",
		BaseSeverity: "medium", BaseConfidence: "low", MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"At least fifty connections with at least twenty-five established TCP handshakes (severity to high, confidence to medium)"},
		Basis:      "SSH traffic is encrypted, so the capture proves repeated connection attempts rather than authentication failure or success. Automated tooling and health checks can produce bursts, so confidence stays low until sustained established handshakes occur, and host auth logs decide outcomes.",
		Techniques: []string{"T1110.001", "T1021.004"},
	},
	"smb-lateral-movement-capture": {
		Title:        "SMB administrative share staging or web script upload",
		Detects:      "A packet capture showing SMB2 traffic connecting to ADMIN$ or C$ combined with remote-execution or executable file creation, or SMB2 file creation of a server-side web script (.aspx, .ashx, .asmx, .jsp, .jspx, .php, .phtml).",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "SMB2 protocol headers and UTF-16LE filenames on the wire directly show administrative share staging or web-script transfer. Routine document and named-pipe SMB operations are excluded. The capture shows the wire request; host logs confirm execution.",
		Techniques: []string{"T1021.002", "T1569.002", "T1570", "T1505.003"},
	},
	"openwire-rce-capture": {
		Title:        "Apache ActiveMQ OpenWire RCE payload observed in capture",
		Detects:      "A packet capture showing a TCP payload containing the Spring ClassPathXmlApplicationContext instantiation string associated with Apache ActiveMQ OpenWire CVE-2023-46604.",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "The Spring ClassPathXmlApplicationContext payload over a non-HTTP/TLS TCP stream is a high-specificity exploit indicator for CVE-2023-46604. The capture proves transmission on the wire; host artifacts establish whether exploitation succeeded.",
		Techniques: []string{"T1190"},
	},
	"suspicious-http-payload-capture": {
		Title:        "Suspicious script, masqueraded image, or binary attachment delivered over HTTP",
		Detects:      "A packet capture showing a complete HTTP 200 response delivering a script from a bare IP address, printable text masquerading as an image from a bare IP or non-standard port, or an executable/script attachment from an untrusted or dynamic-DNS host.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"Known offensive script filename staged from a bare IP, printable text masquerading as an image, or dynamic-DNS host delivering an executable or script attachment (severity to high)"},
		Basis:      "Requiring complete HTTP 200 reassembly, magic-number verification, and trusted-domain exclusions prevents false positives on routine OS updates and web assets. The capture proves delivery over the wire, not endpoint execution.",
		Techniques: []string{"T1105", "T1036"},
	},
	"memory-process-signals": {
		Title:        "Corroborated memory process review",
		Detects:      "One process-level lead for private executable PE memory, independently corroborated executable regions, a successfully compared process-list discrepancy, or writable-image execution with a remote socket in the same acquisition.",
		BaseSeverity: "medium", BaseConfidence: "low", MaxSeverity: "high", MaxConfidence: "medium",
		Escalates: []string{"Private executable PE memory plus a writable image path or remote socket", "Private executable memory plus encoded/dynamic/download or remote execution command indicators"},
		Basis:     "RWX memory alone is common in JIT runtimes and is not a finding. Writable-path installers with sockets are low-confidence review leads, not malware verdicts. Joins require matching acquisition, host, PID, process name and lifetime. Socket state is preserved as observed; an attempt or closed socket is not asserted to be a successful C2 connection.",
	},
	"memory-ioc-indicator": {
		Title:        "Indicator in memory that names remote-access or tunnelling infrastructure",
		Detects:      "A URL, hostname or public address recovered from a memory image whose hostname is under a public tunnelling domain (lhr.life, ngrok, trycloudflare, serveo) or whose address is public and outside the private ranges.",
		BaseSeverity: "low", BaseConfidence: "low", MaxSeverity: "medium", MaxConfidence: "low",
		Escalates:  []string{"The indicator is a hostname under a known tunnelling domain rather than a bare public address (severity to medium)"},
		Basis:      "There is no analyst-configured IOC list in Tracefall yet, so this rule uses the pattern fallback the memory work specifies. A string in memory is a snapshot observation: it does not show that the address was contacted, that a connection succeeded, or that anything was executed. Tunnelling domains are shared by legitimate developers and by intrusion tooling, and public addresses are routine, so both remain review leads at low confidence.",
		Techniques: []string{"T1071", "T1071.001", "T1572"},
	},
	"memory-encoded-powershell": {
		Title:        "Encoded PowerShell command recovered from memory",
		Detects:      "A command fragment in memory that carries -enc or -EncodedCommand and whose payload the scanner decoded.",
		BaseSeverity: "medium", BaseConfidence: "low", MaxSeverity: "medium", MaxConfidence: "low",
		Basis:      "The decoded text is shown because the encoding is reversible and reviewing it is the point. A command line in memory does not show that PowerShell ran, when it ran, or that the decoded text was reached, and the same text can be left behind by a blocked or abandoned launch. Severity is medium because encoded invocation is used by both administration frameworks and intrusion tooling; no finding is made when no decoded text is available.",
		Techniques: []string{"T1059.001", "T1027"},
	},
	"memory-download-command": {
		Title:        "Download utility invoked in a command recovered from memory",
		Detects:      "A command fragment in memory that invokes certutil -urlcache, bitsadmin /transfer, curl, iwr, Invoke-WebRequest or DownloadString.",
		BaseSeverity: "low", BaseConfidence: "low", MaxSeverity: "medium", MaxConfidence: "low",
		Escalates:  []string{"The command uses a Windows download utility (certutil, bitsadmin, iwr, Invoke-WebRequest, DownloadString) rather than curl (severity to medium)"},
		Basis:      "Administrators, installers and monitoring agents use these utilities routinely. The text shows an intended transfer, not that a request was made, that bytes arrived, or that anything was executed. curl is ordinary enough to stay at low severity; the Windows utilities are the patterns intrusion tooling reuses.",
		Techniques: []string{"T1105"},
	},
	"memory-carved-evtx": {
		Title:        "Carved event-log record from memory (observation, never a finding of its own)",
		Detects:      "Nothing on its own. It names the boundary for EVTX chunks carved out of memory: a carved record is normalized evidence, not a detection, and this rule produces no findings.",
		BaseSeverity: "low", BaseConfidence: "low", MaxSeverity: "low", MaxConfidence: "low",
		Basis: "A chunk CRC can show internal consistency, not who wrote the record, whether the log had rolled over, or whether the recorded action occurred. Carved records carry their provenance on the event and are shown with the carved/from-memory badges; when a scanner also emits the record under the normalized event type the EVTX parser uses, the existing EVTX rules read it unchanged. Inventing a weaker parallel finding class here would double-report the same log without adding evidence.",
	},
	"memory-image-incomplete": {
		Title:        "Memory image coverage is incomplete",
		Detects:      "A memory image whose coverage record carries a warning: the image is partial, truncated or mostly zero-filled.",
		BaseSeverity: "low", BaseConfidence: "high", MaxSeverity: "low", MaxConfidence: "high",
		Basis: "This records a limit of the acquisition, not host activity. The model has no separate informational severity, so it is reported at low with high confidence in the recorded fact itself; adding a fifth level would change scoring, dashboard counts and report rendering together. The description states that absence from the readable regions is not evidence of absence.",
	},
	"memory-only-process": {
		Title:        "Process recovered from memory with no disk record",
		Detects:      "A process image present in the memory image at acquisition whose name has no disk record (Prefetch, Amcache, BAM, SRUM, 4688/Sysmon, Defender) within the comparison window.",
		BaseSeverity: "low", BaseConfidence: "low", MaxSeverity: "low", MaxConfidence: "low",
		Basis: "The label compares a snapshot with the imported disk evidence, not with the host's full history. A process can be absent from Prefetch or 4688 because the artifact was not collected, rolled over, or deleted, so the finding is a review lead at low confidence. It asserts presence in memory at acquisition, never execution.",
	},
	"memory-only-evtx-record": {
		Title:        "Carved event record missing from the disk log",
		Detects:      "A Windows event record carved out of memory whose channel, record id and event id do not appear in the imported disk event logs.",
		BaseSeverity: "medium", BaseConfidence: "low", MaxSeverity: "medium", MaxConfidence: "low",
		Basis: "A record present in a memory-resident EVTX chunk but absent from the collected log is the classic shape of a rolled-over or cleared log, which is worth reviewing. The same shape occurs when the disk log was simply not collected or the logs were rotated, so confidence stays low and the description says the absence may be a collection limit.",
	},
	"memory-only-socket-burst": {
		Title:        "Socket burst present only in memory",
		Detects:      "A run of sockets from one process within a short window, present in the memory image, with no matching disk network event.",
		BaseSeverity: "medium", BaseConfidence: "low", MaxSeverity: "medium", MaxConfidence: "low",
		Basis:      "A burst of connections is a behavioural lead, not a verdict: the sockets were present at acquisition, which does not show that any connection succeeded or what it carried. Disk network telemetry is often absent (no Sysmon, no packet capture), so the absence is weak evidence by itself.",
		Techniques: []string{"T1071"},
	},
	"memory-only-indicator": {
		Title:        "Indicator present only in memory",
		Detects:      "A URL, domain, address, email or file name recovered from memory that does not appear in the text fields of any imported disk event.",
		BaseSeverity: "low", BaseConfidence: "low", MaxSeverity: "low", MaxConfidence: "low",
		Basis: "Text in memory shows the string was present at acquisition, not that anything resolved, contacted or executed it. The disk comparison covers only the imported events' command lines, paths and extra fields, so a string absent from them may still exist in evidence that was never collected.",
	},
	"memory-only-scheduled-task": {
		Title:        "Scheduled task present only in memory",
		Detects:      "A scheduled task registered in the memory image at acquisition whose name and action path have no record in the imported disk Task Scheduler evidence (Task XML or operational events).",
		BaseSeverity: "medium", BaseConfidence: "low", MaxSeverity: "medium", MaxConfidence: "low",
		Basis:      "A task definition held in memory is a persistence lead, so it starts at medium rather than low. It stays at low confidence and never rises from the absence alone: the disk task store may not have been collected, and an operational log may have rolled over. The finding does not show that the task ran, who registered it, or that it was hidden.",
		Techniques: []string{"T1053.005"},
	},
	"memory-only-service": {
		Title:        "Service present only in memory",
		Detects:      "A service present in the memory image (service list or pool-scan diff) whose name and binary have no record in the imported disk service evidence (System 7045 or the SYSTEM Services key).",
		BaseSeverity: "medium", BaseConfidence: "low", MaxSeverity: "medium", MaxConfidence: "low",
		Basis:      "A service record that exists only in memory is a persistence lead and starts at medium. It stays at low confidence: the 7045 record may not have been collected or may have rolled out of the log, and a service present at capture is not proof it was installed covertly. The description never calls the service hidden on the strength of the absence.",
		Techniques: []string{"T1543.003"},
	},
	"memory-only-amcache": {
		Title:        "Amcache entry present only in memory",
		Detects:      "An Amcache inventory entry in the memory image whose normalized path and SHA-1 do not appear in the imported disk Amcache.",
		BaseSeverity: "low", BaseConfidence: "low", MaxSeverity: "low", MaxConfidence: "low",
		Basis: "Amcache records that Windows catalogued a file, not that it ran. An entry absent from the disk hive may be missing because Amcache was not collected or had not been flushed to disk at acquisition, so the finding is a low review lead and does not escalate on absence alone.",
	},

	"office-spawns-powershell": {
		Title:        "Office application spawned PowerShell",
		Detects:      "A Microsoft Office process created a PowerShell child process.",
		BaseSeverity: "high", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "medium",
		Basis:      "Office applications have no legitimate reason to launch PowerShell in most environments, so the parent/child relationship alone is a strong signal. Confidence stays medium because a small number of legitimate macro-based business tools do this.",
		Techniques: []string{"T1566", "T1059.001"},
	},
	"powershell-encoded-command": {
		Title:        "PowerShell command/script review",
		Detects:      "PowerShell launch options, bounded nested host invocations, download/dynamic-expression constructs, or uncertain baseline keyword leads in a recorded command or script.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"Encoded, hidden, download or dynamic-expression invocation (medium/medium)", "Encoded plus hidden, or dynamic expression plus download/Base64 conversion (high/medium)"},
		Basis:      "No-profile and execution-policy bypass, alone or together, are low-confidence automation leads. Repeated tokens do not corroborate themselves. Known quoted literal data, comments and script arguments are excluded; unsupported baseline-eligible syntax and Base64 conversion remain low/low uncertain keyword leads, not encoded-execution evidence. A web API request without baseline keywords or independent invocation evidence is not newly selected. Encoded payloads are not decoded and remain medium-confidence review leads, never benign verdicts. The lexical selector is not an interpreter and the record does not establish successful execution or malicious intent.",
		Techniques: []string{"T1059.001", "T1027"},
	},
	"new-registry-run-key": {
		Title:        "Registry Run Key persistence",
		Detects:      "A Run/RunOnce value was observed pointing at an executable.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"The Run key target is in a user-writable or non-standard directory"},
		Basis:      "Run keys are used by ordinary software constantly, so a Run key by itself is an observation, not a verdict. A target under a user-writable path is what distinguishes it.",
		Techniques: []string{"T1547.001"},
	},
	"new-scheduled-task": {
		Title:        "Scheduled Task action review",
		Detects:      "Observed task configuration retained as low/low context, with priority raised only by action-level invocation or user-writable-target evidence.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates: []string{
			"Encoded, hidden, download, dynamic invocation or inline active-code loader action (medium/medium); Temp/AppData/Public/Downloads action target alone (medium/low)",
			"Remote script/loader action, encoded plus hidden, dynamic plus download/decode, or hidden plus user-writable action target (high/medium)",
		},
		Basis:      "Task configuration does not prove actor creation, execution or malicious persistence. Task-file dates are author-recorded. Task names and system directories are not allowlists; ProgramData or an interpreter alone is not independent hostile evidence. No-profile/bypass alone remain low/low leads. Only the normalized command action is assessed; routine, missing or unsupported actions retain low/low configuration observations with explicit uncertainty or missing-action reasons.",
		Techniques: []string{"T1053.005"},
	},
	"suspicious-process-chain": {
		Title:        "Suspicious process ancestry",
		Detects:      "An interpreter parent with a non-standard-path or script-host child, or low-confidence interpreter self-nesting.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"Distinct script-host/non-standard-path child, or self-nesting with encoded plus hidden or dynamic plus download/decode invocation evidence"},
		Basis:      "Self-nesting alone, including a writable interpreter path, is a low/low ancestry observation. High priority for a self-nested child requires encoded plus hidden, or dynamic expression plus download/decode invocation evidence. Existing distinct-child gates are retained. The record names a parent relationship, not successful payload execution or malicious intent.",
		Techniques: []string{"T1059"},
	},
	"brute-force-then-success": {
		Title:        "Repeated logon failures followed by a success",
		Detects:      "A burst of failed logons for one account on one host, followed by a successful logon within the correlation window.",
		BaseSeverity: "high", BaseConfidence: "high",
		MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Confidence is high because the pattern is counted from concrete authentication events on the same host and account, not inferred.",
		Techniques: []string{"T1110"},
	},
	"execution-persistence-temporal": {
		Title:        "Execution observation before persistence configuration (temporal context)",
		Detects:      "A dated execution observation precedes configuration referencing a matching target on the same validated host by at most fifteen minutes.",
		BaseSeverity: "low", BaseConfidence: "low", MaxSeverity: "medium", MaxConfidence: "medium",
		Escalates:  []string{"A process-start record and matching trustworthy full target paths (severity and confidence to medium); Prefetch remains low/low"},
		Basis:      "Basename-only matches are uncertain low/low leads within one acquisition. Exact full paths may supply context across nonempty acquisitions of the same validated host and case. Unknown or contradictory identity, conflicting full paths, memory snapshots and unknown or unordered dates abstain. Prefetch approximates execution, not a precise process start. Neither path equality nor temporal order establishes a writer, intentional persistence, malice, file-content identity or successful payload effects.",
		Techniques: []string{"T1547.001", "T1053.005", "T1543.003", "T1547.004", "T1546.012"},
	},
	"office-spawns-script-interpreter": {
		Title:        "Office application spawned a script interpreter",
		Detects:      "A Microsoft Office process created a scripting-host child process (wscript, cscript, mshta, regsvr32, ...).",
		BaseSeverity: "high", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "medium",
		Basis:      "Same reasoning as the PowerShell variant: the parent/child relationship is the signal.",
		Techniques: []string{"T1566", "T1059"},
	},
	"suspicious-parent-child-lineage": {
		Title:        "Suspicious parent/child process lineage",
		Detects:      "A service-manager/svchost child with independent path or command indicators, or an explorer-launched script interpreter observation.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates: []string{
			"The child is a scripting interpreter or living-off-the-land binary",
			"The child image path is user-writable or non-standard",
		},
		Basis:      "Unusual lineage is weak alone -- legitimate software spawns unexpected children -- so it is reported as an observation until the child itself is also suspicious.",
		Techniques: []string{"T1059"},
	},
	"service-persistence": {
		Title:        "Service installation persistence",
		Detects:      "A Windows service was installed, or a service ImagePath was observed.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates: []string{
			"The service image path is user-writable or non-standard",
			"The service runs a scripting interpreter or living-off-the-land binary",
		},
		Basis:      "Service installation is routine on a managed system; the image path is what carries the signal.",
		Techniques: []string{"T1543.003"},
	},
	"registry-persistence-extended": {
		Title:        "Registry persistence outside Run keys",
		Detects:      "A Winlogon, IFEO, AppInit_DLLs or service-ImagePath persistence location was written.",
		BaseSeverity: "medium", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"The value data points at a user-writable or non-standard path"},
		Basis:      "These locations are modified far less often than Run keys by legitimate software, so the base severity is a step higher -- but the target path still determines whether it is escalated.",
		Techniques: []string{"T1547", "T1546.008", "T1546.012"},
	},
	"explicit-credential-use": {
		Title:        "Logon using explicit credentials",
		Detects:      "An account was used to authenticate explicitly from within another user's session (runas and equivalents).",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "medium", MaxConfidence: "medium",
		Escalates:  []string{"The invoking process is a scripting interpreter or living-off-the-land binary"},
		Basis:      "Explicit credential use is a normal administrative action; it is recorded for timeline and correlation value rather than asserted as malicious.",
		Techniques: []string{"T1078"},
	},
	"privileged-logon-observed": {
		Title:        "Privileged logon observed",
		Detects:      "Special privileges were assigned to a new logon session.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"The same account also has failed-logon or explicit-credential activity in the case"},
		Basis:      "Administrators log on with privileges constantly. This is timeline context unless other authentication anomalies involve the same account.",
		Techniques: []string{"T1078"},
	},
	"network-after-execution": {
		Title:        "Network connection shortly after execution",
		Detects:      "A process made an outbound connection soon after being created.",
		BaseSeverity: "medium", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"The executing image is in a user-writable or non-standard path"},
		Basis:      "Most processes make network connections. The origin of the binary is what makes the sequence noteworthy.",
		Techniques: []string{"T1071"},
	},
	"grafana-login-failure-burst": {
		Title:        "Burst of failed Grafana logins from one client address",
		Detects:      "Five or more POST /login requests answered 401 from one address, each within two minutes of the one before, in one source (container log or grafana.log).",
		BaseSeverity: "medium", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"A session in Grafana's database created from the same address within thirty minutes after the last failure (severity to high)"},
		Basis:      "Grafana's default log records an anonymous 401 and not the account tried, so the count is of failed requests, not of guesses at one account. Its database lists attempts only for accounts that exist and prunes them. The address can be a proxy or container gateway. Counts from the container log and grafana.log are never added together because they can record the same requests.",
		Techniques: []string{"T1110"},
	},
	"cryptnet-executable-retrieval": {
		Title:        "A file was retrieved through the Windows CryptoAPI URL cache",
		Detects:      "A CryptoAPI URL cache entry whose cached object is an executable, archive or ELF file, or whose URL ends like a program, script or archive when the cached object is not available.",
		BaseSeverity: "medium", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"The cached object starts with an executable header (high, medium confidence)"},
		Basis:      "An entry shows that Windows retrieved the URL and when; it does not name the program that asked. certutil -urlcache -f produces one, and so does Windows validating a certificate, which is why only executables, archives and program-like names are reported. It does not show the file was run.",
		Techniques: []string{"T1105"},
	},
	"defender-mpcmdrun-misuse": {
		Title:        "MpCmdRun.exe used to download a file or remove Defender signatures",
		Detects:      "A run recorded in MpCmdRun.log with -DownloadFile, or with -RemoveDefinitions -All.",
		BaseSeverity: "medium", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"-DownloadFile (high)"},
		Basis:      "The log records the command and a local time with no zone, not the outcome. Administrators also remove all signatures to repair a broken update.",
		Techniques: []string{"T1105", "T1562"},
	},
	"av-threat-detected": {
		Title:        "The antimalware engine recorded a threat detection or a blocked process creation",
		Detects:      "Detection (1116), action (1117, 1118, 1119) records of the Defender Operational log and DETECTIONEVENT lines of the Defender support log, grouped by host and threat label; and, separately per host, 'Process creation blocked' lines of the support log.",
		BaseSeverity: "low", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"The engine's recorded severity: Low (low), Moderate (medium), High or Severe (high). A group with no recorded severity, and a blocked process creation, are medium"},
		Basis:      "The finding states what the engine recorded: it detected or blocked something under its own label. It does not show that the resource ran, that a command or transfer completed, or that a payload was removed or recovered: a Remove action with error code 0 describes the engine's action only. A CmdLine resource is a command-line string, not a file. Repeated records of one detection ID are counted once as a detection. Support-log lines carry no zone and stay undated.",
		Techniques: nil,
	},
	"grafana-extra-server-admin": {
		Title:        "Grafana account with server-administrator rights besides the first account",
		Detects:      "A non-service account flagged as Grafana server administrator in grafana.db whose id is not the lowest in that database.",
		BaseSeverity: "medium", BaseConfidence: "medium",
		MaxSeverity: "medium", MaxConfidence: "medium",
		Basis:      "The database does not show who created the account or from where, and administrators are added for legitimate work. The lowest id is taken as the account Grafana creates at install, which is an assumption about the database and not a recorded fact.",
		Techniques: []string{"T1136"},
	},
	"grafana-datasource-credential": {
		Title:        "Grafana stores a credential for a data source",
		Detects:      "A data source in grafana.db whose password or secure settings are stored (the value is never read).",
		BaseSeverity: "low", BaseConfidence: "high",
		MaxSeverity: "low", MaxConfidence: "high",
		Basis:      "An inventory of exposure: if Grafana was reached by an attacker the stored credential is reachable. It is not evidence that the credential was used.",
		Techniques: []string{"T1552"},
	},
	"container-risky-configuration": {
		Title:        "Container configured with access to the host",
		Detects:      "A container host configuration that is privileged, mounts the Docker socket or the host root, shares the host's process or network namespace, adds a dangerous capability, or publishes a port on all interfaces.",
		BaseSeverity: "low", BaseConfidence: "high",
		MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Privileged, Docker socket mount or host root mount (high)", "Host PID or network, sensitive host mount, or a dangerous capability (medium)"},
		Basis:      "Configuration, not an incident: it records what the container was allowed to do, not that anything used it. The file does not show what ran inside the container.",
		Techniques: []string{"T1611"},
	},
	"container-secret-in-environment": {
		Title:        "Container keeps secrets in its environment",
		Detects:      "A container configuration with environment variables whose names indicate a password, secret, token, key, credential, DSN or connection string.",
		BaseSeverity: "low", BaseConfidence: "high",
		MaxSeverity: "low", MaxConfidence: "high",
		Basis:      "The match is on the variable name only and values are never shown. A harmless variable can match, and a secret can sit under an ordinary name.",
		Techniques: []string{"T1552"},
	},
	"sql-login-failure-burst": {
		Title:        "Burst of failed SQL Server logins from one client address",
		Detects:      "Five or more failed SQL Server logins from one client address, each within two minutes of the one before, in one source file (or one dated host and instance).",
		BaseSeverity: "medium", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Two or more distinct login names from the same client, or three distinct names that did not exist (confidence to high)", "A successful SQL login from the same client, for one of the failed names, within thirty minutes in the same clock scope (severity to high)"},
		Basis:      "The engine records failed attempts, so the count is of recorded failures. The default error log does not record successful logins, so nothing in it shows whether a guess later worked; a success is only known from Audit, Extended Events or the Application log. The client address can be a proxy or a container gateway. Text logs carry no zone: order and distance come from the local reading inside one file, and the local time is never presented as UTC.",
		Techniques: []string{"T1110"},
	},
	"sql-risky-config-enabled": {
		Title:        "SQL Server configuration option changed to a risky setting",
		Detects:      "A recorded SQL Server message that a configuration option such as xp_cmdshell, Ole Automation Procedures, Ad Hoc Distributed Queries, external scripts, CLR or Database Mail was changed to a non-zero value, or that CLR strict security was changed to 0.",
		BaseSeverity: "low", BaseConfidence: "high",
		MaxSeverity: "medium", MaxConfidence: "high",
		Escalates:  []string{"The option is xp_cmdshell, Ole Automation Procedures, external scripts enabled or Ad Hoc Distributed Queries (severity to medium)"},
		Basis:      "The log records that the change was applied, with high confidence in that fact. It does not show who made it, nor whether the feature was used afterwards. Changes to show advanced options and Agent XPs are routine and are not reported; a change to 0 of any other option is hardening and is not reported.",
		Techniques: []string{"T1059", "T1562"},
	},
	"sql-disabled-component-attempt": {
		Title:        "Attempt to use a disabled SQL Server component",
		Detects:      "A recorded SQL Server message that access to a procedure of a disabled component was blocked.",
		BaseSeverity: "low", BaseConfidence: "medium",
		MaxSeverity: "low", MaxConfidence: "medium",
		Basis:      "The engine blocked the call, so the procedure did not run on this instance at that time. The message names neither the caller nor the statement. Routine administration tools can also trigger it.",
		Techniques: []string{"T1059"},
	},
	"sql-audit-stopped-while-running": {
		Title:        "SQL Server audit stopped while the log continues",
		Detects:      "A Server Audit state change from STARTED to SHUTTING_DOWN or STOPPED that is followed later, in the same log, by other engine records that are not shutdown messages.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "low", MaxConfidence: "low",
		Basis:      "A normal instance shutdown also stops audits, which is why this only fires when the log continues afterwards with records that are not themselves shutdown messages. An audit can be stopped by routine maintenance. The record does not show who stopped it.",
		Techniques: []string{"T1562"},
	},
	"remote-logon-observed": {
		Title:        "Remote logon observed",
		Detects:      "A network or remote-interactive logon succeeded.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "low", MaxConfidence: "low",
		Basis:      "Recorded for timeline and correlation value only. Remote logons are routine and this rule never asserts more than that one occurred.",
		Techniques: []string{"T1021"},
	},
	"memory-hidden-process-psxview": {
		Title:        "Process absent from a readable active process list",
		Detects:      "A psxview row that the pool scan found, the active list did not, and which has no recorded exit time, in an image where the active list produced at least one usable process.",
		BaseSeverity: "high", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "medium",
		Basis:      "psxview is built to compare enumerations, and the rule refuses to fire when pslist returned no storable row: on the real image pslist reported success with two unusable rows, and treating that as an empty list turned 55 processes into leads. A process torn down during acquisition can still look absent, hence medium confidence; this is a hiding lead, not a rootkit verdict.",
		Techniques: []string{"T1014"},
	},
	"memory-process-injection-signal": {
		Title:        "Process injection indicators in memory",
		Detects:      "A hollowprocesses note, a deleted or delete-pending process image, or a PEB image path or command line that disagrees with the kernel's record.",
		BaseSeverity: "medium", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"Two or more independent plugin checks agree for the same process (severity to high, confidence to medium)"},
		Basis:      "Packers, protectors, installers and some security products produce the same memory layout, and the PEB is writable by the process. A single check is a review lead; corroboration between hollowing, ghosting and masquerade raises severity. The finding describes the snapshot, never an injection act or an execution.",
		Techniques: []string{"T1055", "T1055.012"},
	},
	"memory-unlinked-module": {
		Title:        "MZ module present in memory but unlinked or unbacked",
		Detects:      "An ldrmodules row that is in the memory list but absent from the load or initialisation list, or has no file behind it.",
		BaseSeverity: "medium", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"The module path is under Users, Temp or ProgramData (severity to high)"},
		Basis:      "Protectors and packers unlink modules legitimately, so a bare unlink is medium. A user-writable or unbacked module raises severity. Defender, CrowdStrike Falcon and Azure Arc gc_* agents are suppressed as known false positives; their events remain on the timeline without a finding.",
		Techniques: []string{"T1014", "T1574.002"},
	},
	"memory-hidden-service": {
		Title:        "Service found only by pool scanning",
		Detects:      "An svcdiff row: a service record the pool scan reached and the service list walk did not. When 40 or more services are unmatched in one snapshot, collapses into a single low-severity incomplete-walk notice.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"Fewer than 40 unmatched pool-scanned services in the snapshot, consistent with targeted hidden services rather than a paged-out services.exe linked list (severity to high, confidence to medium)"},
		Basis:      "svcdiff compares pool scanning against walking services.exe's linked list. When fewer than 40 services are unmatched, each discrepancy is reported at high/medium (a service created or deleted during capture can look the same, so confidence stays medium). When 40 or more services are unmatched in one snapshot, services.exe's list was likely paged out or unreadable during acquisition, so per-service alerts are suppressed into one low/low summary.",
		Techniques: []string{"T1014", "T1543.003"},
	},
	"memory-driver-without-module": {
		Title:        "Driver whose start address is in no listed module",
		Detects:      "A drivermodule row that is not one of the plugin's known Windows exceptions and whose start address matched no module in the kernel's list.",
		BaseSeverity: "high", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "medium",
		Basis:      "Hiding a driver's module is a rootkit technique, and the plugin compares the start address against every module. Paged-out or smeared driver code can look the same at capture, so confidence stays medium; the row does not prove the driver's code ran.",
		Techniques: []string{"T1014", "T1543.001"},
	},
	"memory-risky-privilege": {
		Title:        "Risky privilege enabled in a non-system process",
		Detects:      "An enabled SeDebug, SeImpersonate, SeLoadDriver, SeTcb, SeBackup, SeRestore, SeTakeOwnership, SeCreateToken or SeAssignPrimaryToken privilege held by a process other than the kernel's own.",
		BaseSeverity: "medium", BaseConfidence: "low",
		MaxSeverity: "medium", MaxConfidence: "low",
		Basis:      "Services, backup software and installers hold these legitimately; the token shows a capability at capture, not its use. System processes (PID 4 and peers) are excluded because their tokens hold most privileges by construction.",
		Techniques: []string{"T1134"},
	},
	"memory-unusual-dll-path": {
		Title:        "DLL loaded from a user-writable or outside-system path",
		Detects:      "A dlllist row whose path is under Users, Temp or ProgramData, or outside the Windows/Program Files locations, in a process that is not a known agent.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "medium", MaxConfidence: "low",
		Escalates:  []string{"The path is under Users, Temp or ProgramData rather than merely outside the system locations (severity to medium)"},
		Basis:      "Updaters, per-user installs and security agents load DLLs from these locations. The loader list shows the DLL was mapped at capture, not that the file on disk was malicious, so the base level is low.",
		Techniques: []string{"T1574.001", "T1574.002"},
	},
	"event-log-cleared": {
		Title:          "High-signal Windows event log clearing (multi-channel burst, Security 1102, or security-control channel)",
		Detects:        "Multi-channel Windows event log clearing bursts (>=2 distinct channels cleared on the same host within 5 minutes), direct Security audit log clearing (Event ID 1102), or System 104 clearing of security-control channels (Windows Firewall, Windows Defender, Sysmon). Other single-channel System 104 clears and standalone Security 4719 changes stay in windows-event-log-cleared and windows-audit-policy-changed without duplication.",
		BaseSeverity:   "high",
		BaseConfidence: "high",
		MaxSeverity:    "high",
		MaxConfidence:  "high",
		Basis:          "The Windows event log subsystem itself records log clearing, so confidence in the recorded action is high. Multi-channel wiping bursts, direct Security log clears, and clearing security-control channels (Firewall, Defender, Sysmon) are high-signal anti-forensic indicators, though authorized maintenance can also emit them and change-control corroboration is still required.",
		Techniques:     []string{"T1070.001"},
	},
	"defender-tampering": {
		Title:          "Windows Defender protection disabled or security-sensitive exclusion added",
		Detects:        "Windows Defender Operational Event IDs 5001, 5010, or 5012 (real-time/spyware/virus scanning disabled) or Event ID 5007 adding active path, extension, or process exclusions or setting DisableRealtimeMonitoring/protection toggles to disabled.",
		BaseSeverity:   "medium",
		BaseConfidence: "medium",
		MaxSeverity:    "high",
		MaxConfidence:  "high",
		Escalates: []string{
			"Real-time or malware/virus scanning explicitly disabled via Event 5001/5010/5012 or a 5007 protection toggle set to disabled (severity and confidence to high)",
			"Event 5007 exclusion targets a broad root/user/temp path, executable/script extension, or shell/LOLBin process (severity to high)",
		},
		Basis:      "Narrow Defender exclusions are routinely configured by administrators and installers, so specific 5007 exclusions start at medium. Disabling real-time/AV scanning or excluding broad staging paths, executable extensions, or shells strongly indicates defense evasion and escalates to high.",
		Techniques: []string{"T1562.001"},
	},
	"iis-webshell-execution": {
		Title:          "Web server worker process spawned shell or recon/LOLBin utility",
		Detects:        "A process-creation event (Security 4688, Sysmon 1, or memory) whose parent process is an IIS/web server worker (w3wp.exe, httpd.exe, or tomcat*.exe) and whose child is a command shell, scripting interpreter, or recon/LOLBin utility (cmd.exe, powershell.exe, whoami.exe, net.exe, certutil.exe, etc.), excluding routine compiler/console helpers.",
		BaseSeverity:   "high",
		BaseConfidence: "medium",
		MaxSeverity:    "high",
		MaxConfidence:  "high",
		Escalates:      []string{"Observed in a live process-creation log with a recorded command line rather than a memory snapshot or empty command line (confidence to high)"},
		Basis:          "Web server workers rarely spawn OS shells or recon/LOLBin utilities outside web shell execution or command injection, while benign build/helper children like csc.exe, cvtres.exe, and conhost.exe are excluded to avoid false positives.",
		Techniques:     []string{"T1505.003"},
	},
	"adcs-certificate-abuse-indicator": {
		Title:          "ADCS certificate request or issuance with explicit SAN override",
		Detects:        "Active Directory Certificate Services Event ID 4886 (request received) or 4887 (approved and issued) whose request attributes supply an explicit Subject Alternative Name (san: with upn= or dns=).",
		BaseSeverity:   "high",
		BaseConfidence: "medium",
		MaxSeverity:    "high",
		MaxConfidence:  "high",
		Escalates:      []string{"Certificate request was approved and issued via Event ID 4887 rather than only received via 4886 (confidence to high)"},
		Basis:          "Enrollee-supplied UPN or DNS SAN overrides are the primary server-side indicator of ADCS ESC1 certificate abuse, though authorized multi-SAN web or service certificates can also include custom DNS SANs and require template and requester verification.",
		Techniques:     []string{"T1649"},
	},
	"dns-server-plugin-tampering": {
		Title:          "Windows DNS Server ServerLevelPluginDll setting modified",
		Detects:        "Windows DNS Server Audit Event ID 541 or 561 modifying the ServerLevelPluginDll configuration property to load a plugin DLL.",
		BaseSeverity:   "high",
		BaseConfidence: "medium",
		MaxSeverity:    "high",
		MaxConfidence:  "high",
		Escalates:      []string{"Modification specifies a non-empty target DLL path in NewValue (confidence to high)"},
		Basis:          "ServerLevelPluginDll causes the DNS Server service (typically SYSTEM on Domain Controllers) to load an arbitrary DLL on restart and is rarely modified in legitimate operations, while routine DNS settings such as forwarders or scavenging are ignored.",
		Techniques:     []string{"T1574"},
	},
	"shadow-copy-deletion": {
		Title:        "Volume shadow copy deletion or system recovery inhibition",
		Detects:      "Process-creation or PowerShell command lines invoking vssadmin delete shadows, wmic shadowcopy delete, wbadmin delete catalog/systemstatebackup/backup, bcdedit recovery disable, or Win32_ShadowCopy deletion.",
		BaseSeverity: "high", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Observed in a process-creation record rather than script-block text alone (confidence to high)"},
		Basis:      "Destructive recovery-inhibition commands are strongly associated with ransomware and impact preparation, while read-only queries such as vssadmin list shadows are excluded. Script-block text stays at medium confidence because compilation does not prove completion.",
		Techniques: []string{"T1490"},
	},
	"ntfs-timestomping-indicator": {
		Title:        "NTFS $STANDARD_INFORMATION vs $FILE_NAME creation timestamp discrepancy",
		Detects:      "An NTFS $MFT file creation record (excluding directories, NTFS metafiles, and routine OS servicing directories) whose $STANDARD_INFORMATION creation timestamp differs from $FILE_NAME creation time by more than 24 hours.",
		BaseSeverity: "low", BaseConfidence: "low",
		MaxSeverity: "medium", MaxConfidence: "medium",
		Escalates:  []string{"$STANDARD_INFORMATION creation time is more than 24 hours earlier than $FILE_NAME creation time on an executable/script or user-writable path (severity and confidence to medium)"},
		Basis:      "User-mode timestomping modifies $STANDARD_INFORMATION without updating $FILE_NAME, but cross-volume moves, backup restores, and archive tools can also introduce skew. Severity therefore starts low and rises only to medium for backdated executables, scripts, or suspicious paths.",
		Techniques: []string{"T1070.006"},
	},
	"kerberoasting-rc4-ticket": {
		Title:        "RC4-encrypted Kerberos service ticket requested for non-machine SPN",
		Detects:      "A successful Security 4769 Kerberos service ticket request using RC4 encryption (0x17) for a non-machine service account (not ending in $ and not krbtgt).",
		BaseSeverity: "medium", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Same account requested RC4 tickets for three or more distinct non-machine services within 15 minutes (severity and confidence to high)"},
		Basis:      "RC4 TGS requests against user-backed SPNs are the primary domain-controller signal of Kerberoasting, though legacy services without AES configured can also emit them. Grouping by account and service avoids noise while multi-service bursts escalate to high.",
		Techniques: []string{"T1558.003"},
	},
	"dcsync-directory-replication": {
		Title:        "Active Directory replication right requested by non-machine account",
		Detects:      "A Security 4662 directory service object access record containing an AD replication extended-right GUID (DS-Replication-Get-Changes, Get-Changes-All, or Get-Changes-In-Filtered-Set) requested by a non-machine, non-SYSTEM account.",
		BaseSeverity: "high", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"DS-Replication-Get-Changes-All (1131f6ad-9c07-11d1-f79f-00c04fc2dcd2) requested, which permits replicating secret attributes (confidence to high)"},
		Basis:      "Domain controller replication is normally performed by machine accounts ending in $. Non-machine accounts requesting replication rights strongly indicate DCSync, though directory sync service accounts such as Entra ID Connect must be verified.",
		Techniques: []string{"T1003.006"},
	},
	"winrm-remote-session": {
		Title:        "Windows Remote Management (WinRM) remote session activity",
		Detects:      "WinRM Operational Event ID 6 (outbound WSMan session), 91 (inbound WSMan shell), or 169 (inbound WinRM user authentication) with non-loopback remote host or user context.",
		BaseSeverity: "low", BaseConfidence: "medium",
		MaxSeverity: "medium", MaxConfidence: "medium",
		Escalates:  []string{"Server-side WSMan shell creation recorded via Event ID 91 (severity to medium)"},
		Basis:      "WinRM and PowerShell Remoting are standard Windows Server administration tools as well as a lateral-movement transport. Session creation and authentication stay low severity, while server-side shell creation rises to medium for analyst corroboration.",
		Techniques: []string{"T1021.006"},
	},
	"browser-download-offensive-tool": {
		Title:        "Offensive security or post-exploitation tool downloaded by browser",
		Detects:      "A browser download record whose target filename, file_name metadata, or URL basename matches a known offensive security or post-exploitation tool on exact token boundaries.",
		BaseSeverity: "medium", BaseConfidence: "medium",
		MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"The downloaded filename matches a credential-dumping or command-and-control framework (mimikatz, rubeus, lazagne, cobaltstrike, sliver, certipy) rather than a dual-use reconnaissance or tunneling utility (severity to high)"},
		Basis:      "The record shows a file matching a known offensive tool name was downloaded by browser; it does not by itself prove execution, intent, or unauthorized use. Dual-use reconnaissance and tunneling tools stay medium, while credential-dumping and C2 frameworks escalate to high. Corroborate with execution artifacts such as Prefetch, Amcache, shell history, or process creation records.",
		Techniques: []string{"T1105", "T1003"},
	},
	"linux-memory-hidden-kernel-module": {
		Title:        "Hidden Linux kernel module recovered from memory",
		Detects:      "A Linux kernel module found by Volatility 3 hidden_modules or modxview scanning that is absent from /proc/modules or /sys/module.",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Unlinking a loaded kernel module from the active module list is a primary stealth mechanism of Linux kernel module (LKM) rootkits and does not occur during normal module loading.",
		Techniques: []string{"T1014", "T1547.006"},
	},
	"linux-memory-kernel-hook": {
		Title:        "Linux kernel ftrace, tracepoint, or syscall table hook in memory",
		Detects:      "Active ftrace callbacks (CheckFtrace), kernel tracepoint probes (CheckTracepoints), or non-standard syscall table handlers (Check_syscall) detected by Volatility 3.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Hook is owned by a hidden kernel module, has an unresolved callback/probe symbol, or modifies the syscall table directly (severity and confidence to high)"},
		Basis:      "Kernel function hooking via ftrace, tracepoints, or syscall table replacement is the core interception mechanism used by modern Linux rootkits to hide files, processes, and network traffic or provide covert backdoors.",
		Techniques: []string{"T1014"},
	},
	"linux-memory-suspicious-env": {
		Title:        "Suspicious Linux process environment variable in memory",
		Detects:      "A Linux process in memory holding LD_PRELOAD, LD_AUDIT, HISTFILE=/dev/null, HISTSIZE=0, or a suspicious shell/network PROMPT_COMMAND.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"LD_PRELOAD, LD_AUDIT, or network-active PROMPT_COMMAND present (severity to high)"},
		Basis:      "Dynamic linker preloading and history suppression are common Linux persistence and defense-evasion techniques, though legitimate debuggers and testing wrappers can also set LD_PRELOAD.",
		Techniques: []string{"T1574.006", "T1562.003", "T1546.004"},
	},
	"linux-memory-tainted-kernel-log": {
		Title:        "Out-of-tree or unsigned kernel module load logged in Linux kmsg",
		Detects:      "A Linux kernel ring buffer (kmsg) entry reporting an out-of-tree or unsigned kernel module tainting the kernel, excluding known virtualization and GPU drivers.",
		BaseSeverity: "medium", BaseConfidence: "high", MaxSeverity: "medium", MaxConfidence: "high",
		Basis:      "Loading an unsigned out-of-tree kernel module is required by LKM rootkits when Secure Boot is disabled, though custom enterprise drivers can also emit the same taint message.",
		Techniques: []string{"T1014", "T1547.006"},
	},
	"windows-pca-driver-blocked": {
		Title:        "Windows 11 PCA blocked kernel driver load",
		Detects:      "A PcaGeneralDb0/1.txt entry with RecordType 1 (driver_blocked, e.g. BlockReasonHvci or BlockReasonCet) indicating Windows blocked a driver from loading.",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Blocked kernel driver records in PcaGeneralDb are high-value indicators of Bring Your Own Vulnerable Driver (BYOVD) attempts or incompatible legacy drivers rejected by HVCI/blocklist policy.",
		Techniques: []string{"T1068", "T1562.001"},
	},
	"windows-pca-suspicious-tool": {
		Title:        "High-risk exfiltration, wiper, or offensive tool in Windows 11 PCA",
		Detects:      "A Windows 11 PCA entry (PcaAppLaunchDic.txt or PcaGeneralDb0/1.txt) naming a high-specificity exfiltration, secure-deletion, credential-dumping, or tunneling binary (e.g. rclone, sdelete, mimikatz, chisel).",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "medium",
		Escalates:  []string{"Tool is a cloud exfiltration, secure-deletion, credential-dumping, or tunneling binary, or was launched from a user-writable directory (severity to high)"},
		Basis:      "PCA records confirm GUI execution or compatibility events for the binary path in UTC; corroborate with Prefetch, Amcache, file activity, and network logs to verify authorization.",
		Techniques: []string{"T1567.002", "T1070.004", "T1003", "T1572"},
	},
	"php-backend-sql-injection": {
		Title:        "SQL injection query captured in backend PHP/WordPress error log",
		Detects:      "A PHP error_log or WordPress WP_DEBUG_LOG database error entry whose captured SQL query contains SQL injection constructs such as UNION SELECT, INTO OUTFILE/DUMPFILE, LOAD_FILE, INFORMATION_SCHEMA, or SLEEP/BENCHMARK.",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Database syntax error entries containing UNION SELECT or file/sleep injection clauses directly confirm an attacker-controlled SQL injection payload reached the backend database layer, often with hex-encoded literals.",
		Techniques: []string{"T1190"},
	},
	"smb-admin-share-lateral-movement": {
		Title:        "SMB administrative share lateral movement (5140/5145)",
		Detects:      "Windows Security Event ID 5140 or 5145 recording remote access by a non-machine account to administrative SMB shares (ADMIN$, C$, D$) or high-signal IPC$ named pipes (svcctl, atsvc, winreg, psexesvc, drsuapi) and staged payloads.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Event ID 5145 records an executable/staging file check on ADMIN$/C$/D$ or a high-signal lateral-movement named pipe (svcctl, atsvc, psexesvc, winreg, drsuapi) on IPC$ (severity and confidence to high)"},
		Basis:      "Remote administrative share access combined with executable/staging file checks or service/task RPC named pipes is the primary server-side telemetry for SMB lateral movement tools such as PsExec, SMBExec, WMIExec, and Impacket.",
		Techniques: []string{"T1021.002", "T1570"},
	},
	"wmi-permanent-subscription-5861": {
		Title:        "WMI permanent event subscription registered (5859/5861)",
		Detects:      "Microsoft-Windows-WMI-Activity/Operational Event ID 5859 (permanent event filter) or 5861 (permanent filter-to-consumer binding), excluding stock Windows SCM and BVT subscriptions.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Event ID 5861 records a complete permanent FilterToConsumerBinding registration rather than a standalone filter (severity and confidence to high)"},
		Basis:      "Non-stock permanent WMI EventFilters and EventConsumers persist across reboots and execute payloads under SYSTEM privileges without leaving standard Run key entries.",
		Techniques: []string{"T1546.003"},
	},
	"ad-shadow-credentials-5136": {
		Title:        "AD Shadow Credentials (msDS-KeyCredentialLink) modified",
		Detects:      "Windows Security Event ID 5136 recording a non-deletion write to the msDS-KeyCredentialLink attribute on an Active Directory account.",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Adding an attacker-controlled public key to msDS-KeyCredentialLink enables PKINIT Kerberos authentication as the target user or computer without changing its password.",
		Techniques: []string{"T1556.006", "T1098"},
	},
	"ad-rbcd-delegation-5136": {
		Title:        "AD Resource-Based Constrained Delegation (RBCD) modified",
		Detects:      "Windows Security Event ID 5136 recording a non-deletion write to msDS-AllowedToActOnBehalfOfOtherIdentity on an Active Directory object.",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Modifying msDS-AllowedToActOnBehalfOfOtherIdentity permits an attacker-controlled principal to impersonate domain users to the target computer via Kerberos S4U2Self/S4U2Proxy.",
		Techniques: []string{"T1134.001", "T1098"},
	},
	"ad-adminsdholder-tampering-5136": {
		Title:        "AD AdminSDHolder container modified",
		Detects:      "Windows Security Event ID 5136 recording a modification to CN=AdminSDHolder (especially its nTSecurityDescriptor ACL).",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "critical", MaxConfidence: "high",
		Escalates:  []string{"Modified attribute is nTSecurityDescriptor, directly altering the ACL propagated to all protected Active Directory accounts (severity to critical)"},
		Basis:      "SDProp copies the AdminSDHolder ACL onto all protected Active Directory accounts every 60 minutes, turning a single ACL edit into durable domain-wide persistence.",
		Techniques: []string{"T1098", "T1484"},
	},
	"ad-gpo-link-abuse-5136": {
		Title:        "Active Directory GPO link or extension modified",
		Detects:      "Windows Security Event ID 5136 recording non-deletion writes to gPLink, gPCFileSysPath, gPCMachineExtensionNames, or gPCUserExtensionNames.",
		BaseSeverity: "high", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"gPCFileSysPath points outside SYSVOL or gPLink modifies the Domain Controllers OU (confidence to high)"},
		Basis:      "Linking a rogue Group Policy Object or modifying GPO client-side extensions and SYSVOL paths can deploy code execution or privilege grants across domain-joined endpoints.",
		Techniques: []string{"T1484.001"},
	},
	"ad-sidhistory-or-spn-5136": {
		Title:        "AD sIDHistory injection or user SPN modification",
		Detects:      "Windows Security Event ID 5136 recording non-deletion writes to sIDHistory on any object or servicePrincipalName on a non-computer (user) account.",
		BaseSeverity: "high", BaseConfidence: "medium", MaxSeverity: "critical", MaxConfidence: "high",
		Escalates:  []string{"Modified attribute is sIDHistory rather than servicePrincipalName (severity to critical, confidence to high)"},
		Basis:      "Adding privileged SIDs to sIDHistory enables stealthy privilege escalation across domain boundaries, and adding an SPN to a user account enables Targeted Kerberoasting.",
		Techniques: []string{"T1134.005", "T1558.003", "T1098"},
	},
	"registry-lsa-wdigest-tampering": {
		Title:        "LSA package or WDigest credential tampering",
		Detects:      "Non-stock DLLs registered under LSA Security/Authentication/Notification Packages or WDigest UseLogonCredential enabled (non-zero).",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Enabling WDigest UseLogonCredential forces LSASS to retain cleartext passwords in memory, while custom LSA packages load attacker DLLs directly into LSASS.",
		Techniques: []string{"T1547.005", "T1003.001", "T1112"},
	},
	"registry-advanced-persistence": {
		Title:        "Advanced registry persistence (Active Setup, NetSh, AppCertDlls, Print Monitor)",
		Detects:      "Non-stock Windows registry persistence entries in Active Setup StubPath, NetSh helper DLLs, Session Manager AppCertDlls, or Print Monitor Driver keys.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Mechanism is AppCertDlls or the value references a user-writable/suspicious path (severity and confidence to high)"},
		Basis:      "These persistence mechanisms execute DLLs or commands during user logon, process creation, network administration, or spooler startup outside standard Run keys.",
		Techniques: []string{"T1547.014", "T1546.007", "T1546.009", "T1547.010"},
	},
	"windows-wer-suspicious-crash": {
		Title:        "Suspicious binary or LSASS crash in Windows Error Reporting (Report.wer)",
		Detects:      "A Report.wer crash entry involving lsass.exe, a known offensive/credential-dumping tool, an executable running from a user-writable staging directory, or a staging-path DLL loaded during the crash.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Crashing binary is lsass.exe or matches a known offensive/credential-dumping tool (severity and confidence to high)"},
		Basis:      "Windows Error Reporting preserves the full AppPath, loaded DLLs, and UTC EventTime even after an attacker deletes the payload binary, making WER crashes high-value execution evidence.",
		Techniques: []string{"T1003.001", "T1059", "T1204.002", "T1574.002"},
	},
	"hosts-file-tampering": {
		Title:        "Hosts file tampering (security/update sinkhole or DNS hijack)",
		Detects:      "Non-baseline entries in drivers\\etc\\hosts or /etc/hosts that sinkhole AV/EDR/OS-update/revocation domains to loopback/0.0.0.0 or hijack public identity/cloud domains.",
		BaseSeverity: "medium", BaseConfidence: "low", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Target domain is a security/AV/EDR/update/CRL domain or major cloud/identity provider (severity to high, confidence to medium/high)"},
		Basis:      "Static hosts overrides bypass DNS resolution to block security telemetry, disable updates, or redirect traffic to attacker-controlled infrastructure.",
		Techniques: []string{"T1562.001", "T1565.001", "T1557"},
	},
	"bits-qmgr-suspicious-job": {
		Title:        "Suspicious BITS persistent queue job (qmgr.db / qmgr*.dat)",
		Detects:      "A BITS queue database entry configured with NotifyCmdLine execution/persistence (T1197) or staging payloads from raw IP addresses, non-standard ports, or user-writable staging paths.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Job configures NotifyCmdLine, downloads from a raw IP address, stages an executable/script payload, or writes to a user-writable staging path (severity and confidence to high)"},
		Basis:      "The BITS queue database retains persistent transfer jobs and NotifyCmdLine triggers across reboots and often retains defunct rows after job deletion.",
		Techniques: []string{"T1197", "T1105", "T1059"},
	},
	"ad-sysvol-gpo-suspicious-policy": {
		Title:        "Suspicious Active Directory SYSVOL GPO policy or MS14-025 cpassword",
		Detects:      "SYSVOL Group Policy entries containing MS14-025 GPP cpassword credentials, Defender/WDigest/Run-key overrides in Registry.pol, non-default high-risk privileges or local Administrators grants in GptTmpl.inf, or suspicious script/task commands in GPP XML or scripts.ini.",
		BaseSeverity: "high", BaseConfidence: "medium", MaxSeverity: "critical", MaxConfidence: "high",
		Escalates:  []string{"GPP XML contains an embedded cpassword attribute (MS14-025, severity to critical and confidence to high)"},
		Basis:      "SYSVOL GPO modifications deploy immediately across domain-joined systems and are a primary domain-wide persistence and credential-exposure vector.",
		Techniques: []string{"T1484.001", "T1552.006", "T1562.001", "T1053.005", "T1098"},
	},
	"ad-ntds-suspicious-account-config": {
		Title:        "Suspicious Active Directory account posture in offline NTDS.dit",
		Detects:      "Offline NTDS.dit principals carrying sIDHistory, Shadow Credentials (msDS-KeyCredentialLink), RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity), DONT_REQ_PREAUTH (AS-REP Roastable), non-DC Unconstrained Delegation, or privileged adminCount=1 user SPNs.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "critical", MaxConfidence: "high",
		Escalates:  []string{"Principal has sIDHistory populated (severity to critical), or Shadow Credentials, RBCD, DONT_REQ_PREAUTH, or non-DC Unconstrained Delegation (severity and confidence to high)"},
		Basis:      "Auditing NTDS.dit datatable posture directly exposes stealthy Active Directory persistence and Kerberos abuse conditions without accessing or decrypting password hashes.",
		Techniques: []string{"T1134.005", "T1556.006", "T1134.001", "T1558.004", "T1558.003", "T1098"},
	},
	"rmm-remote-access-activity": {
		Title:        "Remote Monitoring & Management (RMM) incoming session or transfer activity",
		Detects:      "Incoming AnyDesk, TeamViewer, or ScreenConnect remote-access sessions, logins, file transfers, remote commands, or privilege elevation records.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Session includes file transfer, remote command execution, or privilege elevation (severity and confidence to high)"},
		Basis:      "RMM tools are widely used for both authorized support and adversary interactive access, lateral movement, and payload staging (T1219).",
		Techniques: []string{"T1219", "T1105", "T1059"},
	},
	"windows-appcompat-custom-shim": {
		Title:        "Custom Windows Application Compatibility Shim Database (.sdb)",
		Detects:      "Executable shim, patch, or DLL injection bindings in non-stock Windows Application Compatibility .sdb databases (ignoring stock OS databases under Windows\\AppPatch\\).",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Custom .sdb databases installed via sdbinst.exe allow arbitrary DLL injection or execution redirection whenever the targeted executable runs (T1546.011).",
		Techniques: []string{"T1546.011"},
	},
	"network-dns-tunneling-or-dga": {
		Title:        "Potential DNS tunneling or DGA NXDOMAIN burst",
		Detects:      "Repeated high-entropy or long encoded subdomains under one base domain, burst TXT/NULL/CNAME subdomain lookups, or high-entropy NXDOMAIN bursts across distinct domains (from PCAP, Zeek dns.log, Suricata EVE DNS, or Sysmon Event 22).",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"8+ unique high-entropy subdomains, 5+ encoded labels >=45 chars, 5+ distinct TXT/NULL/CNAME queries, or 15+ high-entropy NXDOMAIN base domains (severity to high)"},
		Basis:      "DNS tunneling encodes C2 or exfiltrated payloads into subdomain labels and TXT records; DGA malware generates bursts of unresolved algorithmic domains.",
		Techniques: []string{"T1071.004", "T1048.003", "T1568.002"},
	},
	"network-c2-beaconing-periodic": {
		Title:        "Periodic outbound C2 beaconing pattern",
		Detects:      "10 or more connections between one source and destination:port spanning at least 10 minutes with a median interval between 5s and 3600s and low inter-arrival jitter (CV <= 0.15), excluding benign periodic services (NTP, DNS, DHCP, SNMP, loopback, internal AD).",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Destination is an external non-RFC1918 IP (severity to high); CV <= 0.08 with 15+ connections (confidence to high)"},
		Basis:      "Regular automated callback intervals are characteristic of C2 implants, though legitimate polling agents can produce similar patterns and should be verified.",
		Techniques: []string{"T1071", "T1573"},
	},
	"network-suspicious-tls-cert-or-ja3": {
		Title:        "Suspicious TLS certificate or JA3/JA3S fingerprint",
		Detects:      "TLS handshakes matching documented offensive JA3/JA3S fingerprints, known C2 framework certificate subjects, or self-signed / expired certificates on external IPs (from PCAP, Zeek ssl/x509, or Suricata EVE TLS).",
		BaseSeverity: "medium", BaseConfidence: "low", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Matches known offensive JA3/JA3S or C2 certificate subject (severity and confidence to high), or self-signed bare-IP TLS without SNI (severity to high)"},
		Basis:      "Encrypted C2 sessions often expose distinctive client/server TLS handshake fingerprints or default/self-signed leaf certificates even when payload traffic is encrypted.",
		Techniques: []string{"T1573.002", "T1587.003"},
	},
	"network-data-exfiltration-asymmetry": {
		Title:        "Asymmetric high-volume outbound transfer to external IP",
		Detects:      "Aggregated outbound traffic to an external non-RFC1918 IP exceeding 10 MiB with an outbound-to-inbound byte ratio >= 5.0 (from PCAP, Zeek conn.log, or Suricata EVE flow).",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Outbound volume >= 50 MiB, outbound/inbound ratio >= 20x, or non-HTTP/HTTPS destination port (severity and confidence to high)"},
		Basis:      "Normal interactive browsing and updates are inbound-heavy; sustained one-way outbound volume to an external endpoint is a strong indicator of exfiltration.",
		Techniques: []string{"T1041", "T1048"},
	},
	"network-ids-high-severity-alert": {
		Title:        "Network IDS / NSM high or medium severity alert",
		Detects:      "Suricata EVE alert/anomaly records (severity 1-2) and Zeek notice.log security notices, deduplicated per signature, source, and destination.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Suricata severity 1 or high-impact Zeek security/Intel notice (severity and confidence to high)"},
		Basis:      "Surfaces corroborated network IDS signatures and NSM notices directly into the case findings and timeline.",
		Techniques: []string{"T1190", "T1071", "T1046"},
	},
	"network-kerberos-wire-roasting": {
		Title:        "Kerberos wire RC4 TGS roasting or AS-REQ failure burst",
		Detects:      "Kerberos TGS requests using weak RC4 encryption (etype 23 / arcfour-hmac) for service SPNs, or bursts of >=10 failed AS-REQ exchanges from a single source (from Zeek kerberos.log, Suricata EVE krb5, or PCAP).",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"3+ distinct service SPNs requested with RC4 from one source (severity and confidence to high), or 10+ failed AS-REQ exchanges (severity to high)"},
		Basis:      "Observing RC4-downgraded TGS requests or AS-REQ error bursts on the wire detects Kerberoasting and Kerberos brute-force even when Domain Controller EVTX logs are unavailable.",
		Techniques: []string{"T1558.003", "T1558.004", "T1110"},
	},
	"network-cleartext-protocol-or-ftp-exfil": {
		Title:        "Cleartext FTP exfiltration/staging or high-risk SMTP attachment",
		Detects:      "Cleartext FTP STOR/APPE uploads, FTP RETR downloads of executables/scripts/archives, or SMTP mail transactions carrying high-risk executable/script/archive attachments (from PCAP or Zeek).",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"External destination IP or high-risk archive/executable/dump file extension (severity to high)"},
		Basis:      "Unencrypted FTP uploads and executable/archive SMTP attachments are frequently used for tool staging, phishing delivery, and data exfiltration.",
		Techniques: []string{"T1048.003", "T1105", "T1040", "T1566.001"},
	},
	"network-icmp-tunneling-or-arp-spoof": {
		Title:        "Potential ICMP covert tunneling or ARP spoofing conflict",
		Detects:      "ARP IP-to-MAC ownership conflicts (multiple MAC addresses claiming the same IP) or ICMP Echo traffic carrying oversized (>=128 byte) varying payloads.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"ARP IP-to-MAC conflict (severity and confidence to high), or ICMP Echo payloads >=256 bytes / >=32 KiB total / varying payloads to external host (severity and confidence to high)"},
		Basis:      "ARP MAC conflicts indicate layer-2 Adversary-in-the-Middle spoofing; oversized varying ICMP Echo payloads indicate covert C2 or exfiltration tunnels.",
		Techniques: []string{"T1557.002", "T1095", "T1048.003"},
	},
	"network-dcerpc-lateral-or-dcsync-wire": {
		Title:        "Windows DCE/RPC lateral movement, coercion, or DCSync on the wire",
		Detects:      "DCE/RPC v5 Bind or Request PDUs (over SMB2 named pipes or direct TCP) targeting DRSUAPI (DCSync), EFSRPC (PetitPotam), SVCCTL (remote services), ATSVC/ITaskSchedulerService (remote tasks), SPOOLSS, SAMR, WINREG, or LSARPC.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "critical", MaxConfidence: "high",
		Escalates:  []string{"DRSUAPI IDL_DRSGetNCChanges (DCSync, severity to critical); EFSRPC coercion, DRSUAPI bind, SVCCTL CreateService/StartService, or Task Scheduler RegisterTask (severity to high)"},
		Basis:      "Decoding DCE/RPC interface UUIDs and opnums directly from packet captures exposes DCSync, NTLM coercion, and remote execution even without host Event Logs.",
		Techniques: []string{"T1003.006", "T1187", "T1569.002", "T1053.005", "T1021.002"},
	},
	"network-proxy-tunnel-or-suspicious-download": {
		Title:        "Suspicious Squid web proxy CONNECT tunnel, payload download, or denial burst",
		Detects:      "Squid proxy CONNECT tunnels to external bare IPs or non-443 ports, downloads of executable/script/archive MIME types or extensions, or bursts of >=10 denied proxy requests from one client.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"CONNECT tunnel directly to an external bare IP or executable/script download from an external bare IP (severity and confidence to high)"},
		Basis:      "Corporate web proxies record outbound CONNECT tunnels and payload MIME types that often reveal C2 egress bypass and tool staging even when TLS payloads are encrypted.",
		Techniques: []string{"T1090", "T1105", "T1071.001"},
	},
	"network-encrypted-dns-doh-or-dot": {
		Title:        "Encrypted DNS (DoH / DoT) resolver activity",
		Detects:      "Explicit RFC 8484 DNS-over-HTTPS requests (/dns-query or application/dns-message), TLS/QUIC handshakes to known public DoH endpoints, or DNS-over-TLS connections on port 853.",
		BaseSeverity: "low", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Known public DoH SNI or port 853 TLS handshake (severity to medium); explicit /dns-query or application/dns-message request, or bare-IP/self-signed port 853 DoT (severity to high)"},
		Basis:      "DoH and DoT encrypt DNS queries and can bypass internal DNS monitoring and sinkholes; verify whether the resolver is authorized for the host.",
		Techniques: []string{"T1071.004", "T1572"},
	},
	"network-wireless-deauth-or-rogue-ap": {
		Title:        "IEEE 802.11 Deauthentication flood, Evil-Twin AP conflict, or WPA handshake capture",
		Detects:      "IEEE 802.11 PCAP captures exhibiting >=15 Deauthentication/Disassociation frames, SSIDs advertised with conflicting Open and WPA/RSN security across BSSIDs (Evil-Twin), or multi-message WPA 4-way EAPOL handshakes.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Deauthentication flood (>=15 frames), Evil-Twin Open/WPA SSID conflict, or WPA EAPOL handshake coinciding with a deauth flood on the same BSSID (severity and confidence to high)"},
		Basis:      "Deauthentication floods, rogue open AP clones, and forced WPA 4-way handshake captures are primary wireless Adversary-in-the-Middle and offline credential harvesting indicators.",
		Techniques: []string{"T1498", "T1557", "T1110.002"},
	},
	"sql-server-spawns-shell": {
		Title:        "SQL Server process spawned a command shell, PowerShell, or LOLBin",
		Detects:      "sqlservr.exe, sqlagent.exe, launchpad.exe, or SQL Reporting Services spawning cmd.exe, PowerShell, script hosts, recon utilities, or binaries in user-writable paths.",
		BaseSeverity: "medium", BaseConfidence: "medium", MaxSeverity: "critical", MaxConfidence: "high",
		Escalates:  []string{"Parent is sqlservr.exe/launchpad.exe (high), or command line contains encoded PowerShell, download cradle, recon/dump tokens, or user-writable binary path (critical for engine, high for SQL Agent)"},
		Basis:      "Database engine processes spawning OS shells is the primary host-level execution artifact of xp_cmdshell, sp_OACreate, SQLCLR, and SQL Agent post-exploitation (T1505.001).",
		Techniques: []string{"T1505.001", "T1059.003", "T1059.001"},
	},
	"sql-tds-suspicious-wire-command": {
		Title:        "Suspicious SQL Server [MS-TDS] command observed on the wire",
		Detects:      "Cleartext PCAP [MS-TDS] SQL Batch or RPC packets on TCP/1433 invoking xp_cmdshell, sp_OACreate, sp_configure, sp_addsrvrolemember, xp_dirtree, OPENROWSET, or login creation.",
		BaseSeverity: "medium", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Escalates:  []string{"Invokes xp_cmdshell, sp_OACreate, sp_addsrvrolemember, xp_dirtree, or enables Ole Automation / CLR (severity to high)"},
		Basis:      "Direct [MS-TDS] wire dissection exposes SQL remote code execution, server role escalation, and NTLM coercion even when SQL Server Audit or host Event Logs are missing.",
		Techniques: []string{"T1505.001", "T1059", "T1187"},
	},
	"smb-outbound-admin-share-denied": {
		Title:        "Outbound SMB administrative share access denied burst",
		Detects:      "Microsoft-Windows-SmbClient/Security Event 31010 recording repeated (>=2) or multi-share outbound STATUS_ACCESS_DENIED (0xC0000022) failures against remote C$ or ADMIN$ administrative shares.",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Repeated or multi-target outbound ACCESS_DENIED failures against remote administrative shares are a high-signal lateral movement reconnaissance and remote staging indicator.",
		Techniques: []string{"T1021.002", "T1046"},
	},
	"mssql-ole-automation-active": {
		Title:        "SQL Server OLE Automation (sp_OACreate / odsole70.dll) active execution",
		Detects:      "SQL Server ERRORLOG loading odsole70.dll for sp_OACreate, or Extended Events (.xel) capturing sp_OACreate paired with WScript.Shell, cmd, PowerShell, curl, or certutil execution.",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "critical", MaxConfidence: "high",
		Escalates:  []string{"Extended Events (.xel) captures sp_OACreate combined with OS command execution (WScript.Shell, cmd, PowerShell, curl, or certutil) (severity to critical)"},
		Basis:      "OLE Automation COM execution via sp_OACreate allows SQL Server attackers to execute arbitrary OS commands without enabling xp_cmdshell.",
		Techniques: []string{"T1505.001", "T1059"},
	},
	"mssql-bulk-read-temp-error": {
		Title:        "SQL Server bulk-read file error referencing Temp directory",
		Detects:      "SQL Server ERRORLOG recording Error 3634, SvlPathDoesPathExist, or GetNextStream errors referencing Windows\\Temp or \\temp\\ paths (including tab-mangled paths).",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Attackers exploiting SQL Server commonly redirect OS command output into Windows\\Temp and read it back via BULK INSERT / OPENROWSET(BULK...).",
		Techniques: []string{"T1005", "T1505.001"},
	},
	"mssql-audit-broken": {
		Title:        "SQL Server Audit target broken (logging blind spot)",
		Detects:      "SQL Server ERRORLOG recording Error 33206 or TARGET_CREATION_FAILED audit target failures.",
		BaseSeverity: "medium", BaseConfidence: "high", MaxSeverity: "medium", MaxConfidence: "high",
		Basis:      "Broken SQL Server Audit targets eliminate database audit coverage and may reflect misconfiguration or deliberate defense impairment.",
		Techniques: []string{"T1562.001"},
	},
	"mssql-network-containment": {
		Title:        "SQL Server socket denial / host network containment indicator",
		Detects:      "SQL Server ERRORLOG recording SNI error 10013 / WSAEACCES socket denials or a burst (>=5 within 60s) of OLE DB linked-server communication/catastrophic failures.",
		BaseSeverity: "low", BaseConfidence: "medium", MaxSeverity: "low", MaxConfidence: "medium",
		Basis:      "Operational/containment context: sudden socket WSAEACCES denials and linked-server cutoff bursts typically pinpoint when EDR network containment isolated the database host.",
		Techniques: []string{},
	},
	"srum-sql-service-lolbin": {
		Title:        "SRUM: SQL Server service account SID executed LOLBins",
		Detects:      "SRUM application resource usage showing a User SID that runs sqlservr.exe also executed command shells or LOLBins (cmd.exe, powershell.exe, pwsh.exe, curl.exe, certutil.exe, sqlcmd.exe, wscript.exe, cscript.exe, mshta.exe, bitsadmin.exe).",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "SRUM tracks per-SID execution over weeks even after Event Logs roll over; shells and download tools under the SQL service SID are strong evidence of SQL post-exploitation.",
		Techniques: []string{"T1505.001", "T1059"},
	},
	"defender-lowfi-suspicious-cmdline": {
		Title:        "Windows Defender lowfi (unblocked) suspicious command line",
		Detects:      "Defender MPLog lowfi command-line telemetry containing download/recon cradles (iwr, Invoke-WebRequest, curl, certutil, .lhr.life, .ngrok, .trycloudflare, /rest/api/, -OutFile, or http:// to bare IPv4).",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Defender logged these suspicious command lines only as lowfi telemetry without blocking them, indicating likely unblocked execution and potential AV bypass.",
		Techniques: []string{"T1105", "T1059", "T1562.001"},
	},
	"softether-c2-cascade": {
		Title:        "SoftEther VPN external C2 Cascade tunnel configured",
		Detects:      "SoftEther VPN Server/Bridge configuration defining a Cascade connection to a non-localhost external destination.",
		BaseSeverity: "critical", BaseConfidence: "high", MaxSeverity: "critical", MaxConfidence: "high",
		Basis:      "Outbound SoftEther Cascade configurations are heavily abused by threat actors to maintain persistent encrypted Layer-2/TLS tunnels into compromised enterprise networks.",
		Techniques: []string{"T1572", "T1090"},
	},
	"edr-quarantined-attacker-artifact": {
		Title:        "EDR quarantined attacker script or IOC artifact",
		Detects:      "Extracted script targets, URLs, and IP indicators recovered from EDR quarantine containers (such as Falcon Complete NEST archives).",
		BaseSeverity: "high", BaseConfidence: "high", MaxSeverity: "high", MaxConfidence: "high",
		Basis:      "Quarantined payloads and scripts preserve adversary staging URLs, C2 addresses, and execution targets even after host containment.",
		Techniques: []string{"T1059", "T1105"},
	},
}

// Catalog returns every rule's severity documentation, ordered by rule
// ID so the output is stable.
func Catalog() []RuleDoc {
	out := make([]RuleDoc, 0, len(ruleDocs))
	for id, doc := range ruleDocs {
		doc.ID = id
		if doc.Source == "" {
			doc.Source = RuleSourceBuiltin
		}
		out = append(out, doc)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// DocFor returns one rule's documentation. The second result reports
// whether the rule is known -- a finding produced by a build that had a
// rule this one does not is explained without it rather than with an
// invented entry.
func DocFor(ruleID string) (RuleDoc, bool) {
	doc, ok := ruleDocs[ruleID]
	if !ok {
		return RuleDoc{}, false
	}
	doc.ID = ruleID
	if doc.Source == "" {
		doc.Source = RuleSourceBuiltin
	}
	return doc, true
}
