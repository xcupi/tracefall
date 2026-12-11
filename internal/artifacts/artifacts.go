// Package artifacts is the single authoritative answer to two questions
// an investigator asks about every file in an evidence collection:
//
//	What kind of artifact is this?
//	How much should I care about it?
//
// It exists because those questions were previously answerable only for
// files a parser happened to recognize. Everything else was cataloged
// with an empty artifact type and no other information -- so a KAPE
// collection or AD1 image containing seven thousand files presented as
// "8 supported, 7,065 unsupported" with no way to tell a Prefetch file
// from a font, and no way to find the six registry hives buried in it.
//
// Two things are deliberately kept separate here:
//
//   - SUPPORT is a fact about Tracefall: does a parser exist? It is
//     derived at runtime from internal/ingest's parser registry, never
//     restated by hand, so it cannot drift from what the code can
//     actually parse.
//   - PRIORITY is a fact about forensics: how much investigative value
//     does this artifact class usually carry? It is a fixed table, and
//     it is INDEPENDENT of support. Raw Prefetch is HIGH priority and
//     unsupported, and saying so is more useful than hiding it --
//     it tells an investigator what Tracefall is not looking at.
//
// The frontend renders this registry; it does not reimplement it. That
// is the point of the package existing rather than a table in app.js.
package artifacts

import (
	"path"
	"sort"
	"strings"

	"tracefall/internal/browsercache"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// Priority is an artifact class's forensic triage value. It describes
// the ARTIFACT, not any finding derived from it, and not whether
// Tracefall can parse it.
type Priority string

// The four levels, and what each one means. These definitions are the
// only thing a new entry in the tables below should be argued against.
//
// A priority describes the ARTIFACT CLASS. It never encodes whether
// Tracefall can parse it: an unsupported artifact keeps the priority its
// forensic value earns, which is precisely what tells an investigator
// what this build is not looking at. Assigning LOW because a parser is
// missing would hide exactly the gap the registry exists to expose.
const (
	// PriorityCritical: can contain highly significant evidence of
	// compromise, execution, persistence, credentials, or core system
	// activity. Losing it usually means losing the case.
	PriorityCritical Priority = "critical"
	// PriorityHigh: highly valuable for reconstructing user and system
	// activity and building an attack timeline.
	PriorityHigh Priority = "high"
	// PriorityMedium: commonly provides useful supporting evidence or
	// important context, but rarely carries an investigation alone.
	PriorityMedium Priority = "medium"
	// PriorityLow: auxiliary, indirect, redundant, or of limited
	// standalone value -- a file whose content is better read from the
	// artifact that describes it, or which records no investigative fact
	// of its own.
	//
	// LOW is a statement about forensic value ONLY. It is never applied
	// because an artifact is unsupported.
	PriorityLow Priority = "low"
	// PriorityUnknown is not a level in the scale above: it is the
	// absence of a classification, used only for a file that matched no
	// rule at all. It is deliberately NOT folded into LOW -- "we have no
	// idea what this is" and "we know what this is and it is of limited
	// value" are different statements, and an investigator triaging a
	// collection needs to tell them apart. It sorts last and is never
	// recommended.
	PriorityUnknown Priority = "unknown"
)

// Levels lists the four real priority levels, most significant first.
// The UI builds its filter vocabulary from this rather than hardcoding
// the set.
func Levels() []Priority {
	return []Priority{PriorityCritical, PriorityHigh, PriorityMedium, PriorityLow}
}

// Rank orders priorities most-important-first, for deterministic sorting.
func (p Priority) Rank() int {
	switch p {
	case PriorityCritical:
		return 0
	case PriorityHigh:
		return 1
	case PriorityMedium:
		return 2
	case PriorityLow:
		return 3
	default:
		return 4
	}
}

// Family groups artifacts the way an investigator thinks about them,
// which is coarser than artifact type: an EvtxECmd CSV and a raw .evtx
// are different artifact types but the same family, and an investigator
// filtering for "Event Log" wants both.
type Family string

const (
	FamilySQLServer     Family = "sql_server"
	FamilyEventLog      Family = "event_log"
	FamilyRegistry      Family = "registry"
	FamilyPrefetch      Family = "prefetch"
	FamilyScheduledTask Family = "scheduled_task"
	FamilyPowerShell    Family = "powershell"
	FamilyShell         Family = "shell"
	FamilyExecution     Family = "execution"
	FamilyFileSystem    Family = "filesystem"
	FamilyBrowser       Family = "browser"
	FamilyMemory        Family = "memory"
	FamilyLog           Family = "log"
	// FamilyNetwork covers artifacts describing connections to remote
	// hosts -- clients' saved servers, transfer history, and the like.
	// Distinct from FamilyLog because these are CONFIGURATION records
	// that name an endpoint, not observations of traffic.
	FamilyNetwork Family = "network"
	// FamilyMedia covers metadata carried inside user documents and
	// media files: EXIF and the embedded location that comes with it.
	// Distinct from FamilyFileSystem because the evidence is the file's
	// CONTENT, not the volume's record of it.
	FamilyMedia Family = "media"
	FamilyOther Family = "other"
)

// FamilyLabels renders a family for display. One place, so the UI never
// invents its own wording.
var FamilyLabels = map[Family]string{
	FamilySQLServer:     "SQL Server",
	FamilyEventLog:      "Event Log",
	FamilyRegistry:      "Registry",
	FamilyPrefetch:      "Prefetch",
	FamilyScheduledTask: "Scheduled Task",
	FamilyPowerShell:    "PowerShell",
	FamilyShell:         "Shell",
	FamilyExecution:     "Execution Artifact",
	FamilyFileSystem:    "File System",
	FamilyBrowser:       "Browser",
	FamilyMemory:        "Memory",
	FamilyLog:           "Application Log",
	FamilyNetwork:       "Network & Transfer",
	FamilyMedia:         "Media & Document Metadata",
	FamilyOther:         "Other",
}

// Capability describes one artifact class Tracefall knows about --
// whether or not it can parse it.
type Capability struct {
	// ArtifactType is the model.Artifact* constant a parser produces, or
	// "" for a class Tracefall recognizes but does not parse.
	ArtifactType string   `json:"artifact_type,omitempty"`
	Label        string   `json:"label"`
	Family       Family   `json:"family"`
	FamilyLabel  string   `json:"family_label"`
	Priority     Priority `json:"priority"`
	// Supported means a parser exists and this file can become evidence.
	Supported bool `json:"supported"`
	// Parser is the parser name@version, when one exists.
	Parser string `json:"parser,omitempty"`
	// Reason explains an unsupported classification in plain language --
	// what Tracefall cannot do, and what it CAN read instead where an
	// alternative exists. Empty for supported artifacts.
	//
	// Kept SHORT. It is rendered in a table column, and an analyst
	// scanning thirty rows needs the distinguishing fact, not the whole
	// capability list -- which lives in ParsedInstead/NotParsed and in
	// docs/evidence-triage.md.
	Reason string `json:"reason,omitempty"`

	// PriorityReason states, in one clause, WHY this artifact class
	// carries the priority it does.
	//
	// It exists because priority is the registry's most consequential
	// judgement and was previously unexplained: an analyst saw "HIGH"
	// with no way to check the reasoning, and no way to notice when it
	// was wrong. It is deliberately about forensic value only -- no
	// rationale here may mention whether a parser exists.
	PriorityReason string `json:"priority_reason,omitempty"`

	// Note qualifies a SUPPORTED classification.
	//
	// Separate from Reason on purpose: Reason answers "why can't you
	// parse this?", Note answers "you parse this, but there is something
	// I should know". A cache container is genuinely supported and
	// genuinely parsed, and is still not an event source -- an analyst
	// who does not learn that from the row will go looking for its
	// events.
	Note string `json:"note,omitempty"`

	// Recognized separates two states that are both "not supported" but
	// mean completely different things to an investigator:
	//
	//	Recognized && !Supported -- Tracefall KNOWS what this artifact is
	//	                            and has no parser for it. NTFS $MFT is
	//	                            the canonical example: identifying it
	//	                            as $MFT and saying the parser does not
	//	                            exist is far more useful than calling
	//	                            it an unknown file.
	//	!Recognized              -- genuinely unidentified. Tracefall has
	//	                            no idea what it is.
	//
	// Collapsing these would tell an analyst that a $MFT and a random
	// .dll are the same kind of gap. They are not.
	Recognized bool `json:"recognized"`

	// ParsedInstead names the artifacts in the SAME family that Tracefall
	// does parse. It exists so an unsupported classification cannot be
	// read as "this whole family is unsupported": a WebCacheV01.dat that
	// Tracefall cannot read says nothing about Chromium History, which it
	// reads fine.
	ParsedInstead []string `json:"parsed_instead,omitempty"`

	// NotParsed enumerates, specifically, what this classification covers
	// -- the counterpart to ParsedInstead. Prose in Reason explains why;
	// these two lists let the UI show the boundary as a boundary rather
	// than asking the analyst to parse a sentence.
	NotParsed []string `json:"not_parsed,omitempty"`
}

// Recommended reports whether this artifact class is worth an
// investigator's attention first: high-value AND actually parseable.
// An unsupported artifact is never recommended -- selecting it would do
// nothing -- but it is still shown, with its real priority.
func (c Capability) Recommended() bool {
	return c.Supported && (c.Priority == PriorityCritical || c.Priority == PriorityHigh)
}

// ---------- supported artifact metadata ----------
//
// Keyed by model.Artifact* constant. Support itself is NOT recorded
// here: it comes from the parser registry. This table only supplies the
// label, family and priority for an artifact type a parser produces, so
// adding a parser for a new artifact type means adding one entry here
// and nothing else. An artifact type with no entry still works -- it
// falls back to a derived label, FamilyOther and PriorityMedium -- so a
// forgotten entry degrades the display rather than breaking discovery.

type typeInfo struct {
	label    string
	family   Family
	priority Priority
	// why is the one-clause justification for priority. See
	// Capability.PriorityReason. Required for every entry: a priority
	// nobody had to justify is a priority nobody can check.
	why string
	// note qualifies a supported class. See Capability.Note.
	note string
}

var supportedTypeInfo = map[string]typeInfo{
	model.ArtifactMSSQLExtendedEvents: {label: "SQL Server Extended Events", family: FamilySQLServer, priority: PriorityHigh, why: "Retains selected XE events, statements and recorded client/session claims.", note: "Native XEL requires a separately deployed offline .NET reader and mandatory network-disabled sandbox. XML/JSONL exports are PARTIAL, not binary equivalents. Selective capture and rollover prevent completeness claims; client host/PID claims are not server host/process identity."},
	model.ArtifactMSSQLAudit:          {label: "SQL Server Audit", family: FamilySQLServer, priority: PriorityHigh, why: "Retains recorded audit actions, principals and permission outcomes.", note: "CSV exports are PARTIAL. Native binary audit is experimental NOT-VERIFIED pending a genuine fixture. Non-login succeeded means permission check, not completed execution. External proprietary reader licensing and deployment remain operator gates."},
	model.ArtifactMSSQLLog:            {label: "SQL Server ERRORLOG", family: FamilySQLServer, priority: PriorityHigh, why: "Records engine messages and explicit login outcomes; local clocks remain unconverted."},
	model.ArtifactSQLTrace: {label: "SQL Server default trace", family: FamilySQLServer, priority: PriorityHigh,
		why:  "Records login failures with client host, application and login, plus principal, permission and object changes, at the engine's own event level.",
		note: "Local clock with no zone: times are reported as readings, never as instants. The default trace is selective and rolls over under load, so a missing event is not evidence of absence; the file present may cover only minutes. Password values are redacted before an event or a raw rendering is written."},
	model.ArtifactMSDB: {label: "SQL Server msdb database", family: FamilySQLServer, priority: PriorityHigh,
		why:  "Holds the Agent job definitions, job step command text, run history, schedules, operators, proxies, stored SSIS packages and backup history of every database on the instance.",
		note: "Read page-by-page from the .mdf without SQL Server. Local clocks (job and backup dates, run_date/run_time) are reported as readings, never as instants. The file is a checkpoint: transactions still in MSDBLog.ldf are not represented, and the log is not replayed. A job definition is configuration, not proof of execution; only sysjobhistory records a run. Passwords and tokens in command text are redacted before an event or a raw rendering is written. Page checksums are flagged but not recomputed (the algorithm is not publicly specified); table/row coverage states what was and was not read."},
	model.ArtifactSQLAgentLog: {label: "SQL Server Agent text log", family: FamilySQLServer, priority: PriorityHigh, why: "Records Agent messages, not proof that every configured job ran."},
	model.ArtifactSQLInstance: {label: "SQL Server instance configuration", family: FamilySQLServer, priority: PriorityHigh, why: "Records instance mapping and startup configuration, not observed execution."},
	model.ArtifactWindowsEventLog: {
		label: "Windows Event Log (EVTX)", family: FamilyEventLog, priority: PriorityCritical,
		why: "Records logons, process creation, service installs and PowerShell activity -- the primary account of what happened on the system.",
	},
	model.ArtifactRegistryHive: {
		label: "Windows Registry Hive", family: FamilyRegistry, priority: PriorityCritical,
		why: "Holds persistence, configuration, execution and account data, and survives the deletion of what it describes.",
	},
	model.ArtifactUserAssist: {
		label: "UserAssist", family: FamilyExecution, priority: PriorityHigh,
		why: "Per-user record of what the shell launched, with a run count and a last-activity time, attributed to one account.",
		note: "Records only launches performed THROUGH Explorer. A program started by a script, service or command line " +
			"leaves no entry, so absence is not evidence of absence -- and presence is not a process-creation record.",
	},
	model.ArtifactShellBags: {
		label: "ShellBags", family: FamilyRegistry, priority: PriorityHigh,
		why: "Reconstructs which folders a user browsed, including removable and network volumes, and survives their deletion.",
		note: "Evidence that Explorer recorded a folder, not that a file was opened or anything was executed. " +
			"The event time is the registry key's last-write time; the shell item's own date fields are local-time " +
			"readings with no timezone and are reported as metadata.",
	},
	model.ArtifactAmcache: {
		label: "Amcache", family: FamilyExecution, priority: PriorityHigh,
		why: "Records a binary's full path, SHA-1, size and publisher, and survives deletion of the binary itself.",
		note: "Windows catalogues a binary here on installation, on inventory scans and on execution alike, so " +
			"an entry is application-presence evidence with strong identifying metadata -- not a process-creation " +
			"record, and the key's write time is not an execution time.",
	},
	model.ArtifactShimcache: {
		label: "Shimcache (AppCompatCache)", family: FamilyExecution, priority: PriorityHigh,
		why: "Records file paths and their NTFS last-modified timestamps in cache-write order, surviving deletion of the binary itself.",
		note: "Windows AppCompatCache records file paths on lookup, compatibility checks, and execution alike; " +
			"presence alone does not prove execution, and the recorded timestamp is the file's NTFS LastModified " +
			"time at cache-write time, not execution time.",
	},
	model.ArtifactRecentDocs: {
		label: "RecentDocs", family: FamilyRegistry, priority: PriorityHigh,
		why: "Names the documents a user opened through the shell, per file type, in most-recent-first order.",
		note: "The key's last-write time dates only the most recent entry; older entries in the same key were " +
			"added at unrecorded times.",
	},
	model.ArtifactRunMRU: {
		label: "Run dialog (RunMRU)", family: FamilyRegistry, priority: PriorityHigh,
		why:  "Records commands a user typed into the Run dialog -- deliberate, user-attributed intent.",
		note: "Evidence the command was TYPED and accepted, not that it executed successfully.",
	},
	model.ArtifactTypedPaths: {
		label: "TypedPaths", family: FamilyRegistry, priority: PriorityMedium,
		why:  "Records paths a user typed into the Explorer address bar, including UNC and removable locations.",
		note: "Evidence of what was typed. Not that the path was opened, and not that it existed.",
	},
	model.ArtifactOpenSaveMRU: {
		label: "Open/Save dialog (OpenSavePidlMRU)", family: FamilyRegistry, priority: PriorityHigh,
		why:  "Names files a user chose in Open or Save dialogs, including on volumes no longer attached.",
		note: "Evidence a file was chosen in a dialog. For a Save dialog it need not have existed beforehand.",
	},
	model.ArtifactMUICache: {
		label: "MUICache", family: FamilyRegistry, priority: PriorityMedium,
		why: "Names applications the shell has encountered, with their display names and publishers.",
		note: "The shell caches these when it merely enumerates an executable, so this is presence evidence " +
			"and not evidence that the program ran.",
	},
	model.ArtifactSAM: {
		label: "Windows SAM", family: FamilyRegistry, priority: PriorityCritical,
		why: "The machine's local account database: every local account, its RID, its account-control flags and " +
			"its stored logon and password timestamps -- and, when the SYSTEM hive is collected alongside it, " +
			"the account's stored NTLM password hash.",
		note: "Credential EVIDENCE, not activity and not an alert. Every Windows machine has these records, so " +
			"an account carrying a hash is normal and is never treated as a detection. An NTLM hash is a hash: " +
			"it is not a password, it is not reversible into one, and Tracefall does not crack passwords. " +
			"Without the SYSTEM hive the hashes stay encrypted and each account says so rather than being " +
			"reported as having none.",
	},
	model.ArtifactCachedDomainLogon: {
		label: "Windows SECURITY Cached Domain Logons (LSA / DCC2)", family: FamilyRegistry, priority: PriorityCritical,
		why: "Domain accounts whose credentials were cached locally in SECURITY\\Cache\\NL$1..NL$10 (username, " +
			"domain, DNS domain, UPN, user/group RIDs, last-write time, and stored DCC2 hash when SYSTEM is present), " +
			"plus metadata inventory of SECURITY\\Policy\\Secrets\\*.",
		note: "Cached domain credentials prove which domain accounts previously authenticated interactively to the " +
			"endpoint and reveal Tier-0 exposure when Domain Admins (RID 512) or built-in Administrator (RID 500) " +
			"are cached on workstations. Tracefall never cracks hashes and never emits plaintext LSA secrets.",
	},
	model.ArtifactUnsupportedBrowserDB: {
		label: "Browser database (not parsed)", family: FamilyBrowser, priority: PriorityMedium,
		why: "Names which browser database a file is -- cookies, saved logins, favicons, autofill, media " +
			"state -- so an analyst can see it is present and decide whether to examine it with another tool.",
		note: "RECOGNIZED, NOT PARSED. Tracefall extracts no events, timestamps or values from these files. " +
			"They are listed because a browser profile holds many databases and only one of them is history; " +
			"cataloguing the rest as history reported intact evidence as broken.",
	},
	model.ArtifactRegistryTransactionLog: {
		label: "Registry transaction log", family: FamilyRegistry, priority: PriorityLow,
		why: "Holds the registry changes a hive was missing when it was copied while Windows was running, so it decides " +
			"how complete the registry evidence is.",
		note: "USED WITH ITS HIVE, NOT PARSED ON ITS OWN. When the hive beside it was not cleanly written, a log of " +
			"the Windows 8.1 and later format is replayed over the hive in memory, and only if it connects to the " +
			"hive without a gap; the older format is not replayed. The log produces no events of its own and is " +
			"never treated as a hive or reported as a broken one. Nothing is written to either file.",
	},
	model.ArtifactActivitiesCache: {
		label: "Windows Timeline (ActivitiesCache)", family: FamilyExecution, priority: PriorityHigh,
		why: "Records applications and documents a user focused, with start and end times and device context.",
		note: "An activity record is not a process-creation record; it says the Activities provider logged " +
			"application or document focus.",
	},
	model.ArtifactBrowserDownload: {
		label: "Browser download", family: FamilyBrowser, priority: PriorityHigh,
		why: "Records a file arriving on the machine from a named URL, with its local path and state.",
		note: "Downloaded is not opened and is not executed. Corroboration from Prefetch, Amcache or a " +
			"process-creation record is what establishes those.",
	},
	model.ArtifactFileZillaServer: {
		label: "FileZilla server entry", family: FamilyNetwork, priority: PriorityHigh,
		why: "Names a remote host, port, protocol and username an FTP client on this machine was configured " +
			"for -- an exfiltration or staging destination, recorded in the user's own profile and surviving " +
			"long after the transfer it was used for.",
		note: "CONFIGURATION evidence, and it records no time. A recentservers.xml entry says a connection " +
			"was ATTEMPTED from this profile; a Site Manager entry says only that a site was saved. Neither " +
			"is evidence that a connection succeeded, that anyone authenticated, or that a file moved. " +
			"Stored passwords are never extracted -- only their presence is reported.",
	},
	model.ArtifactMemoryAnalysis: {
		label: "Memory Analysis", family: FamilyMemory, priority: PriorityHigh,
		why: "Memory holds what disk and logs do not: processes unlinked from the process list, command lines, " +
			"live sockets and code injected into running processes.",
		note: "A SNAPSHOT of one instant, produced by Volatility 3. Processes and sockets that record their own " +
			"creation time sit at that time; everything else is dated to the system clock in the image and marked " +
			"memory_snapshot -- present when captured, not proof of when it began. A hidden-process flag and a " +
			"malfind hit are heuristics: JIT-compiled code legitimately produces the latter.",
	},
	model.ArtifactImageMetadata: {
		label: "Image metadata (EXIF)", family: FamilyMedia, priority: PriorityMedium,
		why: "Records the device and software that produced an image and when the exposure was taken, which " +
			"dates and attributes a file independently of the filesystem times that a copy resets.",
		note: "EXIF is ordinary file CONTENT: a camera writes it and so does any editor, exporter or forger " +
			"downstream. Make and Model name the device the metadata CLAIMS produced the image -- not proof " +
			"of which device did, and nothing at all about who owned it. Not evidence the image was opened " +
			"or viewed on this machine.",
	},
	model.ArtifactImageGPS: {
		label: "Image location (EXIF GPS)", family: FamilyMedia, priority: PriorityHigh,
		why: "Places an image at a coordinate, which can put a device -- or the file's origin -- somewhere " +
			"no other artifact on the machine mentions.",
		note: "The coordinate is what the image RECORDS, not a position Tracefall observed: metadata travels " +
			"with a copied file and can be edited or fabricated. Any country shown is DERIVED from the " +
			"coordinate by an offline boundary lookup and is not stored in the image.",
	},
	model.ArtifactRegistryRunKey: {
		label: "Registry (RECmd export)", family: FamilyRegistry, priority: PriorityHigh,
		why: "Autostart entries are a first-choice persistence mechanism and name the program that runs.",
	},
	model.ArtifactScheduledTask: {
		label: "Scheduled Task XML", family: FamilyScheduledTask, priority: PriorityHigh,
		why: "A scheduled task names a program, a trigger and an account: persistence with an execution schedule attached.",
	},
	model.ArtifactTaskCache: {
		label: "Windows TaskCache (Registry)", family: FamilyScheduledTask, priority: PriorityHigh,
		why:  "Records scheduled task definitions, GUIDs, binary Actions blobs, and DynamicInfo run timestamps in the SOFTWARE hive, surviving deletion of XML files under System32\\Tasks.",
		note: "Registry configuration and scheduler state snapshot. DynamicInfo records the most recent run and last successful run timestamps maintained by Task Scheduler, not a complete execution history or process-creation record.",
	},
	model.ArtifactPrefetch: {
		label: "Prefetch", family: FamilyPrefetch, priority: PriorityHigh,
		why: "Proves a program ran, when, and how often, including programs since deleted.",
	},
	model.ArtifactBashHistory: {
		label: "Bash history", family: FamilyShell, priority: PriorityHigh,
		why: "Records the commands a user typed on a POSIX host, which often survive after logs are rotated or cleared.",
	},
	model.ArtifactJournal: {
		label: "Systemd journal", family: FamilyLog, priority: PriorityMedium,
		why: "The structured log of every service on a systemd host, with real timestamps. Large, so it is importable but not auto-selected.",
	},
	model.ArtifactSyslog: {
		label: "System log (syslog)", family: FamilyLog, priority: PriorityHigh,
		why: "Records the scheduled jobs cron started and the service warnings a daemon wrote -- for example a database running with an unprotected administrator account.",
	},
	model.ArtifactNetworkCapture: {
		label: "Network capture (pcap)", family: FamilyNetwork, priority: PriorityHigh,
		why: "Records who talked to whom and when, every name looked up, every HTTP object that crossed the wire with its hash, Remote Desktop connections, and the clocks of the machines involved.",
	},
	model.ArtifactWebAccessLog: {
		label: "Web server access log", family: FamilyLog, priority: PriorityHigh,
		why: "Records every request a web server answered, with the source address, URL, status and client -- the trail of web attacks and web-shell use.",
	},
	model.ArtifactCryptnetURLCache: {
		label: "CryptoAPI URL cache (CryptnetUrlCache)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Records URLs Windows retrieved and cached, with the time, size and ETag, and the cached object itself. certutil -urlcache -f leaves its download here.",
		note: "An entry shows that a URL was retrieved and when. It does not name the program that asked: almost every entry in an ordinary system is Windows validating certificates (revocation lists, OCSP, trust lists). The Content folder is read only to report what the cached object is and its hash.",
	},
	model.ArtifactDefenderCmdLog: {
		label: "Defender command-line log (MpCmdRun.log)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Records each run of MpCmdRun.exe with its command line. MpCmdRun.exe -DownloadFile can fetch a file with a signed Microsoft binary.",
		note: "Times are the machine's local time with no zone, so a run has no instant unless the collection's SYSTEM hive records the zone (then a UTC reading is derived with one fixed offset). Only English day and month names are read. MPLog and MPDetection are read by their own parser (Defender antimalware support log).",
	},
	model.ArtifactWMIRepository: {
		label: "WMI repository configuration", family: FamilyExecution, priority: PriorityCritical,
		why:  "Active indexed filter, consumer and binding configuration with exact native identities and source spans.",
		note: "Selected seven standard classes in Win7+ only. Requires admitted OBJECTS.DATA, INDEX.BTR and coherent MAPPING files. Namespace literals remain hash IDs. No deleted carving, delivery, execution, actor or authorization inference. Values are retained only in authorized raw evidence.",
	},
	model.ArtifactDefenderHistory: {
		label: "Defender detection history", family: FamilyLog, priority: PriorityHigh,
		why:  "Retained stateful Defender detection observations with byte-derived identity and original FILETIMEs.",
		note: "Strict modern Magic.Version:1.2 subset only; unsupported or incomplete records fail atomically. One observation is not a sequence of executions. Sensitive literal resources and nested values remain in private raw evidence, not default event projections. Unknown status/action bits imply no execution or remediation success.",
	},
	model.ArtifactDefenderMPLog: {
		label: "Defender antimalware support log (MPLog / MPDetection)", family: FamilyLog, priority: PriorityHigh,
		why:  "The engine's own log of detections and blocked process creations, often retained when the Operational event log has rolled over. A 'Process creation blocked' line states that real-time protection stopped a process, which no other log records.",
		note: "Selective reader: only 'Process creation blocked' lines and DETECTIONEVENT lines are read; every other line (the great majority) is skipped by design and counted. Line prefix times carry no zone and are kept as written, so these events are undated. A blocked creation is not a process start. DetectionHistory binary files have their own strict parser; other Defender text logs are not read.",
	},
	model.ArtifactSRUM: {
		label: "System Resource Usage Monitor (SRUM)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Windows records, about once an hour, what each application and service used: CPU cycles, foreground time, disk I/O and bytes sent and received per network interface. It shows that a program ran and how much data it moved, including programs that left no other trace.",
		note: "A row shows an application was active and what it used in the interval ending at the row's time; it does not show what it did, and the interval is not the moment of any single action. Applications and users are named by the database's own id map; an id with no map entry is shown as an id. Only the application resource, network usage, network connectivity and push notification tables are interpreted; the other tables are counted and named. A database copied from a running system can lack the newest records, which are still in the SRU log files.",
	},
	model.ArtifactWebCache: {
		label: "IE / Edge Legacy web cache (WebCache)", family: FamilyBrowser, priority: PriorityMedium,
		why:  "Internet Explorer and Edge Legacy keep browsing history and a cache index in one ESE database: the URLs visited, when they were last accessed, how often, and the resources cached.",
		note: "A history record is one URL with its last access time and an access count, not one record per visit. A cache record shows that a copy was held, not that the user chose to load it. Cookie containers are deliberately not read. The History and cache containers are interpreted; every other container (DOM storage, background transfer, ...) is counted and named in the parse notes.",
	},
	model.ArtifactIISLog: {
		label: "IIS web log (W3C)", family: FamilyLog, priority: PriorityHigh,
		why:  "Records every request IIS answered, with the source address, URL, query, user and status -- the trail of web exploitation and web-shell use on a Windows server.",
		note: "Only the site logs (u_ex*.log) are read. FTP site logs and HTTP.sys error logs under the same folders are not. Times are UTC. A line shows the status IIS returned, not what the request did on the server.",
	},
	model.ArtifactContainerLog: {
		label: "Container log (Docker json-file)", family: FamilyLog, priority: PriorityHigh,
		why:  "Records what the application inside a container wrote to stdout and stderr, with the engine's own UTC time. Without this, activity in a container is invisible to the host logs.",
		note: "Only the json-file log driver is read. Only what the container printed is here; a process that wrote nowhere the engine captured leaves nothing. Windows-container paths are built from the documented format and not verified.",
	},
	model.ArtifactContainerConfig: {
		label: "Container configuration (Docker)", family: FamilyLog, priority: PriorityHigh,
		why:  "Records the image, command, mounts, published ports and the privileges a container was started with: what could reach the host, and what secrets sit in its environment (names only).",
		note: "A snapshot of configuration, not of what ran. Environment values are never shown.",
	},
	model.ArtifactGrafanaLog: {
		label: "Grafana log", family: FamilyLog, priority: PriorityHigh,
		why:  "Records the requests Grafana chose to log, with status and client address: login failures, probing and API use against the dashboard.",
		note: "The default log is thin: a failed login is an anonymous 401 and does not name the account tried, and many successful actions are not logged at all.",
	},
	model.ArtifactGrafanaDB: {
		label: "Grafana database", family: FamilyLog, priority: PriorityHigh,
		why:  "Holds the users, service-account tokens, data sources (with stored credentials, never shown) and recent login attempts: the durable record when the log is thin.",
		note: "Shows what Grafana stored, not who caused it. Login attempts cover only existing accounts and are pruned. Secrets are never read.",
	},
	model.ArtifactPackageLog: {
		label: "Package log (dpkg)", family: FamilyLog, priority: PriorityMedium,
		why: "Records which packages were installed, upgraded or removed, which dates a tool or service arriving on a host.",
	},
	model.ArtifactAuthLog: {
		label: "Authentication log (auth.log)", family: FamilyLog, priority: PriorityHigh,
		why: "Records su and sudo privilege changes, the commands sudo authorised, SSH logons with their source addresses, and account and group changes.",
	},
	model.ArtifactWtmp: {
		label: "Login records (wtmp)", family: FamilyLog, priority: PriorityHigh,
		why: "Records when accounts logged in and out and the terminal or remote host used, with epoch timestamps.",
	},
	model.ArtifactPowerShellHistory: {
		label: "PowerShell console history", family: FamilyPowerShell, priority: PriorityHigh,
		why: "Records the commands an operator actually typed, often verbatim and often after the event log was cleared.",
	},
	model.ArtifactPowerShellTranscript: {
		label: "PowerShell transcript", family: FamilyPowerShell, priority: PriorityHigh,
		why:  "A verbatim record of a PowerShell session including commands and bounded output, often surviving when the event log does not.",
		note: "Transcript timestamps are local machine wall-clock readings without a zone offset unless converted via a collection SYSTEM hive TimeBasis. Output previews are capped at 512 bytes.",
	},
	model.ArtifactWindowsFirewallLog: {
		label: "Host firewall log (pfirewall.log)", family: FamilyLog, priority: PriorityMedium,
		why:  "Allowed and dropped connections at the host, corroborating network activity seen elsewhere and optionally naming the originating process path on Windows Server 2019+.",
		note: "Logs declaring #Time Format: UTC carry UTC instants; Local-time logs preserve the recorded wall-clock reading and convert only when a SYSTEM hive TimeBasis is supplied.",
	},
	model.ArtifactLinuxAuditLog: {
		label: "Linux audit log (auditd)", family: FamilyLog, priority: PriorityHigh,
		why:  "Records kernel-audited process executions with full arguments, authentication events, and account creation with exact UTC epoch timestamps.",
		note: "Coalesces SYSCALL, EXECVE (including hex-encoded arguments), CWD, PATH, and PROCTITLE records sharing an audit(epoch.ms:serial) identifier alongside USER_AUTH, USER_LOGIN, USER_ACCT, and ADD_USER.",
	},
	model.ArtifactLinuxPersistence: {
		label: "Linux persistence configuration", family: FamilyExecution, priority: PriorityHigh,
		why:  "Captures static cron schedules, systemd service/timer units, and SSH authorized_keys entries used to maintain access on Linux hosts.",
		note: "Static configuration snapshot with no execution timestamps; individual records carry the specific cron, systemd unit, or SSH authorized_keys artifact type.",
	},
	model.ArtifactLinuxCron: {
		label: "Linux cron configuration", family: FamilyScheduledTask, priority: PriorityHigh,
		why:  "Defines recurring and @reboot commands configured under /etc/crontab, /etc/cron.d, and /var/spool/cron.",
		note: "Static schedule configuration: proves what was configured to run, not when or whether cron executed it.",
	},
	model.ArtifactLinuxSystemdUnit: {
		label: "Linux systemd unit", family: FamilyExecution, priority: PriorityHigh,
		why:  "Defines persistent services and timers configured to execute on boot or schedule via systemd.",
		note: "Static unit configuration: proves what the unit was configured to start, not when or whether it ran.",
	},
	model.ArtifactLinuxSSHAuthorizedKeys: {
		label: "Linux SSH authorized_keys", family: FamilyNetwork, priority: PriorityHigh,
		why:  "Records public keys, SHA-256 fingerprints, and forced command options authorized to authenticate over SSH.",
		note: "Static access configuration: proves a key was authorized for an account, not when it was added or used.",
	},
	model.ArtifactMongoDBLog: {
		label: "MongoDB JSON log (mongod.log)", family: FamilyLog, priority: PriorityHigh,
		why:  "Records MongoDB startup and build lifecycle, authentication successes and failures, and high-volume per-IP connection bursts with RFC 3339 timestamps.",
		note: "High-volume per-IP connection activity (>= 25 accepted connections) is summarized into bounded connection-burst events to stay fast during exploit or scan floods.",
	},
	model.ArtifactPostgreSQLLog: {
		label: "PostgreSQL server log", family: FamilyLog, priority: PriorityHigh,
		why:  "Records PostgreSQL server lifecycle, authentication failures, permission errors, and executed SQL statements with timestamps and backend PIDs.",
		note: "Parses standard PostgreSQL text log lines (timestamp, PID, optional user@db, severity level, and message or STATEMENT).",
	},
	model.ArtifactWindowsNotification: {
		label: "Windows Push Notifications (wpndatabase.db)", family: FamilyLog, priority: PriorityHigh,
		why:  "Records toast and push notifications delivered to Windows apps (messages, security alerts, downloads, and email previews) with arrival timestamps and XML payload text.",
		note: "Shows notifications delivered to the Windows Push Notification database, not that the user read or acted on them. ArrivalTime is stored as a UTC Windows FILETIME.",
	},
	model.ArtifactNotepadPP: {
		label: "Notepad++ Session & Backup", family: FamilyFileSystem, priority: PriorityHigh,
		why:  "Preserves open editor tabs, recent file history, search history, and unsaved backup buffer contents (often capturing scripts, credentials, or notes never saved to disk).",
		note: "session.xml and config.xml reflect editor state at last save; backup files capture unsaved buffer snapshots with local wall-clock backup timestamps encoded in the filename.",
	},
	model.ArtifactEximLog: {
		label: "Exim4 mail log", family: FamilyLog, priority: PriorityHigh,
		why:  "Records SMTP arrivals, deliveries, bounces, rejections, remote client IPs, and expansion payloads (such as CVE-2019-10149 command injection attempts).",
		note: "Parses uncompressed Exim4 mainlog, rejectlog, and paniclog files (including plain rotations).",
	},
	model.ArtifactVelociraptor: {
		label: "Velociraptor collection (NDJSON)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Structured endpoint triage results exported from Velociraptor hunts and flows (running processes, network sockets, services, Docker metadata, and shell history).",
		note: "Snapshot records reflect host state at collection time; process and socket rows are attributed to the collected Fqdn/ClientId.",
	},
	model.ArtifactLinuxKdump: {
		label: "Linux kernel crash dump (kdump)", family: FamilyMemory, priority: PriorityMedium,
		why:  "Preserves Linux kernel utsname, panic timestamp, CPU count, and VMCOREINFO metadata (OSRELEASE, KERNELOFFSET, CRASHTIME) from kernel crash dumps.",
		note: "Bounded metadata reader: inspects only the flattened makedumpfile header / disk_dump_header and VMCOREINFO block without loading full physical memory pages.",
	},
	model.ArtifactWindowsMinidump: {
		label: "Windows Minidump (MDMP)", family: FamilyMemory, priority: PriorityCritical,
		why:  "A process or kernel minidump records loaded modules, threads, and virtual memory regions — including unauthorized LSASS credential dumps.",
		note: "Extracts system info, loaded modules, thread counts, anomalous executable memory regions, and LSASS credential-dump fingerprints directly from MDMP binary streams.",
	},
	model.ArtifactWindowsPagefile: {
		label: "Page / Swap / Hibernation File", family: FamilyMemory, priority: PriorityHigh,
		why:  "Paged or hibernated RAM fragments retain transient command lines, URLs, cloud metadata queries, and payload signatures after process exit.",
		note: "Bounded streaming triage scans non-zero pages for command fragments, YARA-lite signatures, cloud metadata endpoints, and encrypted DMG headers; hits record page presence only, not execution.",
	},
	model.ArtifactMemProcFS: {
		label: "MemProcFS Forensic Output", family: FamilyMemory, priority: PriorityCritical,
		why:  "MemProcFS forensic exports capture running processes, sockets, services, unified memory timelines, and FindEvil injection or YARA detections from RAM.",
		note: "Reads MemProcFS -forensic 1 outputs (findevil.txt, process.csv, net.csv, services.csv, timeline_all.csv) and normalizes them into Tracefall's shared memory event schema.",
	},
	model.ArtifactLinuxSystemConfig: {
		label: "Linux System & Account Configuration", family: FamilyOther, priority: PriorityHigh,
		why:  "Records local Unix accounts, privileged group memberships, redacted shadow posture, sudoers authorizations, SSH daemon settings, and host timezone configuration.",
		note: "Reads /etc/passwd, /etc/shadow (hashes redacted at read time), /etc/group, /etc/sudoers, /etc/ssh/sshd_config, /etc/localtime (TZif), and /etc/timezone as static configuration snapshots.",
	},
	model.ArtifactLinuxLoginHistory: {
		label: "Linux Binary Login History (btmp / lastlog)", family: FamilyLog, priority: PriorityHigh,
		why:  "Records failed authentication attempts (btmp) and per-UID last login timestamps and source hosts (lastlog) independent of text syslog tampering.",
		note: "Reads glibc 384-byte btmp records as failed logon events and sparse-aware 292-byte lastlog records without expanding sparse high-UID zero blocks.",
	},
	model.ArtifactMySQLLog: {
		label: "MySQL / MariaDB Server Log", family: FamilyLog, priority: PriorityHigh,
		why:  "Records MySQL and MariaDB authentication failures, SQL queries, UDF/plugin loads, and file-write attempts such as INTO OUTFILE webshell drops.",
		note: "Reads standalone MySQL/MariaDB error logs, general query logs, and slow query logs with SQL password redaction.",
	},
	model.ArtifactLinuxELFBinary: {
		label: "Linux ELF Binary (Static Triage)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Static ELF header, segment, dynamic-linker, and symbol inspection reveals RWX segments, UPX packing, RPATH hijacking, and PAM/shared-object implants without execution.",
		note: "Read-only bounded inspection of ELF binaries collected from staging, quarantine, or recovered paths; never executes binaries.",
	},
	model.ArtifactLinuxLiveResponse: {
		label: "Linux Live Response / UAC Triage", family: FamilyOther, priority: PriorityHigh,
		why:  "Captures live Linux process trees, active network sockets, loaded kernel modules, mounts, and UAC collection metadata at incident triage time.",
		note: "Strictly content-confirmed ingestion of UAC and standard Linux live-response command outputs (ps, ss/netstat, lsmod, mount, uac.log) normalized into Tracefall's shared event model.",
	},
	model.ArtifactAWSCloudTrail: {
		label: "AWS CloudTrail Audit Log", family: FamilyLog, priority: PriorityCritical,
		why:  "Records AWS control-plane and data-plane API calls, IAM privilege changes, trail tampering, SSM remote commands, and S3 or Secrets Manager access.",
		note: "Reads CloudTrail JSON, NDJSON, and gzip-compressed .json.gz exports with automatic redaction of secret keys, session tokens, and passwords.",
	},
	model.ArtifactAWSVPCFlow: {
		label: "AWS VPC Flow Log", family: FamilyNetwork, priority: PriorityHigh,
		why:  "Captures accepted and rejected IP traffic flows across AWS ENIs, subnets, and VPCs for lateral-movement, C2, and exfiltration reconstruction.",
		note: "Reads AWS VPC Flow Log v2-v5 text, CSV, and .log.gz exports and normalizes flows into network connection events.",
	},
	model.ArtifactAWSGuardDuty: {
		label: "AWS GuardDuty Finding", family: FamilyLog, priority: PriorityCritical,
		why:  "Captures AWS threat-detection findings covering compromised IAM credentials, IMDS abuse, cryptojacking, and C2 communication across accounts.",
		note: "Reads GuardDuty JSON and NDJSON finding exports preserving severity scores, resource identifiers, and remote actor indicators.",
	},
	model.ArtifactM365UAL: {
		label: "Microsoft 365 Unified Audit Log (UAL)", family: FamilyLog, priority: PriorityCritical,
		why:  "Records Exchange inbox rules, mailbox delegations, OAuth application consents, and SharePoint or OneDrive file access across Microsoft 365.",
		note: "Reads M365 Unified Audit Log CSV, JSON, NDJSON, and gzip exports including nested AuditData parameters with automatic secret redaction.",
	},
	model.ArtifactAzureEntra: {
		label: "Microsoft Entra ID (Sign-In / Audit Log)", family: FamilyLog, priority: PriorityCritical,
		why:  "Captures interactive and non-interactive sign-ins, MFA failures, privileged directory role assignments, and service principal credential changes.",
		note: "Reads Entra ID SignInLogs, NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs, and AuditLogs in JSON, NDJSON, or gzip format.",
	},
	model.ArtifactAzureActivity: {
		label: "Azure Activity / NSG Flow / Key Vault Log", family: FamilyLog, priority: PriorityHigh,
		why:  "Records Azure ARM control-plane operations, VM RunCommand executions, diagnostic log tampering, Key Vault secret access, and NSG network flows.",
		note: "Reads Azure ARM Activity, Key Vault diagnostic, and NSG Flow Log JSON/NDJSON/gzip exports with automatic secret and SAS token redaction.",
	},
	model.ArtifactGCPCloudAudit: {
		label: "Google Cloud Audit / VPC Flow Log", family: FamilyLog, priority: PriorityCritical,
		why:  "Records GCP IAM policy bindings, service account key creation, logging sink changes, Secret Manager and GCS access, GCE metadata edits, and VPC flows.",
		note: "Reads GCP Cloud Audit Log and VPC Flow Log JSON, NDJSON, and gzip exports with automatic redaction of private keys and tokens.",
	},
	model.ArtifactGoogleWorkspace: {
		label: "Google Workspace Reports Audit Log", family: FamilyLog, priority: PriorityCritical,
		why:  "Captures Google Workspace admin changes, user sign-ins, OAuth token authorizations, Gmail delegation, and Google Drive external sharing or mass downloads.",
		note: "Reads Google Workspace Admin Reports API activity exports (JSON, NDJSON, and gzip) expanding nested events with automatic token redaction.",
	},
	model.ArtifactK8sAuditLog: {
		label: "Kubernetes API Server Audit Log", family: FamilyLog, priority: PriorityCritical,
		why:  "Records Kubernetes API requests including pods/exec, privileged pod creation, cluster-admin RBAC bindings, Secret access, ServiceAccount token creation, and webhook admission changes.",
		note: "Reads Kubernetes audit.k8s.io/v1 Event and EventList exports (JSON, NDJSON, and gzip) with automatic redaction of Secret payloads, bearer tokens, and kubeconfig credentials.",
	},
	model.ArtifactMacOSLaunchd: {
		label: "macOS Launchd / SystemExtensions / LoginItems", family: FamilyScheduledTask, priority: PriorityCritical,
		why:  "Records macOS LaunchAgent, LaunchDaemon, SystemExtension, and LoginItem persistence configurations including RunAtLoad, ProgramArguments, and DYLD environment injections.",
		note: "Reads binary (bplist00) and XML property lists as static configuration snapshots with automatic redaction of command-line and environment secrets.",
	},
	model.ArtifactMacOSTCC: {
		label: "macOS Privacy Permissions (TCC.db)", family: FamilyOther, priority: PriorityCritical,
		why:  "Records Full Disk Access, Screen Recording, Accessibility, and automation privacy grants including authorization reasons and code-signing requirements.",
		note: "Copies TCC.db and sibling WAL/SHM/journal sidecars to a private scratch directory before read-only SQLite inspection; original evidence is never modified.",
	},
	model.ArtifactMacOSQuarantine: {
		label: "macOS Gatekeeper Quarantine Events", family: FamilyBrowser, priority: PriorityHigh,
		why:  "Records Gatekeeper download provenance including source URLs, origin pages, downloading agents, and CoreData timestamps across browsers and mail clients.",
		note: "Reads QuarantineEventsV2 SQLite databases read-only via a scratch copy, converting Mac Absolute Time (2001-01-01 epoch) to UTC with URL credential redaction.",
	},
	model.ArtifactMacOSUsers: {
		label: "macOS Local User Account (dslocal)", family: FamilyOther, priority: PriorityHigh,
		why:  "Records macOS Directory Services local user definitions including UID, GID, login shell, home directory, hidden status, and account policy timestamps.",
		note: "Reads binary and XML dslocal user plists while stripping ShadowHashData and Kerberos credential blobs before emitting safe posture metadata.",
	},
	model.ArtifactMacOSUnifiedLog: {
		label: "macOS Unified Log (log show / tracev3)", family: FamilyLog, priority: PriorityCritical,
		why:  "Records macOS Gatekeeper, XProtect, Authorization, sudo, sshd, Screen Sharing, TCC, and security subsystem telemetry across the host.",
		note: "Streams log show NDJSON/JSON and Mandiant macos-UnifiedLogs exports (including gzip) and reads binary .tracev3 header metadata with credential redaction.",
	},
	model.ArtifactMacOSFSEvents: {
		label: "macOS FSEvents Journal (.fseventsd)", family: FamilyFileSystem, priority: PriorityCritical,
		why:  "Records historical macOS volume filesystem creations, deletions, renames, modifications, and mount events that survive file deletion.",
		note: "Decodes gzip-compressed and uncompressed 1SLD/2SLD .fseventsd binary streams; records carry monotonic event IDs rather than wall-clock timestamps.",
	},
	model.ArtifactMacOSInstallALF: {
		label: "macOS Install Log / Application Firewall (ALF)", family: FamilyLog, priority: PriorityHigh,
		why:  "Records macOS .pkg installer activity and postinstall script execution alongside Application Firewall global state and inbound binary exceptions.",
		note: "Reads /var/log/install.log (plain or gzip) and /Library/Preferences/com.apple.alf.plist (bplist00 or XML) without emitting binary code-signing blobs.",
	},
	model.ArtifactMacOSKnowledgeC: {
		label: "macOS KnowledgeC Pattern-of-Life DB", family: FamilyExecution, priority: PriorityHigh,
		why:  "Records macOS and iOS application focus intervals, web usage, device lock state, Bluetooth connections, and user activity timelines.",
		note: "Reads knowledgeC.db read-only via a scratch copy (including WAL/SHM sidecars), converting Mac Absolute Time (2001-01-01 epoch) to UTC with URL redaction.",
	},
	model.ArtifactMacOSBiome: {
		label: "macOS / iOS Biome Stream (SEGB)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Records modern macOS and iOS application focus, notification, device lock, and behavioral stream records succeeding KnowledgeC.",
		note: "Decodes SEGB v1 and v2 segment headers and extracts bounded printable protobuf strings and Mac Absolute Time timestamps without proprietary schemas.",
	},
	model.ArtifactMacOSSafari: {
		label: "Apple Safari History & Downloads", family: FamilyBrowser, priority: PriorityHigh,
		why:  "Records Safari visited URLs, page titles, redirect chains, and downloaded files with CoreData/plist timestamps and target paths.",
		note: "Reads Safari/History.db read-only via a scratch copy and Safari/Downloads.plist (bplist00/XML), converting Mac Absolute Time to UTC with URL credential redaction.",
	},
	model.ArtifactIOSBackup: {
		label: "iOS Logical Backup (Manifest.db / Info.plist)", family: FamilyOther, priority: PriorityCritical,
		why:  "Maps iOS backup file hashes back to domains and relative paths including profiles, TCC, Safari, KnowledgeC, and device encryption status.",
		note: "Reads Manifest.db read-only via a scratch copy and Manifest/Info/Status plists while stripping BackupKeyBag and credential blobs.",
	},
	model.ArtifactAppleSysdiagnose: {
		label: "Apple Sysdiagnose / Crash Report (.ips)", family: FamilyLog, priority: PriorityCritical,
		why:  "Captures Apple .ips memory-corruption crash reports, running processes, active network sockets, and open files for macOS and iOS exploit triage.",
		note: "Reads standalone .ips JSON crash reports and bounded sysdiagnose_*.tar.gz bundles (64 MiB cap with path-traversal and symlink protection).",
	},
	model.ArtifactAppleEncryptedDMG: {
		label: "macOS Encrypted Disk Image (DMG / UDIF)", family: FamilyFileSystem, priority: PriorityHigh,
		why:  "Identifies encrypted macOS DMG containers (encrcdsa/cdsaencr) and AES cipher strength alongside UDIF container metadata for staging triage.",
		note: "Inspects only bounded header and trailer bytes without reading image payloads or emitting wrapped key blobs.",
	},
	model.ArtifactSQLiteWAL: {
		label: "SQLite Write-Ahead Log (-wal) Carved Records", family: FamilyFileSystem, priority: PriorityHigh,
		why:  "Recovers active, historical salt-mismatched pre-checkpoint WAL frames and B-tree leaf freeblock deleted strings (URLs, emails, paths) after browser or app history deletion.",
		note: "Pure-Go binary WAL frame and freeblock carver; secrets/tokens are redacted and records are clearly flagged as active vs historical.",
	},
	model.ArtifactMSTeams: {
		label: "Microsoft Teams Desktop (Classic & New Teams)", family: FamilyLog, priority: PriorityHigh,
		why:  "Captures Teams account/tenant config, logs, and IndexedDB/LevelDB messages, external/federated contacts, and downloaded/shared file URLs for phishing and exfiltration triage.",
		note: "Covers Classic (AppData\\Roaming\\Microsoft\\Teams) and New Teams (MSTeams_8wekyb3d8bbwe); auth tokens and cookies are redacted.",
	},
	model.ArtifactSlackDesktop: {
		label: "Slack Desktop Client (Workspaces, Downloads & LevelDB)", family: FamilyLog, priority: PriorityHigh,
		why:  "Records connected Slack workspaces (root-state.json), local file downloads (slack-downloads), and LevelDB messages or external Slack Connect attachments.",
		note: "Covers AppData\\Roaming\\Slack storage and IndexedDB/LevelDB streams; Slack tokens (xox*) are redacted at read time.",
	},
	model.ArtifactZoomDesktop: {
		label: "Zoom Desktop Client (Config, Encrypted DB Inventory & XMPP)", family: FamilyLog, priority: PriorityHigh,
		why:  "Inventories Zoom Desktop configuration (Zoom.us.ini), DPAPI OS-key scheme markers, encrypted SQLCipher database metadata, and per-account XMPP client.config without extracting secrets.",
		note: "Metadata-only forensic triage for AppData\\Roaming\\Zoom\\data; DPAPI blobs, tokens, and encrypted SQLCipher contents are never decrypted or emitted.",
	},
	model.ArtifactOneDrive: {
		label: "Microsoft OneDrive Sync Client (Logs, INI, DB & ODL)", family: FamilyFileSystem, priority: PriorityHigh,
		why:  "Reveals Personal vs Business account binding, synced library scopes, upload/download volume telemetry, and synced file inventory for cloud exfiltration investigations.",
		note: "Reads SyncDiagnostics.log, UTF-16LE/UTF-8 settings/*.ini, SyncEngineDatabase.db (read-only scratch copy), and EBFGONED .odl/.odlgz logs.",
	},
	model.ArtifactLinuxShellHistory: {
		label: "Linux Shell & SSH Client Artifacts (Fish / SSH Config / Known Hosts)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Recovers Fish shell YAML history with UTC epoch timestamps, SSH client ProxyCommand/DynamicForward/LocalForward SOCKS tunnels, and outbound known_hosts lateral movement targets.",
		note: "Complements bashhistory@1 without colliding with .bash_history/.zsh_history; redacts secrets via cmdsem.Redact and never reads private keys.",
	},
	model.ArtifactLinuxBPFFirewall: {
		label: "Linux eBPF, Netfilter Firewall & LSOF Live Triage", family: FamilyLog, priority: PriorityCritical,
		why:  "Surfaces loaded eBPF rootkit/hook programs (bpftool prog show), covert iptables/nftables NAT/REDIRECT backdoor rules, and lsof (deleted) or /memfd:* active binaries with open sockets.",
		note: "Strictly content-confirmed live-response parser covering bpftool JSON/text, iptables-save, nftables.conf, and lsof -nP.",
	},
	model.ArtifactAndroidSystem: {
		label: "Android System, Backups, Packages & UsageStats (FOR585)", family: FamilyExecution, priority: PriorityCritical,
		why:  "Inspects Android ADB backups (.ab), packages.xml/packages.list/dumpsys_package for sideloaded stalkerware & Accessibility/DeviceAdmin permissions, adb_keys, and UsageStats XML.",
		note: "Flags unencrypted vs AES-256 .ab headers, redacts ADB RSA public key blobs, and preserves exact install/activity UTC timestamps.",
	},
	model.ArtifactAndroidDatabase: {
		label: "Android Core Evidentiary Databases (SMS, Calls, Downloads, Wi-Fi)", family: FamilyLog, priority: PriorityHigh,
		why:  "Recovers Android SMS/MMS (mmssms.db), call logs (calllog.db/contacts2.db), sideloaded APK downloads (downloads.db), and saved Wi-Fi SSIDs (WifiConfigStore.xml / wpa_supplicant.conf).",
		note: "Reads SQLite databases read-only via a private scratch copy and redacts Wi-Fi PSKs/credentials.",
	},
	model.ArtifactIOSCore: {
		label: "iOS Core Forensics & Spyware Triage (SMS, Calls, DataUsage, Shutdown.log)", family: FamilyLog, priority: PriorityCritical,
		why:  "Parses iOS sms.db, CallHistory.storedata, interactionC.db, DataUsage.sqlite/netusage.sqlite (covert exfil), CurrentPowerlog.PLSQL, and shutdown.log (Pegasus/MVT lingering-client detection).",
		note: "Supports both logical/full filesystem names and iTunes backup SHA-1 hashes; converts Mac Absolute Time (ns/s) to UTC.",
	},
	model.ArtifactMobileMessaging: {
		label: "Mobile Third-Party & Secure Chat Apps (WhatsApp, Telegram, Signal)", family: FamilyLog, priority: PriorityHigh,
		why:  "Extracts WhatsApp (Android msgstore.db / iOS ChatStorage.sqlite), Telegram (result.json), and Signal SQLite messages including revoked/deleted placeholders and disappearing-message timers.",
		note: "Surfaces smishing/APK delivery links and FOR585.4 evidence-destruction indicators (revoked messages, ephemeral timers) read-only.",
	},
	model.ArtifactGnomeTracker: {
		label: "GNOME Tracker3 File Indexer DB / WAL", family: FamilyFileSystem, priority: PriorityHigh,
		why:  "Retains indexed file:/// URIs from user home directories across SQLite pages and WAL frames even after attackers delete staging archives or move binaries into system paths.",
		note: "Parsed directly at the SQLite page/WAL level without opening virtual FTS views, surfacing deleted or relocated staging archives and binaries safely.",
	},
	model.ArtifactArchiveTriage: {
		label: "Archive Threat Triage (RAR5/RAR4/ZIP ADS & Traversal)", family: FamilyFileSystem, priority: PriorityHigh,
		why:  "Inspects RAR5, RAR4, and ZIP archive headers for directory traversal (ZipSlip) and embedded NTFS Alternate Data Streams (STM blocks such as CVE-2025-8088).",
		note: "Pure-Go read-only header inspection; flags traversal, ADS, and high-risk drop targets without extracting untrusted archive contents to disk.",
	},
	model.ArtifactDiskImageTriage: {
		label: "Disk Image Container Triage (VHDX/VHD/VMDK/E01)", family: FamilyFileSystem, priority: PriorityHigh,
		why:  "Enumerates partitions, filesystems, and high-value DFIR artifacts directly inside virtual and raw disk image containers including KAPE VHDX volumes.",
		note: "Read-only block-level container inspection supporting 512B/4K sector geometries, GPT/MBR, and bare NTFS capture volumes.",
	},
	model.ArtifactWindowsDedup: {
		label: "Windows Server Data Deduplication (Config, State & ChunkStore)", family: FamilyFileSystem, priority: PriorityHigh,
		why:  "Parses dedupConfig XML exclusions, dedupStatistics/optimizationState metrics, and ChunkStore Stream/Data container (Ckhr/Smap) metadata for deduplicated volume forensics.",
		note: "Correlates with NTFS MFT IO_REPARSE_TAG_DEDUP (0x80000013) records to track optimized, excluded, and deleted deduplicated files.",
	},
	model.ArtifactCRIUCheckpoint: {
		label: "CRIU Container Checkpoint (Files, Ghost Binaries, TCP & Memory)", family: FamilyMemory, priority: PriorityCritical,
		why:  "Extracts live process trees, deleted/ghost executables, open TCP endpoints, crypto-mining/C2 strings, and runtime logs from Kubernetes/Linux CRIU container checkpoints.",
		note: "Bounded streaming read-only parsing of CRIU binary images (.img) and dump/container logs without restoring container state.",
	},
	model.ArtifactCloudJSONTelemetry: {
		label: "Enterprise & Cloud JSON Telemetry (Okta, WinSec/Sysmon, Defender, SharePoint, DNS, NetFlow)", family: FamilyLog, priority: PriorityCritical,
		why:  "Normalizes SIEM/EDR JSON-array and NDJSON exports from Okta System Logs, Windows Security/Sysmon JSON, Defender Alerts, SharePoint Audit, DNS Resolver, and NetFlow.",
		note: "Computes covert DNS subdomain entropy/hex-label metadata and Okta MFA push-bombing fields while deferring to specialized cloud parsers when matched.",
	},
	model.ArtifactWindowsDefenderMPLog: {
		label: "Windows Defender Support Log Triage (SDN Hashes & Sideloading)", family: FamilyLog, priority: PriorityHigh,
		why:  "Extracts Windows Defender SDN cloud-lookup SHA-1/SHA-256 hashes, BM_IsPotentialSideLoad behavioral alerts, and trust-check infection records from Defender support logs.",
		note: "Supports both UTF-8 and UTF-16LE streaming reads with bounded line and event caps.",
	},
	model.ArtifactAndroidAPK: {
		label: "Android APK Static Triage (Manifest AXML & DEX URL/C2 Scan)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Parses binary AndroidManifest.xml permissions, services, and typo-squatted package names alongside bounded classes*.dex URL/raw-IP/Base64 C2 string scanning.",
		note: "Pure-Go static archive triage; reports declared capabilities and embedded strings without executing APK code.",
	},
	model.ArtifactBrowserExtension: {
		label: "Browser Extensions & Native Messaging Hosts (Chromium / Firefox)", family: FamilyBrowser, priority: PriorityHigh,
		why:  "Extracts installed or sideloaded browser extensions from Preferences, Secure Preferences, and MV2/MV3 manifest.json files along with Native Messaging Host stdio JSON registrations.",
		note: "Distinguishes built-in browser components from unpacked/sideloaded extensions and flags high-risk permissions (nativeMessaging, cookies, scripting, broad host access) and user-writable native host bridges.",
	},
	model.ArtifactEmailMessage: {
		label: "Email Message & MIME Attachments (.eml)", family: FamilyLog, priority: PriorityHigh,
		why:  "Parses RFC 5322 email headers, sender authentication metadata, and MIME attachments while triaging embedded HTML smuggling and script payloads.",
		note: "Uses bounded pure-Go MIME decoding; records attachment SHA-256 hashes, double-extension checks, and static triage indicators.",
	},
	model.ArtifactOutlookMailbox: {
		label: "Microsoft Outlook Mailbox (.ost / .pst)", family: FamilyLog, priority: PriorityHigh,
		why:  "Parses Outlook Unicode PST (v23) and Outlook 2013+ OST (v36) B-trees and MAPI property contexts to extract senders, recipients (including Bcc), subjects, timestamps, body URLs, cloud credential indicators, and attachments.",
		note: "Pure-Go bounded io.ReaderAt traversal supporting zlib-compressed OST blocks and permutable PST blocks without executing or extracting active content.",
	},
	model.ArtifactOfficeDocument: {
		label: "Office Document Macro & Template Triage (.doc/.docm/.xls/.xlsm)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Inspects OOXML and legacy OLE2 Office files for MS-OVBA compressed VBA macros, Excel 4.0 XLM macrosheets, external templates, DDEAUTO fields, and hidden docVars/AlternativeText payloads.",
		note: "Static pure-Go inspection without executing macros; clean benign documents emit zero events.",
	},
	model.ArtifactScriptFile: {
		label: "Standalone Script, Webshell & Plasmoid Static Triage", family: FamilyExecution, priority: PriorityHigh,
		why:  "Performs bounded static triage and iterative deobfuscation on standalone PowerShell, Bash, HTA, VBScript, JScript, Batch, server-side webshells, HTML smuggling files, and KDE Plasma plasmoids.",
		note: "Strict anti-noise gating ensures only files with concrete malicious execution, persistence, or obfuscation indicators emit events.",
	},
	model.ArtifactMMCConsole: {
		label: "Microsoft Management Console (.msc)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Tolerantly parses MMC XML files and StringTables to surface GrimResource (CVE-2024-43572) apds.dll/res:// redirects, XSLT transformNode abuse, and embedded scripts.",
		note: "Handles malformed inner HTML/XML inside StringTables without failing strict XML parsing.",
	},
	model.ArtifactOneNoteDocument: {
		label: "Microsoft OneNote Embedded Attachments (.one)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Carves MS-ONESTORE FileDataStoreObject attachments from .one files to identify embedded scripts/executables and Unicode filename extension spoofing.",
		note: "Pure-Go bounded carving with SHA-256 hashing and script indicator extraction.",
	},
	model.ArtifactBrowserCredentials: {
		label: "Browser Saved Credentials Metadata & DPAPI Keys", family: FamilyBrowser, priority: PriorityHigh,
		why:  "Extracts plaintext origin/username metadata from Chromium Login Data, Firefox logins.json and formhistory.sqlite, and catalogs Windows DPAPI master key GUIDs.",
		note: "Metadata-only triage; never decrypts or cracks protected password blobs.",
	},
	model.ArtifactGitRepository: {
		label: "Git Repository Commit History Secret Triage", family: FamilyLog, priority: PriorityMedium,
		why:  "Inspects .git loose objects and reflogs to surface leaked API tokens, private keys, or credential-removal commits retained in git history.",
		note: "Bounded zlib decompression with secret redaction; routine source blobs emit zero events.",
	},
	model.ArtifactPDFDocument: {
		label: "PDF Document Static Triage (JS, Actions & Embedded Files)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Statically inspects PDF structures and FlateDecode streams for auto-executing /OpenAction or /AA JavaScript, /Launch commands, hex-obfuscated keywords, /ObjStm-hidden actions, and embedded executable/archive payloads.",
		note: "Bounded pure-Go static triage without rendering or executing PDF JavaScript; hashes embedded files with SHA-256 and classifies magic headers.",
	},
	model.ArtifactK8sManifest: {
		label: "Kubernetes Cluster YAML Manifest Snapshot", family: FamilyLog, priority: PriorityHigh,
		why:  "Parses kubectl YAML cluster snapshots and static pod manifests to identify privileged or hostPath container-escape workloads, excessive wildcard RBAC roles, and rogue cluster-admin or anonymous bindings even when API audit logs are unavailable.",
		note: "Secret-safe pure-Go YAML parser; records Secret/ConfigMap key names and counts only and never persists raw Secret values.",
	},
	model.ArtifactProcmon: {
		label: "Sysinternals Process Monitor Log (.PML)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Parses Sysinternals Process Monitor binary trace logs (.PML) to recover dated process starts, image loads, network connections, and high-signal filesystem and registry modifications.",
		note: "Pure-Go PML v9 binary parser; high-volume kernel profiling ticks are skipped and accounted for in parse coverage.",
	},
	model.ArtifactAPIMonitor: {
		label: "Rohitab API Monitor Capture (.apmx64/.apmx86)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Extracts monitored process paths, command lines, and high-signal URL or command indicators from Rohitab API Monitor capture archives.",
		note: "Pure-Go APMX container parser; capture metadata and call-buffer indicators remain undated when no independent UTC timestamp is recorded.",
	},
	model.ArtifactMAVLinkTelemetry: {
		label: "MAVLink UAV Telemetry Log (.tlog)", family: FamilyLog, priority: PriorityMedium,
		why:  "Decodes MAVLink v1/v2 UAV flight telemetry logs to recover flight windows, GPS waypoints, home/takeoff/landing coordinates, flight-mode changes, commands, and status alerts.",
		note: "Pure-Go .tlog parser; GPS waypoints are sampled to keep timelines bounded while preserving full flight extrema and every status/command/mode event.",
	},
	model.ArtifactWindowsPCA: {
		label: "Windows 11 Program Compatibility Assistant (PCA)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Records GUI-initiated executable launch timestamps (PcaAppLaunchDic.txt) and compatibility, abnormal-exit, installer-failure, and blocked-driver events (PcaGeneralDb0/1.txt) in UTC.",
		note: "PcaAppLaunchDic.txt records the latest GUI execution time per path; PcaGeneralDb0/1.txt is an append-only compatibility event log with ProgramId and exit/block details.",
	},
	model.ArtifactBodyfile: {
		label: "Sleuth Kit Bodyfile (MACB timeline)", family: FamilyFileSystem, priority: PriorityHigh,
		why:  "Provides Unix epoch UTC filesystem metadata timestamps (atime, mtime, ctime, crtime), modes, UID/GID, inodes, and sizes exported by fls or UAC.",
		note: "Filesystem metadata only: records file MACB state as captured, not who created or executed the file. High-volume static OS package trees are bounded on large host timelines.",
	},
	model.ArtifactPHPErrorLog: {
		label: "PHP / WordPress debug & error log", family: FamilyLog, priority: PriorityHigh,
		why:  "Records backend PHP runtime warnings, fatal errors, and WordPress wpdb SQL error queries (including injected queries and hex-encoded literals) with PHP error_log timestamps.",
		note: "Multi-line entries such as wpdb SQL syntax errors are grouped into one record and printable 0x-hex SQL literals are decoded alongside the raw query.",
	},
	model.ArtifactUSBDevice: {
		label: "Windows USB & Mounted Volumes (Registry)", family: FamilyRegistry, priority: PriorityHigh,
		why:  "Records connected USB storage devices (USBSTOR/USB vendor, product, serial), volume mappings (MountedDevices), and per-user mounted volumes or network shares (MountPoints2).",
		note: "Registry key LastWrite reflects the latest key update, not every individual plug/unplug event; corroborate with SetupAPI, ShellBags, and LNK files.",
	},
	model.ArtifactRDPClientMRU: {
		label: "Windows Outbound RDP Client History (Registry)", family: FamilyRegistry, priority: PriorityHigh,
		why:  "Records outbound Remote Desktop destinations (Terminal Server Client\\Default MRU0..9) and saved username hints (Servers\\<host>\\UsernameHint) for lateral movement tracking.",
		note: "Key LastWrite dates the most recent entry in the MRU key rather than each individual historical connection.",
	},
	model.ArtifactRDPProfile: {
		label: "Windows RDP Connection Profile (.rdp)", family: FamilyNetwork, priority: PriorityHigh,
		why:  "Records saved Remote Desktop Connection targets (full address), usernames, display resolution (desktopwidth/desktopheight), and drive/clipboard redirection settings from Default.rdp and *.rdp files.",
		note: "Profile settings reflect saved client configuration (and the most recent mstsc.exe session for Default.rdp), not server-side logon confirmation.",
	},
	model.ArtifactWordWheelQuery: {
		label: "Windows Explorer Search History (WordWheelQuery)", family: FamilyRegistry, priority: PriorityMedium,
		why:  "Records user-typed Windows Explorer search terms in MRU order, exposing local file-hunting queries (e.g. passwords, credentials, VPN, backups).",
		note: "Only the MRU0 entry corresponds directly to the WordWheelQuery key LastWrite timestamp.",
	},
	model.ArtifactFeatureUsage: {
		label: "Windows 10/11 Explorer FeatureUsage (Registry)", family: FamilyExecution, priority: PriorityMedium,
		why:  "Records GUI application launch and focus-switch counts (AppSwitched, AppLaunch, ShowJumpView) in NTUSER.DAT as corroborating evidence of interactive execution.",
		note: "Provides cumulative interaction counts and key LastWrite rather than individual per-run timestamps.",
	},
	model.ArtifactWindowsWER: {
		label: "Windows Error Reporting (Report.wer)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Records application crashes and hangs with UTC EventTime, full executable path, faulting module, exception code, and loaded DLLs -- frequently surviving binary deletion.",
		note: "Proves a binary ran and crashed/faulted at the recorded UTC EventTime; does not prove whether a payload succeeded before crashing.",
	},
	model.ArtifactWindowsSetupAPI: {
		label: "Windows SetupAPI Device Install Log (setupapi.dev.log)", family: FamilyLog, priority: PriorityHigh,
		why:  "Records first-time USB and PnP hardware device installations with hardware VID/PID, serial numbers, and section start timestamps correlating directly with SYSTEM\\Enum\\USBSTOR.",
		note: "SetupAPI logs record host local wall-clock time; converted to UTC only when a host TimeBasis from the SYSTEM hive is present.",
	},
	model.ArtifactHostsFile: {
		label: "System Hosts File (hosts)", family: FamilyOther, priority: PriorityHigh,
		why:  "Records static local DNS overrides (drivers\\etc\\hosts or /etc/hosts) commonly abused to block security/update domains or hijack internal destinations.",
		note: "Static configuration snapshot without per-entry timestamps; file modification time is not treated as an edit instant.",
	},
	model.ArtifactWindowsBITSQmgr: {
		label: "Windows BITS Queue Database (qmgr.db / qmgr*.dat)", family: FamilyNetwork, priority: PriorityHigh,
		why:  "Records persistent BITS download/upload jobs, remote URLs, local destination paths, owner SIDs, and NotifyCmdLine persistence commands (T1197) even when BITS EVTX logs roll over.",
		note: "Reads ESE qmgr.db (including defunct unreclaimed rows) and legacy qmgr0/1.dat files read-only without replaying ESE transaction logs.",
	},
	model.ArtifactWindowsSearchIndex: {
		label: "Windows Search Index (Windows.edb / Windows-gather.db)", family: FamilyFileSystem, priority: PriorityMedium,
		why:  "Preserves indexed file paths, modification times, sizes, and text snippets (SystemIndex_PropertyStore / SystemIndex_Gthr) that frequently survive file deletion.",
		note: "Read-only bounded scan across Win7-10 ESE Windows.edb and Win11 SQLite Windows-gather.db/Windows.db; reflects indexed state at crawl time.",
	},
	model.ArtifactWindowsSYSVOLGPO: {
		label: "Active Directory SYSVOL GPO (Registry.pol / GptTmpl.inf / GPP XML)", family: FamilyOther, priority: PriorityHigh,
		why:  "Exposes domain-wide Group Policy persistence, privilege assignments, Defender/security overrides, logon/startup scripts, and MS14-025 GPP cpassword credentials.",
		note: "Static policy snapshot without per-entry edit timestamps; GPP cpassword values are flagged for presence and never decrypted or stored.",
	},
	model.ArtifactWindowsNTDSDit: {
		label: "Active Directory NTDS.dit (Read-Only Posture Audit)", family: FamilyOther, priority: PriorityCritical,
		why:  "Audits offline Active Directory principals for AS-REP Roasting (DONT_REQ_PREAUTH), Unconstrained Delegation, RBCD, sIDHistory, Shadow Credentials, privileged SPNs, and adminCount.",
		note: "Strictly read-only ESE datatable inspection via internal/ese; password hash columns (unicodePwd/dBCSPwd/supplementalCredentials) are never read or decrypted.",
	},
	model.ArtifactWindowsThumbcache: {
		label: "Windows Explorer Thumbcache (thumbcache_*.db)", family: FamilyMedia, priority: PriorityMedium,
		why:  "Preserves cached image thumbnail metadata, identifier strings, CRC-64 checksums, and SHA-256 digests (CMMM v20-v32) proving visual file presence even after deletion.",
		note: "Thumbcache entries carry no per-entry timestamps; correlates with Windows.edb/ShellBags via ThumbcacheID.",
	},
	model.ArtifactWindowsRDPBitmapCache: {
		label: "Windows RDP Bitmap Cache (Cache*.bin / bcache*.bmc)", family: FamilyNetwork, priority: PriorityMedium,
		why:  "Proves outbound Remote Desktop visual activity by cataloging cached 64x64 screen bitmap tiles (RDP8bmp / bcache) from mstsc.exe client profiles.",
		note: "Bitmap cache files carry no per-tile timestamps; tile counts, key hashes, and cache digests corroborate Terminal Server Client MRU history.",
	},
	model.ArtifactWindowsETL: {
		label: "Windows Event Trace Log (.etl)", family: FamilyEventLog, priority: PriorityHigh,
		why:  "Recovers ETW session headers and EVENT_RECORD metadata (UTC timestamps, PIDs, TIDs, Provider GUIDs, Event IDs) natively on Linux without Windows TDH APIs.",
		note: "Parses _WMI_BUFFER_HEADER and EVENT_HEADER records in bounded mode; provider-specific binary payloads remain raw.",
	},
	model.ArtifactRMMLog: {
		label: "RMM Remote Access Logs (AnyDesk / TeamViewer / ScreenConnect)", family: FamilyNetwork, priority: PriorityHigh,
		why:  "Captures remote operator IDs, source IPs, incoming/outgoing sessions, and file transfers from commonly abused Remote Monitoring & Management tools (MITRE T1219).",
		note: "Supports AnyDesk ad.trace/ad_svc.trace, TeamViewer Connections_incoming.txt/Logfile, and ScreenConnect session logs.",
	},
	model.ArtifactWindowsAppCompatSDB: {
		label: "Windows AppCompat Shim Database (.sdb)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Decodes binary Application Compatibility Shim Databases (sdbf) to expose custom executable shims, DLL injections, and patches installed for persistence (MITRE T1546.011).",
		note: "Flags custom non-OS .sdb databases while ignoring stock Windows AppPatch system databases (sysmain.sdb, drvmain.sdb, etc.).",
	},
	model.ArtifactZeekLog: {
		label: "Zeek (Bro) NSM Logs", family: FamilyNetwork, priority: PriorityCritical,
		why:  "Provides structured connection, DNS, HTTP, TLS/X.509, file transfer, SMB, Kerberos, NTLM, RDP, SSH, SMTP, FTP, DHCP, and Notice telemetry correlated by uid/fuid.",
		note: "Supports both Zeek ASCII TSV (#separator/#fields) and JSON Lines formats across all major protocol logs.",
	},
	model.ArtifactSuricataEVE: {
		label: "Suricata EVE JSON (eve.json)", family: FamilyNetwork, priority: PriorityCritical,
		why:  "Records IDS signature alerts, protocol anomalies, DNS, HTTP, TLS, flow summaries, SSH, SMB, Kerberos, RDP, and fileinfo metadata linked by flow_id.",
		note: "Streaming NDJSON parser verified by Suricata EVE schema fields so it never conflicts with Docker, MongoDB, or other JSON logs.",
	},
	model.ArtifactSquidLog: {
		label: "Squid Web Proxy Log (access.log)", family: FamilyNetwork, priority: PriorityHigh,
		why:  "Captures outbound HTTP/HTTPS proxy requests, CONNECT tunnels, response byte counts, MIME types, and authenticated proxy users for C2 and download triage.",
		note: "Parses Squid native 10-column access.log format verified strictly by epoch timestamp and Squid action/status syntax.",
	},
	model.ArtifactNetFlow: {
		label: "NetFlow / IPFIX / nfdump Flow Telemetry", family: FamilyNetwork, priority: PriorityHigh,
		why:  "Provides high-scale 5-tuple network flow summaries (byte/packet counts, TCP flags, durations) for C2 beaconing and data exfiltration analysis.",
		note: "Supports nfdump CSV/JSON exports as well as binary NetFlow v5, NetFlow v9 (RFC 3954), and IPFIX (RFC 7011) template/data streams.",
	},
	model.ArtifactPerimeterFirewall: {
		label: "Perimeter Firewall Logs (ASA / PAN-OS / FortiGate / pfSense)", family: FamilyNetwork, priority: PriorityHigh,
		why:  "Records perimeter allow/deny decisions, NAT translations, byte volumes, and NGFW threat/UTM alerts across enterprise network boundaries.",
		note: "Supports Cisco ASA (%ASA-*), Palo Alto PAN-OS TRAFFIC/THREAT CSV, Fortinet FortiGate key=value logs, and pfSense filterlog.",
	},
	model.ArtifactEDRFalconNest: {
		label: "EDR Quarantine Container (FalconComplete / Falcon Nest)", family: FamilyExecution, priority: PriorityHigh,
		why:  "Preserves attacker scripts, payloads, manifests (fcnest.json), and VPN/C2 configs collected into EDR quarantine archives even after remediation deletes them from disk.",
		note: "Read-only bounded in-memory decryption (AES-256-CBC) and zip inspection with secret redaction; never executes quarantined payloads or writes decrypted malware to disk.",
	},
	model.ArtifactSoftEtherConfig: {
		label: "SoftEther VPN Configuration (Cascade / C2 Bridge)", family: FamilyNetwork, priority: PriorityHigh,
		why:  "Records outbound Cascade bridge definitions, remote C2 hostnames/ports, virtual hubs, and server certificates used for persistent Layer-2/TLS covert tunneling.",
		note: "Configuration snapshot of SoftEther VPN Server/Bridge/Client settings; confirms configured Cascade endpoints rather than active traffic volume.",
	},
	model.ArtifactBrowserHistory: {
		label: "Browser history (Chromium / Firefox)", family: FamilyBrowser, priority: PriorityMedium,
		why: "Establishes what a user navigated to and when -- strong supporting evidence for delivery and download activity.",
	},
	// MEDIUM, and that is load-bearing rather than a shrug. Recommended()
	// selects supported artifacts of critical or high priority, so a
	// medium-priority cache entry is importable but never swept up
	// automatically. A single browser cache holds tens of thousands of
	// entry files; "Select recommended" pulling all of them in would make
	// the selection unusable, which is exactly what the evidence-
	// selection requirement warns against.
	// Label deliberately short. WHICH cache format an entry came from is
	// on every event and every raw record as cache_format_name; repeating
	// the four supported formats on every catalog row would crowd out
	// the thing the row exists to say.
	model.ArtifactBrowserCache: {
		label:  "Browser cache entry",
		family: FamilyBrowser, priority: PriorityMedium,
		why: "Shows resources the browser received and stored; corroborates activity but does not by itself establish user intent.",
	},
	// A cache CONTAINER: an index or map. Genuinely parsed -- entry
	// counts, cache size, a creation time -- so genuinely supported, and
	// carrying a Note because it is not an event source.
	model.ArtifactBrowserCacheIndex: {
		label:  "Browser cache container/index",
		family: FamilyBrowser, priority: PriorityMedium,
		why:  "Describes a cache as a whole -- entry count, size, creation time -- which dates and sizes the browsing evidence beside it.",
		note: "Container/index: parsed for the cache's own metadata (entry count, size, creation time). Not an event source -- the cached resources are in the associated entry files.",
	},
	// HIGH: a shortcut often preserves the only surviving description of
	// a file that has been deleted. The priority reflects that value and
	// does not change when a particular shortcut happens to omit an
	// optional structure -- a .lnk with no LinkInfo still carries a
	// target path and three timestamps.
	model.ArtifactLNK: {
		label: "Windows LNK shortcut", family: FamilyFileSystem, priority: PriorityHigh,
		why: "Preserves a referenced target's path, volume and timestamps, often after the target itself is gone.",
		note: "Shortcut metadata can preserve the referenced target path, volume information and target timestamps " +
			"even when the target is no longer present. LNK metadata alone does not prove execution.",
	},
	// MEDIUM, unchanged from when this was unsupported. Gaining a parser
	// does not change what an artifact is worth: the $R file is still
	// content whose identity lives in the paired $I record, and the $I
	// record is still the half that carries the forensic facts. What
	// changed is that the content can now be measured and hashed.
	// HIGH. A Jump List ties an application to the files a user reached
	// through it, with a per-entry access count and, for automatic
	// lists, the application's own last-access time -- application and
	// target attribution over a long history, which is squarely "highly
	// valuable for reconstructing user activity".
	model.ArtifactJumpListAutomatic: {
		label: "Windows Jump List (Automatic Destinations)", family: FamilyExecution, priority: PriorityHigh,
		why: "Ties an application to the files a user reached through it, with an access count and the application's own last-access time per item.",
		note: "Embedded shortcuts are decoded by the same parser that reads standalone .lnk files. A Jump List entry " +
			"shows that an application holds a reference to a target -- it is not proof the target was executed.",
	},
	model.ArtifactJumpListCustom: {
		label: "Windows Jump List (Custom Destinations)", family: FamilyExecution, priority: PriorityHigh,
		why: "An application's own task and pinned entries, tying it to the targets it offers or has been given.",
		note: "A different container from an Automatic Destinations list: concatenated shortcuts with no DestList, " +
			"so it records no access times, access counts or most-recently-used order.",
	},
	model.ArtifactRecycleBinContent: {
		// Kept distinct from "Recycle Bin" and named for what it is: the
		// $R half is SUPPORTING evidence for an $I record, produces no
		// events of its own, and must never read as a second kind of
		// deletion artifact.
		label: "Recycle Bin content ($R)", family: FamilyFileSystem, priority: PriorityMedium,
		why: "The deleted file's content. What it was and when it was deleted is in the paired $I record, not here.",
		note: "The recovered content of a deleted file. Its original path, name and deletion time are read from " +
			"the paired $I record; its size and SHA-256 are measured from this file. Produces no timeline events -- " +
			"the deletion itself is timestamped by the $I record.",
	},
	model.ArtifactRecycleBin: {
		// "Recycle Bin", not "Windows Recycle Bin $I metadata". This is the
		// label an analyst picks out of the Timeline's Artifact filter,
		// and it has to be the name they are looking for. The $I detail
		// belongs on the event -- where record_version, the paired $R
		// status and the original path already are -- not in a filter
		// option that then fails to match what anyone would search for.
		label: "Recycle Bin", family: FamilyFileSystem, priority: PriorityHigh,
		why: "Names a deleted file's original full path, its size and the moment of deletion -- deletion evidence with attribution.",
		note: "Recycle Bin metadata records the deleted file's original path, size and deletion time. " +
			"The $R file contains the deleted content when it is still available.",
	},
	model.ArtifactMFT: {
		label: "NTFS $MFT", family: FamilyFileSystem, priority: PriorityHigh,
		why: "A record for every file on the volume, with four timestamps each, including files that were deleted.",
	},
	model.ArtifactUsnJournal: {
		label: "NTFS $UsnJrnl change journal", family: FamilyFileSystem, priority: PriorityHigh,
		why: "A historical log of filesystem change, recovering creation and deletion the current $MFT no longer shows.",
	},
	// $LogFile is MEDIUM, not HIGH, and deliberately so. It is parsed
	// and validated, but it yields transaction metadata rather than
	// timeline events (see internal/parsers/logfile), so recommending it
	// as urgently as the $MFT or the journal would overstate what an
	// analyst gets from importing it.
	model.ArtifactLogFile: {
		label: "NTFS $LogFile transaction log", family: FamilyFileSystem, priority: PriorityMedium,
		why: "Transaction metadata that contextualises filesystem activity; it yields no timeline events of its own.",
	},
}

// ---------- recognition-only classes ----------
//
// Keyed by the model.Artifact* recognition constants that DISCOVERY
// assigns from a file's own bytes when no parser claimed it (see
// ingest.recognizeUnparsed). No parser produces these, and nothing here
// is ever Supported -- recognizing a file is not the same as being able
// to parse it.
//
// They exist because a browser cache is a small filesystem of its own.
// Rankings, payload blocks, journals, locks and raw bodies are not
// broken evidence and not parse failures: they are files whose useful
// metadata lives in the entry record that addresses them, or which carry
// no forensic metadata at all. One message for all of them would say
// nothing; these say which is which, in one line each.
//
// Priority follows what the file could yield, not what family it is in:
// auxiliary and bookkeeping files are LOW, an unknown file in a cache
// directory is LOW, and a recognized structure in an unsupported variant
// is MEDIUM because it may still hold recoverable data.
var recognizedTypeInfo = map[string]unsupportedRule{
	model.ArtifactWMIRepositoryCompanion: {label: "WMI repository companion", family: FamilyExecution, priority: PriorityHigh, why: "Required mapped/indexed provenance for a WMI repository snapshot.", reason: "Bundle companion, not an independently parsed repository. Admitted and hashed with its OBJECTS.DATA entry point.", notParsed: []string{"Standalone WMI mapping/index files"}},
	model.ArtifactBrowserCacheRankings: {
		label:     "Chromium blockfile auxiliary file",
		family:    FamilyBrowser,
		priority:  PriorityLow,
		why:       "Records use times but no cache key, so nothing in it can be attributed to a URL.",
		reason:    "Chromium blockfile auxiliary file (data_0). Ranking/index data is not independently parsed.",
		notParsed: []string{"Chromium blockfile rankings (data_0): use times, but no cache key"},
	},
	model.ArtifactBrowserCachePayload: {
		label:     "Chromium blockfile payload file",
		family:    FamilyBrowser,
		priority:  PriorityLow,
		why:       "Holds stream content only; the metadata describing it is in the entry record that addresses it.",
		reason:    "Chromium blockfile auxiliary payload file (data_2/data_3). Cache metadata is stored in the associated data_1 entry records.",
		notParsed: []string{"Chromium blockfile payload blocks (data_2 / data_3)"},
	},
	model.ArtifactBrowserCacheBody: {
		label:     "Chromium cached response body",
		family:    FamilyBrowser,
		priority:  PriorityLow,
		why:       "A response body with no key, time or headers -- the entry record that names it carries all of those.",
		reason:    "Cached response body (f_######). Its metadata is stored in the associated data_1 entry record.",
		notParsed: []string{"Cached response bodies (Tracefall reads cache metadata only)"},
	},
	model.ArtifactBrowserCacheAuxiliary: {
		label:    "Browser cache auxiliary file",
		family:   FamilyBrowser,
		priority: PriorityLow,
		why:      "Cache bookkeeping whose useful metadata lives in the entry records that address it.",
		reason:   "Browser-cache auxiliary file. Its metadata is stored in the associated cache entry records.",
		notParsed: []string{
			"Cache structures whose metadata lives in the entry records that address them",
		},
	},
	model.ArtifactBrowserCacheState: {
		label:    "Browser cache journal/state",
		family:   FamilyBrowser,
		priority: PriorityLow,
		why:      "A cache's own housekeeping. It records no cached resource and no user activity.",
		reason:   "Browser-cache journal/state file. No independently parsed cache-entry metadata.",
		notParsed: []string{
			"Cache journals, lock files and temporary indexes",
		},
	},
	model.ArtifactBrowserCacheVariant: {
		label:    "Browser cache unsupported format",
		family:   FamilyBrowser,
		priority: PriorityMedium,
		why:      "A cache structure Tracefall reads in a version it does not: it may still hold recoverable URLs and timestamps.",
		reason:   "Recognized browser-cache format, but this version or variant is not supported.",
		notParsed: []string{
			"Browser-cache structures in a version or state this build does not decode",
		},
	},
	model.ArtifactBrowserCacheUnknown: {
		label:    "Browser cache unknown",
		family:   FamilyBrowser,
		priority: PriorityLow,
		why:      "Unidentified, but inside a browser cache -- worth an analyst's glance even though nothing is known about it.",
		reason:   "File is located in a browser-cache directory, but its format could not be identified.",
		notParsed: []string{
			"Files in a browser cache whose format structural detection could not identify",
		},
	},
}

// ---------- recognized-but-unparsed artifact classes ----------
//
// These are the artifacts a DFIR analyst expects to find in a triage
// collection and would want to know about even though Tracefall has no
// parser for them. Each carries an honest reason.
//
// Matching is by path/filename only: these files are never opened during
// discovery, because discovery walks every file in a collection and must
// stay cheap. Content sniffing is reserved for the parsers that actually
// claim a file (see parsers.ContentDetector).

// browserParsedInstead is the browser evidence Tracefall DOES parse,
// attached to every unsupported browser classification so the gap is
// never mistaken for the whole family. Kept as one variable because
// these three rules must never drift apart from each other.
//
// This list describes internal/parsers/browserhistory and is not a
// promise of future support; nothing here adds a parser.
var browserParsedInstead = []string{
	"Chromium History (Chrome, Edge, Brave, Opera, Vivaldi)",
	"Firefox History (places.sqlite)",
	"Chromium Simple Cache entries (cache metadata)",
	"Chromium blockfile cache data_1 entries (cache metadata)",
	"Chromium blockfile cache index (container metadata)",
	"Firefox cache2 entries (cache metadata)",
	"Firefox cache1 _CACHE_00x_ entries (cache metadata)",
	"Firefox cache1 _CACHE_MAP_ (container metadata)",
}

type unsupportedRule struct {
	label    string
	family   Family
	priority Priority
	// why is the one-clause justification for priority, exactly as for a
	// supported class -- and written to the same standard, because an
	// unsupported artifact's priority is the more consequential of the
	// two: it is what tells an investigator what is being missed.
	why    string
	reason string
	// parsedInstead / notParsed populate the Capability fields of the
	// same name. See Capability for why the boundary is expressed as two
	// lists and not only as prose.
	parsedInstead []string
	notParsed     []string
	// match reports whether a lower-cased forward-slash relative path is
	// this artifact class.
	match func(lowerPath, lowerBase string) bool
}

// hasExt matches any of the given extensions. Variadic because several
// artifact classes are one class written with more than one suffix -- a
// crash dump is a crash dump whether it is .dmp, .mdmp or .hdmp.
func hasExt(exts ...string) func(string, string) bool {
	return func(_, base string) bool {
		for _, e := range exts {
			if strings.HasSuffix(base, e) {
				return true
			}
		}
		return false
	}
}

func baseIs(names ...string) func(string, string) bool {
	set := map[string]bool{}
	for _, n := range names {
		set[strings.ToLower(n)] = true
	}
	return func(_, base string) bool { return set[base] }
}

// matchBlockfileExternalBody matches a Chromium blockfile external body
// file: f_ followed by exactly six hexadecimal digits, and nothing else.
// The strict shape matters -- "f_report.txt" is not one.
func matchBlockfileExternalBody(p, base string) bool {
	if !browsercache.InCacheDirectory("/" + p) {
		return false
	}
	if len(base) != 8 || !strings.HasPrefix(base, "f_") {
		return false
	}
	for _, c := range base[2:] {
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') && !(c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// matchCacheHashIndex matches the cache indexes that store key hashes
// rather than keys. Confined to a cache directory so an unrelated file
// called "index" elsewhere in a collection is never claimed.
func matchCacheHashIndex(p, base string) bool {
	if !browsercache.InCacheDirectory("/" + p) {
		return false
	}
	switch base {
	case "index", "the-real-index", "index-dir":
		return true
	}
	return false
}

// matchCacheStateFile matches a cache's own bookkeeping files by their
// exact names, and only inside a cache directory. Exact names because
// these formats define them; confined to a cache directory because
// "journal" and "LOCK" are far too common to claim anywhere else.
func matchCacheStateFile(p, base string) bool {
	if !browsercache.InCacheDirectory("/" + p) {
		return false
	}
	switch base {
	case "lock", ".lock", "parent.lock", "journal", "index.log", "index.tmp",
		"temp-index", "index-dir", "context.tmp", "cache_dir_lock":
		return true
	}
	return false
}

// matchInCacheDirectory is the locator for the generic cache fallback.
func matchInCacheDirectory(p, _ string) bool {
	return browsercache.InCacheDirectory("/" + p)
}

// matchProcessDump matches a process memory dump by name. LSASS is
// called out because a dump of it is credential material, but any
// "<process>.dmp" under a dump-collection path is the same class of
// artifact.
func matchProcessDump(p, base string) bool {
	if strings.HasPrefix(base, "lsass") && strings.HasSuffix(base, ".dmp") {
		return true
	}
	return strings.HasSuffix(base, ".dmp") &&
		(strings.Contains(p, "/procdump/") || strings.Contains(p, "/dumps/") || strings.Contains(p, "/crashdumps/"))
}

// matchPowerShellTranscript matches PowerShell's session transcripts,
// which are named for their start time by the transcription policy.
func matchPowerShellTranscript(_, base string) bool {
	return strings.HasPrefix(base, "powershell_transcript") && strings.HasSuffix(base, ".txt")
}

// matchSetupAPILog matches the device-install logs that record when a
// removable device was first attached.
func matchSetupAPILog(_, base string) bool {
	return strings.HasPrefix(base, "setupapi.") && strings.HasSuffix(base, ".log")
}

// matchDefenderLog matches Microsoft Defender's detection and protection
// logs. Confined to a Defender path so an unrelated MPLog is not claimed.
func matchDefenderLog(p, base string) bool {
	if strings.Contains(p, "windows defender") || strings.Contains(p, "/defender/") {
		return strings.HasSuffix(base, ".log")
	}
	return strings.HasPrefix(base, "mplog-") && strings.HasSuffix(base, ".log")
}

// matchWebServerLog matches IIS/W3C extended log files, which are named
// u_exYYMMDD.log (or u_inYYMMDD / u_ncYYMMDD) or live under LogFiles.
func matchWebServerLog(p, base string) bool {
	if !strings.HasSuffix(base, ".log") {
		return false
	}
	for _, prefix := range []string{"u_ex", "u_in", "u_nc", "u_ev"} {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	return strings.Contains(p, "/inetpub/logs/") || strings.Contains(p, "/logfiles/w3svc")
}

// matchThumbcache matches the per-size thumbnail cache databases.
func matchThumbcache(_, base string) bool {
	return (strings.HasPrefix(base, "thumbcache_") || strings.HasPrefix(base, "iconcache_")) &&
		strings.HasSuffix(base, ".db")
}

// matchRDPCache matches the outbound RDP client's bitmap cache.
func matchRDPCache(p, base string) bool {
	if strings.HasPrefix(base, "bcache") && strings.HasSuffix(base, ".bmc") {
		return true
	}
	return strings.Contains(p, "/terminal server client/cache/") && strings.HasSuffix(base, ".bin")
}

// matchHostsFile matches the static name-resolution files, which have no
// extension and must therefore be anchored to their directory.
func matchHostsFile(p, base string) bool {
	if !strings.Contains(p, "/etc/") {
		return false
	}
	switch base {
	case "hosts", "lmhosts", "lmhosts.sam", "networks", "protocol", "services":
		return true
	}
	return false
}

func pathContains(fragments ...string) func(string, string) bool {
	return func(p, _ string) bool {
		for _, f := range fragments {
			if strings.Contains(p, f) {
				return true
			}
		}
		return false
	}
}

// unsupportedRules is ordered: the first match wins, so specific rules
// precede general ones.
var unsupportedRules = []unsupportedRule{
	// ---- credential and persistence stores ----
	//
	// CRITICAL by the level's own definition: an artifact that can carry
	// credentials or a persistence mechanism. That none of these has a
	// parser is exactly why their priority matters -- a HIGH or CRITICAL
	// row Tracefall cannot read is the most useful thing this screen can
	// tell an investigator.
	{
		label: "Process memory dump (LSASS or similar)", family: FamilyMemory, priority: PriorityCritical,
		why:    "A process memory dump of LSASS carries credential material directly; of any process, its decrypted runtime state.",
		reason: "Tracefall performs no memory analysis. The dump is cataloged and hashed, not read.",
		match:  matchProcessDump,
	},

	// ---- execution and user-activity artifacts ----
	{
		label: "SRUM database", family: FamilyExecution, priority: PriorityHigh,
		why:    "Per-application network and resource usage over 30-60 days: what ran, and how much data it moved.",
		reason: "A file named SRUDB.dat is read as the System Resource Usage Monitor database only when it starts with the ESE database header; this one does not, so it is not read.",
		match:  baseIs("srudb.dat"),
	},
	{
		// $MFT, $UsnJrnl and $LogFile are all PARSED now, so none of them
		// appears here. What remains are the NTFS metafiles Tracefall
		// genuinely does not read -- claiming them because the other
		// three work would be a fabricated capability.
		label: "NTFS volume metadata (other metafiles)", family: FamilyFileSystem, priority: PriorityMedium,
		why:    "Volume-level structures that contextualise filesystem evidence without recording activity of their own.",
		reason: "Tracefall reads the NTFS $MFT, $UsnJrnl change journal and $LogFile. The remaining NTFS metafiles -- $Secure (security descriptors), $Bitmap (cluster allocation), $Quota, $ObjId and $Reparse -- are separate structures with their own formats and are not parsed.",
		parsedInstead: []string{
			"NTFS $MFT (master file table) -- file metadata and MACB timestamps",
			"NTFS $UsnJrnl:$J change journal -- historical file change records",
			"NTFS $LogFile -- validated transaction metadata (no timeline events; see the notes)",
		},
		notParsed: []string{
			"$Secure (security descriptor store)",
			"$Bitmap (cluster allocation map)",
			"$Quota, $ObjId, $Reparse indexes",
			"$Boot, $BadClus, $Volume",
		},
		match: baseIs("$secure", "$bitmap", "$quota", "$objid", "$reparse", "$boot", "$badclus", "$volume"),
	},
	{
		label: "PowerShell transcript", family: FamilyPowerShell, priority: PriorityHigh,
		why:    "A verbatim record of a PowerShell session including command output, often surviving when the event log does not.",
		reason: "Tracefall reads PowerShell transcripts carrying a standard transcript header; this file did not match that header structure and was not read.",
		match:  matchPowerShellTranscript,
	},
	{
		label: "USB / device install log (SetupAPI)", family: FamilyLog, priority: PriorityHigh,
		why:    "First-connection times for removable devices, which is the primary evidence of data movement to external media.",
		reason: "Tracefall has no SetupAPI log parser.",
		match:  matchSetupAPILog,
	},
	{
		label: "Antimalware detection log", family: FamilyLog, priority: PriorityHigh,
		why:    "Detection and remediation history names malicious files and the time they were seen, often the earliest signal available.",
		reason: "Tracefall reads MpCmdRun.log and the detection and blocked-process lines of MPLog / MPDetection. This Defender text log is another kind (or is not named like those) and is not read.",
		match:  matchDefenderLog,
	},
	{
		label: "Web server log (IIS / W3C)", family: FamilyLog, priority: PriorityHigh,
		why:    "Records requests against a hosted service: the primary evidence for web exploitation and webshell activity.",
		reason: "Tracefall reads IIS site logs (u_ex*.log). This file is another kind of log kept under the same folders (an FTP site log or an HTTP.sys error log) or not an IIS site log, and is not read.",
		match:  matchWebServerLog,
	},
	{
		label: "Windows Search index (Windows.edb)", family: FamilyExecution, priority: PriorityMedium,
		why:    "Indexes file names, paths and content, including for files since deleted -- useful corroboration, rarely primary.",
		reason: "Windows.edb is an ESE database. Tracefall reads ESE databases but has no interpretation of the Windows Search tables yet.",
		match:  baseIs("windows.edb"),
	},
	{
		label: "Thumbnail cache", family: FamilyExecution, priority: PriorityMedium,
		why:    "Retains thumbnails of images and documents after the originals are deleted, evidencing that a file once existed.",
		reason: "Tracefall has no thumbcache parser.",
		match:  matchThumbcache,
	},
	{
		label: "RDP bitmap cache", family: FamilyExecution, priority: PriorityMedium,
		why:    "Fragments of what was displayed during an outbound RDP session; reconstructable but partial and labour-intensive.",
		reason: "Tracefall has no RDP bitmap cache parser.",
		match:  matchRDPCache,
	},
	{
		label: "Event trace log (.etl)", family: FamilyLog, priority: PriorityMedium,
		why:    "Kernel and provider tracing that can carry process and network detail, though rarely retained long enough to rely on.",
		reason: "Tracefall has no ETL parser.",
		match:  hasExt(".etl"),
	},
	{
		label: "Hosts / network configuration file", family: FamilyLog, priority: PriorityMedium,
		why:    "A modified hosts file redirects name resolution -- small, high-signal, and frequently altered by malware.",
		reason: "Tracefall does not parse static network configuration files.",
		match:  matchHostsFile,
	},
	{
		label: "Host firewall log", family: FamilyLog, priority: PriorityMedium,
		why:    "Allowed and dropped connections at the host, corroborating network activity seen elsewhere.",
		reason: "Tracefall reads Windows Defender Firewall W3C logs (pfirewall.log); this file did not match the W3C firewall header and was not read.",
		match:  baseIs("pfirewall.log", "pfirewall.log.old"),
	},
	{
		label: "Crash dump", family: FamilyMemory, priority: PriorityMedium,
		why:    "A snapshot of one process or the kernel at failure: can hold injected code, but is bounded and often unrelated.",
		reason: "Tracefall performs no memory analysis.",
		match:  hasExt(".dmp", ".mdmp", ".hdmp"),
	},

	// ---- browser artifacts ----
	//
	// Browser support is PARTIAL, and the old single rule ("Browser data
	// (unsupported format)") described the gap so vaguely that a file
	// landing in it read as "Tracefall does not do browsers". It does:
	// Chromium History and Firefox places.sqlite are parsed (see
	// internal/parsers/browserhistory).
	//
	// Split into one rule per artifact so each unsupported browser file
	// is named for what it actually is, and each carries the list of
	// browser artifacts that ARE parsed. An analyst looking at a
	// WebCacheV01.dat row can then see, on that row, that their Chrome
	// history is still covered.
	{
		label: "IE / Edge Legacy web cache (WebCacheV01.dat)", family: FamilyBrowser, priority: PriorityMedium,
		why:           "Holds Internet Explorer and Edge Legacy browsing history -- the same class of evidence as any other browser history.",
		reason:        "A WebCacheV01.dat is read when it is an ESE database; this file is not (or is the old index.dat format), so IE history is not extracted.",
		parsedInstead: browserParsedInstead,
		notParsed:     []string{"Internet Explorer index.dat (legacy history format)"},
		match:         baseIs("webcachev01.dat", "index.dat"),
	},
	{
		label: "Browser cookie store", family: FamilyBrowser, priority: PriorityMedium,
		why:           "Evidences authenticated sessions and site contact; supports user activity without establishing it.",
		reason:        "Tracefall has no cookie-store parser. Cookies are not extracted from any browser.",
		parsedInstead: browserParsedInstead,
		notParsed:     []string{"Browser cookie stores"},
		match:         baseIs("cookies.sqlite", "cookies"),
	},
	{
		// The path-only cache rules.
		//
		// These are the LAST resort for a cache file: discovery already
		// recognized what it could from the bytes (see
		// recognizedTypeInfo), so a file reaching here either was not
		// read at discovery time -- a catalog written by an older build
		// -- or carries no signature at all. Each still says which kind
		// of cache file it is rather than sharing one message.
		//
		// Note the priorities: none of these is MEDIUM by default.
		// Auxiliary and bookkeeping files hold no independently useful
		// metadata by design, and saying so at LOW keeps them out of an
		// analyst's way without hiding them.
		label:  "Browser cache auxiliary file",
		family: FamilyBrowser, priority: PriorityLow,
		why:           "Cache bookkeeping whose useful metadata lives in the entry records that address it.",
		reason:        "Cached response body (f_######). Its metadata is stored in the associated data_1 entry record.",
		parsedInstead: browserParsedInstead,
		notParsed:     []string{"Cached response bodies (Tracefall reads cache metadata only)"},
		match:         matchBlockfileExternalBody,
	},
	{
		label:  "Browser cache hash index",
		family: FamilyBrowser, priority: PriorityLow,
		why:           "Stores key hashes rather than keys, so it names no URL; the entry files it points at carry the evidence.",
		reason:        "Cache index of key hashes, not keys, so it names no URL. The entry files it points at are parsed.",
		parsedInstead: browserParsedInstead,
		notParsed: []string{
			"Chromium Simple Cache index / index-dir/the-real-index (key hashes and last-used times)",
			"Firefox cache2 index (SHA-1 key hashes)",
		},
		match: matchCacheHashIndex,
	},
	{
		label:  "Browser cache journal/state",
		family: FamilyBrowser, priority: PriorityLow,
		why:           "A cache's own housekeeping. It records no cached resource and no user activity.",
		reason:        "Browser-cache journal/state file. No independently parsed cache-entry metadata.",
		parsedInstead: browserParsedInstead,
		notParsed:     []string{"Cache journals, lock files and temporary indexes"},
		match:         matchCacheStateFile,
	},
	{
		// The generic fallback, and ONLY the generic fallback: a file in
		// a cache directory whose format nothing could identify. LOW,
		// not medium -- an unidentified file is not a promise of value.
		label:  "Browser cache unknown",
		family: FamilyBrowser, priority: PriorityLow,
		why:           "Unidentified, but inside a browser cache -- worth a glance even though nothing is established about it.",
		reason:        "File is located in a browser-cache directory, but its format could not be identified.",
		parsedInstead: browserParsedInstead,
		notParsed:     []string{"Files in a browser cache whose format structural detection could not identify"},
		match:         matchInCacheDirectory,
	},
	{
		// Split from the single "memory image" rule: a full capture and
		// a page file are not the same evidence. hiberfil/memory.dmp are
		// a complete snapshot of running state; pagefile/swapfile are
		// fragments of it -- valuable, but partial and unstructured.
		label: "Memory image (full capture)", family: FamilyMemory, priority: PriorityCritical,
		why:    "A complete snapshot of running state: injected code, decrypted payloads, network state and credential material.",
		reason: "Tracefall performs no memory analysis.",
		match:  baseIs("hiberfil.sys", "memory.dmp", "memory.raw", "winpmem.raw"),
	},
	{
		label: "Page / swap file", family: FamilyMemory, priority: PriorityHigh,
		why:    "Fragments of process memory paged to disk: often recoverable strings and payloads, but partial and unstructured.",
		reason: "Tracefall performs no memory analysis.",
		match:  baseIs("pagefile.sys", "swapfile.sys"),
	},
	{
		label: "Windows Error Report", family: FamilyLog, priority: PriorityLow,
		why:    "Crash telemetry naming a process and its modules: corroborates execution already evidenced elsewhere.",
		reason: "Crash telemetry. Tracefall has no WER parser.",
		match:  hasExt(".wer"),
	},
	{
		// CRITICAL, matching EVTX. A pre-Vista .evt holds the same
		// evidence in an older container: on a system that writes them,
		// it IS the event log. This was MEDIUM, which tracked the
		// missing parser rather than the artifact -- the one thing a
		// priority must never do.
		label: "Event Log (legacy .evt)", family: FamilyEventLog, priority: PriorityCritical,
		why:    "The same account of logons, service installs and process activity that EVTX carries, in the pre-Vista container.",
		reason: "Tracefall parses the modern EVTX format only, not the pre-Vista .evt format.",
		match:  hasExt(".evt"),
	},
	{
		label: "Log file", family: FamilyLog, priority: PriorityLow,
		why:    "Application-specific text whose value depends entirely on the application; records no general investigative fact.",
		reason: "Plain-text logs are not parsed; their format is application-specific.",
		match:  hasExt(".log"),
	},
	{
		label: "CSV (unrecognized tool output)", family: FamilyOther, priority: PriorityMedium,
		why:    "Tool output that may hold processed forensic data, but of unknown provenance and structure.",
		reason: "This CSV does not match the naming convention of any EZ Tools output Tracefall parses (EvtxECmd, PECmd, RECmd).",
		match:  hasExt(".csv"),
	},
	{
		label: "XML (not a Scheduled Task)", family: FamilyOther, priority: PriorityLow,
		why:    "Configuration or data serialization; carries no activity record of its own.",
		reason: "Only Task Scheduler XML collected under a Tasks directory is parsed.",
		match:  hasExt(".xml"),
	},
	{
		label: "Documentation / notes", family: FamilyOther, priority: PriorityLow,
		why:    "Human-written text about the collection, not evidence the system produced.",
		reason: "Not forensic evidence.",
		match: func(_, base string) bool {
			return hasExt(".md")("", base) || hasExt(".txt")("", base) || hasExt(".rtf")("", base)
		},
	},
}

// unknownCapability is what a file matching no rule gets: honest about
// being unrecognized rather than guessing.
var unknownCapability = Capability{
	Label:       "Unrecognized",
	Family:      FamilyOther,
	FamilyLabel: FamilyLabels[FamilyOther],
	// UNKNOWN, deliberately, and never LOW. Calling an unidentified file
	// "limited forensic value" asserts something nobody established --
	// the file might be the most important thing in the collection. The
	// honest answer is that its class was not determined, which is what
	// this priority says and what sorts it last without dismissing it.
	Priority:       PriorityUnknown,
	PriorityReason: "Not classified: this file matched no artifact rule, so no forensic value has been assessed either way.",
	Supported:      false,
	Recognized:     false,
	Reason:         "Tracefall does not recognize this file as a known forensic artifact.",
}

// Registry answers capability questions for one build of Tracefall.
type Registry struct {
	// byType maps an artifact type produced by a real parser to its
	// capability. Built from the parser registry, so it is exactly the
	// set of things this binary can parse.
	byType map[string]Capability
	all    []Capability
}

// NewRegistry derives the capability registry from the live parser
// registry. Pass ingest.Registry().
func NewRegistry(registered []parsers.ArtifactParser) *Registry {
	r := &Registry{byType: map[string]Capability{}}

	// Two passes. The first registers each parser's own FILE artifact
	// type; the second adds the types its EVENTS carry (see
	// parsers.EventArtifactTypeSource). File types are registered first
	// so a parser that both reads a file type and emits it as an event
	// type keeps the file-level registration, which names the parser
	// that actually claims the file.
	for _, p := range registered {
		at := p.ArtifactType()
		if _, seen := r.byType[at]; seen {
			// Two parsers producing the same artifact type (e.g. the
			// EvtxECmd CSV parser and the native .evtx parser both
			// produce windows_event_log) is normal and intended -- the
			// capability describes the TYPE, so the first registration
			// wins and the type is listed once.
			continue
		}
		info, ok := supportedTypeInfo[at]
		if !ok {
			// A parser whose artifact type has no metadata entry still
			// works; it just displays generically. Better than omitting
			// a supported artifact from the registry entirely.
			info = typeInfo{label: humanize(at), family: FamilyOther, priority: PriorityMedium}
		}
		r.byType[at] = Capability{
			ArtifactType:   at,
			Label:          info.label,
			Family:         info.family,
			FamilyLabel:    FamilyLabels[info.family],
			Priority:       info.priority,
			Supported:      true,
			Recognized:     true,
			Parser:         p.Name(),
			PriorityReason: info.why,
			Note:           info.note,
		}
	}

	for _, p := range registered {
		src, ok := p.(parsers.EventArtifactTypeSource)
		if !ok {
			continue
		}
		for _, at := range src.EventArtifactTypes() {
			if _, seen := r.byType[at]; seen {
				continue
			}
			info, ok := supportedTypeInfo[at]
			if !ok {
				info = typeInfo{label: humanize(at), family: FamilyOther, priority: PriorityMedium}
			}
			r.byType[at] = Capability{
				ArtifactType:   at,
				Label:          info.label,
				Family:         info.family,
				FamilyLabel:    FamilyLabels[info.family],
				Priority:       info.priority,
				Supported:      true,
				Recognized:     true,
				Parser:         p.Name(),
				PriorityReason: info.why,
				Note:           info.note,
			}
		}
	}

	for _, c := range r.byType {
		r.all = append(r.all, c)
	}
	// Deterministic order: priority first, then label.
	sort.Slice(r.all, func(i, j int) bool {
		if a, b := r.all[i].Priority.Rank(), r.all[j].Priority.Rank(); a != b {
			return a < b
		}
		return r.all[i].Label < r.all[j].Label
	})
	return r
}

// Supported returns every artifact class this build can actually parse.
func (r *Registry) Supported() []Capability {
	out := make([]Capability, len(r.all))
	copy(out, r.all)
	return out
}

// Unsupported returns the recognized-but-unparsed artifact classes, in
// priority order. Useful on its own as documentation of the gaps.
func (r *Registry) Unsupported() []Capability {
	out := make([]Capability, 0, len(unsupportedRules))
	for _, rule := range unsupportedRules {
		out = append(out, Capability{
			Label:          rule.label,
			Family:         rule.family,
			FamilyLabel:    FamilyLabels[rule.family],
			Priority:       rule.priority,
			PriorityReason: rule.why,
			Supported:      false,
			Recognized:     true,
			Reason:         rule.reason,
			ParsedInstead:  rule.parsedInstead,
			NotParsed:      rule.notParsed,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Priority.Rank() < out[j].Priority.Rank() })
	return out
}

// Classify answers "what is this file, and how much should I care?" for
// one discovered file.
//
// artifactType is what discovery already determined (non-empty exactly
// when a parser claimed the file). When it is set, the answer comes from
// the parser registry -- the authoritative source. When it is empty, the
// path is matched against the recognized-but-unparsed rules so the file
// still gets a type, a priority and a reason instead of being an
// anonymous row in a list of seven thousand.
func (r *Registry) Classify(relPath, artifactType string) Capability {
	if artifactType == model.ArtifactFilesystemNonregular {
		return Capability{ArtifactType: artifactType, Label: "Nonregular filesystem entry", Family: FamilyOther, FamilyLabel: FamilyLabels[FamilyOther], Priority: PriorityUnknown, PriorityReason: "Target content was not examined; forensic value is not established.", Recognized: true, Reason: "Symbolic link or special entry retained in inventory, not followed, sniffed, hashed or parsed."}
	}
	if artifactType != "" {
		if c, ok := r.byType[artifactType]; ok {
			return c
		}
		// A recognition assigned by discovery from the file's own bytes.
		// Recognized, never Supported -- see recognizedTypeInfo.
		if rule, ok := recognizedTypeInfo[artifactType]; ok {
			return Capability{
				Label:          rule.label,
				Family:         rule.family,
				FamilyLabel:    FamilyLabels[rule.family],
				Priority:       rule.priority,
				PriorityReason: rule.why,
				Supported:      false,
				Recognized:     artifactType != model.ArtifactBrowserCacheUnknown,
				Reason:         rule.reason,
				ParsedInstead:  browserParsedInstead,
				NotParsed:      rule.notParsed,
			}
		}
		// An artifact type from an older collection whose parser no
		// longer exists in this build. Report it honestly rather than
		// claiming support that is gone.
		return Capability{
			ArtifactType: artifactType,
			Label:        humanize(artifactType),
			Family:       FamilyOther,
			FamilyLabel:  FamilyLabels[FamilyOther],
			Priority:     PriorityMedium,
			Supported:    false,
			Recognized:   true,
			Reason:       "This evidence was cataloged by a version of Tracefall that had a parser for it; this build does not.",
		}
	}

	lower := strings.ToLower(strings.ReplaceAll(relPath, `\`, "/"))
	base := path.Base(lower)
	for _, rule := range unsupportedRules {
		if rule.match(lower, base) {
			return Capability{
				Label:          rule.label,
				Family:         rule.family,
				FamilyLabel:    FamilyLabels[rule.family],
				Priority:       rule.priority,
				PriorityReason: rule.why,
				Supported:      false,
				Recognized:     true,
				Reason:         rule.reason,
				ParsedInstead:  rule.parsedInstead,
				NotParsed:      rule.notParsed,
			}
		}
	}
	return unknownCapability
}

// humanize turns an artifact type constant into a readable label as a
// last resort ("windows_event_log" -> "Windows Event Log").
func humanize(s string) string {
	if s == "" {
		return "Unrecognized"
	}
	parts := strings.Split(s, "_")
	for i, p := range parts {
		if p == "" {
			continue
		}
		parts[i] = strings.ToUpper(p[:1]) + p[1:]
	}
	return strings.Join(parts, " ")
}
