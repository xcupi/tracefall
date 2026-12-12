// Package model defines Tracefall's core domain types shared across every
// layer of the pipeline: ingestion, parsers, normalization, detection,
// correlation, ATT&CK mapping, storage, and the API. Keeping these types in
// one dependency-free package is what lets parsers stay ignorant of
// detection logic and the UI stay ignorant of forensic analysis.
package model

import "time"

// Case is an investigation container. All ingested evidence, events,
// findings, and correlations are scoped to exactly one case.
//
// Case carries TWO independent status-like concepts, deliberately kept
// as separate fields rather than folded into one -- see Phase 6's
// docs/analyst-workflow.md for the full rationale:
//
//   - Status is the ANALYSIS lifecycle (created/ingested/analyzed --
//     unchanged since Phase 1): does the case's current evidence set
//     have up-to-date detection/correlation results?
//   - CaseStatus is the analyst's own INVESTIGATIVE workflow state
//     (open/investigating/contained/closed, added in Phase 6): where is
//     the human investigator in handling this case? This is never set
//     or changed by the deterministic engine -- only ever by an analyst
//     action (or CreateCase's default).
//
// A case can be "analyzed" (engine ran successfully) while its
// CaseStatus is "open" (analyst hasn't started working it yet), or
// "ingested" (evidence changed, stale) while CaseStatus is "closed".
// The two are never conflated.
//
// Phase 13 gave CaseStatus teeth: it now governs whether the case's
// EVIDENCE may still be changed. Adding evidence to a contained or
// closed case used to be permitted; it no longer is (see
// EvidenceMutable). Reading, analysing, exporting and investigating a
// locked case all remain fully available -- immutability of the evidence
// set and readability of the investigation are separate concerns.
type Case struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Status      string    `json:"status"` // created | ingested | analyzed -- see doc comment above
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`

	// AnalyzedAt is when AnalyzeCase last completed successfully for
	// this case (nil if never analyzed) -- distinct from UpdatedAt
	// (touched by ANY case change, including a pure metadata edit that
	// has nothing to do with analysis) and from CreatedAt. This is what
	// lets the UI show "analyzed 3 collections / 42 events ago at 14:02
	// UTC" precisely, and what distinguishes "never analyzed" from
	// "analyzed before, now stale" even though both currently show
	// Status == ingested.
	//
	// A *time.Time, not time.Time: encoding/json's `omitempty` does NOT
	// treat a zero-valued time.Time (0001-01-01T00:00:00Z) as "empty" --
	// omitempty's emptiness check is reflect.Value.IsZero-adjacent for
	// basic kinds only, and a struct is never considered empty by it. A
	// plain time.Time field here would have serialized the zero value
	// literally instead of omitting it, which is exactly the bug this
	// pointer avoids.
	AnalyzedAt *time.Time `json:"analyzed_at,omitempty"`

	// CaseStatus is the analyst's investigative workflow state -- see
	// the CaseWorkflow* constants. Defaults to CaseWorkflowOpen on
	// creation; changed only by an explicit analyst action
	// (Service.UpdateCaseMetadata), never by analysis.
	CaseStatus string `json:"case_status"`
	// Priority is the analyst's own triage priority -- see the
	// CasePriority* constants. Purely descriptive; nothing in the
	// deterministic engine reads or sets it.
	Priority string `json:"priority"`
}

// Case status values. Status reflects the case's evidence set as a
// whole, not any single collection: it moves to Ingested every time a
// new Collection finishes ingesting (including the first), and to
// Analyzed once analysis has run against the current full evidence set.
// Adding another collection after Analyzed moves it back to Ingested --
// a signal that the analysis is now stale and should be re-run.
const (
	CaseStatusCreated  = "created"
	CaseStatusIngested = "ingested"
	CaseStatusAnalyzed = "analyzed"
)

// EvidenceMutable reports whether a case's collected evidence may still
// be added to, imported, or deleted.
//
// The lifecycle divides in two at CONTAINMENT, which is the point an
// investigator declares the evidence set complete:
//
//	open, investigating -> evidence is still being gathered: mutable
//	contained, closed   -> the evidence set is settled: immutable
//
// This is deliberately NOT a statement about the investigation. A
// contained or closed case stays fully readable, analysable, exportable
// and investigable; only the SET OF COLLECTED EVIDENCE is frozen. An
// unknown status is treated as immutable, so a value this build does not
// recognize fails closed rather than silently permitting a mutation.
func EvidenceMutable(caseStatus string) bool {
	return caseStatus == CaseWorkflowOpen || caseStatus == CaseWorkflowInvestigating
}

// PriorityEditable reports whether a case's analyst triage priority may
// still be changed.
//
// Priority has a DIFFERENT lifecycle from evidence: it stays editable
// through containment, because triage urgency is a judgement about the
// investigation rather than a property of the evidence, and an
// investigator may well re-rank a contained case while writing it up.
// Only closing the case freezes it.
func PriorityEditable(caseStatus string) bool {
	return caseStatus != CaseWorkflowClosed
}

// CaseWorkflow* are Case.CaseStatus's values (Phase 6) -- the analyst's
// own investigative-progress state, entirely independent of Status
// above. A small, fixed set matching how a human triage workflow
// actually progresses; Tracefall never infers or auto-transitions these
// from evidence/analysis activity.
const (
	CaseWorkflowOpen          = "open"
	CaseWorkflowInvestigating = "investigating"
	CaseWorkflowContained     = "contained"
	CaseWorkflowClosed        = "closed"
)

// CasePriority* are Case.Priority's values (Phase 6) -- an analyst's own
// triage priority, purely descriptive.
const (
	CasePriorityLow      = "low"
	CasePriorityMedium   = "medium"
	CasePriorityHigh     = "high"
	CasePriorityCritical = "critical"
)

// Collection is one independent evidence-gathering event ingested into a
// case -- e.g. one KAPE ZIP uploaded at a point in time, or one
// local-path ingest. A Case can contain many Collections (INC-001 might
// have a morning triage, an afternoon follow-up triage, and evidence
// added later in the investigation); Tracefall's timeline, findings, and
// correlations always operate across every Collection in the case, never
// just the most recent one. See docs/data-model.md.
// TimeZoneBasis is the host time zone a collection's SYSTEM hive records. It
// is one fixed offset (UTC = local + ActiveBiasMinutes); daylight-saving
// changes are not applied. Recorded is false when the hive lacks it, and
// Reason says why.
type TimeZoneBasis struct {
	Recorded          bool   `json:"recorded"`
	KeyName           string `json:"key_name,omitempty"`
	ActiveBiasMinutes int    `json:"active_bias_minutes"`
	ValueUsed         string `json:"value_used,omitempty"`
	ControlSet        string `json:"control_set,omitempty"`
	Source            string `json:"source,omitempty"`
	Reason            string `json:"reason,omitempty"`
}

type Collection struct {
	ID               string    `json:"collection_id"`
	CaseID           string    `json:"case_id"`
	CreatedAt        time.Time `json:"created_at"`
	SourceType       string    `json:"source_type"`
	OriginalFilename string    `json:"original_filename,omitempty"` // uploaded ZIP's filename, or the given local path
	ArchiveHash      string    `json:"archive_hash,omitempty"`      // SHA-256 of the uploaded archive, or a deterministic content fingerprint for local-path ingest; used to reject duplicate evidence within a case
	// IntegritySHA512 is the SHA-512 of the ORIGINAL evidence object, for
	// forensic integrity rather than for deduplication: the exact
	// uploaded bytes for a ZIP or AD1, or the deterministic content
	// fingerprint defined in docs/evidence-integrity.md for a local
	// directory. It is computed before anything is extracted or
	// transformed, and is immutable once the collection exists.
	//
	// Deliberately SEPARATE from ArchiveHash: that one is load-bearing
	// for duplicate detection (see idx_collections_case_archive_hash) and
	// changing its algorithm would change which evidence counts as a
	// duplicate. This field adds integrity evidence without touching that.
	IntegritySHA512      string `json:"integrity_sha512,omitempty"`
	EvidenceDirectory    string `json:"evidence_directory"` // where this collection's extracted evidence lives on disk
	IngestionStatus      string `json:"ingestion_status"`
	FileCount            int    `json:"file_count"`             // active (non-deleted) files discovered, supported + unsupported
	SupportedFileCount   int    `json:"supported_file_count"`   // of those, how many a parser recognizes (available to import, whether or not yet imported)
	UnsupportedFileCount int    `json:"unsupported_file_count"` // of those, how many no parser recognizes
	ImportedFileCount    int    `json:"imported_file_count"`    // of the supported files, how many have actually been imported
	ParsedEventCount     int    `json:"parsed_event_count"`     // total events produced by imported files
	// TimeZone is the host time zone recorded by this collection's SYSTEM
	// hive, resolved at import. Zero until then; see internal/api.
	TimeZone TimeZoneBasis `json:"time_zone"`
}

// Collection source types.
const (
	SourceTypeUpload    = "kape_upload" // browser-uploaded ZIP
	SourceTypeLocalPath = "local_path"  // ingested from a directory already on disk
	SourceTypeLegacy    = "legacy"      // synthesized for evidence ingested before collections existed (see internal/store/migrate.go)
	// SourceTypeAD1 is an AccessData Logical Image (AD1) forensic
	// container -- see internal/ad1 and docs/ad1-ingestion.md. Unlike
	// the other source types above, this describes the CONTAINER FORMAT,
	// not how it arrived (an AD1 can reach Tracefall via browser upload
	// or local-path ingest identically -- see docs/ad1-ingestion.md's
	// "Why SourceType is format, not delivery mechanism" section for why
	// that distinction stops being meaningful for AD1 and isn't tracked
	// separately).
	SourceTypeAD1 = "ad1_image"
	// SourceTypeDiskImage is a whole-disk or whole-volume forensic image
	// (raw/dd or E01/EWF) holding NTFS file systems. Like an AD1, it is
	// cataloged without extracting anything; the artifacts the analyst
	// selects are read out of the image at import time. The collection's
	// ArchiveHash covers the container file(s) exactly as received.
	SourceTypeDiskImage = "disk_image"
	// SourceTypeMemoryImage is a Windows memory image analysed with
	// Volatility 3 in a sandbox. Like the other container types, nothing
	// is derived at discovery beyond identifying the image; the analysis
	// itself runs at import. The collection's ArchiveHash covers the
	// image file exactly as received.
	SourceTypeMemoryImage = "memory_image"
)

// Collection ingestion status values.
const (
	CollectionStatusPending  = "pending"
	CollectionStatusIngested = "ingested"
	// CollectionStatusFailed is LEGACY and is never written any more.
	// Discovery used to create a collection before cataloging it and
	// mark it "failed" if cataloging then failed, leaving a permanent
	// zero-file collection that was not evidence and could never become
	// evidence. Discovery is now atomic (see
	// internal/store.Store.CreateCollectionWithSourceFiles): a failed
	// discovery creates nothing. The constant remains because databases
	// written by earlier versions still contain such rows -- they are
	// read, rendered as a clearly-labelled dead end, and deliberately
	// never advanced to "ingested" (see Service.recomputeCollectionCounts).
	CollectionStatusFailed = "failed"
)

// SourceFile is one individual evidence file discovered inside a
// collection -- the unit an investigator now selects, imports, inspects,
// and deletes independently (see docs/data-model.md's "Evidence file
// model" section). This is the first link in the provenance chain:
// Finding -> Event -> SourceFile.
//
// A file's life cycle is discovery, then (optionally) import:
// upload/path-ingest catalogs every file in the package as a SourceFile
// row the moment it's discovered -- before anything is parsed -- with
// ImportStatus SourceFileDiscovered (or SourceFileUnsupported /
// SourceFileDuplicate if it's not something an investigator can choose
// to import). Only once an investigator selects specific discovered
// files and imports them does a file gain events and move to
// SourceFileImported (or SourceFileFailed if parsing itself failed).
type SourceFile struct {
	ID               string `json:"id"`
	CaseID           string `json:"case_id"`
	CollectionID     string `json:"collection_id"`
	OriginalFilename string `json:"original_filename"` // basename as it appeared in the package
	Path             string `json:"path"`              // path relative to the collection's evidence root
	ArtifactType     string `json:"artifact_type,omitempty"`
	Parser           string `json:"parser,omitempty"` // parser name@version that would/did handle this file
	Supported        bool   `json:"supported"`        // a parser was detected for this file, whether or not it has been imported
	SizeBytes        int64  `json:"size_bytes"`
	SHA256           string `json:"sha256"` // Tracefall's own SHA-256, computed once the file is actually imported (see EmbeddedHash for what's known before that)
	// EmbeddedHash is a hash the SOURCE CONTAINER reported for this file
	// -- currently only populated for SourceTypeAD1 (from FTK Imager's
	// own MD5/SHA1 acquisition-time hashing, when it was enabled),
	// format "algo:hexdigest" (e.g. "sha1:abcd..."), empty if unknown.
	// This is a hash Tracefall *observed being claimed*, not one it
	// independently verified -- kept in its own field, never merged into
	// SHA256, so the UI can show both side by side and an investigator
	// can tell which is which. See docs/ad1-ingestion.md.
	EmbeddedHash  string         `json:"embedded_hash,omitempty"`
	ImportStatus  string         `json:"import_status"`
	EventCount    int            `json:"event_count"` // 0 until imported
	ParseCoverage *ParseCoverage `json:"parse_coverage,omitempty"`
	DiscoveredAt  time.Time      `json:"discovered_at"`
	ImportedAt    *time.Time     `json:"imported_at,omitempty"`
	DeletedAt     *time.Time     `json:"deleted_at,omitempty"` // soft-delete marker; nil while the file is active evidence
}

// SourceFile import status values -- see SourceFile's doc comment for
// the life cycle these form.
const (
	SourceFileDiscovered  = "discovered"  // cataloged, supported, not yet selected for import
	SourceFileImported    = "imported"    // selected and successfully parsed into events
	SourceFileUnsupported = "unsupported" // cataloged, but no parser recognizes it -- cannot be imported
	SourceFileDuplicate   = "duplicate"   // cataloged, but its content (by SHA-256) already exists elsewhere in this same collection -- cannot be imported (a different collection may legitimately re-observe the same file; see docs/data-model.md)
	SourceFileFailed      = "failed"      // selected for import, but its parser returned an error
	SourceFileImporting   = "importing"   // segmented admission in progress: bounded segments are committed but are NOT evidence until finalized (store.srcVisible hides them from every reader)
)

// Artifact types recognized in Phase 1. New artifact types are added here
// and in internal/ingest's detector table -- nothing else needs to change.
const (
	// ArtifactFilesystemNonregular is inventory only: links/devices/pipes are
	// never opened, sniffed, hashed or admitted as regular source contents.
	ArtifactFilesystemNonregular = "filesystem_nonregular_entry"
	ArtifactWindowsEventLog      = "windows_event_log" // EvtxECmd CSV output
	ArtifactPrefetch             = "prefetch"          // PECmd CSV output
	ArtifactRegistryRunKey       = "registry_run_key"  // RECmd batch CSV output
	// ArtifactRegistryHive is a raw REGF hive read natively
	// (internal/parsers/registry). Deliberately distinct from
	// ArtifactRegistryRunKey: artifact type is part of an event's
	// identity (see Event.ComputeDedupHash), so a hive snapshot and a
	// RECmd CSV export of that same hive stay separately attributable
	// rather than silently collapsing into one another.
	ArtifactRegistryHive = "registry_hive"
	// ArtifactPowerShellHistory is a PowerShell ConsoleHost_history.txt
	// file. It records commands in order but NO timestamps, which is why
	// events from it carry a zero Timestamp -- see
	// docs/evidence-triage.md and Event.ComputeDedupHash's zero-time rule.
	ArtifactPowerShellHistory = "powershell_history"
	// ArtifactBashHistory is a POSIX shell history file (~/.bash_history).
	// Entries carry a timestamp only when the shell was run with
	// HISTTIMEFORMAT, which writes a "#<epoch>" line before each command;
	// otherwise the file records no time and events are undated.
	ArtifactBashHistory = "bash_history"
	// ArtifactWtmp is the utmp-format login record file (/var/log/wtmp).
	// Each record has an epoch timestamp, a session type and a user.
	ArtifactWtmp = "wtmp"
	// ArtifactAuthLog is the syslog-style authentication log
	// (/var/log/auth.log). Lines carry no year, so no event from it has a
	// full timestamp; the month, day and time are kept as written.
	ArtifactAuthLog = "auth_log"
	// ArtifactSyslog is the general system log (/var/log/syslog) and its
	// daemon.log / messages siblings. Only two kinds of line are read:
	// scheduled jobs, and a short list of security- or integrity-relevant
	// service messages. The rest of the file is chatter that is not
	// interpreted. Lines carry no year.
	ArtifactSyslog = "syslog"
	// ArtifactWebAccessLog is a web server access log in Common or
	// Combined Log Format (Apache httpd, and servers that write the same
	// format). Each line is one request the server answered, with the
	// timestamp and UTC offset the server wrote.
	ArtifactWebAccessLog = "web_access_log"
	// ArtifactIISLog is an IIS W3C extended log (u_exYYMMDD.log). Every
	// timestamp in it is UTC, whatever the server's time zone. A line is one
	// request IIS answered; it records the status returned, not what the request
	// did on the server.
	ArtifactIISLog = "iis_w3c_log"
	// ArtifactCryptnetURLCache is one entry of the CryptoAPI URL cache
	// (CryptnetUrlCache\MetaData). Windows writes one whenever it retrieves a
	// URL for certificate validation (revocation lists, OCSP, trust lists) and
	// certutil -urlcache -f writes one for a file it downloads, so an entry
	// shows that a URL was retrieved and when, not which program asked.
	ArtifactCryptnetURLCache = "cryptnet_url_cache"
	// ArtifactDefenderCmdLog is MpCmdRun.log, the Defender command-line tool's
	// own log. It records each run with its command line.
	ArtifactDefenderCmdLog = "defender_cmd_log"
	// ArtifactDefenderMPLog is the Microsoft Defender antimalware support log
	// (MPLog-*.log, MPDetection-*.log). Only the lines that name a detection or
	// state that a process creation was blocked are read; the rest is skipped
	// and counted. Prefix times carry no zone.
	ArtifactDefenderMPLog = "defender_mplog"
	// ArtifactDefenderHistory is a stateful Defender snapshot, not execution proof.
	ArtifactDefenderHistory = "defender_detection_history"
	// ArtifactWMIRepository is active selected-class configuration, not delivery,
	// process execution, actor attribution, maliciousness or authorization.
	ArtifactWMIRepository          = "wmi_repository"
	ArtifactWMIRepositoryCompanion = "wmi_repository_companion"
	// ArtifactSRUM is the System Resource Usage Monitor database (SRUDB.dat),
	// an ESE database. Windows writes, about once an hour, what each
	// application and service used in that interval: CPU, I/O, and bytes sent
	// and received. A row shows that an application was running and doing that
	// much work in the interval ending at its timestamp; it does not show what
	// the application did.
	ArtifactSRUM = "srum_db"
	// ArtifactWebCache is the Internet Explorer / Edge Legacy WebCache
	// database (WebCacheV01.dat, an ESE database). Its History containers
	// hold one record per URL with the last access time and an access count,
	// not one record per visit; its Content containers hold cache entries.
	ArtifactWebCache = "webcache_db"
	// ArtifactNetworkCapture is a packet capture (pcap or pcapng). Its
	// events are stamped by the CAPTURING machine's clock, not by any host
	// that appears in it; the two can differ (see package clockskew).
	ArtifactNetworkCapture = "network_capture"
	// ArtifactPackageLog is a package manager transaction log
	// (dpkg.log). It records what the package database changed, with the
	// local time of the change and no time zone.
	ArtifactPackageLog = "package_log"
	// ArtifactJournal is a systemd journal file (.journal, binary, LZ4
	// compressed). Each entry carries a real UTC timestamp, so unlike the text
	// logs these events are dated.
	ArtifactJournal = "journal"
	// ArtifactBrowserHistory is a browser history database. The exact
	// formats supported are listed in docs/evidence-triage.md; the
	// artifact type does not imply every browser is readable.
	ArtifactBrowserHistory = "browser_history"
	// ArtifactMFT is the NTFS Master File Table. One artifact type for
	// the table, not one per filesystem object: the $MFT is the evidence
	// file, and its records are that file's contents.
	ArtifactMFT = "ntfs_mft"
	// ArtifactUsnJournal is the NTFS USN change journal ($UsnJrnl:$J).
	ArtifactUsnJournal = "ntfs_usnjrnl"
	// ArtifactLogFile is the NTFS transaction log ($LogFile).
	ArtifactLogFile = "ntfs_logfile"
	// ArtifactBrowserCache is a browser HTTP cache entry.
	//
	// Deliberately SEPARATE from ArtifactBrowserHistory. History is
	// navigation evidence -- the user went somewhere. Cache is response
	// evidence -- the browser received and stored something, usually a
	// subresource nobody chose to load. Sharing one artifact type would
	// let the two be read as the same claim.
	ArtifactBrowserCache = "browser_cache"
	// ArtifactBrowserCacheIndex is a browser cache CONTAINER file: a
	// Chromium blockfile "index" or a Firefox cache1 "_CACHE_MAP_".
	//
	// Separate from ArtifactBrowserCache because it is a different kind
	// of evidence, not a different format of the same kind. A container
	// holds addresses and hashes -- how many entries the cache has, how
	// big it is, when it was created -- and no cache keys, so it yields
	// no URLs and no timeline events. Labelling one "browser cache
	// entry" would promise an analyst URLs that are not in the file.
	ArtifactBrowserCacheIndex = "browser_cache_index"

	// Recognition-only browser-cache classes.
	//
	// These are NOT parser outputs and no parser produces them. They are
	// what discovery concluded a file IS, structurally, when no parser
	// claimed it -- so triage can say "auxiliary payload file, its
	// metadata is in data_1" instead of filing every unclaimed file in a
	// cache directory under one message.
	//
	// A file carrying one of these types is never Supported: recognizing
	// something is not the same as being able to parse it, and the
	// supported count must keep meaning "Tracefall can turn this into
	// forensic records".
	//
	// The auxiliary classes. Three, not one: an analyst told "auxiliary
	// file" learns nothing actionable, while "rankings, and the times in
	// it cannot be attributed to a URL" and "payload blocks, the
	// metadata is in data_1" each say where to look next.
	//
	// ArtifactBrowserCacheRankings is a blockfile rankings file (data_0):
	// LRU nodes carrying use times but no cache key.
	ArtifactBrowserCacheRankings = "browser_cache_rankings"
	// ArtifactBrowserCachePayload is a blockfile payload block file
	// (data_2 / data_3): stream content whose describing metadata is in
	// the data_1 entry record that addresses it.
	ArtifactBrowserCachePayload = "browser_cache_payload"
	// ArtifactBrowserCacheBody is a cached response body written to its
	// own file (f_######), likewise described by a data_1 entry record.
	ArtifactBrowserCacheBody = "browser_cache_body"
	// ArtifactBrowserCacheAuxiliary is the generic auxiliary class, used
	// where the specific kind is not established.
	ArtifactBrowserCacheAuxiliary = "browser_cache_auxiliary"
	// ArtifactBrowserCacheState covers a cache's bookkeeping: journals,
	// lock files, temporary indexes. Not evidence of a cached resource
	// and not a parse failure -- a cache simply has housekeeping files.
	ArtifactBrowserCacheState = "browser_cache_state"
	// ArtifactBrowserCacheVariant is a browser-cache structure Tracefall
	// DOES read, in a version or state this build does not decode. It is
	// the one recognition class that may still hold recoverable forensic
	// data, and it is triaged accordingly.
	ArtifactBrowserCacheVariant = "browser_cache_variant"
	// ArtifactBrowserCacheUnknown is the honest fallback: the file is in
	// a browser cache directory and its bytes settled nothing.
	ArtifactBrowserCacheUnknown = "browser_cache_unknown"

	// ArtifactLNK is a Windows shortcut (.lnk).
	//
	// A shortcut is REFERENCE evidence: it records where a target was,
	// how big it was, and the target's own timestamps as they stood when
	// the shortcut was last written -- often the only surviving
	// description of a file that has since been deleted.
	//
	// It is not execution evidence. Windows writes shortcuts for files
	// that were merely opened, saved or listed in a dialog. Nothing that
	// consumes this artifact type may treat it as a run.
	ArtifactLNK = "windows_lnk"
	// ArtifactRecycleBin is a Windows Recycle Bin $I metadata record: the
	// original path, original size and deletion time of a deleted file.
	//
	// Deliberately distinct from the paired $R file, which holds the
	// content and which Tracefall does not read. An $I record proves a
	// file was sent to the Recycle Bin at a recorded time; it says
	// nothing about the content's current availability.
	ArtifactRecycleBin = "recycle_bin_metadata"
	// ArtifactRecycleBinContent is the $R half of a Recycle Bin pair: the
	// CONTENT of a deleted file.
	//
	// Deliberately distinct from ArtifactRecycleBin. The two halves are
	// different evidence answering different questions -- the $I says
	// WHAT was deleted and WHEN, the $R holds WHAT IT WAS -- and an
	// analyst has to be able to tell a metadata record from recovered
	// content at a glance. Sharing one artifact type would also make a
	// pair look like two copies of the same thing.
	//
	// A $R file carries no metadata of its own. Every identifying fact
	// on a record of this type is attributed to the paired $I record it
	// came from; see internal/parsers/recyclebincontent.
	ArtifactRecycleBinContent = "recycle_bin_content"
	// ArtifactJumpListAutomatic is a *.automaticDestinations-ms Jump
	// List: an OLE compound file whose numbered streams hold embedded
	// shortcuts, beside a DestList recording the most-recently-used
	// order, an access count and a last-recorded access time per entry.
	//
	// A Jump List entry proves that an application HOLDS A REFERENCE to
	// a target. It is not proof of execution: Windows records items
	// opened, saved, previewed or merely reached through a dialog.
	ArtifactJumpListAutomatic = "jumplist_automatic"
	// ArtifactJumpListCustom is a *.customDestinations-ms Jump List: a
	// different container entirely -- embedded shortcuts written back to
	// back, supplied by the application for its own task and pinned
	// categories.
	//
	// Kept distinct from the automatic list because the two carry
	// different evidence: a custom list has no DestList, so it records
	// no access times or ordering, and an analyst must not read one as
	// though it did.
	ArtifactJumpListCustom = "jumplist_custom"

	// ArtifactUserAssist is a Windows UserAssist entry, read out of an
	// NTUSER.DAT hive.
	//
	// A SEPARATE artifact type from ArtifactRegistryHive even though the
	// evidence FILE is a hive, because the two answer different
	// questions. The source file stays classified as a registry hive --
	// that is what was collected and hashed. An EVENT, though, is what an
	// analyst filters a timeline by, and "UserAssist" tells them what the
	// observation is; "registry hive" tells them only where it was
	// stored. See docs/windows-artifacts.md.
	ArtifactUserAssist = "userassist"
	// ArtifactShellBags is a Windows ShellBags (BagMRU) entry, read out
	// of an NTUSER.DAT or UsrClass.dat hive. Separate from
	// ArtifactRegistryHive for the same reason as ArtifactUserAssist.
	ArtifactShellBags = "shellbags"

	// ArtifactAmcache is a Windows Amcache entry, read out of
	// Amcache.hve. Separate from ArtifactRegistryHive for the same
	// reason as ArtifactUserAssist: the FILE is a hive, but the analyst
	// filters a timeline by what the observation IS.
	ArtifactAmcache = "amcache"
	// ArtifactShimcache is a Windows Shimcache (AppCompatCache) entry,
	// read out of a SYSTEM hive's ControlSetNNN\Control\Session Manager\
	// AppCompatCache value. Separate from ArtifactRegistryHive for the
	// same reason as ArtifactAmcache: the FILE is a hive, but the
	// observation is an application-compatibility cache record.
	ArtifactShimcache = "shimcache"
	// ArtifactRecentDocs is a Windows RecentDocs MRU entry: a document
	// name Explorer recorded as recently opened.
	ArtifactRecentDocs = "recent_docs"
	// ArtifactRunMRU is a Windows Run-dialog MRU entry.
	ArtifactRunMRU = "run_mru"
	// ArtifactTypedPaths is a path typed into the Explorer address bar.
	ArtifactTypedPaths = "typed_paths"
	// ArtifactOpenSaveMRU is an Open/Save common-dialog MRU entry.
	ArtifactOpenSaveMRU = "opensave_mru"
	// ArtifactMUICache is a MUICache application display-name entry.
	ArtifactMUICache = "muicache"

	// ArtifactSAM is a Windows local account record read out of a SAM
	// hive. Separate from ArtifactRegistryHive for the same reason as
	// ArtifactUserAssist -- the FILE is a hive, but what the analyst is
	// looking at is the local account database, and it is the one
	// artifact in this family that can carry credential material.
	//
	// An analyst who filters the timeline to "Windows SAM" wants the
	// accounts, not every persistence key that happened to be in the
	// same file.
	ArtifactSAM = "sam_account"

	// ArtifactCachedDomainLogon is a Windows SECURITY hive LSA cached domain
	// logon record (Cache\NL$1..NL$10 / DCC2) and LSA secret inventory metadata.
	// Separate from ArtifactRegistryHive so analysts can filter cached domain
	// credentials and Tier-0 exposure directly in the timeline.
	ArtifactCachedDomainLogon = "windows_cached_domain_logon"

	// ArtifactUnsupportedBrowserDB is a browser-related SQLite database
	// Tracefall recognizes but does not parse -- cookies, saved logins,
	// favicons, autofill, media state, quota bookkeeping.
	//
	// It exists so those files stop being catalogued as browser history.
	// A browser profile holds a dozen databases and exactly one of them
	// is history; claiming all of them and failing the rest at import
	// reported 25 files of intact evidence as broken. Recognized is not
	// parsed: nothing is extracted from these, and the catalog says so.
	ArtifactUnsupportedBrowserDB = "unsupported_browser_artifact"

	// ArtifactRegistryTransactionLog is a registry transaction log --
	// SAM.LOG1, SYSTEM.LOG2 and the rest.
	//
	// A REGF file, sharing the hive signature, with a different base
	// block file type and no key tree. Classifying it as a hive
	// catalogued 20 of them in one image and failed every one with "this
	// is a registry transaction log, not a hive": true, and discovered
	// far too late to be useful. The file type is in the first 512
	// bytes, so the distinction belongs at classification time.
	ArtifactRegistryTransactionLog = "registry_transaction_log"
	// ArtifactActivitiesCache is a Windows Timeline activity record from
	// ActivitiesCache.db.
	ArtifactActivitiesCache = "activities_cache"
	// ArtifactBrowserDownload is a browser download record. Deliberately
	// SEPARATE from ArtifactBrowserHistory: a download and a page visit
	// are different claims about different actions, and merging them
	// would let "this file arrived" read as "this page was viewed".
	ArtifactBrowserDownload = "browser_download"

	ArtifactScheduledTask = "scheduled_task" // raw Task Scheduler XML
	// ArtifactTaskCache is a Windows Task Scheduler TaskCache registry entry
	// read from the SOFTWARE hive under
	// Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache.
	//
	// Separate from ArtifactScheduledTask (XML files under System32\Tasks)
	// and ArtifactRegistryHive: TaskCache holds cached GUIDs, binary Actions
	// blobs, and DynamicInfo run-state snapshots that survive deletion of
	// the task XML file on disk.
	ArtifactTaskCache = "task_cache"

	// ArtifactFileZillaServer is a server entry from a FileZilla
	// connection file -- recentservers.xml or the Site Manager's
	// sitemanager.xml.
	//
	// A CONFIGURATION record, kept apart from every network artifact for
	// that reason. It says the client held this host, port, protocol and
	// username; it does not say a connection was made at any time, that
	// one succeeded, or that anything was transferred.
	ArtifactFileZillaServer = "filezilla_server"

	// ArtifactImageMetadata is metadata embedded in an image file --
	// EXIF, and the JPEG frame header.
	//
	// This is ordinary file CONTENT. A camera writes it and so does every
	// editor and exporter downstream, so it identifies what CLAIMED to
	// produce the image rather than establishing that it did.
	ArtifactImageMetadata = "image_metadata"

	// ArtifactImageGPS is a geographic coordinate embedded in an image's
	// EXIF GPS block.
	//
	// Deliberately SEPARATE from ArtifactImageMetadata: a position is a
	// much stronger claim than a camera model, it is the one EXIF field
	// an analyst filters a case down to, and merging the two would bury
	// it among thousands of images that carry no location at all.
	ArtifactImageGPS = "image_gps"

	// ArtifactMemoryAnalysis is the combined Volatility 3 output for one
	// memory image (see internal/memory and internal/parsers/volatility).
	// Everything in it is a statement about the machine's state AT THE
	// MOMENT OF ACQUISITION; only some of it carries a time of its own.
	ArtifactMemoryAnalysis = "memory_analysis"

	// ArtifactPowerShellTranscript is a Windows PowerShell session transcript
	// (PowerShell_transcript.*.txt) written by Start-Transcript or GPO
	// transcription. Timestamps in transcript headers are local machine time
	// without a zone offset.
	ArtifactPowerShellTranscript = "powershell_transcript"

	// ArtifactWindowsFirewallLog is a Windows Defender Firewall W3C log
	// (pfirewall.log, pfirewall.log.old). Logs allowed and dropped connections
	// and, on Windows Server 2019+, optionally the originating process path.
	ArtifactWindowsFirewallLog = "windows_firewall_log"

	// ArtifactLinuxAuditLog is a Linux auditd log (/var/log/audit/audit.log
	// and plain numbered rotations). Records carry UTC epoch timestamps with
	// millisecond precision and a unique per-event serial number.
	ArtifactLinuxAuditLog = "linux_audit_log"

	// ArtifactLinuxPersistence is the file-level artifact type for Linux
	// persistence configuration files parsed by internal/parsers/linuxpersist
	// (cron definitions, systemd service/timer units, and SSH authorized_keys).
	// Individual emitted events carry the specific sub-artifact type below.
	ArtifactLinuxPersistence       = "linux_persistence"
	ArtifactLinuxCron              = "linux_cron"
	ArtifactLinuxSystemdUnit       = "linux_systemd_unit"
	ArtifactLinuxSSHAuthorizedKeys = "linux_ssh_authorized_keys"

	// ArtifactMongoDBLog is a MongoDB structured JSON log file (mongod.log,
	// mongodb.log, and plain rotations) carrying RFC 3339 timestamps.
	ArtifactMongoDBLog = "mongodb_log"

	// ArtifactPostgreSQLLog is a PostgreSQL server text log file
	// (postgresql*.log*) recording server lifecycle, authentication events,
	// errors, and SQL statements.
	ArtifactPostgreSQLLog = "postgresql_log"

	// ArtifactWindowsNotification is the Windows Push Notification database
	// (wpndatabase.db, SQLite), recording delivered toast/tile/badge
	// notifications with UTC Windows FILETIME arrival times and XML payloads.
	ArtifactWindowsNotification = "windows_notification"

	// ArtifactNotepadPP is Notepad++ editor state (session.xml, config.xml) and
	// unsaved backup buffers under Notepad++\backup\.
	ArtifactNotepadPP = "notepadpp_session"

	// ArtifactEximLog is an Exim4 mail server log file (mainlog, rejectlog,
	// paniclog, and uncompressed rotations) recording SMTP transactions,
	// rejections, and mail queue activity.
	ArtifactEximLog = "exim_log"

	// ArtifactVelociraptor is a Velociraptor NDJSON collection result file
	// (results/*.json) exported from client flows or hunts.
	ArtifactVelociraptor = "velociraptor_collection"

	// ArtifactLinuxKdump is a Linux kernel crash dump (makedumpfile flattened
	// format or standard kdump disk_dump_header) parsed for bounded utsname,
	// crash timestamp, and VMCOREINFO metadata.
	ArtifactLinuxKdump = "linux_kdump"

	// ArtifactWindowsPCA is a Windows 11 22H2+ Program Compatibility Assistant
	// (PCA) text log (PcaAppLaunchDic.txt, PcaGeneralDb0.txt, PcaGeneralDb1.txt)
	// written by PcaSvc under C:\Windows\appcompat\pca\. All recorded timestamps
	// are UTC.
	ArtifactWindowsPCA = "windows_pca"

	// ArtifactBodyfile is a Sleuth Kit 3.x 11-column pipe-delimited filesystem
	// metadata timeline (bodyfile.txt / *.bodyfile, e.g. from fls or UAC).
	// Records carry Unix epoch UTC MACB timestamps (atime, mtime, ctime, crtime).
	ArtifactBodyfile = "bodyfile"

	// ArtifactPHPErrorLog is a PHP error_log / WordPress WP_DEBUG_LOG text log
	// whose entries begin with PHP's native "[dd-Mon-yyyy HH:MM:SS TZ]" header
	// (including multi-line database error queries and stack traces).
	ArtifactPHPErrorLog = "php_error_log"

	// ArtifactUSBDevice covers Windows USB and removable-volume registry records
	// (SYSTEM\...\Enum\USBSTOR, Enum\USB, MountedDevices, and NTUSER MountPoints2).
	ArtifactUSBDevice = "windows_usb_device"

	// ArtifactRDPClientMRU covers outbound Windows RDP client history recorded in
	// NTUSER.DAT under Software\Microsoft\Terminal Server Client\{Default,Servers}.
	ArtifactRDPClientMRU = "windows_rdp_client_mru"

	// ArtifactRDPProfile covers Windows Remote Desktop Connection profile files
	// (Default.rdp and *.rdp) recording target addresses, saved usernames,
	// display dimensions, and redirection settings.
	ArtifactRDPProfile = "windows_rdp_profile"

	// ArtifactWordWheelQuery covers Windows Explorer search queries recorded in
	// NTUSER.DAT under Explorer\WordWheelQuery.
	ArtifactWordWheelQuery = "windows_wordwheel_query"

	// ArtifactFeatureUsage covers Windows 10/11 Explorer FeatureUsage execution
	// counters (AppSwitched, AppLaunch, ShowJumpView) in NTUSER.DAT.
	ArtifactFeatureUsage = "windows_feature_usage"

	// ArtifactWindowsWER covers Windows Error Reporting (Report.wer) crash and
	// hang reports under ProgramData\Microsoft\Windows\WER\ReportArchive or
	// ReportQueue (and per-user AppData\Local\Microsoft\Windows\WER).
	ArtifactWindowsWER = "windows_wer"

	// ArtifactWindowsSetupAPI covers Windows SetupAPI device installation logs
	// (C:\Windows\INF\setupapi.dev.log) recording USB/PnP device first-install
	// timestamps and hardware instance IDs / serial numbers.
	ArtifactWindowsSetupAPI = "windows_setupapi"

	// ArtifactHostsFile covers static hostname-to-IP mapping files
	// (C:\Windows\System32\drivers\etc\hosts and /etc/hosts).
	ArtifactHostsFile = "hosts_file"

	// ArtifactWindowsBITSQmgr covers Windows BITS persistent transfer queue
	// databases (Win10/11 ESE qmgr.db and legacy qmgr0.dat/qmgr1.dat).
	ArtifactWindowsBITSQmgr = "windows_bits_qmgr"

	// ArtifactWindowsSearchIndex covers Windows Search Index databases
	// (Win7-10 ESE Windows.edb and Win11 SQLite Windows-gather.db / Windows.db).
	ArtifactWindowsSearchIndex = "windows_search_index"

	// ArtifactWindowsSYSVOLGPO covers Active Directory SYSVOL Group Policy
	// artifacts: binary Registry.pol ([MS-GPREG]), GptTmpl.inf security
	// templates, Group Policy Preferences (GPP) XML files, and scripts.ini.
	ArtifactWindowsSYSVOLGPO = "windows_sysvol_gpo"

	// ArtifactWindowsNTDSDit covers offline Active Directory NTDS.dit ESE
	// databases audited read-only for account posture, delegation, sIDHistory,
	// SPNs, and Shadow Credentials (without decrypting password hashes).
	ArtifactWindowsNTDSDit = "windows_ntds_dit"

	// ArtifactWindowsThumbcache covers Windows Explorer thumbnail cache
	// databases (thumbcache_*.db, CMMM v20-v32).
	ArtifactWindowsThumbcache = "windows_thumbcache"

	// ArtifactWindowsRDPBitmapCache covers Windows Remote Desktop client
	// persistent bitmap caches (Cache*.bin RDP8bmp and legacy bcache*.bmc).
	ArtifactWindowsRDPBitmapCache = "windows_rdp_bitmap_cache"

	// ArtifactWindowsETL covers Windows Event Trace Log (.etl) binary trace
	// files parsed read-only without Windows TDH dependencies.
	ArtifactWindowsETL = "windows_etl"

	// ArtifactRMMLog covers Remote Monitoring & Management (RMM) session and
	// trace logs (AnyDesk, TeamViewer, ScreenConnect / ConnectWise Control).
	ArtifactRMMLog = "rmm_log"

	// ArtifactWindowsAppCompatSDB covers Windows Application Compatibility
	// Shim Database (.sdb, "sdbf") files (MITRE T1546.011).
	ArtifactWindowsAppCompatSDB = "windows_appcompat_sdb"

	// ArtifactZeekLog covers Zeek (Bro) Network Security Monitoring logs in
	// ASCII TSV (#separator/#fields) or JSON Lines format (conn, dns, http,
	// ssl, x509, files, smb_*, kerberos, ntlm, rdp, ssh, smtp, ftp, dhcp,
	// notice).
	ArtifactZeekLog = "zeek_log"

	// ArtifactSuricataEVE covers Suricata EVE JSON Lines telemetry (eve.json:
	// alert, dns, http, tls, flow, ssh, smb, krb5, rdp, fileinfo, anomaly).
	ArtifactSuricataEVE = "suricata_eve"

	// ArtifactSquidLog covers Squid Web Proxy native access.log files
	// (including CONNECT tunnels, MIME types, and user attribution).
	ArtifactSquidLog = "squid_proxy_log"

	// ArtifactNetFlow covers NetFlow v5/v9, IPFIX (RFC 7011), and nfdump
	// CSV/JSON network flow telemetry exports.
	ArtifactNetFlow = "netflow_ipfix"

	// ArtifactPerimeterFirewall covers enterprise perimeter firewall logs:
	// Cisco ASA syslog, Palo Alto PAN-OS TRAFFIC/THREAT CSV, Fortinet
	// FortiGate key=value logs, and pfSense/OPNsense filterlog.
	ArtifactPerimeterFirewall = "perimeter_firewall_log"

	// ArtifactSoftEtherConfig covers SoftEther VPN configuration files
	// (vpn_server.config, vpn_bridge.config, vpn_client.config, or confirmed
	// "# Software Configuration File" .cfg files) declaring cascade relays.
	ArtifactSoftEtherConfig = "softether_config"

	// ArtifactEDRFalconNest covers CrowdStrike Falcon Complete / Falcon Nest
	// encrypted quarantine archives (*.zip.aes) and quarantine manifests
	// (fcnest.json).
	ArtifactEDRFalconNest = "edr_falcon_nest"

	// ArtifactWindowsMinidump covers Windows process and kernel minidump (MDMP)
	// files parsed for system info, loaded modules, thread counts, anomalous
	// executable memory regions, and LSASS credential-dump fingerprints.
	ArtifactWindowsMinidump = "windows_minidump"

	// ArtifactWindowsPagefile covers Windows paging/hibernation files
	// (pagefile.sys, swapfile.sys, hiberfil.sys) and macOS virtual memory
	// sleep/swap images (sleepimage, swapfile0..N) scanned in bounded streaming
	// mode for transient memory indicators.
	ArtifactWindowsPagefile = "windows_pagefile"

	// ArtifactMemProcFS covers MemProcFS -forensic 1 forensic output exports
	// (findevil.txt, findevil.csv, process.csv, net.csv, services.csv, and
	// timeline_all.csv) normalized into Tracefall's shared memory event schema.
	ArtifactMemProcFS = "memprocfs_forensic"

	// ArtifactLinuxSystemConfig covers static Linux host and account
	// configuration files (/etc/passwd, /etc/shadow with hashes redacted at read
	// time, /etc/group, /etc/sudoers, /etc/ssh/sshd_config, /etc/localtime TZif,
	// and /etc/timezone).
	ArtifactLinuxSystemConfig = "linux_system_config"

	// ArtifactLinuxLoginHistory covers binary Linux login history files outside
	// wtmp: failed login attempts (btmp / btmp.<N>) and per-UID last login
	// records (lastlog).
	ArtifactLinuxLoginHistory = "linux_login_history"

	// ArtifactMySQLLog covers standalone MySQL and MariaDB server log files
	// (error log, general query log, and slow query log).
	ArtifactMySQLLog = "mysql_log"

	// ArtifactLinuxELFBinary covers Linux ELF binaries inspected read-only for
	// static triage metadata (headers, segments, dynamic linker entries, and
	// symbols) without executing them.
	ArtifactLinuxELFBinary = "linux_elf_binary"

	// ArtifactLinuxLiveResponse covers UAC and standard Linux live-response
	// triage command outputs (uac.log, ps, ss/netstat, lsmod, mount).
	ArtifactLinuxLiveResponse = "linux_live_response"

	// ArtifactAWSCloudTrail covers AWS CloudTrail audit log JSON, NDJSON, and
	// gzip-compressed (.json.gz) exports recording control-plane and data-plane
	// API calls across AWS accounts.
	ArtifactAWSCloudTrail = "aws_cloudtrail"

	// ArtifactAWSVPCFlow covers AWS VPC Flow Log v2-v5 text, CSV, and .log.gz
	// exports capturing accepted and rejected IP traffic flows across ENIs.
	ArtifactAWSVPCFlow = "aws_vpc_flow"

	// ArtifactAWSGuardDuty covers AWS GuardDuty threat-detection finding JSON,
	// NDJSON, and .json.gz exports.
	ArtifactAWSGuardDuty = "aws_guardduty"

	// ArtifactM365UAL covers Microsoft 365 Unified Audit Log (UAL) CSV, JSON,
	// NDJSON, and gzip exports recording Exchange, SharePoint, OneDrive, and
	// Entra/OAuth audit activity across Microsoft 365.
	ArtifactM365UAL = "m365_unified_audit_log"

	// ArtifactAzureEntra covers Microsoft Entra ID Sign-In and Directory Audit
	// log exports in JSON, NDJSON, and gzip formats.
	ArtifactAzureEntra = "azure_entra_log"

	// ArtifactAzureActivity covers Azure ARM Activity, Key Vault diagnostic,
	// and Network Security Group (NSG) Flow Log exports in JSON, NDJSON, and
	// gzip formats.
	ArtifactAzureActivity = "azure_activity_log"

	// ArtifactGCPCloudAudit covers Google Cloud Platform Cloud Audit Logs and
	// VPC Flow Log exports in JSON, NDJSON, and gzip formats.
	ArtifactGCPCloudAudit = "gcp_cloud_audit"

	// ArtifactGoogleWorkspace covers Google Workspace Admin Reports API
	// activity audit log exports in JSON, NDJSON, and gzip formats.
	ArtifactGoogleWorkspace = "google_workspace_log"

	// ArtifactK8sAuditLog covers Kubernetes API Server Audit Log exports
	// (audit.k8s.io/v1 Event / EventList) in JSON, NDJSON, and gzip formats.
	ArtifactK8sAuditLog = "k8s_audit_log"

	// ArtifactMacOSLaunchd covers macOS LaunchAgents, LaunchDaemons,
	// SystemExtensions/db.plist, and LoginItems property lists (bplist00/XML).
	ArtifactMacOSLaunchd = "macos_launchd"

	// ArtifactMacOSTCC covers macOS Transparency, Consent, and Control
	// (TCC.db) SQLite privacy permission databases.
	ArtifactMacOSTCC = "macos_tcc"

	// ArtifactMacOSQuarantine covers macOS Gatekeeper QuarantineEventsV2
	// SQLite download provenance databases.
	ArtifactMacOSQuarantine = "macos_quarantine"

	// ArtifactMacOSUsers covers macOS dslocal user account property lists
	// (/private/var/db/dslocal/nodes/Default/users/*.plist) with password
	// hashes redacted at read time.
	ArtifactMacOSUsers = "macos_dslocal_users"

	// ArtifactMacOSUnifiedLog covers macOS Unified Log exports (log show
	// NDJSON/JSON, Mandiant macos-UnifiedLogs JSONL, gzip, and .tracev3 header
	// metadata).
	ArtifactMacOSUnifiedLog = "macos_unified_log"

	// ArtifactMacOSFSEvents covers macOS .fseventsd binary journal streams
	// (1SLD v1 and 2SLD v2, gzip-compressed or uncompressed).
	ArtifactMacOSFSEvents = "macos_fsevents"

	// ArtifactMacOSInstallALF covers macOS /var/log/install.log package
	// installation logs and /Library/Preferences/com.apple.alf.plist
	// Application Firewall state and exception configurations.
	ArtifactMacOSInstallALF = "macos_install_alf"

	// ArtifactMacOSKnowledgeC covers macOS / iOS CoreDuet knowledgeC.db
	// SQLite pattern-of-life databases.
	ArtifactMacOSKnowledgeC = "macos_knowledgec"

	// ArtifactMacOSBiome covers macOS / iOS Biome SEGB v1/v2 binary stream
	// segments under Biome/streams/.
	ArtifactMacOSBiome = "macos_biome"

	// ArtifactMacOSSafari covers Apple Safari History.db SQLite databases and
	// Downloads.plist property lists.
	ArtifactMacOSSafari = "macos_safari"

	// ArtifactIOSBackup covers iOS Logical Backup Manifest.db SQLite databases
	// and Manifest.plist / Info.plist / Status.plist backup metadata plists.
	ArtifactIOSBackup = "ios_logical_backup"

	// ArtifactAppleSysdiagnose covers Apple modern .ips JSON crash reports and
	// bounded sysdiagnose_*.tar.gz triage bundles (ps, netstat, lsof, .ips).
	ArtifactAppleSysdiagnose = "apple_sysdiagnose"

	// ArtifactAppleEncryptedDMG covers macOS encrypted disk image headers
	// (encrcdsa v2 / cdsaencr v1) and UDIF koly trailer metadata.
	ArtifactAppleEncryptedDMG = "apple_encrypted_dmg"

	// ArtifactSQLiteWAL covers SQLite Write-Ahead Log (-wal) files carved for
	// active, historical (salt-mismatched pre-checkpoint), and B-tree freeblock
	// deleted forensic records (URLs, emails, paths, and deleted text).
	ArtifactSQLiteWAL = "sqlite_wal"

	// ArtifactMSTeams covers Microsoft Teams Classic and New Teams desktop
	// forensic artifacts (logs.txt / MSTeams_*.log, storage.json /
	// desktop-config.json, and IndexedDB/LevelDB message/file records).
	ArtifactMSTeams = "ms_teams"

	// ArtifactSlackDesktop covers Slack Desktop client forensic artifacts
	// (root-state.json, slack-downloads, and IndexedDB/LevelDB message/file records).
	ArtifactSlackDesktop = "slack_desktop"

	// ArtifactZoomDesktop covers Zoom Desktop client forensic metadata
	// (Zoom.us.ini, encrypted SQLCipher database inventory, and XMPP client.config).
	ArtifactZoomDesktop = "zoom_desktop"

	// ArtifactOneDrive covers Microsoft OneDrive desktop sync client artifacts
	// (SyncDiagnostics.log, Business/Personal *.ini sync scope configs,
	// SyncEngineDatabase.db, and *.odl diagnostic logs).
	ArtifactOneDrive = "onedrive"

	// ArtifactLinuxShellHistory covers non-bash Linux interactive shell and
	// REPL command histories: Zsh extended history (.zsh_history with epoch
	// timestamps), Fish shell YAML history (fish_history), and Python/MySQL/
	// PostgreSQL REPL histories (.python_history, .mysql_history, .psql_history).
	ArtifactLinuxShellHistory = "linux_shell_history"

	// ArtifactLinuxBPFFirewall covers Linux eBPF, Netfilter firewall, and open
	// file/socket live-response triage exports (bpftool prog/map show JSON or
	// text, iptables-save / iptables -L, nft list ruleset, and lsof -nP).
	ArtifactLinuxBPFFirewall = "linux_bpf_firewall"

	// ArtifactAndroidSystem covers Android ADB backup (.ab) headers/tar
	// inventories, packages.xml / packages.list, adb_keys, UsageStats XML,
	// and bugreport / dumpsys triage outputs (FOR585.1 & FOR585.2).
	ArtifactAndroidSystem = "android_system"

	// ArtifactAndroidDatabase covers core Android SQLite and Wi-Fi artifacts:
	// mmssms.db, calllog.db / contacts2.db, downloads.db, app_usage /
	// Digital Wellbeing databases, and WifiConfigStore.xml / wpa_supplicant.conf.
	ArtifactAndroidDatabase = "android_database"

	// ArtifactIOSCore covers core iOS evidentiary databases and spyware triage
	// artifacts: sms.db, CallHistory.storedata, interactionC.db,
	// DataUsage.sqlite / netusage.sqlite, CurrentPowerlog.PLSQL, and shutdown.log
	// (FOR585.3 & FOR585.4).
	ArtifactIOSCore = "ios_core_artifact"

	// ArtifactMobileMessaging covers third-party mobile messaging & secure chat
	// databases and exports: WhatsApp (msgstore.db / ChatStorage.sqlite),
	// Telegram (cache4.db / result.json), and Signal/secure chat exports (FOR585.5).
	ArtifactMobileMessaging = "mobile_messaging"

	// ArtifactGnomeTracker covers GNOME Tracker3 file-indexer SQLite databases
	// and WAL files (~/.cache/tracker3/files/*.db*) retaining deleted/moved URIs.
	ArtifactGnomeTracker = "gnome_tracker"

	// ArtifactArchiveTriage covers RAR5/RAR4/ZIP archive header threat triage
	// (path traversal, NTFS Alternate Data Streams / CVE-2025-8088, high-risk drops).
	ArtifactArchiveTriage = "archive_triage"

	// ArtifactDiskImageTriage covers direct virtual/raw disk image container
	// triage (.vhdx, .vhd, .vmdk, .e01, .raw, .dd, .img).
	ArtifactDiskImageTriage = "disk_image_triage"

	// ArtifactWindowsDedup covers Windows Server Data Deduplication settings,
	// statistics, and ChunkStore stream/data container metadata.
	ArtifactWindowsDedup = "windows_dedup"

	// ArtifactCRIUCheckpoint covers CRIU Linux/Kubernetes container checkpoint
	// archives and images (files.img, ghost files, TCP streams, memory pages).
	ArtifactCRIUCheckpoint = "criu_checkpoint"

	// ArtifactCloudJSONTelemetry covers JSON-array and NDJSON enterprise/cloud
	// telemetry exports (Okta System Log, JSON Windows Security/Sysmon,
	// Defender Alerts, SharePoint Audit, DNS Resolver, and NetFlow JSON).
	ArtifactCloudJSONTelemetry = "cloud_json_telemetry"

	// ArtifactWindowsDefenderMPLog covers Windows Defender support log triage
	// (SDN hash queries, potential DLL sideloading, and trust-check infections).
	ArtifactWindowsDefenderMPLog = "windows_defender_mplog"

	// ArtifactAndroidAPK covers static Android APK archive triage
	// (binary AndroidManifest.xml permissions/components and DEX URL/C2 scan).
	ArtifactAndroidAPK = "android_apk"

	// ArtifactBrowserExtension covers Chromium/Firefox browser extension
	// inventory (Preferences, Secure Preferences, extension manifest.json)
	// and Native Messaging Host manifest JSON registrations.
	ArtifactBrowserExtension = "browser_extension"

	// ArtifactEmailMessage covers RFC 5322 email messages (.eml) and MIME
	// attachment triage (headers, auth results, HTML smuggling, script payloads).
	ArtifactEmailMessage = "email_message"

	// ArtifactOutlookMailbox covers Microsoft Outlook Personal Folder (.pst)
	// and Offline Storage Table (.ost) mailbox databases (Unicode v23 and
	// Outlook 2013+ v36).
	ArtifactOutlookMailbox = "outlook_mailbox"

	// ArtifactOfficeDocument covers OLE2 and OOXML Office documents (.doc,
	// .docm, .xls, .xlsm, .ppt, .pptm) with VBA macros, Excel 4.0 XLM
	// macrosheets, docVars, or external template relationships.
	ArtifactOfficeDocument = "office_document"

	// ArtifactScriptFile covers standalone malicious script, HTA, web-root
	// webshell/HTML-smuggling, and KDE Plasma plasmoid static triage.
	ArtifactScriptFile = "script_file"

	// ArtifactMMCConsole covers Microsoft Management Console (.msc) XML files
	// including GrimResource (CVE-2024-43572) apds.dll/XSLT/script abuse.
	ArtifactMMCConsole = "mmc_console"

	// ArtifactOneNoteDocument covers Microsoft OneNote (.one / MS-ONESTORE)
	// embedded FileDataStoreObject attachment carving and extension spoofing.
	ArtifactOneNoteDocument = "onenote_document"

	// ArtifactBrowserCredentials covers Chromium Login Data plaintext metadata,
	// Firefox logins.json/formhistory, and Windows DPAPI master-key inventory.
	ArtifactBrowserCredentials = "browser_credentials"

	// ArtifactGitRepository covers bounded .git loose-object commit history
	// secret and deleted-token triage.
	ArtifactGitRepository = "git_repository"

	// ArtifactPDFDocument covers bounded PDF document triage (JavaScript,
	// OpenAction/AA, Launch actions, external URIs, and EmbeddedFile streams).
	ArtifactPDFDocument = "pdf_document"

	// ArtifactK8sManifest covers Kubernetes cluster YAML manifest snapshots
	// (Pods, Deployments, DaemonSets, Jobs, CronJobs, Roles, ClusterRoles,
	// RoleBindings, ClusterRoleBindings, ConfigMaps, and Secret key metadata).
	ArtifactK8sManifest = "k8s_manifest"

	// ArtifactProcmon is a Sysinternals Process Monitor (.PML) binary trace log.
	ArtifactProcmon = "procmon_pml"

	// ArtifactAPIMonitor is a Rohitab API Monitor (.apmx64 / .apmx86) capture archive.
	ArtifactAPIMonitor = "api_monitor"

	// ArtifactMAVLinkTelemetry is a MAVLink UAV telemetry log (.tlog).
	ArtifactMAVLinkTelemetry = "mavlink_telemetry"
)

// Event types recognized in Phase 1. EventType is the normalized,
// artifact-agnostic vocabulary that the detection engine reasons over --
// deliberately smaller than the set of Windows Event IDs or artifact
// formats it's derived from.
const (
	EventLogonSuccess        = "logon_success"
	EventLogonFailure        = "logon_failure"
	EventProcessCreate       = "process_create"
	EventPowerShellScript    = "powershell_script_block"
	EventPrefetchExecution   = "prefetch_execution"
	EventRegistryRunKey      = "registry_run_key_set"
	EventScheduledTaskCreate = "scheduled_task_created"
	EventNetworkConnection   = "network_connection"
)

// Event types added in Phase 4 ("Expand Windows DFIR Triage Coverage").
// Each one earns its place by feeding a specific detection rule or
// correlation added in the same phase -- see internal/detect and
// internal/correlate -- rather than being coverage for its own sake.
const (
	// EventLogonExplicitCreds is Security 4648 (a logon was attempted
	// using explicit credentials) -- the classic "runas"/lateral-movement
	// signal, and step one of the credential-abuse correlation.
	EventLogonExplicitCreds = "logon_explicit_credentials"
	// EventPrivilegedLogon is Security 4672 (special privileges assigned
	// to a new logon) -- an administrator-equivalent logon indicator.
	EventPrivilegedLogon = "privileged_logon"
	// EventKerberosTGTRequest is Security 4768 (a Kerberos
	// Ticket-Granting-Ticket was requested).
	EventKerberosTGTRequest = "kerberos_tgt_request"
	// EventKerberosServiceTicket is Security 4769 (a Kerberos service
	// ticket was requested).
	EventKerberosServiceTicket = "kerberos_service_ticket_request"
	// EventNTLMAuth is Security 4776 (the domain controller attempted to
	// validate credentials for an NTLM logon).
	EventNTLMAuth = "ntlm_authentication"
	// EventServiceInstall is System 7045 (a new service was installed on
	// the system), reported by the Service Control Manager provider --
	// the classic service-persistence/service-execution signal.
	EventServiceInstall = "service_install"
	// EventFileCreate is Sysmon Event ID 11 (FileCreate) -- a process
	// wrote a file, most useful for observing a payload being dropped to
	// disk before it's executed.
	EventFileCreate = "file_create"
	// EventFileDelete is Sysmon Event ID 23 (FileDelete) -- a process
	// deleted a file, useful for spotting anti-forensics or temporary
	// staging cleanup.
	EventFileDelete = "file_delete"
	// EventRegistryPersistence is a registry persistence location other
	// than a Run/RunOnce key -- Winlogon Shell/Userinit, IFEO Debugger
	// hijacking, AppInit_DLLs, or a service's ImagePath -- classified by
	// internal/parsers/regpersist and reported identically whether the
	// evidence came from an RECmd hive snapshot or a real-time Sysmon
	// registry event. Run/RunOnce keys keep using EventRegistryRunKey
	// (unchanged from Phase 1) so existing behavior/tests are undisturbed.
	EventRegistryPersistence = "registry_persistence"
	// EventRegistryKeyLastWrite records that a registry key carried a
	// particular last-write timestamp -- an observation, not an action.
	// The hive records only that the key was written at that moment; it
	// does not say by whom, or that it was created then, so the event
	// type is named for exactly what the evidence supports. No detection
	// rule consumes it: it exists for timeline visibility and provenance.
	EventRegistryKeyLastWrite = "registry_key_last_write"
	// EventPowerShellHistoryCommand is one command recovered from a
	// PowerShell console history file. Deliberately distinct from
	// EventPowerShellScript (script-block logging), because that artifact
	// carries an execution timestamp and this one does not: a history
	// entry proves a command was TYPED, not when it ran, or whether it
	// ran at all.
	EventPowerShellHistoryCommand = "powershell_history_command"
	// EventBashHistoryCommand is one command recovered from a POSIX shell
	// history file. Like EventPowerShellHistoryCommand it proves a command
	// was entered, not that it ran or succeeded.
	EventBashHistoryCommand = "bash_history_command"
	// EventSessionStart is a login session opened (wtmp USER_PROCESS).
	EventSessionStart = "session_start"
	// EventSessionEnd is a login session closed (wtmp DEAD_PROCESS). The
	// record carries the terminal and PID, not the user, so the user is
	// empty and an analyst pairs it with the start by line.
	EventSessionEnd = "session_end"
	// EventSystemBoot is a BOOT_TIME record in wtmp.
	EventSystemBoot = "system_boot"
	// EventPrivilegeSwitch is an su attempt: a user asked to become another
	// account. Outcome is in Extra; the switch itself is what is recorded.
	EventPrivilegeSwitch = "privilege_switch"
	// EventSudoCommand is a command sudo authorised to run as another user.
	// sudo logs the authorisation, not a confirmed execution.
	EventSudoCommand = "sudo_command"
	// EventScheduledJobRun is a cron job that cron started, with the command
	// it ran and the account it ran as. cron records the start, not the result.
	EventScheduledJobRun = "scheduled_job_run"
	// EventJournalEntry is one systemd journal entry. The message and the
	// process fields are as the service logged them; the entry is not
	// interpreted beyond that.
	EventJournalEntry = "journal_entry"
	// EventBrowserVisit is one recorded page visit from a browser history
	// database.
	EventBrowserVisit = "browser_visit"
	// EventDNSQuery is Sysmon Event ID 22 (DNSEvent) -- a process resolved
	// a domain name.
	EventDNSQuery = "dns_query"

	// Filesystem events, from NTFS $MFT records (Phase 15).
	//
	// FOUR SEPARATE TYPES, not one "filesystem" event with a timestamp
	// field. NTFS records four independent times per file and they mean
	// different things: when it came into existence, when its contents
	// were last written, when its MFT record last changed, and when it
	// was last read. Collapsing them would make "created" and "accessed"
	// indistinguishable on a timeline, which is precisely the
	// distinction an examiner is looking for.
	//
	// These describe the FILESYSTEM's own record of a file. They assert
	// nothing about who acted or what ran -- NTFS records neither -- and
	// nothing downstream may infer a user or a process from them.
	EventFilesystemCreated  = "filesystem_created"
	EventFilesystemModified = "filesystem_modified"
	EventFilesystemChanged  = "filesystem_changed"
	EventFilesystemAccessed = "filesystem_accessed"

	// USN change journal events (Phase 16).
	//
	// Separate from the filesystem_* types above because they come from
	// a DIFFERENT SOURCE with different guarantees. An $MFT event is the
	// current state of a file's metadata; a USN event is a historical
	// record that the volume observed a change -- including for files
	// that no longer exist. An examiner must be able to tell which they
	// are reading, so the two vocabularies never merge.
	//
	// One event per USN record, typed by the most significant reason bit
	// present. The complete raw reason mask travels with every event, so
	// the translation can always be checked against what the journal
	// actually said.
	EventUsnCreate         = "usnjrnl_create"
	EventUsnDelete         = "usnjrnl_delete"
	EventUsnModify         = "usnjrnl_modify"
	EventUsnRename         = "usnjrnl_rename"
	EventUsnMetadataChange = "usnjrnl_metadata_change"

	// EventBrowserCacheEntry is a resource the browser cached (Phase 14).
	//
	// ONE event type, not several. The cache formats Tracefall reads
	// record a single meaningful time per entry -- when it was last
	// fetched -- so a second event type would either duplicate that
	// observation or need a timestamp the cache does not store.
	//
	// This event asserts that the browser HELD a cached copy of a
	// resource at a recorded time. It asserts nothing about the user:
	// not that they navigated to it, saw it, clicked it, downloaded it
	// or ran it. Most cache entries are subresources fetched
	// automatically by a page.
	EventBrowserCacheEntry = "browser_cache_entry"

	// LNK target metadata (Phase 17). THREE event types, one per
	// timestamp the shortcut records, mirroring how the $MFT's four
	// timestamps are handled: each is a distinct observation about the
	// TARGET FILE, and collapsing them would discard two of the three.
	//
	// Every one of these describes the target's own MACE time as it
	// stood when the shortcut was last written. None of them is a launch
	// of the target, and none may be read as one -- see ArtifactLNK.
	EventLnkTargetCreated  = "lnk_target_created"
	EventLnkTargetModified = "lnk_target_modified"
	EventLnkTargetAccessed = "lnk_target_accessed"

	// Jump List entries (phase 21). TWO event types, because the two
	// timestamps a Jump List can supply mean different things and must
	// never be collapsed:
	//
	// EventJumpListEntryAccess is the Jump List's OWN timestamp -- when
	// the application last recorded reaching the item, from the DestList.
	// It is the closest thing the artifact has to a moment of use, and it
	// is still not proof of execution: an item is recorded when opened,
	// saved, previewed, or reached through a dialog.
	EventJumpListEntryAccess = "jumplist_entry_access"
	// EventJumpListTargetMetadata is a TARGET FILE timestamp carried by
	// the embedded shortcut -- the target's own creation, write or access
	// time as it stood when the shortcut was written. It describes the
	// file, not any use of it, exactly as the standalone LNK events do.
	EventJumpListTargetMetadata = "jumplist_target_metadata"

	// EventRecycleBinDeletion is the moment a file was moved to the
	// Recycle Bin, from an $I metadata record.
	//
	// It is NOT the file's last-write time, not its creation time, and
	// not evidence that anything ran. One event type, because an $I
	// record carries exactly one timestamp.
	EventRecycleBinDeletion = "recyclebin_deletion"

	// EventUserAssistActivity is one UserAssist entry.
	//
	// Named "activity", not "execution", and that is the whole point.
	// UserAssist counts launches Explorer performed -- from the Start
	// menu, the desktop, a shortcut. A program run from a script, a
	// service or a command prompt never appears, so the absence of an
	// entry proves nothing, and the presence of one is evidence that this
	// USER's shell launched the item, not that a process was created at
	// the recorded instant. Security 4688 is what records that.
	EventUserAssistActivity = "userassist_activity"

	// EventShellBagNavigation is one reconstructed ShellBags entry:
	// Explorer recorded a folder.
	//
	// Not "file opened" and not "folder opened at time T". The registry
	// key's last-write time is when Explorer last updated that node of
	// the BagMRU tree; the shell item's own DOS timestamps are local-time
	// wall-clock readings with no timezone and are reported as metadata
	// rather than placed on the timeline. See internal/shellbag.
	EventShellBagNavigation = "shellbag_navigation"

	// EventAmcacheApplication is one Amcache entry.
	//
	// "Application", not "execution". Amcache records that Windows'
	// application-compatibility machinery CATALOGUED a binary -- which
	// happens on installation, on inventory scans and on execution
	// alike. It is application-presence evidence with strong identifying
	// metadata (path, SHA-1, publisher, size), not a process-creation
	// record. Security 4688 is what records that.
	EventAmcacheApplication = "amcache_application"

	// EventShimcacheEntry is one Windows Shimcache (AppCompatCache) entry
	// from a SYSTEM hive.
	//
	// Presence in AppCompatCache records that Windows' application
	// compatibility subsystem observed the file path; presence alone does
	// not prove execution, and the recorded timestamp is the file's NTFS
	// LastModified timestamp at cache-write time, not execution time.
	EventShimcacheEntry = "shimcache_entry"

	// EventSAMLocalAccount is one Windows LOCAL ACCOUNT record read from
	// a SAM hive: the account's name, its RID, its account-control
	// flags, its stored timestamps, and -- when the SYSTEM hive's boot
	// key was also present -- its NTLM PASSWORD HASH.
	//
	// What this event is NOT, deliberately and in every case:
	//
	//   - not a logon. An account existing is not an authentication.
	//     Security 4624/4625 record those.
	//   - not a password change. The record carries a
	//     "password last set" timestamp, which is reported AS THAT and
	//     is not the event's own time.
	//   - not persistence, and not execution. Nothing here ran.
	//   - not a finding. A local account having a password hash is what
	//     a Windows machine looks like; it is evidence, and calling it
	//     an alert would bury the real ones.
	//
	// The event carries NO TIMESTAMP of its own. A SAM record does not
	// say when it was written, and the hive's or the file's modification
	// time would be a different fact wearing this event's clothes. The
	// account's own timestamps travel as explicitly-labelled fields.
	//
	// The NTLM value is a PASSWORD HASH. It is not a password, it is not
	// reversible into one, and Tracefall does not attempt to recover
	// one. See internal/sam.
	EventSAMLocalAccount = "sam_local_account"

	// EventCachedDomainLogon is one cached Active Directory domain logon record
	// read from the Windows SECURITY hive (Cache\NL$1..NL$10). Its timestamp is
	// the NL_RECORD.LastWrite FILETIME recording when Windows cached that domain
	// logon. When the SYSTEM hive supplies the machine boot key, the record
	// carries decoded account/domain/group RID metadata and the stored DCC2
	// password hash; Tracefall never attempts to crack or recover passwords.
	EventCachedDomainLogon = "cached_domain_logon"

	// EventLSASecretInventory records metadata about one key under
	// SECURITY\Policy\Secrets\* (name, category, key last-write timestamp, and
	// whether CurrVal/OldVal exist). Plaintext secret values are never emitted.
	EventLSASecretInventory = "lsa_secret_inventory"

	// EventRecentDocument is one RecentDocs MRU entry: Explorer recorded
	// a document as recently opened. The key's last-write time dates the
	// MOST RECENT entry only -- see internal/parsers/registry.
	EventRecentDocument = "recent_document"

	// EventRunMRUCommand is one Run-dialog MRU entry: a command was
	// TYPED into the Run dialog and accepted. Not proof it executed
	// successfully, and not a process-creation record.
	EventRunMRUCommand = "run_mru_command"

	// EventTypedPath is one Explorer address-bar entry: a path was typed
	// there. Not proof the path was opened, and certainly not that
	// anything was executed.
	EventTypedPath = "typed_path"

	// EventOpenSaveMRU is one Open/Save common-dialog MRU entry: a file
	// was selected in an open or save dialog.
	EventOpenSaveMRU = "opensave_mru"

	// EventMUICacheEntry is one MUICache entry: Windows cached an
	// application's display name. Presence evidence only -- the shell
	// caches these on enumeration, not just on launch.
	EventMUICacheEntry = "muicache_entry"

	// EventActivityRecorded is one Windows Timeline activity.
	//
	// "Recorded", not "executed": the Activities provider logs
	// application and document focus, and an activity row is not a
	// process-creation record.
	EventActivityRecorded = "activity_recorded"

	// EventBrowserDownload is one browser download record: the browser
	// retrieved a resource to a local path. Downloaded is not opened and
	// is not executed.
	EventBrowserDownload = "browser_download"

	// EventLogoff is a Windows logoff record (Security 4634/4647). It
	// bounds a session that EventLogonSuccess opened, which is what makes
	// "who was at this machine, and when" answerable rather than
	// open-ended.
	EventLogoff = "logoff"

	// EventFileZillaServerEntry is one server entry held by a FileZilla
	// client. It carries NO TIMESTAMP: neither recentservers.xml nor
	// sitemanager.xml records when an entry was created or used, and the
	// file's own mtime describes the file rather than the entry.
	//
	// It is not a network connection, not a logon, and not a transfer.
	// The strongest reading recentservers.xml supports is that a
	// connection to this host was ATTEMPTED from this user's profile.
	EventFileZillaServerEntry = "filezilla_server_entry"

	// EventImageMetadataRecorded is the metadata one image file carries.
	// Its time, when it has one, is the EXIF DateTimeOriginal -- when the
	// exposure was recorded according to the writing device's own clock.
	// It is never a filesystem timestamp.
	EventImageMetadataRecorded = "image_metadata_recorded"

	// Memory-image events (internal/parsers/volatility). Processes and
	// connections found in memory reuse EventProcessCreate and
	// EventNetworkConnection, because "a process was created at T" and
	// "this socket connected to X" are what they state, and the existing
	// rules already know how to read them; Extra["evidence_kind"]="memory"
	// and the artifact type say where they came from. The four below have
	// no disk or log equivalent.

	// EventNetworkListener is a socket that was listening (or bound) when
	// memory was captured. It has no remote end.
	EventNetworkListener = "network_listener"

	// EventMemoryInjection is a malfind hit: a private, executable region
	// of a process's memory. It is a HEURISTIC indicator, common in
	// benign JIT-compiled code, and never proof of injection.
	EventMemoryInjection = "memory_injection_suspect"

	// EventMemoryService is a service present in the service table at
	// capture. It is a state, not an installation: it says nothing about
	// when or how the service was installed.
	EventMemoryService = "service_in_memory"

	// EventMemorySnapshot marks the moment the memory image was taken
	// (the system's own clock) and records what the analysis could and
	// could not produce.
	EventMemorySnapshot = "memory_snapshot"

	// EventMemoryConsole is one command line a console still held in memory
	// at capture. It is what the console remembered, in order; it does not
	// say when each command was typed (the console keeps no times).
	EventMemoryConsole = "console_command_in_memory"
	// EventMemoryConsoleScreen is the text of a console's screen buffer at
	// capture: commands and their output as they were displayed.
	EventMemoryConsoleScreen = "console_screen_in_memory"
	// EventMemoryFile is a file object the kernel held at capture. It shows
	// the file was open or cached, not that it still exists on disk, and it
	// carries no content hash.
	EventMemoryFile = "file_object_in_memory"
	// EventMemoryFileContent is what was read back of a file from memory and
	// inspected without running it: its hash, what it is by its bytes, and the
	// properties of a Windows program. The bytes are what memory held (the
	// resident pages, laid out as the cache or the loader had them), so the
	// hash is the hash of that, not necessarily of the file on disk.
	EventMemoryFileContent = "file_content_from_memory"

	// EventMemoryProcessEnv is a security-relevant environment variable read
	// from a process PEB in memory at capture (e.g., profiler hooks, proxy
	// settings, or redacted secret-named variables).
	EventMemoryProcessEnv = "memory_process_env"
	// EventMemoryHandle is a high-signal kernel handle held open by a process
	// at capture (process handles, named mutants, named pipes, or suspicious
	// file handles).
	EventMemoryHandle = "memory_handle"
	// EventMemoryMutant is a named mutant (mutex) object discovered by pool
	// scanning memory at capture.
	EventMemoryMutant = "memory_mutant"
	// EventMemoryCrashMetadata is crash dump header metadata recorded when a
	// Windows crash dump was generated (dump type, bugcheck code and parameters,
	// OS version).
	EventMemoryCrashMetadata = "memory_crash_metadata"
	// EventMemoryYaraMatch is a YARA signature match observed against process
	// VAD or physical memory at capture.
	EventMemoryYaraMatch = "memory_yara_match"
	// EventMemoryKernelCallback is a kernel notification callback registered in
	// memory at capture (process, thread, image, object, or registry callbacks).
	EventMemoryKernelCallback = "memory_kernel_callback"
	// EventMemoryKernelHook is an anomalous kernel dispatch hook observed at
	// capture, such as an SSDT entry pointing outside core Windows kernel
	// modules or a driver IRP handler pointing outside its owning driver.
	EventMemoryKernelHook = "memory_kernel_hook"
	// EventMemoryKernelModule is a loaded or recently unloaded kernel driver
	// module observed in memory at capture.
	EventMemoryKernelModule = "memory_kernel_module"
	// EventMemoryOrphanKernelThread is a kernel thread whose start address falls
	// outside any loaded kernel module at capture.
	EventMemoryOrphanKernelThread = "memory_orphan_kernel_thread"
	// EventMemoryKernelTimer is an anomalous kernel timer (KTIMER/DPC routine)
	// observed in memory at capture with an unbacked or non-core handler module.
	EventMemoryKernelTimer = "memory_kernel_timer"
	// EventMemorySyscallEvasion is a process memory indicator of direct,
	// indirect, or unhooked system-call evasion observed at capture.
	EventMemorySyscallEvasion = "memory_syscall_evasion"
	// EventMemoryETWPatch is an in-memory patch detected on an Event Tracing for
	// Windows (ETW) function in a process at capture.
	EventMemoryETWPatch = "memory_etw_patch"
	// EventMemorySkeletonKey is a Skeleton Key credential-bypass anomaly
	// detected in LSASS memory at capture.
	EventMemorySkeletonKey = "memory_skeleton_key"
	// EventMemoryVADRegion is a high-signal anomalous Virtual Address Descriptor
	// (VAD) memory region in a process at capture (private RWX, unbacked
	// executable memory, or a module-stomping candidate).
	EventMemoryVADRegion = "memory_vad_region"
	// EventMemoryCertificate is an X.509 certificate entry recovered from
	// registry hives in memory at capture (windows.registry.certificates).
	EventMemoryCertificate = "memory_certificate"
	// EventMemoryMFTEntry is a high-signal NTFS MFT or Alternate Data Stream
	// entry recovered by scanning memory (windows.mftscan / windows.mftscan.ADS).
	EventMemoryMFTEntry = "memory_mft_entry"
	// EventMemoryCredPosture is an aggregated credential-hygiene posture summary
	// derived from SAM hashdump or LSA cachedump in memory (never stores raw
	// password hashes).
	EventMemoryCredPosture = "memory_cred_posture"
	// EventMinidumpSummary summarizes a parsed Windows Minidump (MDMP) binary,
	// including OS version, architecture, PID, module/thread counts, RWX region
	// counts, and LSASS credential-dump module signature matches.
	EventMinidumpSummary = "minidump_summary"
	// EventMinidumpModule is a loaded or high-interest module recorded in a
	// Windows Minidump ModuleListStream.
	EventMinidumpModule = "minidump_module"
	// EventMinidumpMemoryRegion is an anomalous committed private executable
	// virtual memory region recorded in a Windows Minidump MemoryInfoListStream.
	EventMinidumpMemoryRegion = "minidump_memory_region"
	// EventPagefileIndicator is a redacted high-signal indicator (YARA-lite hit,
	// command fragment, cloud IMDS endpoint, or encrypted DMG header) found in a
	// non-zero page of a pagefile, swapfile, hiberfil, or macOS sleepimage.
	EventPagefileIndicator = "pagefile_indicator"

	// Linux Wave 4 memory-image events (internal/parsers/volatility/linux_wave4.go).
	// EventMemoryLinuxEBPF is a loaded eBPF program observed in Linux kernel
	// memory at capture.
	EventMemoryLinuxEBPF = "memory_linux_ebpf"
	// EventMemoryLinuxNetfilterHook is an anomalous Linux Netfilter hook
	// observed in kernel memory at capture (flagged as hooked, unbacked, or
	// owned by a non-core module).
	EventMemoryLinuxNetfilterHook = "memory_linux_netfilter_hook"
	// EventMemoryLinuxMalfind is an anonymous or suspicious executable memory
	// region reported by linux.malfind at capture.
	EventMemoryLinuxMalfind = "memory_linux_malfind"
	// EventMemoryLinuxProcMap is a high-signal anomalous process mapping,
	// open file handle, or mapped ELF observed in Linux memory at capture
	// (memfd fileless execution, deleted executable, or temp shared object).
	EventMemoryLinuxProcMap = "memory_linux_proc_map"
	// EventMemoryLinuxCapability is a non-standard or non-root Linux process
	// holding dangerous kernel capabilities in memory at capture.
	EventMemoryLinuxCapability = "memory_linux_capability"
	// EventMemoryLinuxPtrace is an active ptrace attachment observed in Linux
	// kernel memory at capture.
	EventMemoryLinuxPtrace = "memory_linux_ptrace"
	// EventMemoryLinuxMount is an anomalous Linux mount point observed in
	// kernel memory at capture (e.g., /proc/<pid> bind-mount hiding or
	// container-escape host/cgroup/docker.sock bind mount).
	EventMemoryLinuxMount = "memory_linux_mount"
	// EventMemoryLinuxIDTHook is an anomalous Linux Interrupt Descriptor Table
	// (IDT) entry pointing outside core kernel modules or flagged as hooked.
	EventMemoryLinuxIDTHook = "memory_linux_idt_hook"

	// macOS memory-image events (internal/parsers/volatility/mac.go).
	// EventMemoryMacKernelHook is an anomalous macOS syscall, Mach trap table,
	// or sysctl handler observed in kernel memory at capture.
	EventMemoryMacKernelHook = "memory_mac_kernel_hook"
	// EventMemoryMacFilterHook is an anomalous macOS kauth listener, socket
	// filter, or kernel timer observed in memory at capture.
	EventMemoryMacFilterHook = "memory_mac_filter_hook"
	// EventMemoryMacMalfind is a suspicious executable memory region reported
	// by mac.malfind at capture.
	EventMemoryMacMalfind = "memory_mac_malfind"
	// EventMemoryMacKernelExtension is a loaded macOS kernel extension (kext)
	// observed in memory at capture (mac.lsmod).
	EventMemoryMacKernelExtension = "memory_mac_kext"
	// EventMemoryMacFileHandle is a high-signal anomalous open file handle
	// observed in macOS memory at capture (deleted binary, hidden dot
	// executable, or temp/shared directory executable).
	EventMemoryMacFileHandle = "memory_mac_file_handle"
	// EventMemoryMacEnvar is a security-relevant environment variable observed
	// in macOS process memory at capture (DYLD_*, LD_*, proxy, runtime hooks,
	// or redacted secret-named variables).
	EventMemoryMacEnvar = "memory_mac_envvar"

	// EventMemoryFindEvilHit is an in-memory anomaly or YARA detection reported
	// by MemProcFS FindEvil (findevil.txt / findevil.csv), such as PE injection,
	// process hollowing, unbacked threads, patched PE headers, or YARA hits.
	EventMemoryFindEvilHit = "memory_findevil_hit"

	// Linux Deep Forensics Wave 1 events (system configuration, binary login
	// history, and ext4 filesystem metadata).
	// EventLinuxPasswdEntry is a local Unix account record from /etc/passwd.
	EventLinuxPasswdEntry = "linux_passwd_entry"
	// EventLinuxShadowPosture is a password-posture record from /etc/shadow
	// with password hashes classified and redacted at read time.
	EventLinuxShadowPosture = "linux_shadow_posture"
	// EventLinuxGroupEntry is a local Unix group membership record from /etc/group.
	EventLinuxGroupEntry = "linux_group_entry"
	// EventLinuxSudoersRule is an authorization or Defaults rule from /etc/sudoers
	// or /etc/sudoers.d/*.
	EventLinuxSudoersRule = "linux_sudoers_rule"
	// EventLinuxSSHDConfig is a security-relevant directive from /etc/ssh/sshd_config
	// or /etc/ssh/sshd_config.d/*.conf.
	EventLinuxSSHDConfig = "linux_sshd_config"
	// EventLinuxTimezone is host timezone configuration parsed from /etc/localtime
	// (RFC 8536 TZif binary) or /etc/timezone.
	EventLinuxTimezone = "linux_timezone"
	// EventLinuxLastLog is a per-UID most recent login record from /var/log/lastlog.
	EventLinuxLastLog = "linux_lastlog"
	// EventLinuxExt4Capability is a Linux file capability (security.capability)
	// stored in an ext4 extended attribute.
	EventLinuxExt4Capability = "linux_ext4_capability"
	// EventLinuxInodeAnomaly is a Linux filesystem inode metadata anomaly
	// (e.g., timestamp stomping or suspicious permission/attribute state).
	EventLinuxInodeAnomaly = "linux_inode_anomaly"
	// EventLinuxPersistenceEntry is a Linux persistence mechanism entry parsed
	// from shell/PAM/init/library/module/rc configuration artifacts.
	EventLinuxPersistenceEntry = "linux_persistence_entry"
	// EventLinuxAuditTTY is a TTY keystroke audit record emitted by Linux
	// auditd (pam_tty_audit, type=TTY) with password-entry segments redacted.
	EventLinuxAuditTTY = "linux_audit_tty"
	// EventLinuxAuditKernel is a Linux auditd kernel, firewall, service, or
	// audit-subsystem configuration record (BPF, NETFILTER_CFG, SERVICE_STOP,
	// CONFIG_CHANGE).
	EventLinuxAuditKernel = "linux_audit_kernel"
	// EventMySQLLogEntry is one MySQL or MariaDB error log, general query log,
	// or slow query log record with SQL password redaction applied.
	EventMySQLLogEntry = "mysql_log_entry"
	// EventLinuxELFTriage is a static ELF binary inspection record summarizing
	// headers, RWX segments, packing indicators, RPATH/RUNPATH, and symbols.
	EventLinuxELFTriage = "linux_elf_triage"
	// EventLinuxLiveMetadata is a Linux live-response or UAC triage metadata
	// record (such as UAC collection metadata or loaded kernel module entries).
	EventLinuxLiveMetadata = "linux_live_metadata"

	// EventAWSCloudTrail is a normalized AWS CloudTrail control-plane or
	// data-plane API audit event with secrets redacted at read time.
	EventAWSCloudTrail = "aws_cloudtrail_event"

	// EventAWSGuardDutyFinding is a normalized AWS GuardDuty threat-detection
	// finding record preserving severity, resource identity, and actor details.
	EventAWSGuardDutyFinding = "aws_guardduty_finding"

	// EventM365UALEntry is a normalized Microsoft 365 Unified Audit Log entry
	// preserving nested AuditData parameters with secrets redacted at read time.
	EventM365UALEntry = "m365_ual_entry"

	// EventAzureEntraEntry is a normalized Microsoft Entra ID sign-in or
	// directory audit log event.
	EventAzureEntraEntry = "azure_entra_event"

	// EventAzureActivityEntry is a normalized Azure ARM Activity or Key Vault
	// diagnostic audit event.
	EventAzureActivityEntry = "azure_activity_event"

	// EventGCPAuditEntry is a normalized Google Cloud Platform Cloud Audit Log
	// event with secrets and private keys redacted at read time.
	EventGCPAuditEntry = "gcp_audit_event"

	// EventGWorkspaceEntry is a normalized Google Workspace Admin Reports API
	// audit event expanded from activity records with token redaction.
	EventGWorkspaceEntry = "gworkspace_audit_event"

	// EventK8sAuditEntry is a normalized Kubernetes API Server Audit Log event
	// with bearer tokens, secrets, and kubeconfig credentials redacted.
	EventK8sAuditEntry = "k8s_audit_event"

	// EventMacOSLaunchdEntry is a macOS LaunchAgent, LaunchDaemon,
	// SystemExtension, or LoginItem configuration record extracted from plist.
	EventMacOSLaunchdEntry = "macos_launchd_entry"

	// EventMacOSTCCGrant is a macOS TCC.db privacy permission entry recording
	// service, client identity, authorization value, reason, and code-signing
	// requirement presence.
	EventMacOSTCCGrant = "macos_tcc_grant"

	// EventMacOSQuarantineEvent is a macOS Gatekeeper QuarantineEventsV2
	// download record normalized from CoreData/Mac Absolute Time to UTC.
	EventMacOSQuarantineEvent = "macos_quarantine_event"

	// EventMacOSUserAccount is a macOS dslocal user account snapshot with
	// password hash blobs redacted to safe posture metadata.
	EventMacOSUserAccount = "macos_user_account"

	// EventMacOSUnifiedLogEntry is a normalized macOS Unified Log entry or
	// binary .tracev3 header metadata summary with credentials redacted.
	EventMacOSUnifiedLogEntry = "macos_unified_log_entry"

	// EventMacOSFSEventsEntry is one filesystem change record decoded from a
	// macOS .fseventsd 1SLD/2SLD journal stream.
	EventMacOSFSEventsEntry = "macos_fsevents_entry"

	// EventMacOSInstallALFEntry is a macOS install.log package record or
	// Application Firewall (com.apple.alf.plist) state/exception snapshot.
	EventMacOSInstallALFEntry = "macos_install_alf_entry"

	// EventMacOSKnowledgeCEntry is a pattern-of-life record extracted from
	// Apple CoreDuet knowledgeC.db normalized from Mac Absolute Time to UTC.
	EventMacOSKnowledgeCEntry = "macos_knowledgec_entry"

	// EventMacOSBiomeEntry is a bounded segment record decoded from an Apple
	// Biome SEGB v1/v2 binary stream normalized from Mac Absolute Time to UTC.
	EventMacOSBiomeEntry = "macos_biome_entry"

	// EventMacOSSafariVisit is a Safari browsing visit extracted from
	// Safari/History.db normalized from Mac Absolute Time to UTC.
	EventMacOSSafariVisit = "macos_safari_visit"

	// EventMacOSSafariDownload is a Safari download record extracted from
	// Safari/Downloads.plist with URL credentials redacted.
	EventMacOSSafariDownload = "macos_safari_download"

	// EventIOSBackupEntry is a normalized iOS Logical Backup file inventory or
	// backup metadata record with keybags and secrets stripped.
	EventIOSBackupEntry = "ios_backup_entry"

	// EventAppleSysdiagnoseEntry is a normalized Apple .ips crash report or
	// sysdiagnose ps/netstat/lsof triage record.
	EventAppleSysdiagnoseEntry = "apple_sysdiagnose_entry"

	// EventAppleDMGMetadata is a macOS encrypted DMG (encrcdsa/cdsaencr) or
	// UDIF koly header metadata snapshot with key material never emitted.
	EventAppleDMGMetadata = "apple_dmg_metadata"

	// EventImageGPSRecorded is a coordinate an image's EXIF GPS block
	// recorded. The position is OBSERVED in the file; any country derived
	// from it is DERIVED, and the event keeps the two apart.
	EventImageGPSRecorded = "image_gps_recorded"

	// EventAccountChange is a change to a local account or group that the
	// system recorded: created, deleted, modified, enabled, disabled, a
	// password changed or reset, or a member added to or removed from a
	// group. Extra["action"] names which, Extra["object_type"] is "user" or
	// "group" and Extra["object_name"] is the account or group changed.
	// The record says the system applied the change; it does not say who
	// was entitled to ask for it.
	EventAccountChange = "account_change"
	// EventPackageChange is a package the package manager installed,
	// upgraded, removed or purged. It proves the package database changed,
	// not that anything in the package ran.
	EventPackageChange = "package_change"
	// EventWebRequest is one request a web server logged. It records what
	// was asked and how the server answered; a request that looks like an
	// attack is an attempt, and a 2xx answer does not prove it worked.
	EventWebRequest = "web_request"
	// EventCryptoURLRetrieval is a URL the CryptoAPI retrieved and cached. It
	// does not identify the program that asked, and most entries are Windows
	// validating certificates.
	EventCryptoURLRetrieval = "crypto_url_retrieval"
	// EventDefenderCommand is one run of MpCmdRun.exe as the Defender tool's own
	// log recorded it: the command line, and the start and end it printed in
	// the machine's local time.
	EventDefenderCommand = "defender_command"
	// EventAntimalwareDetection is the antimalware engine's record that it
	// detected a threat in a resource (a file or a command-line string). It
	// is the engine's own label for what it saw. It does not prove the
	// resource ran, and a CmdLine resource is a command-line string, not a file.
	EventAntimalwareDetection = "antimalware_detection"
	// EventAntimalwareHistory is one engine history observation, not a process
	// start or a successful action. Its time is initial_detection_time only.
	EventAntimalwareHistory = "antimalware_history_observation"
	// EventWMISnapshot is an undated configured object; metadata FILETIMEs are
	// retained raw and are never represented as event firing or execution times.
	EventWMISnapshot = "wmi_configuration_snapshot"
	// EventAntimalwareAction is the antimalware engine's record of an action
	// it took, or failed to take, on a detection. The action status
	// (including a zero error code) describes the engine's action, not
	// whether any other path (a transfer, a command) completed.
	EventAntimalwareAction = "antimalware_action"
	// EventAntimalwareBlock is a real-time protection record that a process
	// creation was blocked. It states that creation was blocked; it is not a
	// process start and must never be treated as one.
	EventAntimalwareBlock = "antimalware_process_blocked"
	// EventSRUMAppUsage is one SRUM application resource record: CPU cycles,
	// foreground time and disk I/O an application used in the interval ending
	// at the record's time.
	EventSRUMAppUsage = "srum_app_usage"
	// EventSRUMNetworkUsage is bytes an application sent and received over one
	// network interface in a SRUM interval.
	EventSRUMNetworkUsage = "srum_network_usage"
	// EventSRUMNetworkConnection is a network connection SRUM recorded: its
	// start and how long it stayed connected.
	EventSRUMNetworkConnection = "srum_network_connection"
	// EventSRUMPushNotification is a push notification delivered to an
	// application, with its payload size.
	EventSRUMPushNotification = "srum_push_notification"
	// EventSRUMSDPNetwork is one row of the SRUM "SDP Network Provider" table:
	// inbound, outbound and total byte counters that the SRUM service wrote for
	// an interval. The row names an object (see the srum docs), not a flow.
	EventSRUMSDPNetwork = "srum_sdp_network"
	// EventSRUMAppTimeline is one row of the SRUM Application Timeline Provider
	// ({5C8CF1C7-7257-4F13-B223-970EF5939312}), recording an application's
	// execution end time, duration (DurationMS), span (SpanMS), and foreground
	// / user-input interaction counters.
	EventSRUMAppTimeline = "srum_app_timeline"
	// EventServiceMessage is a service message a daemon wrote to the system
	// log and that bears on security or integrity: a database running with
	// a passwordless administrator account, corrupt tables, a server
	// restart. Extra["category"] says which kind. Only a short allow-list
	// of messages is emitted, so the absence of one proves nothing.
	EventServiceMessage = "service_message"
	// EventClockObservation is a clock value seen on the wire: an NTP
	// packet's transmit time or an HTTP Date header, together with the capture
	// time of the packet that carried it. Extra["subject_ip"] says whose
	// clock it is. It is raw input to the clock-skew model, not a finding.
	EventClockObservation = "clock_observation"
	// EventCaptureSummary describes a packet capture as a whole: its span,
	// packet counts, what could not be decoded and which limits were reached.
	EventCaptureSummary = "capture_summary"
	// EventTaskCacheEntry is one scheduled task record recovered from the
	// SOFTWARE hive's Schedule\TaskCache\Tree and Tasks\<GUID> keys. It
	// captures cached task configuration, binary Actions (including recovered
	// ExecAction command lines when on-disk XML is deleted), and DynamicInfo
	// last-run state — not a full execution history or process-creation record.
	EventTaskCacheEntry = "task_cache_entry"

	// EventPowerShellTranscript is one command (or non-interactive session
	// header) recovered from a Windows PowerShell transcript file. Transcript
	// timestamps are local machine wall-clock readings without a zone offset
	// unless converted using a host SYSTEM hive TimeBasis.
	EventPowerShellTranscript = "powershell_transcript_command"

	// EventFirewallConnection is one allowed or dropped network packet/flow
	// entry recorded by the host firewall (e.g., Windows Defender Firewall
	// pfirewall.log).
	EventFirewallConnection = "firewall_connection"

	// EventAccountCreated is an explicit account-creation audit record
	// (e.g., Linux auditd ADD_USER).
	EventAccountCreated = "account_created"

	// EventLinuxCronEntry is one scheduled job definition read from a Linux
	// crontab or /etc/cron.d file. Static configuration: proves a schedule was
	// configured, not when or whether it executed.
	EventLinuxCronEntry = "linux_cron_entry"

	// EventLinuxSystemdUnit is one systemd service or timer unit configuration
	// read from a .service or .timer unit file. Static configuration: proves
	// what the unit was configured to execute, not that it ran.
	EventLinuxSystemdUnit = "linux_systemd_unit"

	// EventSSHAuthorizedKey is one public key entry from an SSH authorized_keys
	// file, with its decoded SHA-256 fingerprint, comment, and optional forced
	// command or source restrictions.
	EventSSHAuthorizedKey = "ssh_authorized_key"

	// EventWindowsNotification is one delivered Windows Push Notification row
	// from wpndatabase.db, with its handler app identity and extracted XML text.
	EventWindowsNotification = "windows_notification"

	// EventEditorSession is one editor session tab, recent file, search history
	// entry, or unsaved backup buffer snapshot recovered from Notepad++.
	EventEditorSession = "editor_session"

	// EventDatabaseQuery is one database statement, error, authentication
	// failure, or server lifecycle record logged by a database engine such
	// as PostgreSQL.
	EventDatabaseQuery = "database_query"

	// EventWindowsPCA is one Windows 11 Program Compatibility Assistant (PCA)
	// entry from PcaAppLaunchDic.txt (last GUI execution time, UTC) or
	// PcaGeneralDb0/1.txt (compatibility / abnormal-exit / blocked-driver /
	// installer-failure record, UTC).
	EventWindowsPCA = "windows_pca_entry"

	// EventPHPError is one PHP error_log or WordPress WP_DEBUG_LOG entry
	// (warning, notice, fatal/parse error, or database error query).
	EventPHPError = "php_error"

	// EventSMBShareAccess is a Windows Security Event ID 5140 (network share
	// accessed) or 5145 (detailed file share object access check).
	EventSMBShareAccess = "smb_share_access"

	// EventDeviceActivity is a USB or removable volume registry record
	// (USBSTOR, USB, MountedDevices, or MountPoints2).
	EventDeviceActivity = "device_activity"

	// EventRDPClientHistory is an outbound Windows RDP client history entry
	// (Terminal Server Client Default MRU or Servers UsernameHint).
	EventRDPClientHistory = "rdp_client_history"

	// EventRDPConnectionProfile is a saved Windows Remote Desktop Connection
	// profile (.rdp / Default.rdp) recording destination host, saved username,
	// display resolution, and device redirection settings.
	EventRDPConnectionProfile = "rdp_connection_profile"

	// EventUserSearchQuery is a user-entered Windows Explorer search term
	// recorded in WordWheelQuery.
	EventUserSearchQuery = "user_search_query"

	// EventAppFeatureUsage is a Windows 10/11 Explorer FeatureUsage execution
	// or interaction counter (AppSwitched, AppLaunch, ShowJumpView).
	EventAppFeatureUsage = "app_feature_usage"

	// EventApplicationCrash is a Windows Error Reporting (Report.wer) crash or
	// fault report recording the crashing binary path, faulting module,
	// exception code, loaded modules, and UTC EventTime.
	EventApplicationCrash = "application_crash"

	// EventHostsEntry is a static hostname-to-IP override recorded in a
	// system hosts file (drivers\etc\hosts or /etc/hosts).
	EventHostsEntry = "hosts_entry"

	// EventSearchIndexEntry is an indexed file or document record recovered
	// from Windows Search (Windows.edb, Windows-gather.db, or Windows.db),
	// often surviving file deletion.
	EventSearchIndexEntry = "search_index_entry"

	// EventGPOPolicyEntry is a Group Policy setting recovered from SYSVOL
	// (Registry.pol, GptTmpl.inf, GPP XML, or scripts.ini).
	EventGPOPolicyEntry = "gpo_policy_entry"

	// EventADAccountRecord is an Active Directory security principal posture
	// record recovered read-only from NTDS.dit datatable (UAC flags, SPNs,
	// sIDHistory, Shadow Credentials, RBCD, adminCount, timestamps).
	EventADAccountRecord = "ad_account_record"

	// EventThumbcacheEntry is a cached thumbnail entry recovered from
	// thumbcache_*.db (CMMM), preserving file identity and image hashes even
	// after original files are deleted.
	EventThumbcacheEntry = "thumbcache_entry"

	// EventRDPBitmapCache summarizes or inventories cached remote screen tiles
	// recovered from Windows RDP client Cache*.bin / bcache*.bmc files.
	EventRDPBitmapCache = "rdp_bitmap_cache"

	// EventETWRecord is an Event Tracing for Windows (ETW) event header
	// recovered from a binary .etl file (UTC timestamp, PID, TID, Provider GUID,
	// Event ID, opcode/level).
	EventETWRecord = "etw_record"

	// EventRMMSession is an incoming or outgoing Remote Monitoring & Management
	// session or file-transfer record (AnyDesk, TeamViewer, ScreenConnect).
	EventRMMSession = "rmm_session"

	// EventAppCompatShim is an executable shim, patch, or injected DLL entry
	// recovered from a Windows Application Compatibility .sdb database.
	EventAppCompatShim = "appcompat_shim"

	// EventTLSHandshake records TLS ClientHello/ServerHello fingerprinting
	// (SNI, ALPN, version, cipher, JA3, JA4, JA3S) and X.509 certificate
	// metadata from PCAP, Zeek ssl/x509 logs, or Suricata EVE TLS records.
	EventTLSHandshake = "tls_handshake"

	// EventNetworkAlert records a network IDS/NSM alert or notice emitted by
	// Suricata EVE (alert/anomaly) or Zeek (notice.log).
	EventNetworkAlert = "network_alert"

	// EventNetworkFileTransfer records a file observed in transit over the
	// network (Zeek files.log/ftp.log, Suricata fileinfo, or PCAP file
	// transfers), including hashes, MIME type, filename, and byte volume.
	EventNetworkFileTransfer = "network_file_transfer"

	// EventNetworkKerberos records a Kerberos authentication or service ticket
	// exchange observed on the wire (Zeek kerberos.log, Suricata krb5, or
	// PCAP port 88 dissector).
	EventNetworkKerberos = "network_kerberos"

	// EventAntimalwareLowfiCmdline records a Defender engine lowfi command-line
	// telemetry report from an MPLog support log.
	EventAntimalwareLowfiCmdline = "antimalware_lowfi_cmdline"

	// EventAntimalwareLuaFileTouch records a Defender Lua SetAttribute filter
	// caching disabled event referencing a device file path.
	EventAntimalwareLuaFileTouch = "antimalware_lua_file_touch"

	// EventAntimalwareUnsuccessfulScan records a Defender RTP mini-filter
	// unsuccessful scan referencing a file path and accessing process.
	EventAntimalwareUnsuccessfulScan = "antimalware_unsuccessful_scan"

	// EventAntimalwarePerfFileAccess records a Defender MpPerformance report
	// naming a process, PID, and max-time file path.
	EventAntimalwarePerfFileAccess = "antimalware_perf_file_access"

	// EventSoftEtherCascadeConfig records a SoftEther VPN CascadeList relay
	// configuration entry (static configuration snapshot).
	EventSoftEtherCascadeConfig = "softether_cascade_config"

	// EventEDRQuarantineEncrypted records an encrypted EDR quarantine archive
	// whose payload could not be decrypted with the available keys.
	EventEDRQuarantineEncrypted = "edr_quarantine_encrypted"

	// EventEDRQuarantineManifest records a quarantined file entry listed in an
	// EDR quarantine manifest (e.g., CrowdStrike Falcon Nest fcnest.json).
	EventEDRQuarantineManifest = "edr_quarantine_manifest"

	// EventEDRQuarantineBinary records a binary executable or SoftEther
	// HamCore archive discovered inside a decrypted EDR quarantine container.
	EventEDRQuarantineBinary = "edr_quarantine_binary"

	// EventEDRQuarantineScriptIOC records a script or text file inside a
	// decrypted EDR quarantine container carrying high-signal IOC indicators.
	EventEDRQuarantineScriptIOC = "edr_quarantine_script_ioc"

	// EventSQLiteWALCarved records a forensic string or deleted cell recovered
	// from a SQLite Write-Ahead Log (-wal) frame (including historical
	// salt-mismatched pre-checkpoint frames) or B-tree leaf freeblock.
	EventSQLiteWALCarved = "sqlite_wal_carved_record"

	// EventCollabMessage records a desktop collaboration message or mention
	// recovered from Microsoft Teams or Slack Desktop client artifacts.
	EventCollabMessage = "collab_message"

	// EventCollabFileTransfer records a file download, upload, or attachment
	// link recovered from Microsoft Teams or Slack Desktop client artifacts.
	EventCollabFileTransfer = "collab_file_transfer"

	// EventCollabSession records a Microsoft Teams or Slack Desktop client
	// session, workspace/tenant configuration, or sign-in activity entry.
	EventCollabSession = "collab_session"

	// EventCloudSyncConfig records a OneDrive desktop client account, tenant,
	// or library/folder synchronization scope configuration.
	EventCloudSyncConfig = "cloud_sync_config"

	// EventCloudSyncActivity records a OneDrive desktop client file upload,
	// download, share, or sync state observation.
	EventCloudSyncActivity = "cloud_sync_activity"

	// EventMemoryPoolTagArtifact records a symbol-free carved Windows kernel
	// pool-tag structure (TcpE/TcpL network socket or Proc/Pro\xE3 EPROCESS stub).
	EventMemoryPoolTagArtifact = "memory_pooltag_artifact"

	// EventLinuxShellCommand records a command recovered from Zsh extended
	// history, Fish YAML history, or Python/MySQL/psql REPL history.
	EventLinuxShellCommand = "linux_shell_command"

	// EventLinuxBPFProgram records a loaded Linux eBPF program or map recovered
	// from bpftool prog/map show triage output.
	EventLinuxBPFProgram = "linux_bpf_program"

	// EventLinuxNetfilterRule records a Linux iptables or nftables firewall rule
	// or chain policy recovered from iptables-save, iptables -L, or nft ruleset.
	EventLinuxNetfilterRule = "linux_netfilter_rule"

	// EventLinuxLSOFEntry records an open executable, deleted binary, memfd
	// mapping, or network socket recovered from lsof live-response triage.
	EventLinuxLSOFEntry = "linux_lsof_entry"

	// EventNetworkHTTP2 records a dissected HTTP/2 stream (h2c or TLS-decrypted
	// HTTP/2) carrying decoded HPACK pseudo-headers (:method, :path, :authority,
	// :status) and DATA frame byte volume.
	EventNetworkHTTP2 = "network_http2_stream"

	// EventNetworkTunnel records a covert pivot or VPN/DoH tunnel protocol
	// fingerprinted on the wire (SOCKS4/SOCKS5 proxy, WireGuard handshake, or
	// DNS-over-HTTPS endpoint).
	EventNetworkTunnel = "network_tunnel_detected"

	// EventMobileMessage records an SMS, MMS, iMessage, WhatsApp, Telegram, or
	// Signal/secure-chat message (including revoked/deleted placeholders and
	// disappearing-message timers) from Android or iOS artifacts (FOR585).
	EventMobileMessage = "mobile_message"

	// EventMobileCall records a cellular, FaceTime, or VoIP call log record
	// recovered from Android calllog.db/contacts2.db or iOS CallHistory.storedata.
	EventMobileCall = "mobile_call"

	// EventMobilePackage records an installed Android APK package, installer
	// provenance, granted high-risk permissions, or ADB backup inventory entry.
	EventMobilePackage = "mobile_package"

	// EventMobileDownload records a file downloaded on a mobile device
	// (e.g., Android downloads.db) with source URL, local path, and MIME type.
	EventMobileDownload = "mobile_download"

	// EventMobileNetworkUsage records per-process cellular/Wi-Fi data usage
	// counters from iOS DataUsage.sqlite / netusage.sqlite or Android netstats.
	EventMobileNetworkUsage = "mobile_network_usage"

	// EventMobileSystemLifecycle records mobile device lifecycle, reboot,
	// shutdown.log lingering client, ADB key authorization, Powerlog/UsageStats
	// app activity, or Wi-Fi network history records.
	EventMobileSystemLifecycle = "mobile_system_lifecycle"

	// EventMinidumpException records crash exception context recovered from a
	// Windows Minidump ExceptionStream, ThreadContext, and bounded stack scan
	// (exception code, faulting module+RVA, dereference target, registers, and
	// raw call-stack module return addresses).
	EventMinidumpException = "minidump_exception"

	// EventWebSocketSession records an RFC 6455 WebSocket session upgraded
	// from HTTP 101 Switching Protocols in a network packet capture, including
	// directional frame/byte counts, opcodes, entropy, and bounded previews.
	EventWebSocketSession = "websocket_session"

	// EventBrowserExtension records an installed or unpacked Chromium/Firefox
	// browser extension extracted from Preferences, Secure Preferences, or an
	// extension manifest.json (permissions, host access, service worker, origin).
	EventBrowserExtension = "browser_extension"

	// EventBrowserNativeHost records a browser Native Messaging Host JSON
	// manifest bridging a browser extension to an OS executable via stdio.
	EventBrowserNativeHost = "browser_native_host"

	// EventEmailMessage records an RFC 5322 / MIME email message with sender,
	// recipient, routing, authentication, and attachment summary metadata.
	EventEmailMessage = "email_message"

	// EventEmailAttachment records a decoded MIME attachment inside an email,
	// including hash, double-extension checks, and static script/HTML triage.
	EventEmailAttachment = "email_attachment"

	// EventOfficeMacro records a VBA macro, Excel 4.0 XLM macrosheet, hidden
	// docVar/AlternativeText payload, or external template in an Office file.
	EventOfficeMacro = "office_macro"

	// EventScriptTriage records a suspicious standalone script (.ps1, .sh,
	// .hta, .vbs, .js, .bat, .qml) with deobfuscated indicators and sinks.
	EventScriptTriage = "script_triage"

	// EventWebShellFile records a suspicious server-side webshell (.php/.aspx/
	// .jsp) or client-side HTML smuggling file discovered in a web root.
	EventWebShellFile = "webshell_file"

	// EventMMCConsole records a Microsoft Management Console (.msc) file with
	// suspicious StringTables, apds.dll/res:// references, XSLT, or scripts.
	EventMMCConsole = "mmc_console"

	// EventOneNoteAttachment records an embedded FileDataStoreObject carved
	// from a Microsoft OneNote (.one) container.
	EventOneNoteAttachment = "onenote_attachment"

	// EventBrowserCredential records plaintext metadata for a saved browser
	// credential (Chromium Login Data / Firefox logins.json) or DPAPI key.
	EventBrowserCredential = "browser_credential"

	// EventGitSecret records a credential, token, or private key recovered
	// from .git loose object history.
	EventGitSecret = "git_secret"

	// EventNetworkLDAP records an ASN.1/BER LDAP bind, search, add, modify,
	// or delete operation observed on TCP/389 or 3268 in a packet capture.
	EventNetworkLDAP = "network_ldap"

	// EventNetworkMySQL records a MySQL/MariaDB COM_QUERY statement observed
	// on TCP/3306 in a packet capture.
	EventNetworkMySQL = "network_mysql"

	// EventNetworkRedis records a security-relevant cleartext Redis RESP
	// command observed in a packet capture.
	EventNetworkRedis = "network_redis"

	// EventDiskADS records a named NTFS Alternate Data Stream (other than
	// Zone.Identifier) discovered inside a disk image or volume.
	EventDiskADS = "disk_ads_stream"

	// EventPDFTriage records active content, launch/URI actions, or embedded
	// files extracted from a PDF document.
	EventPDFTriage = "pdf_triage"

	// EventK8sManifest records a workload, RBAC policy, or metadata summary
	// parsed from a Kubernetes YAML manifest snapshot.
	EventK8sManifest = "k8s_manifest"

	// EventNetworkPJL records a JetDirect / Printer Job Language (PJL)
	// command or printer filesystem operation observed in a packet capture.
	EventNetworkPJL = "network_pjl"

	// EventNetworkSIP records a Session Initiation Protocol (SIP / VoIP)
	// signaling request or response observed in a packet capture.
	EventNetworkSIP = "network_sip"

	// EventSMBShareConfig records an SMB network share definition parsed from
	// a Windows SYSTEM registry hive (Services\LanmanServer\Shares).
	EventSMBShareConfig = "smb_share_config"

	// EventProcmonActivity records a process, file, registry, or network trace
	// operation parsed from a Sysinternals Process Monitor (.PML) log.
	EventProcmonActivity = "procmon_activity"

	// EventAPIMonitorCall records a monitored process summary or extracted API
	// call indicator parsed from a Rohitab API Monitor (.apmx64/.apmx86) capture.
	EventAPIMonitorCall = "api_monitor_call"

	// EventUAVTelemetry records a decoded MAVLink UAV flight summary, mode
	// transition, status alert, command, or GPS waypoint from a .tlog stream.
	EventUAVTelemetry = "uav_telemetry_event"

	// EventUSBHIDKeyboard records reconstructed keystrokes and modifier
	// shortcuts from a USB HID boot-protocol keyboard capture (USBMon/USBPcap).
	EventUSBHIDKeyboard = "usb_hid_keyboard"
)

// Event is Tracefall's normalized evidence record. Every parser emits
// Events; nothing downstream (detection, correlation, API, UI) ever looks
// at a parser-specific format again. Fields that don't apply to a given
// event are left zero-valued -- e.g. a logon event has no CommandLine, a
// registry event has no PID.
//
// Fields not common enough to earn a first-class column live in Extra,
// keyed by a short snake_case name (e.g. "logon_type", "encoded_command",
// "task_name"). This keeps the common schema small and stable while still
// preserving artifact-specific detail for rules and investigators that
// need it.
type Event struct {
	ID        string    `json:"id"`
	CaseID    string    `json:"case_id"`
	Timestamp time.Time `json:"timestamp"` // always normalized to UTC

	Host string `json:"host,omitempty"`
	User string `json:"user,omitempty"`

	EventType string `json:"event_type"`
	Provider  string `json:"provider,omitempty"` // e.g. "Security", "Microsoft-Windows-PowerShell/Operational"
	EventID   int    `json:"event_id,omitempty"` // Windows Event ID, where applicable

	ProcessName       string `json:"process_name,omitempty"`
	ProcessPath       string `json:"process_path,omitempty"`
	ParentProcessName string `json:"parent_process,omitempty"`
	ParentProcessPath string `json:"parent_process_path,omitempty"`
	PID               int64  `json:"pid,omitempty"`
	PPID              int64  `json:"ppid,omitempty"`
	CommandLine       string `json:"command_line,omitempty"`

	FilePath     string `json:"file_path,omitempty"`
	RegistryPath string `json:"registry_path,omitempty"`

	NetworkSource   string `json:"network_source,omitempty"`
	NetworkDest     string `json:"network_dest,omitempty"`
	NetworkDestPort int    `json:"network_dest_port,omitempty"`

	// Provenance -- how to trace this event back to raw evidence. These
	// fields describe the collection this event was FIRST observed in;
	// if the same real-world event was also observed in a later
	// collection (e.g. a re-run KAPE triage recollecting the same
	// Windows Event Log records), that is never a second Event row --
	// see DedupHash and EventObservation below -- so these fields alone
	// don't tell the full story for an event with more than one
	// observation. Callers that need the complete list use
	// store.ListEventObservations(eventID).
	ArtifactType    string `json:"artifact_type"`
	CollectionID    string `json:"collection_id"`
	SourceFileID    string `json:"source_file_id"`
	SourceReference string `json:"source_reference,omitempty"` // e.g. row number within the source file
	Parser          string `json:"parser"`                     // parser name@version

	// Confidence is the parser's confidence in the fidelity of the
	// extracted fields (not a detection confidence -- that lives on
	// Finding). 1.0 means the field mapping is unambiguous.
	Confidence float64 `json:"confidence"`

	// RawEvidenceID references the pristine, unmodified source row/record
	// this event was normalized from, so an investigator can always drill
	// down to ground truth. Like the provenance fields above, this is the
	// first observation's raw record specifically.
	RawEvidenceID string `json:"raw_evidence_id,omitempty"`

	// DedupHash identifies this event's real-world identity across
	// collections -- see DedupHash() below. Two normalized events with
	// the same hash are treated as the same underlying observation and
	// collapsed into one Event row (with an EventObservation recorded
	// per collection they actually appeared in), rather than stored as
	// duplicates.
	DedupHash string `json:"dedup_hash,omitempty"`

	Extra map[string]string `json:"extra,omitempty"`
}

// EventObservation records that a (deduplicated) Event was observed in
// one specific collection, via one specific source file and raw record.
// An event with two observations (one per collection) was independently
// collected twice -- e.g. the same Windows Event Log record present in
// both an 08:00 and a 14:00 KAPE triage of the same host -- and
// deduplication must never discard that fact: it's the direct evidence
// behind an "Observed in: Collection #1, Collection #2" display.
type EventObservation struct {
	ID              string `json:"id"`
	EventID         string `json:"event_id"`
	CaseID          string `json:"case_id"`
	CollectionID    string `json:"collection_id"`
	SourceFileID    string `json:"source_file_id"`
	RawEvidenceID   string `json:"raw_evidence_id,omitempty"`
	SourceReference string `json:"source_reference,omitempty"`
}

// RawEvidence preserves the original record a parser read, untouched, so
// normalization is always auditable and reversible.
type RawEvidence struct {
	ID              string `json:"id"`
	CaseID          string `json:"case_id"`
	SourceFileID    string `json:"source_file_id"`
	SourceReference string `json:"source_reference,omitempty"`
	Raw             string `json:"raw"` // original row/record, e.g. as JSON or the raw CSV line
}

// Severity levels for findings.
const (
	SeverityLow      = "low"
	SeverityMedium   = "medium"
	SeverityHigh     = "high"
	SeverityCritical = "critical"
)

// Confidence levels for findings. Deliberately coarse (not a float) so
// rule authors aren't tempted to fabricate false precision.
const (
	ConfidenceLow    = "low"
	ConfidenceMedium = "medium"
	ConfidenceHigh   = "high"
)

// Finding is the output of one detection rule firing once. It is always
// backed by concrete SupportingEventIDs -- Tracefall does not produce
// findings without evidence.
type Finding struct {
	ID               string    `json:"finding_id"`
	CaseID           string    `json:"case_id"`
	RuleID           string    `json:"detection_rule"`
	Title            string    `json:"title"`
	Severity         string    `json:"severity"`
	Confidence       string    `json:"confidence"`
	Description      string    `json:"description"`
	SupportingEvents []string  `json:"supporting_event_ids"`
	Techniques       []string  `json:"attack_techniques"` // ATT&CK technique IDs, e.g. "T1059.001"
	FirstSeen        time.Time `json:"first_seen"`
	LastSeen         time.Time `json:"last_seen"`
	CreatedAt        time.Time `json:"created_at"`

	// AnalysisRunID attributes this finding to the AnalysisRun that
	// produced it (Phase 11).
	//
	// EMPTY means the finding predates run tracking. It is reported as
	// legacy, never backfilled: an analysis run that was never recorded
	// cannot be reconstructed, and stamping a historical finding with a
	// plausible-looking run id would fabricate provenance. Detection
	// itself is unaffected -- this field is set at persist time and is
	// not an input to any rule.
	AnalysisRunID string `json:"analysis_run_id,omitempty"`
}

// Correlation types.
const (
	// Task contexts are navigable evidence associations, never finding support,
	// investigation grouping edges or independent corroboration.
	CorrelationTaskInstanceContext = "task_instance_context"
	// Same-repository snapshot association, never independent corroboration or
	// an investigation grouping/scoring edge.
	CorrelationWMIConfigurationContext = "wmi_configuration_context"
	CorrelationTaskProcessContext      = "task_process_context"
	CorrelationTemporal                = "temporal"
	CorrelationEntity                  = "entity"
	CorrelationProcessChain            = "process_chain"
	CorrelationActivityChain           = "activity_chain"
	// CorrelationCredentialChain (Phase 4) links a credential-related
	// event sequence: repeated failed logons into a success, or explicit
	// credential use into the privileged activity that followed it. See
	// internal/correlate/credential_chain.go.
	CorrelationCredentialChain = "credential_chain"
	// CorrelationServiceChain (Phase 4) links a service installation to
	// the service process actually starting, and onward to any network
	// connection that process made. See internal/correlate/service_chain.go.
	CorrelationServiceChain = "service_chain"
	// CorrelationWebResource (Phase 14) links the SAME web host as it
	// appears in independent browser artifacts -- a recorded visit in
	// browser history and a stored response in the browser cache. It is
	// corroboration between sources, not a verdict: see
	// internal/correlate/web_resource.go for what it does and does not
	// claim.
	CorrelationWebResource = "web_resource"
	// CorrelationClockSkew states that one machine's clock is not the same as
	// the clock of the capture it was observed in, and by how much. It is an
	// estimate with an uncertainty; no timestamp is changed. See
	// internal/correlate/clock_skew.go.
	CorrelationClockSkew = "clock_skew"
	// CorrelationWebToHost ties an object a packet capture shows being
	// delivered over HTTP to host events that name a file of the same name
	// afterwards. By name and order in time, not by hash. See
	// internal/correlate/web_to_host.go.
	CorrelationWebToHost = "web_to_host"
	// CorrelationHostRelation states that one machine in the case reached
	// another: a logon on one that came from the address of the other, or
	// traffic in a capture between the two. Which machine an address belongs
	// to, and how that is known, is stated in the description. See
	// internal/correlate/host_relation.go.
	CorrelationHostRelation = "host_relation"
	// CorrelationNetworkToEndpoint ties network telemetry (PCAP, Zeek,
	// Suricata, Squid, NetFlow, Perimeter Firewalls) to endpoint process,
	// DNS, or authentication events using explicit IP, DHCP lease, or
	// host-identity attribution. See internal/correlate/network_endpoint.go.
	CorrelationNetworkToEndpoint = "network_to_endpoint"
	// CorrelationMemoryInjectionToC2 links in-memory code injection or
	// FindEvil/malfind indicators to outbound C2 network activity.
	CorrelationMemoryInjectionToC2 = "memory_injection_to_c2_chain"
	// CorrelationBYOVDEDRBlinding links vulnerable kernel driver loading
	// (BYOVD) to kernel callback, hook, or ETW blinding indicators in memory.
	CorrelationBYOVDEDRBlinding = "byovd_edr_blinding_chain"
	// CorrelationLSASSCredToLateral links LSASS credential access or minidump
	// indicators to subsequent lateral-movement or explicit-credential activity.
	CorrelationLSASSCredToLateral = "lsass_credential_theft_to_lateral_chain"
	// CorrelationLinuxFilelessImplant links Linux fileless/memfd execution or
	// kernel hooking in memory to network or persistence activity.
	CorrelationLinuxFilelessImplant = "linux_fileless_implant_chain"
	// CorrelationCloudToMemory links cloud control-plane or metadata access
	// indicators to endpoint memory activity.
	CorrelationCloudToMemory = "cloud_control_plane_to_memory_chain"
	// CorrelationLinuxSSHToPersistence links Linux SSH login activity to
	// subsequent persistence installation (cron, systemd, SSH keys, or shell init).
	CorrelationLinuxSSHToPersistence = "linux_ssh_to_persistence_chain"
	// CorrelationLinuxWebDBToRoot links Linux web server or database
	// exploitation activity to subsequent root privilege escalation.
	CorrelationLinuxWebDBToRoot = "linux_web_or_db_to_root_escalation_chain"
	// CorrelationLinuxTimestompOrLogWipe links Linux anti-forensics indicators
	// such as timestamp manipulation or log wiping to surrounding host activity.
	CorrelationLinuxTimestompOrLogWipe = "linux_timestomp_or_logwipe_chain"
	// CorrelationM365BECToAzure links Microsoft 365 / Entra ID account
	// compromise (sign-in / inbox rule / OAuth consent) to Azure ARM
	// control-plane or Key Vault activity.
	CorrelationM365BECToAzure = "m365_bec_to_azure_controlplane_chain"
	// CorrelationCloudRemoteExecToHost links cloud remote execution control
	// plane actions (AWS SSM, Azure VM RunCommand, GCP metadata SSH keys) to
	// endpoint process or SSH activity.
	CorrelationCloudRemoteExecToHost = "cloud_remote_exec_to_host_chain"
	// CorrelationK8sExecToLinuxImplant links Kubernetes pod exec or privileged
	// pod deployment to subsequent Linux persistence, auditd, or memory
	// implant activity.
	CorrelationK8sExecToLinuxImplant = "k8s_pod_exec_to_linux_implant_chain"
	// CorrelationCloudKeyPersistToExfil links cloud IAM/service-account key or
	// federated credential creation to subsequent object-storage or data
	// exfiltration activity.
	CorrelationCloudKeyPersistToExfil = "cloud_key_persistence_to_exfil_chain"
	// CorrelationMacOSDeliveryToPersist links macOS Safari/Quarantine payload
	// delivery to subsequent LaunchAgent/LaunchDaemon/SystemExtension or
	// hidden local account persistence.
	CorrelationMacOSDeliveryToPersist = "macos_delivery_to_persistence_chain"
	// CorrelationMacOSTCCToExfil links sensitive or directly-injected macOS
	// TCC.db privacy grants to subsequent credential/archive activity or
	// outbound network exfiltration.
	CorrelationMacOSTCCToExfil = "macos_tcc_tamper_to_exfil_chain"
	// CorrelationMacOSMemoryToDisk links macOS Volatility/memory anomalies to
	// on-disk launchd, TCC, or ALF firewall persistence.
	CorrelationMacOSMemoryToDisk = "macos_memory_to_disk_chain"
	// CorrelationIOSSysdiagnoseExploit links high-risk Apple .ips memory
	// corruption crashes to suspicious sysdiagnose network or process activity.
	CorrelationIOSSysdiagnoseExploit = "ios_sysdiagnose_exploit_chain"
)

// Correlation is a deterministic relationship between two or more events,
// established by an explicit heuristic (never invented). A process-chain
// correlation might link a parent process to its child; an activity-chain
// correlation stitches several correlations into a narrative sequence such
// as document-open -> Office -> PowerShell -> persistence.
type Correlation struct {
	ID          string    `json:"correlation_id"`
	CaseID      string    `json:"case_id"`
	Type        string    `json:"correlation_type"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	EventIDs    []string  `json:"event_ids"` // ordered where sequence is meaningful
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`

	// AnalysisRunID attributes this correlation to the AnalysisRun that
	// produced it, exactly as Finding.AnalysisRunID does.
	//
	// It exists so a correlation can be excluded from current results
	// when its run is invalidated -- a correlation is derived from a set
	// of events, and when those events are deleted it describes evidence
	// the case no longer holds. Empty for rows written before the field
	// existed; such rows are reported as legacy, never retrofitted to an
	// invented run.
	AnalysisRunID string `json:"analysis_run_id,omitempty"`
}
