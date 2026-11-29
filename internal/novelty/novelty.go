// Package novelty compares what a memory image held at acquisition with what
// the disk evidence of the same host recorded, and labels each memory
// observation as already present on disk, present on disk at another time, or
// seen only in memory.
//
// # What a "memory_only" label means
//
// A memory image is a snapshot. An observation that is memory_only was present
// in memory when the image was taken AND was not found in the imported disk
// evidence. The absence may be because a log was deleted, rolled over, never
// collected, or because the disk image predates the observation. It is not
// evidence that anything was hidden. Every caller-facing string this package
// produces carries that caveat; see Caveat.
//
// # Truncated EPROCESS image names
//
// Windows stores a process image name in a 15-byte EPROCESS buffer: at most 14
// characters plus a NUL. A longer image name is recorded cut off, with no
// complete .exe (gc_extension_service.exe becomes gc_extension_s). The disk
// side records the full name, so an exact comparison would label the process
// memory_only even though the binary is on disk. When the memory event carries
// only such a 14- or 15-character name, the disk process names are also
// matched by case-insensitive prefix and the result says so. One prefix
// candidate is used; several are reported as uncomparable rather than picking
// one silently. A name that fits, or a full image path from a cmdline row, is
// never prefix-matched.
//
// # Scale
//
// Compare is the small, pure entry point. For real cases the caller streams
// disk events through NewIndex/Add, so a case with a million disk events never
// holds them all in memory: the index keeps only the normalized keys, network
// endpoints, carved-record identities, command tokens, and the text hits the
// memory side asked about.
package novelty

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
)

// Caveat is the sentence every memory-only claim must carry.
const Caveat = "ada di memory saat akuisisi dan tidak ditemukan di bukti disk yang diimpor; " +
	"ketiadaan di disk bisa karena log terhapus/tidak dikumpulkan, bukan bukti tersembunyi"

// Kind names the kind of memory observation a result covers.
type Kind string

const (
	KindProcess         Kind = "process"
	KindSocket          Kind = "socket"
	KindSocketBurst     Kind = "socket_burst"
	KindStringIndicator Kind = "string_indicator"
	KindCommandFragment Kind = "command_fragment"
	KindEVTXRecord      Kind = "evtx_record"
	// Artifact kinds added with the plugins-full memory set. The first six
	// have a disk counterpart this package compares; the rest are runtime
	// state with no disk row, and are reported as uncomparable.
	KindScheduledTask    Kind = "scheduled_task"
	KindService          Kind = "service"
	KindAmcache          Kind = "amcache"
	KindShimcache        Kind = "shimcache"
	KindUserAssist       Kind = "userassist"
	KindDLL              Kind = "dll"
	KindSession          Kind = "session"
	KindPrivilege        Kind = "privilege"
	KindProcessSIDs      Kind = "process_sids"
	KindPsXView          Kind = "psxview"
	KindInjectionSignal  Kind = "injection_signal"
	KindUnlinkedModule   Kind = "unlinked_module"
	KindSuspiciousThread Kind = "suspicious_thread"
	KindDriverNoModule   Kind = "driver_without_module"
	KindHive             Kind = "hive"
)

// Status is the comparison outcome.
type Status string

const (
	// StatusAlsoOnDisk means the same normalized observation was recorded in
	// the disk evidence (within the process window for a process).
	StatusAlsoOnDisk Status = "also_on_disk"
	// StatusNameOnDiskOtherTime means the process name exists in the disk
	// evidence but not within Options.ProcessWindow of the memory creation
	// time (or the memory time is unknown).
	StatusNameOnDiskOtherTime Status = "name_on_disk_other_time"
	// StatusMemoryOnly means no matching disk observation was found.
	StatusMemoryOnly Status = "memory_only"
	// StatusUncomparable means the memory observation lacks the identifiers a
	// comparison needs (for example a carved record with no record id), or a
	// truncated EPROCESS image name prefix-matches more than one disk image.
	// It is reported rather than counted as memory_only, because absence of a
	// key — or an ambiguous key — is not absence from disk.
	StatusUncomparable Status = "uncomparable"
)

// Options controls the comparison windows.
type Options struct {
	// ProcessWindow is how far a disk record of the same image may sit from
	// the memory process's creation time and still count as the same process.
	// Default 2 minutes.
	ProcessWindow time.Duration
	// BurstWindow is the largest gap between consecutive sockets of one
	// process that still belongs to the same burst. A sustained run of
	// sockets minutes long is one burst as long as no quiet gap inside it
	// exceeds this. Default 2 minutes.
	BurstWindow time.Duration
	// BurstMin is how many sockets from one process within BurstWindow are
	// summarised as one burst finding. Default 10.
	BurstMin int
	// TokenSimilarity is the Jaccard threshold for a command-line match.
	// Default 0.8.
	TokenSimilarity float64
	// UserAssistWindow is how close a disk UserAssist record's last-recorded
	// time must sit to the memory row's Last Updated value to count as the
	// same launch. The two sides decode the same FILETIME, so this only
	// absorbs representation differences. Default 2 seconds.
	UserAssistWindow time.Duration
}

func (o Options) withDefaults() Options {
	if o.ProcessWindow <= 0 {
		o.ProcessWindow = 2 * time.Minute
	}
	if o.BurstWindow <= 0 {
		o.BurstWindow = 2 * time.Minute
	}
	if o.BurstMin <= 0 {
		o.BurstMin = 10
	}
	if o.TokenSimilarity <= 0 {
		o.TokenSimilarity = 0.8
	}
	if o.UserAssistWindow <= 0 {
		o.UserAssistWindow = 2 * time.Second
	}
	return o
}

// NoveltyResult is one comparison outcome. A socket burst covers every memory
// event in the burst, so EventIDs may hold more than one id.
type NoveltyResult struct {
	Kind         Kind      `json:"kind"`
	Status       Status    `json:"status"`
	Key          string    `json:"key"`
	Name         string    `json:"name,omitempty"`
	EventIDs     []string  `json:"event_ids"`
	DiskEventIDs []string  `json:"disk_event_ids,omitempty"`
	Timestamp    time.Time `json:"timestamp,omitempty"`
	Note         string    `json:"note,omitempty"`
}

// Priority orders memory-only findings for display: a process first, then the
// persistence artifacts (scheduled task, service), a carved EVTX record,
// Amcache, an unusual DLL, UserAssist, a socket burst, a command fragment, an
// indicator, and finally a single socket. Uncomparable kinds sort last; they
// are not in the memory-only list. Unknown kinds sort last of all.
func Priority(k Kind) int {
	switch k {
	case KindProcess:
		return 0
	case KindScheduledTask:
		return 1
	case KindService:
		return 2
	case KindEVTXRecord:
		return 3
	case KindAmcache:
		return 4
	case KindDLL:
		return 5
	case KindUserAssist:
		return 6
	case KindSocketBurst:
		return 7
	case KindCommandFragment:
		return 8
	case KindStringIndicator:
		return 9
	case KindSocket:
		return 10
	}
	return 19
}

// ---------------------------------------------------------------- requests

type procRequest struct {
	eventID string
	name    string
	display string
	// truncated says the chosen name is an EPROCESS ImageFileName that the
	// kernel cut to 14 or 15 characters, so the disk side may hold a longer
	// name and a prefix match is allowed. A name taken from a full image path
	// is never marked truncated.
	truncated bool
	at        time.Time
}

type socketRequest struct {
	eventID string
	process string
	display string
	key     string
	at      time.Time
}

type commandRequest struct {
	eventID string
	norm    string
	tokens  []string
}

type indicatorRequest struct {
	eventID string
	name    string
	pattern string
}

type recordRequest struct {
	eventID string
	key     string
	name    string
	at      time.Time
	note    string
}

// taskRequest is one memory scheduled task. nameKey is the normalized Task
// Scheduler namespace path (or the bare name when the row carries no folder);
// actionKey is the normalized Exec action path, empty when the row has none.
type taskRequest struct {
	eventID   string
	nameKey   string
	baseOnly  bool
	display   string
	actionKey string
	device    bool
	at        time.Time
}

// serviceRequest is one service the kernel held at capture, whether the
// service list reached it or only the pool scan did.
type serviceRequest struct {
	eventID string
	name    string
	pathKey string
	display string
	device  bool
	at      time.Time
}

// amcacheRequest is one Amcache entry. pathKey and hash are independent
// identities: the disk side may hold either.
type amcacheRequest struct {
	eventID string
	pathKey string
	hash    string
	display string
	at      time.Time
}

// userAssistRequest is one UserAssist entry. trustTime is true only when the
// parser took the time from the entry's own Last Updated field; a key write
// time or the snapshot time describes something else.
type userAssistRequest struct {
	eventID   string
	nameKey   string
	baseOnly  bool
	display   string
	trustTime bool
	at        time.Time
}

// dllRequest is one DLL a process had loaded from an unusual path.
type dllRequest struct {
	eventID string
	pathKey string
	display string
	device  bool
	at      time.Time
}

// uncomparableRequest is a memory observation with no disk counterpart. It is
// reported as uncomparable rather than memory_only, because there is nothing
// on the disk side that could have recorded it.
type uncomparableRequest struct {
	eventID string
	kind    Kind
	display string
	reason  string
	at      time.Time
}

// Requests is the memory side, extracted once. It is what an Index compares.
type Requests struct {
	opts         Options
	procs        []procRequest
	sockets      []socketRequest
	commands     []commandRequest
	indicators   []indicatorRequest
	records      []recordRequest
	tasks        []taskRequest
	services     []serviceRequest
	amcache      []amcacheRequest
	userAssist   []userAssistRequest
	dlls         []dllRequest
	uncomparable []uncomparableRequest
	order        []string
}

// Extract reads the comparable observations out of a memory collection's
// events. Events that are not memory analysis events are ignored, so a caller
// cannot accidentally treat a disk event as the memory side.
func Extract(memoryEvents []model.Event, opts Options) *Requests {
	opts = opts.withDefaults()
	r := &Requests{opts: opts}
	for _, e := range memoryEvents {
		if !isMemoryEvent(e) {
			continue
		}
		switch e.EventType {
		case model.EventProcessCreate:
			raw, truncated := memoryImageName(e)
			name := normalizeImage(raw)
			if name == "" {
				continue
			}
			r.procs = append(r.procs, procRequest{
				eventID: e.ID, name: name, display: strings.TrimSpace(baseName(raw)),
				truncated: truncated, at: e.Timestamp,
			})
			r.order = append(r.order, e.ID)
		case model.EventNetworkConnection:
			key := socketKey(firstNonEmpty(e.ProcessName, e.Extra["owner"]), e.NetworkDest, e.NetworkDestPort)
			if key == "" {
				continue
			}
			r.sockets = append(r.sockets, socketRequest{
				eventID: e.ID, process: normalizeImage(e.ProcessName),
				display: strings.TrimSpace(baseName(firstNonEmpty(e.ProcessName, e.Extra["owner"]))),
				key:     key, at: e.Timestamp,
			})
			r.order = append(r.order, e.ID)
		case memoryStringIndicator, memoryCommandFragment, memoryEVTXRecord:
			switch e.EventType {
			case memoryStringIndicator:
				value := strings.TrimSpace(firstNonEmpty(e.Extra["indicator"], e.CommandLine, e.FilePath))
				pattern := indicatorPattern(value)
				if pattern == "" {
					continue
				}
				r.indicators = append(r.indicators, indicatorRequest{eventID: e.ID, name: value, pattern: pattern})
			case memoryCommandFragment:
				cmd := strings.TrimSpace(firstNonEmpty(e.CommandLine, e.Extra["decoded"]))
				norm := normalizeCommand(cmd)
				if norm == "" {
					continue
				}
				r.commands = append(r.commands, commandRequest{eventID: e.ID, norm: norm, tokens: commandTokens(norm)})
			case memoryEVTXRecord:
				key, name, note := recordIdentity(e)
				r.records = append(r.records, recordRequest{eventID: e.ID, key: key, name: name, at: e.Timestamp, note: note})
			}
			r.order = append(r.order, e.ID)
		case memoryScheduledTask:
			name := strings.TrimSpace(firstNonEmpty(e.Extra["task_name"], e.Extra["display_name"]))
			key, baseOnly := normalizeTaskNameKey(name)
			if key == "" {
				r.addUncomparable(e, KindScheduledTask, "", "the memory row carries no task name, so it has no identity to compare with the disk task store")
				continue
			}
			action, device := normalizePathKey(firstNonEmpty(e.Extra["action"], e.FilePath))
			r.tasks = append(r.tasks, taskRequest{
				eventID: e.ID, nameKey: key, baseOnly: baseOnly, display: strings.TrimSpace(name),
				actionKey: action, device: device, at: e.Timestamp,
			})
			r.order = append(r.order, e.ID)
		case model.EventMemoryService, memoryHiddenService:
			display := strings.TrimSpace(firstNonEmpty(e.Extra["service_name"], e.Extra["display_name"]))
			name := strings.ToLower(display)
			if name == "" {
				r.addUncomparable(e, KindService, "", "the memory service row carries no service name, so it has no identity to compare with the disk service records")
				continue
			}
			path, device := executablePathKey(firstNonEmpty(e.Extra["image_path"], e.Extra["binary"], e.Extra["binary_registry"], e.FilePath, e.Extra["dll"]))
			r.services = append(r.services, serviceRequest{
				eventID: e.ID, name: name, pathKey: path, display: display, device: device, at: e.Timestamp,
			})
			r.order = append(r.order, e.ID)
		case memoryAmcache:
			path, _ := normalizePathKey(firstNonEmpty(e.Extra["image_path"], e.FilePath))
			hash := normalizeHash(e.Extra["sha1"])
			if path == "" && hash == "" {
				r.addUncomparable(e, KindAmcache, strings.TrimSpace(e.Extra["entry_type"]),
					"the memory Amcache row carries no file path and no SHA-1, so it has no identity to compare with the disk Amcache")
				continue
			}
			display := firstNonEmpty(baseName(path), e.Extra["entry_type"], hash)
			r.amcache = append(r.amcache, amcacheRequest{
				eventID: e.ID, pathKey: path, hash: hash, display: display, at: e.Timestamp,
			})
			r.order = append(r.order, e.ID)
		case memoryShimcache:
			r.addUncomparable(e, KindShimcache, baseName(firstNonEmpty(e.Extra["image_path"], e.FilePath)),
				"Tracefall reads Shimcache only from memory: the imported disk evidence has no Shimcache parser, so this entry cannot be compared with the disk")
		case memoryUserAssist:
			name := firstNonEmpty(e.Extra["name"], e.FilePath)
			key, baseOnly := normalizeUserAssistKey(name)
			if key == "" {
				r.addUncomparable(e, KindUserAssist, "", "the memory UserAssist row carries no item name, so it has no identity to compare with the disk UserAssist")
				continue
			}
			trusted := e.Extra["timestamp_basis"] == "userassist_last_updated" && !e.Timestamp.IsZero()
			r.userAssist = append(r.userAssist, userAssistRequest{
				eventID: e.ID, nameKey: key, baseOnly: baseOnly, display: strings.TrimSpace(firstNonEmpty(e.ProcessName, baseName(name))),
				trustTime: trusted, at: e.Timestamp,
			})
			r.order = append(r.order, e.ID)
		case memoryDLL:
			path, device := normalizePathKey(firstNonEmpty(e.Extra["image_path"], e.FilePath))
			if path == "" {
				r.addUncomparable(e, KindDLL, strings.TrimSpace(e.Extra["dll_name"]), "the memory DLL row carries no path, so it has no identity to compare with the disk file records")
				continue
			}
			r.dlls = append(r.dlls, dllRequest{
				eventID: e.ID, pathKey: path, display: strings.TrimSpace(firstNonEmpty(e.Extra["dll_name"], baseName(path))),
				device: device, at: e.Timestamp,
			})
			r.order = append(r.order, e.ID)
		default:
			if kind, ok := memoryStateKinds[e.EventType]; ok {
				r.addUncomparable(e, kind, memoryStateDisplay(e), memoryStateReasons[e.EventType])
			}
		}
	}
	return r
}

// addUncomparable records an observation that has no disk counterpart. It is
// deliberately not memory_only: absence of a comparison key is not absence
// from disk.
func (r *Requests) addUncomparable(e model.Event, kind Kind, display, reason string) {
	r.uncomparable = append(r.uncomparable, uncomparableRequest{
		eventID: e.ID, kind: kind, display: display, reason: reason, at: e.Timestamp,
	})
	r.order = append(r.order, e.ID)
}

// IndicatorPatterns returns the distinct lower-cased strings an Index must
// find in disk text. The caller passes them to NewIndex before streaming.
func (r *Requests) IndicatorPatterns() []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(r.indicators))
	for _, ind := range r.indicators {
		if !seen[ind.pattern] {
			seen[ind.pattern] = true
			out = append(out, ind.pattern)
		}
	}
	sort.Strings(out)
	return out
}

// DLLPaths returns the distinct normalized paths of the memory DLL rows. The
// caller passes them to Index.WatchPaths before streaming: a disk image holds
// millions of file records, and only these paths need an index entry.
func (r *Requests) DLLPaths() []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(r.dlls))
	for _, d := range r.dlls {
		if d.pathKey != "" && !seen[d.pathKey] {
			seen[d.pathKey] = true
			out = append(out, d.pathKey)
		}
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------- index

type processHit struct {
	id string
	at time.Time
}

type commandDoc struct {
	id   string
	norm string
}

// taskHit is one disk record of a scheduled task. actionKey is empty when the
// record (a TaskScheduler operational event, for example) carries no action.
type taskHit struct {
	id        string
	pathKey   string
	actionKey string
}

// serviceHit is one disk record of a service. pathKey is empty when the record
// carries no image path.
type serviceHit struct {
	id      string
	pathKey string
}

// amcacheHit is one disk Amcache entry. Either pathKey or hash may be empty.
type amcacheHit struct {
	id      string
	pathKey string
	hash    string
}

// uaHit is one disk UserAssist entry. at is zero when the record carries no
// usable time.
type uaHit struct {
	id string
	at time.Time
}

// Index is the disk side. Add one event at a time; nothing proportional to
// the whole disk event set is retained beyond the keys and command tokens.
type Index struct {
	opts          Options
	processes     map[string][]processHit
	networks      map[string][]string
	records       map[string][]string
	commands      []commandDoc
	exact         map[string]string
	postings      map[string][]int32
	matcher       *matcher
	patterns      map[string]int
	matched       map[int][]string
	tasksByPath   map[string][]taskHit
	tasksByBase   map[string][]taskHit
	services      map[string][]serviceHit
	amcacheByPath map[string][]amcacheHit
	amcacheByHash map[string][]amcacheHit
	uaByPath      map[string][]uaHit
	uaByName      map[string][]uaHit
	dllPaths      map[string][]string
	watchedPaths  map[string]bool
	buf           []byte
}

// NewIndex builds a disk index. patterns are the indicator strings from
// Requests.IndicatorPatterns.
func NewIndex(opts Options, patterns []string) *Index {
	opts = opts.withDefaults()
	ix := &Index{
		opts:          opts,
		processes:     map[string][]processHit{},
		networks:      map[string][]string{},
		records:       map[string][]string{},
		exact:         map[string]string{},
		postings:      map[string][]int32{},
		matcher:       newMatcher(patterns),
		patterns:      map[string]int{},
		matched:       map[int][]string{},
		tasksByPath:   map[string][]taskHit{},
		tasksByBase:   map[string][]taskHit{},
		services:      map[string][]serviceHit{},
		amcacheByPath: map[string][]amcacheHit{},
		amcacheByHash: map[string][]amcacheHit{},
		uaByPath:      map[string][]uaHit{},
		uaByName:      map[string][]uaHit{},
		dllPaths:      map[string][]string{},
		watchedPaths:  map[string]bool{},
	}
	for i, p := range ix.matcher.patterns {
		ix.patterns[p] = i
	}
	return ix
}

// WatchPaths registers the normalized file paths whose disk presence the
// comparison needs. It must be called before any disk event is Added. Only
// these paths get an index entry, so a disk image with millions of $MFT and
// USN records does not turn into millions of retained path strings.
func (ix *Index) WatchPaths(paths []string) {
	for _, p := range paths {
		if p != "" {
			ix.watchedPaths[p] = true
		}
	}
}

// Add indexes one disk event. Memory-analysis events are ignored: a caller
// that hands the whole case over cannot make memory evidence confirm itself.
func (ix *Index) Add(e model.Event) {
	if isMemoryEvent(e) {
		return
	}
	if name := diskProcessName(e); name != "" {
		ix.processes[name] = append(ix.processes[name], processHit{id: e.ID, at: e.Timestamp})
	}
	// SRUM network rows record connectivity for an interval and name no remote
	// endpoint, so they cannot confirm a socket the comparison sees in memory;
	// only a record that carries a peer address and port can.
	if e.EventType == model.EventNetworkConnection {
		if key := socketKey(firstNonEmpty(e.ProcessName, e.Extra["application"]), e.NetworkDest, e.NetworkDestPort); key != "" {
			ix.networks[key] = append(ix.networks[key], e.ID)
		}
	}
	if key, _, _ := recordIdentity(e); key != "" {
		ix.records[key] = append(ix.records[key], e.ID)
	}
	if cmd := strings.TrimSpace(e.CommandLine); cmd != "" {
		ix.addCommand(e.ID, cmd)
	}
	ix.addDiskArtifacts(e)
	ix.scanText(e)
}

// addDiskArtifacts indexes the disk records the artifact comparisons need: the
// Task Scheduler store and its operational events, the service records (7045
// and the SYSTEM Services ImagePath values), Amcache, UserAssist, and the file
// records ($MFT/USN) an unusual DLL path can be checked against.
func (ix *Index) addDiskArtifacts(e model.Event) {
	switch e.EventType {
	case model.EventScheduledTaskCreate, model.EventScheduledTaskChange,
		model.EventScheduledTaskRun, model.EventScheduledTaskLaunch:
		key, baseOnly := normalizeTaskNameKey(firstNonEmpty(e.Extra["task_path"], e.Extra["task_name"]))
		if key == "" {
			return
		}
		hit := taskHit{id: e.ID, pathKey: key}
		// Only the Task XML record carries the action. An operational event
		// (106/100/107) names the task but records no action path.
		if e.EventType == model.EventScheduledTaskCreate {
			hit.actionKey, _ = normalizePathKey(firstNonEmpty(e.ProcessPath, e.FilePath))
		}
		ix.tasksByPath[key] = append(ix.tasksByPath[key], hit)
		if baseOnly {
			ix.tasksByBase[key] = append(ix.tasksByBase[key], hit)
		} else if base := taskBaseKey(key); base != "" {
			ix.tasksByBase[base] = append(ix.tasksByBase[base], hit)
		}
	case model.EventServiceInstall:
		name := strings.ToLower(strings.TrimSpace(e.Extra["service_name"]))
		if name == "" {
			return
		}
		path, _ := executablePathKey(firstNonEmpty(e.ProcessPath, e.FilePath))
		ix.services[name] = append(ix.services[name], serviceHit{id: e.ID, pathKey: path})
	case model.EventRegistryPersistence:
		if !strings.EqualFold(strings.TrimSpace(e.Extra["registry_persistence_type"]), "service_image_path") {
			return
		}
		name := serviceNameFromRegistryPath(e.RegistryPath)
		if name == "" {
			return
		}
		path, _ := executablePathKey(firstNonEmpty(e.FilePath, e.Extra["registry_value_data"]))
		ix.services[name] = append(ix.services[name], serviceHit{id: e.ID, pathKey: path})
	case model.EventAmcacheApplication:
		path, _ := normalizePathKey(firstNonEmpty(e.Extra["application_path"], e.FilePath))
		hash := normalizeHash(e.Extra["sha1"])
		if path == "" && hash == "" {
			return
		}
		hit := amcacheHit{id: e.ID, pathKey: path, hash: hash}
		if path != "" {
			ix.amcacheByPath[path] = append(ix.amcacheByPath[path], hit)
			if ix.watchedPaths[path] {
				ix.dllPaths[path] = append(ix.dllPaths[path], e.ID)
			}
		}
		if hash != "" {
			ix.amcacheByHash[hash] = append(ix.amcacheByHash[hash], hit)
		}
	case model.EventUserAssistActivity:
		seen := map[string]bool{}
		for _, raw := range []string{e.FilePath, e.Extra["resolved_path"], e.Extra["decoded_name"]} {
			key, baseOnly := normalizeUserAssistKey(raw)
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			hit := uaHit{id: e.ID, at: e.Timestamp}
			ix.uaByPath[key] = append(ix.uaByPath[key], hit)
			base := key
			if !baseOnly {
				base = strings.ToLower(baseName(key))
			}
			if base != "" {
				ix.uaByName[base] = append(ix.uaByName[base], hit)
			}
		}
	case model.EventFilesystemCreated, model.EventFilesystemModified,
		model.EventFilesystemChanged, model.EventFilesystemAccessed,
		model.EventUsnCreate, model.EventUsnDelete, model.EventUsnModify,
		model.EventUsnRename, model.EventUsnMetadataChange:
		if len(ix.watchedPaths) == 0 {
			// No memory DLL row asked about a path: skip the normalization
			// of a disk image's millions of file records.
			return
		}
		if path, _ := normalizePathKey(e.FilePath); path != "" && ix.watchedPaths[path] {
			ix.dllPaths[path] = append(ix.dllPaths[path], e.ID)
		}
	}
}

func (ix *Index) addCommand(id, cmd string) {
	norm := normalizeCommand(cmd)
	if norm == "" {
		return
	}
	if _, ok := ix.exact[norm]; !ok {
		ix.exact[norm] = id
	}
	doc := int32(len(ix.commands))
	ix.commands = append(ix.commands, commandDoc{id: id, norm: norm})
	seen := map[string]bool{}
	for _, tok := range commandTokens(norm) {
		if seen[tok] {
			continue
		}
		seen[tok] = true
		ix.postings[tok] = append(ix.postings[tok], doc)
	}
}

func (ix *Index) scanText(e model.Event) {
	if ix.matcher == nil || len(ix.matcher.patterns) == 0 {
		return
	}
	b := ix.buf[:0]
	add := func(s string) {
		if s == "" {
			return
		}
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			b = append(b, c)
		}
		b = append(b, '\n')
	}
	add(e.CommandLine)
	add(e.FilePath)
	add(e.ProcessPath)
	add(e.RegistryPath)
	add(e.NetworkDest)
	for _, v := range e.Extra {
		add(v)
	}
	ix.buf = b
	for _, p := range ix.matcher.match(b) {
		ids := ix.matched[p]
		if len(ids) >= 5 {
			continue
		}
		duplicate := false
		for _, id := range ids {
			if id == e.ID {
				duplicate = true
				break
			}
		}
		if !duplicate {
			ix.matched[p] = append(ids, e.ID)
		}
	}
}

// ---------------------------------------------------------------- results

// Compare is the pure entry point over two slices. It is intended for tests
// and small cases; production callers stream through an Index.
func Compare(memoryEvents, diskEvents []model.Event, opts Options) []NoveltyResult {
	req := Extract(memoryEvents, opts)
	ix := NewIndex(opts, req.IndicatorPatterns())
	ix.WatchPaths(req.DLLPaths())
	for _, e := range diskEvents {
		ix.Add(e)
	}
	return ix.Results(req)
}

// Results compares the extracted memory requests against the indexed disk
// evidence and returns one result per observation (one per burst for a burst).
func (ix *Index) Results(req *Requests) []NoveltyResult {
	if req == nil {
		return nil
	}
	byEvent := map[string]*NoveltyResult{}
	assign := func(res NoveltyResult) {
		cp := res
		for _, id := range cp.EventIDs {
			byEvent[id] = &cp
		}
	}

	for _, p := range req.procs {
		assign(ix.compareProcess(p))
	}
	for _, s := range req.sockets {
		assign(ix.compareSocket(s))
	}
	for _, c := range req.commands {
		assign(ix.compareCommand(c))
	}
	for _, ind := range req.indicators {
		assign(ix.compareIndicator(ind))
	}
	for _, rec := range req.records {
		assign(ix.compareRecord(rec))
	}
	for _, task := range req.tasks {
		assign(ix.compareTask(task))
	}
	for _, service := range req.services {
		assign(ix.compareService(service))
	}
	for _, entry := range req.amcache {
		assign(ix.compareAmcache(entry))
	}
	for _, entry := range req.userAssist {
		assign(ix.compareUserAssist(entry))
	}
	for _, dll := range req.dlls {
		assign(ix.compareDLL(dll))
	}
	for _, u := range req.uncomparable {
		assign(ix.compareUncomparable(u))
	}

	// A burst replaces its individual socket results. Done after the socket
	// pass so a burst always wins over the per-socket view.
	for _, burst := range ix.bursts(req) {
		assign(burst)
	}

	seen := map[string]bool{}
	out := make([]NoveltyResult, 0, len(byEvent))
	for _, id := range req.order {
		res, ok := byEvent[id]
		if !ok || seen[id] {
			continue
		}
		for _, rid := range res.EventIDs {
			seen[rid] = true
		}
		out = append(out, *res)
	}
	return out
}

func (ix *Index) compareProcess(p procRequest) NoveltyResult {
	hits := ix.processes[p.name]
	name := p.display
	if name == "" {
		name = p.name
	}
	res := NoveltyResult{Kind: KindProcess, Key: p.name, Name: name, EventIDs: []string{p.eventID}, Timestamp: p.at}
	prefixNote := ""
	if len(hits) == 0 && p.truncated {
		candidates := ix.prefixProcessNames(p.name)
		switch len(candidates) {
		case 1:
			hits = ix.processes[candidates[0]]
			prefixNote = fmt.Sprintf("the process image name is a %d-character EPROCESS truncation with no complete .exe; matched as a prefix to the disk image %s",
				len(p.name), candidates[0])
		case 0:
			// No disk name starts with the truncated one: memory_only below.
		default:
			res.Status = StatusUncomparable
			res.Note = fmt.Sprintf("the process image name is a %d-character EPROCESS truncation with no complete .exe; %d disk images start with it (%s), so no single image was chosen",
				len(p.name), len(candidates), strings.Join(candidates, ", "))
			return res
		}
	}
	if len(hits) == 0 {
		res.Status = StatusMemoryOnly
		return res
	}
	res.Status = StatusNameOnDiskOtherTime
	if p.at.IsZero() {
		res.Note = joinNote(prefixNote, "the memory process carries no creation time, so the window could not be applied")
		for _, h := range hits {
			res.DiskEventIDs = appendCapped(res.DiskEventIDs, h.id, 10)
		}
		return res
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].at.Before(hits[j].at) })
	var inWindow []string
	for _, h := range hits {
		if h.at.IsZero() {
			continue
		}
		d := h.at.Sub(p.at)
		if d < 0 {
			d = -d
		}
		if d <= ix.opts.ProcessWindow {
			inWindow = appendCapped(inWindow, h.id, 10)
		}
	}
	if len(inWindow) > 0 {
		res.Status = StatusAlsoOnDisk
		res.Note = prefixNote
		res.DiskEventIDs = inWindow
		return res
	}
	for _, h := range hits {
		res.DiskEventIDs = appendCapped(res.DiskEventIDs, h.id, 10)
	}
	res.Note = joinNote(prefixNote, fmt.Sprintf("the image name is recorded on disk, but not within %s of the memory creation time", ix.opts.ProcessWindow))
	return res
}

// prefixProcessNames returns the sorted distinct disk image keys a truncated
// memory name may stand for. Disk keys are normalized (lower-case, trailing
// .exe stripped), so the .exe form is checked too: a 14-character cut can end
// inside the extension ("abcdefghijkl.e"), which is not a prefix of the
// stripped key.
func (ix *Index) prefixProcessNames(name string) []string {
	var out []string
	for disk := range ix.processes {
		if disk == name {
			continue
		}
		if strings.HasPrefix(disk, name) || strings.HasPrefix(disk+".exe", name) {
			out = append(out, disk)
		}
	}
	sort.Strings(out)
	return out
}

func (ix *Index) compareSocket(s socketRequest) NoveltyResult {
	name := s.display
	if name == "" {
		name = s.process
	}
	res := NoveltyResult{Kind: KindSocket, Key: s.key, Name: name, EventIDs: []string{s.eventID}, Timestamp: s.at}
	if ids := ix.networks[s.key]; len(ids) > 0 {
		res.Status = StatusAlsoOnDisk
		res.DiskEventIDs = append([]string(nil), ids...)
		return res
	}
	res.Status = StatusMemoryOnly
	return res
}

func (ix *Index) bursts(req *Requests) []NoveltyResult {
	if len(req.sockets) == 0 || ix.opts.BurstMin < 2 {
		return nil
	}
	groups := map[string][]socketRequest{}
	var order []string
	for _, s := range req.sockets {
		if s.at.IsZero() || s.process == "" {
			continue
		}
		if _, ok := groups[s.process]; !ok {
			order = append(order, s.process)
		}
		groups[s.process] = append(groups[s.process], s)
	}
	var out []NoveltyResult
	for _, proc := range order {
		socks := groups[proc]
		sort.SliceStable(socks, func(i, j int) bool { return socks[i].at.Before(socks[j].at) })
		start := 0
		for i := 1; i <= len(socks); i++ {
			// A burst is a run of sockets with no quiet gap longer than
			// BurstWindow. The run's total length is deliberately not
			// bounded: a connection flood can last minutes, and splitting it
			// per window would report one behaviour as several findings.
			if i < len(socks) && socks[i].at.Sub(socks[i-1].at) <= ix.opts.BurstWindow {
				continue
			}
			group := socks[start:i]
			start = i
			if len(group) < ix.opts.BurstMin {
				continue
			}
			burstName := group[0].display
			if burstName == "" {
				burstName = proc
			}
			res := NoveltyResult{
				Kind: KindSocketBurst, Key: fmt.Sprintf("%s:%d", proc, len(group)),
				Name: burstName, Timestamp: group[0].at,
				Note: fmt.Sprintf("%d sockets from one process with no gap longer than %s", len(group), ix.opts.BurstWindow),
			}
			var diskIDs []string
			for _, s := range group {
				res.EventIDs = append(res.EventIDs, s.eventID)
				if ids := ix.networks[s.key]; len(ids) > 0 {
					for _, id := range ids {
						diskIDs = appendCapped(diskIDs, id, 20)
					}
				}
			}
			if len(diskIDs) > 0 {
				res.Status = StatusAlsoOnDisk
				res.DiskEventIDs = diskIDs
			} else {
				res.Status = StatusMemoryOnly
			}
			out = append(out, res)
		}
	}
	return out
}

func (ix *Index) compareCommand(c commandRequest) NoveltyResult {
	res := NoveltyResult{Kind: KindCommandFragment, Key: c.norm, Name: c.norm, EventIDs: []string{c.eventID}}
	if id, ok := ix.exact[c.norm]; ok {
		res.Status = StatusAlsoOnDisk
		res.DiskEventIDs = []string{id}
		return res
	}
	// Narrow to the rarest token's postings before computing Jaccard, so a
	// million-command disk side never turns into a quadratic scan.
	best := []int32(nil)
	for _, tok := range c.tokens {
		posting := ix.postings[tok]
		if len(posting) == 0 {
			continue
		}
		if best == nil || len(posting) < len(best) {
			best = posting
		}
		if len(best) == 1 {
			break
		}
	}
	const maxCandidates = 5000
	if len(best) > maxCandidates {
		best = best[:maxCandidates]
	}
	var ids []string
	for _, docIdx := range best {
		doc := ix.commands[docIdx]
		if jaccard(c.tokens, commandTokens(doc.norm)) >= ix.opts.TokenSimilarity {
			ids = appendCapped(ids, doc.id, 10)
		}
	}
	if len(ids) > 0 {
		res.Status = StatusAlsoOnDisk
		res.DiskEventIDs = ids
		return res
	}
	res.Status = StatusMemoryOnly
	return res
}

func (ix *Index) compareIndicator(ind indicatorRequest) NoveltyResult {
	res := NoveltyResult{Kind: KindStringIndicator, Key: ind.pattern, Name: ind.name, EventIDs: []string{ind.eventID}}
	if ord, ok := ix.patterns[ind.pattern]; ok {
		if ids := ix.matched[ord]; len(ids) > 0 {
			res.Status = StatusAlsoOnDisk
			res.DiskEventIDs = append([]string(nil), ids...)
			return res
		}
	}
	res.Status = StatusMemoryOnly
	return res
}

func (ix *Index) compareRecord(rec recordRequest) NoveltyResult {
	res := NoveltyResult{Kind: KindEVTXRecord, Key: rec.key, Name: rec.name, EventIDs: []string{rec.eventID}, Timestamp: rec.at, Note: rec.note}
	if rec.key == "" {
		res.Status = StatusUncomparable
		return res
	}
	if ids := ix.records[rec.key]; len(ids) > 0 {
		res.Status = StatusAlsoOnDisk
		res.DiskEventIDs = append([]string(nil), ids...)
		return res
	}
	res.Status = StatusMemoryOnly
	return res
}

// ---------------------------------------------------------------- artifact comparisons

// devicePathNote is attached whenever a memory path arrived in a device form.
// The rewrite is an assumption, and the result must say so.
const devicePathNote = "the memory path used a device form (\\Device\\HarddiskVolumeN\\...) and was compared as its drive-letter form; the volume-to-drive-letter mapping is assumed to be C:"

func (ix *Index) compareTask(t taskRequest) NoveltyResult {
	res := NoveltyResult{Kind: KindScheduledTask, Key: t.nameKey, Name: t.display, EventIDs: []string{t.eventID}, Timestamp: t.at}
	hits := ix.tasksByPath[t.nameKey]
	note := ""
	if t.baseOnly {
		hits = ix.tasksByBase[t.nameKey]
		paths := map[string]bool{}
		for _, h := range hits {
			if h.pathKey != "" {
				paths[h.pathKey] = true
			}
		}
		if len(paths) > 1 {
			list := make([]string, 0, len(paths))
			for p := range paths {
				list = append(list, p)
			}
			sort.Strings(list)
			res.Status = StatusUncomparable
			res.Note = fmt.Sprintf("the memory row names the task without its folder and %d disk tasks share that name (%s), so no single task was chosen",
				len(list), strings.Join(list, ", "))
			return res
		}
		for p := range paths {
			note = fmt.Sprintf("the memory row names the task without its folder; it matched the disk task %s", p)
		}
	}
	if len(hits) == 0 {
		res.Status = StatusMemoryOnly
		return res
	}
	if t.device {
		note = joinNote(note, devicePathNote)
	}
	switch {
	case t.actionKey == "":
		res.Status = StatusAlsoOnDisk
		note = joinNote(note, "the memory row carries no action path, so only the task name was compared")
	default:
		matched, withAction := false, 0
		for _, h := range hits {
			if h.actionKey == "" {
				continue
			}
			withAction++
			if h.actionKey == t.actionKey {
				matched = true
			}
		}
		switch {
		case matched:
			res.Status = StatusAlsoOnDisk
		case withAction == 0:
			res.Status = StatusAlsoOnDisk
			note = joinNote(note, "the disk record names the task but carries no action path, so only the name was compared")
		default:
			res.Status = StatusNameOnDiskOtherTime
			note = joinNote(note, "the task name is recorded on disk, but with a different action path, so the definition is not the one held in memory")
		}
	}
	res.Note = note
	for _, h := range hits {
		res.DiskEventIDs = appendCapped(res.DiskEventIDs, h.id, 10)
	}
	return res
}

func (ix *Index) compareService(s serviceRequest) NoveltyResult {
	res := NoveltyResult{Kind: KindService, Key: s.name, Name: s.display, EventIDs: []string{s.eventID}, Timestamp: s.at}
	hits := ix.services[s.name]
	if len(hits) == 0 {
		res.Status = StatusMemoryOnly
		return res
	}
	note := ""
	if s.device {
		note = devicePathNote
	}
	switch {
	case s.pathKey == "":
		res.Status = StatusAlsoOnDisk
		note = joinNote(note, "the memory row carries no binary path, so only the service name was compared")
	default:
		matched, withPath, pathless := false, 0, 0
		for _, h := range hits {
			if h.pathKey == "" {
				pathless++
				continue
			}
			withPath++
			if h.pathKey == s.pathKey {
				matched = true
			}
		}
		switch {
		case matched:
			res.Status = StatusAlsoOnDisk
		case withPath == 0:
			res.Status = StatusAlsoOnDisk
			note = joinNote(note, "the disk record names the service but carries no binary path, so only the name was compared")
		case pathless > 0:
			res.Status = StatusAlsoOnDisk
			note = joinNote(note, "one disk record names the service without a binary path, so the image path could not be fully compared")
		default:
			res.Status = StatusNameOnDiskOtherTime
			note = joinNote(note, "the service name is recorded on disk with a different image path, so the binary is not the one held in memory")
		}
	}
	res.Note = note
	for _, h := range hits {
		res.DiskEventIDs = appendCapped(res.DiskEventIDs, h.id, 10)
	}
	return res
}

func (ix *Index) compareAmcache(a amcacheRequest) NoveltyResult {
	res := NoveltyResult{Kind: KindAmcache, Key: firstNonEmpty(a.pathKey, a.hash), Name: a.display, EventIDs: []string{a.eventID}, Timestamp: a.at}
	if a.pathKey != "" {
		if hits := ix.amcacheByPath[a.pathKey]; len(hits) > 0 {
			note := ""
			switch {
			case a.hash == "":
				res.Status = StatusAlsoOnDisk
				note = "the memory row carries no SHA-1, so only the path was compared"
			default:
				matched, withHash := false, 0
				for _, h := range hits {
					if h.hash == "" {
						continue
					}
					withHash++
					if h.hash == a.hash {
						matched = true
					}
				}
				switch {
				case matched:
					res.Status = StatusAlsoOnDisk
				case withHash == 0:
					res.Status = StatusAlsoOnDisk
					note = "the disk entry at this path carries no SHA-1, so only the path was compared"
				default:
					res.Status = StatusNameOnDiskOtherTime
					note = "the path is recorded on disk with a different SHA-1, so the file at that path is not the one held in memory"
				}
			}
			res.Note = note
			for _, h := range hits {
				res.DiskEventIDs = appendCapped(res.DiskEventIDs, h.id, 10)
			}
			return res
		}
	}
	if a.hash != "" {
		if hits := ix.amcacheByHash[a.hash]; len(hits) > 0 {
			var paths []string
			res.Status = StatusAlsoOnDisk
			for _, h := range hits {
				res.DiskEventIDs = appendCapped(res.DiskEventIDs, h.id, 10)
				if h.pathKey != "" {
					paths = append(paths, h.pathKey)
				}
			}
			note := "the same SHA-1 is recorded by the disk Amcache at another path, so the file is on disk even though the path differs"
			if len(paths) > 0 {
				note += " (" + strings.Join(paths, ", ") + ")"
			}
			res.Note = note
			return res
		}
	}
	res.Status = StatusMemoryOnly
	return res
}

func (ix *Index) compareUserAssist(u userAssistRequest) NoveltyResult {
	res := NoveltyResult{Kind: KindUserAssist, Key: u.nameKey, Name: u.display, EventIDs: []string{u.eventID}, Timestamp: u.at}
	hits := ix.uaByPath[u.nameKey]
	if u.baseOnly {
		hits = ix.uaByName[u.nameKey]
	}
	if len(hits) == 0 {
		res.Status = StatusMemoryOnly
		return res
	}
	note := ""
	if u.baseOnly {
		note = "the memory row gives the item without its folder, so only the item name was compared"
	}
	if !u.trustTime {
		res.Status = StatusAlsoOnDisk
		res.Note = joinNote(note, "the memory row carries no entry time, so only the item name was compared")
		for _, h := range hits {
			res.DiskEventIDs = appendCapped(res.DiskEventIDs, h.id, 10)
		}
		return res
	}
	matched, timed := false, 0
	for _, h := range hits {
		if h.at.IsZero() {
			continue
		}
		timed++
		d := h.at.Sub(u.at)
		if d < 0 {
			d = -d
		}
		if d <= ix.opts.UserAssistWindow {
			matched = true
		}
	}
	switch {
	case matched:
		res.Status = StatusAlsoOnDisk
	case timed == 0:
		res.Status = StatusAlsoOnDisk
		note = joinNote(note, "the disk entry carries no time, so only the item name was compared")
	default:
		res.Status = StatusNameOnDiskOtherTime
		note = joinNote(note, fmt.Sprintf("the item is recorded on disk, but outside the %s UserAssist time window", ix.opts.UserAssistWindow))
	}
	res.Note = note
	for _, h := range hits {
		res.DiskEventIDs = appendCapped(res.DiskEventIDs, h.id, 10)
	}
	return res
}

func (ix *Index) compareDLL(d dllRequest) NoveltyResult {
	res := NoveltyResult{Kind: KindDLL, Key: d.pathKey, Name: d.display, EventIDs: []string{d.eventID}, Timestamp: d.at}
	if ids := ix.dllPaths[d.pathKey]; len(ids) > 0 {
		res.Status = StatusAlsoOnDisk
		for _, id := range ids {
			res.DiskEventIDs = appendCapped(res.DiskEventIDs, id, 10)
		}
		if d.device {
			res.Note = devicePathNote
		}
		return res
	}
	res.Status = StatusMemoryOnly
	return res
}

func (ix *Index) compareUncomparable(u uncomparableRequest) NoveltyResult {
	return NoveltyResult{
		Kind: u.kind, Status: StatusUncomparable, Key: u.eventID, Name: u.display,
		EventIDs: []string{u.eventID}, Timestamp: u.at, Note: u.reason,
	}
}

// ---------------------------------------------------------------- helpers

const (
	memoryStringIndicator = "memory_string_indicator"
	memoryCommandFragment = "memory_command_fragment"
	memoryEVTXRecord      = "memory_evtx_record"

	// Memory artifact event types, spelled as
	// internal/parsers/volatility/artifacts.go declares them.
	memoryScheduledTask         = "memory_scheduled_task"
	memoryHiddenService         = "memory_hidden_service"
	memoryAmcache               = "memory_amcache"
	memoryShimcache             = "memory_shimcache"
	memoryUserAssist            = "memory_userassist"
	memoryDLL                   = "memory_dll"
	memorySessionEvent          = "memory_session"
	memoryPrivilegeEvent        = "memory_privilege"
	memoryProcessSIDsEvent      = "memory_process_sids"
	memoryPsXViewEvent          = "memory_psxview"
	memoryInjectionEvent        = "memory_injection_suspect"
	memoryHollowingEvent        = "memory_process_hollowing_signal"
	memoryGhostingEvent         = "memory_process_ghosting_signal"
	memoryMasqueradeEvent       = "memory_process_masquerade_signal"
	memoryUnlinkedModuleEvent   = "memory_unlinked_module"
	memorySuspiciousThreadEvent = "memory_suspicious_thread"
	memoryDriverNoModuleEvent   = "memory_driver_without_module"
	memoryHiveEvent             = "memory_hive"
)

// memoryStateKinds maps each memory observation that has no disk counterpart
// to the kind reported for it. None of these may become memory_only: the disk
// side has no row that could have recorded the state.
var memoryStateKinds = map[string]Kind{
	memorySessionEvent:          KindSession,
	memoryPrivilegeEvent:        KindPrivilege,
	memoryProcessSIDsEvent:      KindProcessSIDs,
	memoryPsXViewEvent:          KindPsXView,
	memoryInjectionEvent:        KindInjectionSignal,
	memoryHollowingEvent:        KindInjectionSignal,
	memoryGhostingEvent:         KindInjectionSignal,
	memoryMasqueradeEvent:       KindInjectionSignal,
	memoryUnlinkedModuleEvent:   KindUnlinkedModule,
	memorySuspiciousThreadEvent: KindSuspiciousThread,
	memoryDriverNoModuleEvent:   KindDriverNoModule,
	memoryHiveEvent:             KindHive,
}

// memoryStateReasons states, per type, why the observation cannot be compared
// with disk evidence. The wording describes the memory-side state only.
var memoryStateReasons = map[string]string{
	memorySessionEvent:          "the memory row records a process's session and logged-on user; no disk event records which session a process belonged to at capture",
	memoryPrivilegeEvent:        "an enabled token privilege is runtime state; no disk artifact records which privileges a process held at capture",
	memoryProcessSIDsEvent:      "a process token's SID list is runtime state; no disk artifact records the groups a token held at capture",
	memoryPsXViewEvent:          "psxview compares enumerations of the memory image itself; no disk artifact records that agreement",
	memoryInjectionEvent:        "a malfind region is a memory-layout observation; no disk artifact records it",
	memoryHollowingEvent:        "a hollowing note is a memory-layout observation; no disk artifact records it",
	memoryGhostingEvent:         "a deleted or delete-pending image is memory state at capture; disk file records cannot show that the process held it",
	memoryMasqueradeEvent:       "a PEB/kernel image-path mismatch is memory state at capture; no disk event records it",
	memoryUnlinkedModuleEvent:   "an unlinked module is a loader-list state observed only in memory; no disk artifact records the loader lists",
	memorySuspiciousThreadEvent: "a thread's start address is runtime state; no disk artifact records it",
	memoryDriverNoModuleEvent:   "the driver's start address is memory state; the disk can show a driver file, not that the kernel held an unbacked module",
	memoryHiveEvent:             "the mounted-hive list is kernel runtime state; disk evidence records hive files, not which hives were mounted at capture",
}

// memoryStateDisplay picks the most useful name a runtime-state row carries.
func memoryStateDisplay(e model.Event) string {
	switch e.EventType {
	case memoryPrivilegeEvent:
		return firstNonEmpty(e.Extra["privilege"], e.ProcessName)
	case memoryProcessSIDsEvent:
		return firstNonEmpty(e.ProcessName, e.Extra["sid_count"])
	case memoryDriverNoModuleEvent:
		return firstNonEmpty(e.Extra["driver_name"], e.Extra["service_key"], e.Extra["alternative_name"])
	case memoryHiveEvent:
		return firstNonEmpty(e.Extra["hive_name"], baseName(e.FilePath))
	}
	return firstNonEmpty(e.ProcessName, baseName(e.FilePath))
}

func isMemoryEvent(e model.Event) bool {
	return e.ArtifactType == model.ArtifactMemoryAnalysis || e.Extra["evidence_kind"] == "memory" || e.Extra["native_scanner"] != ""
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func baseName(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// normalizePathKey canonicalizes a Windows file path for identity comparison.
// It removes the \??\ and \\?\ prefixes, maps \Device\HarddiskVolumeN\ and the
// SystemRoot spellings to a drive path, normalizes separators, and lower-cases
// the result. The second return value is true when a device/SystemRoot form
// was rewritten and the drive letter is therefore an assumption.
func normalizePathKey(raw string) (string, bool) {
	p := strings.TrimSpace(strings.Trim(raw, `"`))
	if p == "" || strings.HasPrefix(p, "<") {
		return "", false
	}
	p = strings.ReplaceAll(p, "/", `\`)
	for {
		lower := strings.ToLower(p)
		switch {
		case strings.HasPrefix(lower, `\\?\`), strings.HasPrefix(lower, `\??\`):
			p = p[4:]
			continue
		}
		break
	}
	device := false
	lower := strings.ToLower(p)
	switch {
	case strings.HasPrefix(lower, `\device\harddiskvolume`):
		rest := p[len(`\Device\HarddiskVolume`):]
		i := strings.IndexByte(rest, '\\')
		if i < 0 {
			return "", false
		}
		p = `C:` + rest[i:]
		device = true
	case strings.HasPrefix(lower, `\systemroot\`):
		p = `C:\Windows\` + p[len(`\SystemRoot\`):]
	case strings.HasPrefix(lower, `%systemroot%`):
		p = `C:\Windows` + p[len(`%systemroot%`):]
	}
	p = strings.TrimRight(strings.TrimSpace(p), `\`)
	if p == "" {
		return "", false
	}
	return strings.ToLower(p), device
}

// executablePathKey normalizes the executable part of an ImagePath/action
// command line. Windows service ImagePath values routinely carry arguments,
// and a quoted path may contain spaces, so the cut is made after the first
// recognizable executable extension rather than at the first space.
func executablePathKey(raw string) (string, bool) {
	p := strings.TrimSpace(strings.Trim(raw, `"`))
	if p == "" {
		return "", false
	}
	lower := strings.ToLower(p)
	cut := -1
	for _, ext := range []string{".exe", ".sys", ".dll", ".com", ".bat", ".cmd", ".ps1"} {
		if i := strings.Index(lower, ext); i >= 0 {
			if end := i + len(ext); cut < 0 || end < cut {
				cut = end
			}
		}
	}
	if cut > 0 {
		p = p[:cut]
	}
	return normalizePathKey(p)
}

// normalizeTaskNameKey canonicalizes a Task Scheduler namespace path. The
// returned key has no leading or trailing backslash and is lower-cased; the
// boolean says the row carried no folder, so the caller must match it against
// disk task names rather than task paths.
func normalizeTaskNameKey(raw string) (string, bool) {
	p := strings.TrimSpace(strings.Trim(raw, `"`))
	p = strings.ReplaceAll(p, "/", `\`)
	p = strings.Trim(p, `\`)
	if p == "" {
		return "", false
	}
	key := strings.ToLower(p)
	return key, !strings.Contains(key, `\`)
}

// taskBaseKey is the last segment of a normalized task namespace path.
func taskBaseKey(key string) string {
	if i := strings.LastIndex(key, `\`); i >= 0 {
		return key[i+1:]
	}
	return key
}

// normalizeUserAssistKey canonicalizes the item a UserAssist entry names. A
// value may be a full path, a bare program name, or a GUID/data pair left by a
// packaged application; a leading {GUID}\ prefix is dropped before the shape
// is decided. The boolean says only a bare name remains.
func normalizeUserAssistKey(raw string) (string, bool) {
	p := strings.TrimSpace(strings.Trim(raw, `"`))
	if p == "" {
		return "", false
	}
	if strings.HasPrefix(p, "{") {
		if end := strings.IndexByte(p, '}'); end > 0 {
			if rest := strings.TrimPrefix(p[end+1:], `\`); strings.TrimSpace(rest) != "" {
				p = rest
			}
		}
	}
	if strings.ContainsAny(p, `\/:`) {
		key, _ := normalizePathKey(p)
		return key, key != "" && !strings.Contains(key, `\`)
	}
	return strings.ToLower(p), true
}

// serviceNameFromRegistryPath extracts <name> from a
// ...\Services\<name>\ImagePath registry path.
func serviceNameFromRegistryPath(p string) string {
	parts := strings.Split(strings.Trim(p, `\`), `\`)
	for i, part := range parts {
		if strings.EqualFold(part, "services") && i+1 < len(parts) {
			return strings.ToLower(parts[i+1])
		}
	}
	return ""
}

// normalizeHash canonicalizes a recorded SHA-1 for comparison.
func normalizeHash(h string) string {
	return strings.ToLower(strings.TrimSpace(h))
}

// memoryImageName picks the most complete image name a memory process event
// carries and says whether the chosen name is an EPROCESS truncation. A full
// path from the Volatility cmdline row (ProcessPath) or a parser's image-path
// extra wins: the EPROCESS ImageFileName is a 15-byte buffer, so a process
// whose image name does not fit is recorded cut off at 14 characters with no
// complete .exe. Only a bare name can be a truncation.
func memoryImageName(e model.Event) (string, bool) {
	for _, candidate := range []string{
		e.ProcessPath,
		e.Extra["image_path"],
		e.Extra["image_file_path"],
		e.Extra["executable_path"],
	} {
		if strings.TrimSpace(baseName(candidate)) != "" {
			return candidate, false
		}
	}
	raw := firstNonEmpty(e.ProcessName, e.Extra["image_file_name"])
	// A parser may keep a longer ImageFileName beside a bare, clipped
	// ProcessName. A name that is not itself a truncation is the more
	// complete one and wins.
	if extra := strings.TrimSpace(e.Extra["image_file_name"]); extra != "" && truncatedImageName(raw) && !truncatedImageName(extra) {
		raw = extra
	}
	return raw, truncatedImageName(raw)
}

// truncatedImageName reports whether name has the shape the kernel leaves when
// an EPROCESS ImageFileName did not fit: 14 or 15 characters and no complete
// .exe extension. A name that fits is never prefix-matched.
func truncatedImageName(name string) bool {
	base := strings.TrimRight(strings.TrimSpace(baseName(name)), "\x00")
	if base == "" || strings.HasSuffix(strings.ToLower(base), ".exe") {
		return false
	}
	return len(base) == 14 || len(base) == 15
}

func joinNote(first, second string) string {
	switch {
	case first == "":
		return second
	case second == "":
		return first
	}
	return first + "; " + second
}

// normalizeImage is the process identity key: lower-cased basename without a
// trailing .exe, so "CURL.EXE", `C:\Windows\System32\curl.exe` and "curl" are
// one name.
func normalizeImage(name string) string {
	name = strings.ToLower(strings.TrimSpace(baseName(name)))
	return strings.TrimSuffix(name, ".exe")
}

func normalizeIP(s string) string {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return strings.ToLower(s)
}

func socketKey(process, ip string, port int) string {
	p := normalizeImage(process)
	ip = normalizeIP(ip)
	if p == "" || ip == "" || port <= 0 || port > 65535 {
		return ""
	}
	return p + "\x00" + ip + "\x00" + strconv.Itoa(port)
}

// diskProcessName is the image name a disk row records. SRUM application and
// network-usage rows are read for the application image name only, never for
// a counter: the name is a presence trace, so a hit says the program is
// recorded on disk and nothing about its traffic.
func diskProcessName(e model.Event) string {
	switch e.EventType {
	case model.EventPrefetchExecution,
		model.EventProcessCreate,
		model.EventBAMActivity,
		model.EventDAMActivity,
		model.EventSRUMAppUsage,
		model.EventSRUMNetworkUsage,
		model.EventAntimalwareHistory,
		model.EventAntimalwareAction:
	default:
		return ""
	}
	for _, candidate := range []string{
		e.ProcessName,
		baseName(e.ProcessPath),
		baseName(e.FilePath),
		baseName(e.Extra["executable_name"]),
		baseName(e.Extra["image"]),
		baseName(e.Extra["application"]),
	} {
		if name := normalizeImage(candidate); name != "" {
			return name
		}
	}
	return ""
}

func recordIdentity(e model.Event) (key, name, note string) {
	recordID := strings.TrimSpace(e.Extra["evtx_record_id"])
	channel := strings.TrimSpace(firstNonEmpty(e.Extra["evtx_channel"], e.Provider))
	eventID := strings.TrimSpace(e.Extra["evtx_event_id"])
	if eventID == "" && e.EventID != 0 {
		eventID = strconv.Itoa(e.EventID)
	}
	name = strings.TrimSpace(channel + " record " + recordID + " event " + eventID)
	if recordID == "" {
		return "", name, "the carved record carries no record id, so it cannot be matched against the disk log"
	}
	if channel == "" || eventID == "" {
		return "", name, "the carved record carries no channel or event id, so it cannot be matched against the disk log"
	}
	return strings.ToLower(channel) + "|" + recordID + "|" + eventID, name, ""
}

// normalizeCommand lower-cases and collapses whitespace. It keeps quotes and
// punctuation: they can be the difference between two commands.
func normalizeCommand(s string) string {
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ")
}

func commandTokens(norm string) []string {
	fields := strings.Fields(norm)
	out := make([]string, 0, len(fields))
	for _, tok := range fields {
		out = append(out, commandToken(tok))
	}
	return out
}

// commandToken canonicalizes the path-like tokens of a command line to their
// basename, which is the brief's path normalization applied per token. A URL
// is left alone: its path is not a file name, and collapsing it would make two
// different requests look identical.
func commandToken(tok string) string {
	if strings.Contains(tok, "://") {
		return tok
	}
	if strings.ContainsAny(tok, `\/`) {
		return strings.ToLower(baseName(tok))
	}
	return tok
}

func jaccard(a, b []string) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	setA := make(map[string]bool, len(a))
	for _, t := range a {
		setA[t] = true
	}
	setB := make(map[string]bool, len(b))
	for _, t := range b {
		setB[t] = true
	}
	union := len(setA)
	inter := 0
	for t := range setB {
		if setA[t] {
			inter++
		} else {
			union++
		}
	}
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func appendCapped(dst []string, id string, max int) []string {
	if id == "" || len(dst) >= max {
		return dst
	}
	for _, existing := range dst {
		if existing == id {
			return dst
		}
	}
	return append(dst, id)
}

// indicatorPattern maps an indicator to the lower-cased needle searched in
// disk text. Values shorter than four bytes are dropped: "a.b" would match
// half a file name and turn every event into a false also_on_disk.
func indicatorPattern(value string) string {
	v := strings.ToLower(strings.TrimSpace(value))
	if i := strings.IndexAny(v, "\x00\r\n\t "); i >= 0 {
		v = v[:i]
	}
	v = strings.Trim(v, `"'()[]<>,;`)
	v = strings.TrimSuffix(v, ".")
	if len(v) < 4 {
		return ""
	}
	return v
}

// ---------------------------------------------------------------- matcher

// matcher is a small Aho-Corasick automaton over the indicator patterns. A
// per-indicator strings.Contains over a million disk events would be
// quadratic in the number of indicators; this scans each event once.
type matcher struct {
	patterns []string
	nodes    []acNode
	root     map[byte]int32
}

type acNode struct {
	next map[byte]int32
	fail int32
	out  []int32
}

func newMatcher(patterns []string) *matcher {
	m := &matcher{root: map[byte]int32{}}
	seen := map[string]bool{}
	for _, p := range patterns {
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		m.patterns = append(m.patterns, p)
		idx := int32(len(m.patterns) - 1)
		cur := int32(0)
		for i := 0; i < len(p); i++ {
			c := p[i]
			if m.nodes == nil {
				m.nodes = append(m.nodes, acNode{})
			}
			node := m.nodes[cur]
			if node.next == nil {
				node.next = map[byte]int32{}
				m.nodes[cur] = node
			}
			next, ok := node.next[c]
			if !ok {
				m.nodes = append(m.nodes, acNode{})
				next = int32(len(m.nodes) - 1)
				node = m.nodes[cur]
				node.next[c] = next
				m.nodes[cur] = node
			}
			cur = next
		}
		node := m.nodes[cur]
		node.out = append(node.out, idx)
		m.nodes[cur] = node
	}
	m.buildFail()
	return m
}

func (m *matcher) buildFail() {
	if len(m.nodes) == 0 {
		return
	}
	queue := make([]int32, 0, len(m.nodes))
	for _, child := range m.nodes[0].next {
		m.nodes[child].fail = 0
		queue = append(queue, child)
	}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		for c, child := range m.nodes[cur].next {
			f := m.nodes[cur].fail
			for {
				if next, ok := m.nodes[f].next[c]; ok {
					m.nodes[child].fail = next
					break
				}
				if f == 0 {
					m.nodes[child].fail = 0
					break
				}
				f = m.nodes[f].fail
			}
			queue = append(queue, child)
		}
	}
}

func (m *matcher) match(text []byte) []int {
	if len(m.patterns) == 0 || len(text) == 0 {
		return nil
	}
	var out []int
	cur := int32(0)
	for _, c := range text {
		for {
			node := m.nodes[cur]
			if next, ok := node.next[c]; ok {
				cur = next
				break
			}
			if cur == 0 {
				break
			}
			cur = node.fail
		}
		for n := cur; ; {
			node := m.nodes[n]
			for _, p := range node.out {
				out = append(out, int(p))
			}
			if n == 0 {
				break
			}
			n = node.fail
		}
	}
	return out
}
