package detect

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"tracefall/internal/model"
)

// Native memory events (internal/memory's native scanner path). The
// strings are fixed by the shared memory contract; they are declared
// here, beside the rules that read them, instead of depending on the
// scanner package landing first. A rename on either side fails the
// native-memory tests in this package.
const (
	memoryEventImageCoverage   = "memory_image_coverage"
	memoryEventStringIndicator = "memory_string_indicator"
	memoryEventCommandFragment = "memory_command_fragment"
	memoryEventEVTXRecord      = "memory_evtx_record"
	memoryEventPEHeader        = "memory_pe_header"
)

// memoryPresenceCaveat is the sentence every finding built from a memory
// string carries. A memory image records state at acquisition; it cannot
// say when a string was written, by what, or whether it was ever used.
// Without this sentence a string would read as an execution claim.
const memoryPresenceCaveat = "The text was present in memory at acquisition; it is not evidence that it was written by a running program, that a connection was made or succeeded, or that anything was executed."

// ---------- memory-ioc-indicator ----------

// memoryIOCIndicator reports a URL, hostname or public address found in
// the memory image that names infrastructure commonly used for tunnelling
// or remote access.
//
// Tracefall has no analyst-configured IOC list yet (there is no IOC
// store, settings field or import path to read one from), so this rule
// uses the fallback the memory work specifies: kind=url/domain under a
// known tunnelling domain, and kind=ip public and outside the private
// ranges. When an IOC mechanism exists, the indicator set belongs there
// and this rule should read it; until then a hit is a review lead, never
// a connection or execution claim.
type memoryIOCIndicator struct{}

func (memoryIOCIndicator) ID() string { return "memory-ioc-indicator" }

func (r memoryIOCIndicator) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventStringIndicator}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

// memoryTunnellingSuffixes are domains whose subdomains are handed out to
// whoever asks. Developers use them for demos and webhooks; the same
// property makes them useful for command-and-control and exfiltration,
// which is why a match is reported at all -- and why it is not a verdict.
var memoryTunnellingSuffixes = []string{".lhr.life", ".trycloudflare.com", ".serveo.net"}

func memoryIOCPublicAddress(raw string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !ip.IsValid() {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
		return netip.Addr{}, false
	}
	return ip, true
}

func memoryIOCTunnellingHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return false
	}
	for _, suffix := range memoryTunnellingSuffixes {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	// ngrok hands out names under several suffixes (ngrok.io,
	// ngrok-free.app, ngrok.app). Matching the label rather than a fixed
	// suffix set keeps a new ngrok domain covered without turning
	// "notngrok.example" into a hit.
	for _, label := range strings.Split(host, ".") {
		if strings.HasPrefix(label, "ngrok") {
			return true
		}
	}
	return false
}

func memoryIOCHost(kind, indicator string) string {
	if kind == "domain" {
		return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(indicator)), ".")
	}
	if kind != "url" {
		return ""
	}
	if u, err := url.Parse(indicator); err == nil && u.Host != "" {
		return strings.ToLower(u.Hostname())
	}
	// A URL recorded without a scheme still carries an authority.
	if u, err := url.Parse("//" + indicator); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

type memoryIOCGroup struct {
	kind       string // "host" or "ip"
	indicator  string // hostname or canonical address
	forms      []string
	events     []model.Event
	severity   string
	techniques []string
}

func (r memoryIOCIndicator) Evaluate(events []model.Event) []model.Finding {
	groups := map[string]*memoryIOCGroup{}
	for _, e := range events {
		if e.EventType != memoryEventStringIndicator || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		// An indicator the scanner marked as an entry in a dense list of
		// domains/suffixes is not an endpoint anything resolved or contacted:
		// a public suffix list contains "ngrok.io" because the suffix exists,
		// not because this host used it. The event is kept (the string really
		// was in memory) but no lead is raised from it.
		if e.Extra["context_kind"] == "domain_list" {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(e.Extra["kind"]))
		indicator := strings.TrimSpace(e.Extra["indicator"])
		if indicator == "" {
			continue
		}
		groupKind, canonical := "", ""
		severity, techniques := "", []string(nil)
		switch kind {
		case "url", "domain":
			host := memoryIOCHost(kind, indicator)
			if !memoryIOCTunnellingHost(host) {
				continue
			}
			// One lead per hostname: a URL and a bare domain naming the
			// same tunnelling endpoint are the same infrastructure, and
			// reporting each form separately would multiply noise.
			groupKind, canonical = "host", host
			severity, techniques = model.SeverityMedium, []string{"T1071.001", "T1572"}
		case "ip":
			ip, ok := memoryIOCPublicAddress(indicator)
			if !ok {
				continue
			}
			groupKind, canonical = "ip", ip.String() // canonical, so one address is one finding
			severity, techniques = model.SeverityLow, []string{"T1071"}
		default:
			continue
		}
		key := strings.Join([]string{e.CollectionID, strings.ToUpper(e.Host), groupKind, canonical}, "\x00")
		g := groups[key]
		if g == nil {
			g = &memoryIOCGroup{kind: groupKind, indicator: canonical, severity: severity, techniques: techniques}
			groups[key] = g
		}
		seenForm := false
		for _, form := range g.forms {
			if form == indicator {
				seenForm = true
				break
			}
		}
		if !seenForm {
			g.forms = append(g.forms, indicator)
		}
		g.events = append(g.events, e)
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var findings []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.events, func(i, j int) bool { return g.events[i].ID < g.events[j].ID })
		sort.Strings(g.forms)

		kindWord := "hostname"
		if g.kind == "ip" {
			kindWord = "address"
		}
		desc := fmt.Sprintf("A %s, %q, was present in memory at acquisition.", kindWord, g.indicator)
		if g.kind == "ip" {
			desc += " The address is public and outside the private (RFC1918) ranges; public addresses in memory are routine."
		} else {
			desc += " The hostname is under a domain used by a public tunnelling service; the same services are used by legitimate developers, so the hostname alone is not a C2 verdict."
		}
		if len(g.forms) > 1 {
			forms := make([]string, 0, len(g.forms))
			for _, form := range g.forms {
				forms = append(forms, truncate(form, 200))
			}
			desc += fmt.Sprintf(" The scanner recorded it as: %s.", strings.Join(forms, ", "))
		}
		desc += " This is a review lead, not proof of a connection, execution or malware: it is not evidence that the address was contacted, that a connection succeeded, or that anything was executed."
		if n := len(g.events); n > 1 {
			desc += fmt.Sprintf(" The scanner recorded this indicator in %d separate events.", n)
		}
		if off := memoryFirstPhysicalOffset(g.events); off != "" {
			desc += fmt.Sprintf(" First recorded at physical offset %s in the image.", off)
		}

		title := fmt.Sprintf("Indicator in memory: %s", truncate(g.indicator, 120))
		findings = append(findings, newFinding(g.events[0].CaseID, r.ID(), title, g.severity, model.ConfidenceLow, desc, g.techniques, g.events))
	}
	return findings
}

// memoryFirstPhysicalOffset returns the first recorded offset, purely as
// provenance for the finding text. It never stands in for an event time.
func memoryFirstPhysicalOffset(events []model.Event) string {
	for _, e := range events {
		if off := strings.TrimSpace(e.Extra["physical_offset"]); off != "" {
			return off
		}
	}
	return ""
}

// ---------- memory-encoded-powershell ----------

// memoryEncodedPowerShell reports a command fragment recovered from
// memory that carries PowerShell's encoded-command parameter AND whose
// payload the scanner decoded. Without the decoded text there is nothing
// to review, only a base64 blob, so no finding is produced.
type memoryEncodedPowerShell struct{}

func (memoryEncodedPowerShell) ID() string { return "memory-encoded-powershell" }

func (r memoryEncodedPowerShell) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventCommandFragment}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

// -enc and -EncodedCommand are the documented spellings. PowerShell also
// accepts unambiguous prefixes (-e, -ec, ...); those are deliberately not
// matched, because "-e" would collide with ordinary words and this rule
// is calibrated to the explicit parameter, not to every abbreviation.
var memoryEncodedPowerShellFlag = regexp.MustCompile(`(?i)(?:^|[\s"'/])-enc(?:odedcommand)?\b`)

func (r memoryEncodedPowerShell) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		commandLine string
		decoded     string
		events      []model.Event
	}
	groups := map[string]*group{}
	for _, e := range events {
		if e.EventType != memoryEventCommandFragment || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		command := strings.TrimSpace(e.CommandLine)
		decoded := strings.TrimSpace(e.Extra["decoded"])
		if command == "" || decoded == "" || !memoryEncodedPowerShellFlag.MatchString(command) {
			continue
		}
		key := strings.Join([]string{e.CollectionID, strings.ToUpper(e.Host), command}, "\x00")
		g := groups[key]
		if g == nil {
			g = &group{commandLine: command, decoded: decoded}
			groups[key] = g
		}
		g.events = append(g.events, e)
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var findings []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.events, func(i, j int) bool { return g.events[i].ID < g.events[j].ID })
		desc := fmt.Sprintf("A recorded command line in memory is %q. It carries an encoded PowerShell parameter, and the scanner decoded it to: %q. "+
			"Decoded text shows what the encoding expresses, not that the command ran. %s",
			truncate(g.commandLine, 300), truncate(g.decoded, 300), memoryPresenceCaveat)
		title := "Encoded PowerShell command in memory"
		findings = append(findings, newFinding(g.events[0].CaseID, r.ID(), title, model.SeverityMedium, model.ConfidenceLow, desc, []string{"T1059.001", "T1027"}, g.events))
	}
	return findings
}

// ---------- memory-download-command ----------

// memoryDownloadUtility is one recognisable download invocation. The
// severity reflects how strongly the utility is associated with
// living-off-the-land downloads: curl is ordinary administration, while
// certutil -urlcache and bitsadmin /transfer are the patterns intrusion
// tooling reuses.
type memoryDownloadUtility struct {
	name          string
	pattern       *regexp.Regexp
	severity      string
	requireTarget bool
}

var memoryDownloadUtilities = []memoryDownloadUtility{
	{"certutil -urlcache", regexp.MustCompile(`(?i)\bcertutil(?:\.exe)?\b[^\r\n]*?\s-urlcache\b`), model.SeverityMedium, false},
	{"bitsadmin /transfer", regexp.MustCompile(`(?i)\bbitsadmin(?:\.exe)?\b[^\r\n]*?/transfer\b`), model.SeverityMedium, false},
	{"curl", regexp.MustCompile(`(?i)(?:^|[\s"';(&|])curl(?:\.exe)?\s+`), model.SeverityLow, true},
	{"wget", regexp.MustCompile(`(?i)(?:^|[\s"';(&|])wget(?:\.exe)?\s+`), model.SeverityLow, true},
	{"iwr", regexp.MustCompile(`(?i)(?:^|[\s"';(&|])iwr(?:\.exe)?\s+(?:-[a-zA-Z]|["']?https?://)`), model.SeverityMedium, false},
	{"Invoke-WebRequest", regexp.MustCompile(`(?i)\bInvoke-WebRequest\b`), model.SeverityMedium, false},
	{"DownloadString", regexp.MustCompile(`(?i)\bDownloadString\b`), model.SeverityMedium, false},
}

var (
	downloadTargetURLRe  = regexp.MustCompile(`(?i)^(?:https?|ftp|sftp|tftp)://[^\s]+$`)
	downloadDomainHostRe = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)
	// Common local file extensions excluded when a bare argument has no scheme or path.
	nonDownloadDomainExts = map[string]bool{
		"exe": true, "dll": true, "sys": true, "bat": true, "cmd": true,
		"ps1": true, "vbs": true, "vbe": true, "js": true, "sh": true,
		"py": true, "pl": true, "rb": true, "txt": true, "log": true,
		"tmp": true, "out": true, "bin": true, "dat": true, "zip": true,
		"tar": true, "gz": true, "bz2": true, "xz": true, "rar": true,
		"7z": true, "cab": true, "msi": true, "iso": true, "img": true,
		"dmp": true, "json": true, "xml": true, "yml": true, "yaml": true,
		"csv": true, "ini": true, "cfg": true, "conf": true, "pem": true,
		"crt": true, "cer": true, "der": true, "key": true, "pfx": true,
		"p12": true, "pdf": true, "doc": true, "docx": true, "xls": true,
		"xlsx": true, "ppt": true, "pptx": true, "html": true, "htm": true,
		"css": true, "png": true, "jpg": true, "jpeg": true, "gif": true,
		"svg": true, "ico": true, "so": true, "dylib": true, "elf": true,
		"deb": true, "rpm": true, "apk": true, "jar": true, "war": true,
		"class": true, "php": true, "asp": true, "aspx": true, "jsp": true,
	}
	curlValueFlags = map[string]bool{
		"-o": true, "--output": true, "--output-document": true,
		"-K": true, "--config": true,
		"-c": true, "--cookie-jar": true, "-b": true, "--cookie": true,
		"-D": true, "--dump-header": true,
		"-E": true, "--cert": true, "--cacert": true, "--key": true,
		"-T": true, "--upload-file": true,
		"-w": true, "--write-out": true,
		"-H": true, "--header": true,
		"-A": true, "--user-agent": true,
		"-u": true, "--user": true,
		"-d": true, "--data": true, "--data-raw": true, "--data-binary": true,
		"-F": true, "--form": true,
	}
)

func isDownloadTargetArg(raw string) bool {
	tok := strings.Trim(strings.TrimSpace(raw), "\"'(),;<>")
	if tok == "" {
		return false
	}
	if downloadTargetURLRe.MatchString(tok) {
		return true
	}
	if strings.HasPrefix(tok, "/") || strings.HasPrefix(tok, "\\") ||
		strings.HasPrefix(tok, ".") || strings.HasPrefix(tok, "~") ||
		strings.Contains(tok, "\\") {
		return false
	}
	if len(tok) >= 2 && tok[1] == ':' && ((tok[0] >= 'a' && tok[0] <= 'z') || (tok[0] >= 'A' && tok[0] <= 'Z')) {
		return false
	}
	hasPath := strings.Contains(tok, "/")
	hostPort := tok
	if idx := strings.IndexAny(hostPort, "/?#"); idx >= 0 {
		hostPort = hostPort[:idx]
	}
	if hostPort == "" {
		return false
	}
	if ap, err := netip.ParseAddrPort(hostPort); err == nil && ap.Addr().IsValid() {
		return true
	}
	host := hostPort
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	} else if colon := strings.LastIndexByte(host, ':'); colon > 0 && strings.IndexByte(host, ':') == colon {
		portPart := host[colon+1:]
		allDigits := len(portPart) > 0 && len(portPart) <= 5
		for i := 0; i < len(portPart) && allDigits; i++ {
			if portPart[i] < '0' || portPart[i] > '9' {
				allDigits = false
			}
		}
		if allDigits {
			host = host[:colon]
		}
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if !downloadDomainHostRe.MatchString(host) {
		return false
	}
	dot := strings.LastIndexByte(host, '.')
	if dot < 0 || dot == len(host)-1 {
		return false
	}
	tld := strings.ToLower(host[dot+1:])
	if len(tld) < 2 || len(tld) > 12 {
		return false
	}
	for i := 0; i < len(tld); i++ {
		if tld[i] < 'a' || tld[i] > 'z' {
			return false
		}
	}
	if !hasPath && nonDownloadDomainExts[tld] {
		return false
	}
	return true
}

func hasDownloadTargetForUtility(command string, utility memoryDownloadUtility) bool {
	locs := utility.pattern.FindAllStringIndex(command, -1)
	if len(locs) == 0 {
		return false
	}
	isWget := utility.name == "wget"
	for _, loc := range locs {
		tail := command[loc[1]:]
		if nl := strings.IndexAny(tail, "\r\n"); nl >= 0 {
			tail = tail[:nl]
		}
		fields := strings.Fields(tail)
		skipNext := false
		for _, f := range fields {
			if f == "|" || f == "||" || f == ";" || f == "&&" || f == "&" || f == ">" || f == ">>" {
				break
			}
			endsStmt := strings.HasSuffix(f, ";") || strings.HasSuffix(f, "|") || strings.HasSuffix(f, "&&")
			if skipNext {
				skipNext = false
				if endsStmt {
					break
				}
				continue
			}
			clean := strings.Trim(f, "\"';|&")
			if strings.HasPrefix(clean, "-") {
				if eq := strings.IndexByte(clean, '='); eq > 0 {
					flagName := strings.ToLower(clean[:eq])
					if flagName == "--url" && isDownloadTargetArg(clean[eq+1:]) {
						return true
					}
					if endsStmt {
						break
					}
					continue
				}
				if curlValueFlags[clean] || (isWget && clean == "-O") {
					skipNext = true
				}
				if endsStmt {
					break
				}
				continue
			}
			if isDownloadTargetArg(f) {
				return true
			}
			if endsStmt {
				break
			}
		}
	}
	return false
}

type memoryDownloadCommand struct{}

func (memoryDownloadCommand) ID() string { return "memory-download-command" }

func (r memoryDownloadCommand) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventCommandFragment}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func (r memoryDownloadCommand) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		commandLine string
		names       []string
		severity    string
		events      []model.Event
	}
	groups := map[string]*group{}
	for _, e := range events {
		if e.EventType != memoryEventCommandFragment || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		command := strings.TrimSpace(e.CommandLine)
		if command == "" {
			continue
		}
		var names []string
		severity := ""
		for _, utility := range memoryDownloadUtilities {
			if utility.requireTarget {
				if !hasDownloadTargetForUtility(command, utility) {
					continue
				}
			} else if !utility.pattern.MatchString(command) {
				continue
			}
			names = append(names, utility.name)
			if severity == "" || utility.severity == model.SeverityMedium {
				severity = utility.severity
			}
		}
		if len(names) == 0 {
			continue
		}
		key := strings.Join([]string{e.CollectionID, strings.ToUpper(e.Host), command}, "\x00")
		g := groups[key]
		if g == nil {
			g = &group{commandLine: command, names: names, severity: severity}
			groups[key] = g
		}
		g.events = append(g.events, e)
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var findings []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.events, func(i, j int) bool { return g.events[i].ID < g.events[j].ID })
		desc := fmt.Sprintf("A recorded command line in memory invokes %s: %q. "+
			"Download utilities are also used by administrators, installers and monitoring agents; the text does not show that a transfer was requested, completed or followed by execution. %s",
			strings.Join(g.names, ", "), truncate(g.commandLine, 300), memoryPresenceCaveat)
		findings = append(findings, newFinding(g.events[0].CaseID, r.ID(), "Download command in memory", g.severity, model.ConfidenceLow, desc, []string{"T1105"}, g.events))
	}
	return findings
}

// ---------- memory-carved-evtx ----------

// memoryCarvedEVTX produces no findings, deliberately.
//
// A carved record is a chunk of EVTX bytes recovered from memory. Its
// chunk CRC can show the chunk was internally consistent; it cannot show
// who wrote the record, that the log had not already rolled over, or that
// the action the record describes happened on this host. Promoting one
// into a finding here would create a second, weaker class of Windows
// event finding and bypass the source semantics the EVTX rules already
// state.
//
// Carved records therefore stay observations. Their provenance rides on
// the event (carved_from_memory, physical_offset, native_scanner) and is
// shown in the UI as the "carved"/"from memory" badges; when a scanner
// also emits the record under the normalized event type the EVTX parser
// uses, the existing EVTX rules read it unchanged and the provenance is
// still on the supporting event. This rule exists so the boundary is
// named and testable, not so it can fire.
type memoryCarvedEVTX struct{}

func (memoryCarvedEVTX) ID() string { return "memory-carved-evtx" }

func (r memoryCarvedEVTX) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventEVTXRecord}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func (memoryCarvedEVTX) Evaluate([]model.Event) []model.Finding { return nil }

// ---------- memory-image-incomplete ----------

// memoryImageIncomplete records that the analysis saw less than the whole
// image. It is reported so the limit is visible wherever findings are
// read, and it is worded so that absence from the readable regions can
// never be read as absence from the system.
//
// The model has four severity levels (low/medium/high/critical) and no
// "info" tier. The memory work asks for informational severity; adding a
// fifth level would change the model, the finding scorer, the dashboard
// counts and the report together, which is outside this rule's scope. The
// observation is therefore reported at low severity with high confidence
// in the fact itself, and says so in its own description.
type memoryImageIncomplete struct{}

func (memoryImageIncomplete) ID() string { return "memory-image-incomplete" }

func (r memoryImageIncomplete) Inputs() model.EventFilter {
	return model.EventFilter{Types: []string{memoryEventImageCoverage}, Artifacts: []string{model.ArtifactMemoryAnalysis}}
}

func (r memoryImageIncomplete) Evaluate(events []model.Event) []model.Finding {
	type group struct {
		warnings []string
		events   []model.Event
	}
	groups := map[string]*group{}
	for _, e := range events {
		if e.EventType != memoryEventImageCoverage || e.ArtifactType != model.ArtifactMemoryAnalysis {
			continue
		}
		warning := strings.TrimSpace(e.Extra["coverage_warning"])
		if warning == "" {
			continue
		}
		key := strings.Join([]string{e.CollectionID, strings.ToUpper(e.Host)}, "\x00")
		g := groups[key]
		if g == nil {
			g = &group{}
			groups[key] = g
		}
		seen := false
		for _, existing := range g.warnings {
			if existing == warning {
				seen = true
				break
			}
		}
		if !seen {
			g.warnings = append(g.warnings, warning)
		}
		g.events = append(g.events, e)
	}

	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var findings []model.Finding
	for _, k := range keys {
		g := groups[k]
		sort.Slice(g.events, func(i, j int) bool { return g.events[i].ID < g.events[j].ID })
		desc := fmt.Sprintf("The memory image recorded a coverage warning: %q. This finding records the coverage limit itself, not host activity. "+
			"Only the readable regions of the image were analysed: an unread, zero-filled or truncated region is not evidence that anything existed there, "+
			"and absence from the readable regions is not evidence of absence.", strings.Join(g.warnings, "; "))
		findings = append(findings, newFinding(g.events[0].CaseID, r.ID(), "Memory image coverage is incomplete", model.SeverityLow, model.ConfidenceHigh, desc, nil, g.events))
	}
	return findings
}
