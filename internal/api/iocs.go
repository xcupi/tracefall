// Deterministic IOC extraction and export (JSON, CSV, STIX 2.1, defanged TXT).
//
// Extraction operates strictly within a single caseID over that case's
// Findings and their cited/supporting Events (plus events directly linked via
// correlations that overlap those findings). Every output format is
// deduplicated, canonically sorted, and deterministic: repeated exports of the
// same case state produce byte-identical bytes.
//
// IP scope policy: private, loopback, link-local, RFC1918, CGNAT, multicast,
// unspecified, and RFC 5737 / RFC 3849 documentation IP ranges are filtered
// out so default IOC exports contain only public routable ipv4/ipv6 addresses.
package api

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/enrich/virustotal"
	"tracefall/internal/model"
	"tracefall/internal/report"
)

// Canonical IOC types emitted by Tracefall.
const (
	IOCTypeSHA256      = "sha256"
	IOCTypeSHA1        = "sha1"
	IOCTypeMD5         = "md5"
	IOCTypeIPv4        = "ipv4"
	IOCTypeIPv6        = "ipv6"
	IOCTypeDomain      = "domain"
	IOCTypeURL         = "url"
	IOCTypeFilePath    = "file_path"
	IOCTypePersistence = "persistence"
)

const (
	maxIOCFindingTitles = 5
	maxReportIOCs       = 50
)

// stixIOCNamespace is a fixed UUIDv5 namespace so STIX 2.1 bundle and indicator
// identifiers derived from (caseID, type, value) are deterministic across runs.
var stixIOCNamespace = uuid.MustParse("6ba7b810-9dad-11d1-80b4-00c04fd430c8")

var iocTypeOrder = map[string]int{
	IOCTypeSHA256:      1,
	IOCTypeSHA1:        2,
	IOCTypeMD5:         3,
	IOCTypeIPv4:        4,
	IOCTypeIPv6:        5,
	IOCTypeDomain:      6,
	IOCTypeURL:         7,
	IOCTypeFilePath:    8,
	IOCTypePersistence: 9,
}

var iocTypeDisplayLabel = map[string]string{
	IOCTypeSHA256:      "SHA-256",
	IOCTypeSHA1:        "SHA-1",
	IOCTypeMD5:         "MD5",
	IOCTypeIPv4:        "IPv4 (Public)",
	IOCTypeIPv6:        "IPv6 (Public)",
	IOCTypeDomain:      "Domains",
	IOCTypeURL:         "URLs",
	IOCTypeFilePath:    "Suspicious File Paths",
	IOCTypePersistence: "Persistence Indicators",
}

// IOC is one deduplicated, deterministic indicator of compromise extracted from
// a single case's findings and cited/correlated events.
type IOC struct {
	Type          string   `json:"type"`
	Value         string   `json:"value"`
	Defanged      string   `json:"defanged"`
	Count         int      `json:"count"`
	FirstSeen     string   `json:"first_seen,omitempty"`
	LastSeen      string   `json:"last_seen,omitempty"`
	FindingIDs    []string `json:"finding_ids"`
	FindingTitles []string `json:"finding_titles"`
	Severity      string   `json:"severity"`
}

// CaseIOCsResponse is returned by GET /api/cases/{id}/iocs.
type CaseIOCsResponse struct {
	CaseID string         `json:"case_id"`
	Total  int            `json:"total"`
	Counts map[string]int `json:"counts"`
	IOCs   []IOC          `json:"iocs"`
}

// STIXBundle is a deterministic STIX 2.1 Bundle containing indicator SDOs.
type STIXBundle struct {
	Type        string          `json:"type"`
	SpecVersion string          `json:"spec_version"`
	ID          string          `json:"id"`
	Objects     []STIXIndicator `json:"objects"`
}

// STIXIndicator is a STIX 2.1 indicator SDO.
type STIXIndicator struct {
	Type           string   `json:"type"`
	SpecVersion    string   `json:"spec_version"`
	ID             string   `json:"id"`
	Created        string   `json:"created"`
	Modified       string   `json:"modified"`
	Name           string   `json:"name"`
	Description    string   `json:"description,omitempty"`
	IndicatorTypes []string `json:"indicator_types"`
	Pattern        string   `json:"pattern"`
	PatternType    string   `json:"pattern_type"`
	PatternVersion string   `json:"pattern_version"`
	ValidFrom      string   `json:"valid_from"`
	Labels         []string `json:"labels,omitempty"`
}

var iocCSVHeader = []string{
	"type", "value", "defanged", "severity", "count", "first_seen", "last_seen", "finding_ids",
}

// Non-public IP prefixes filtered out beyond netip.Addr's built-in checks
// (RFC 1918, loopback, link-local, unspecified, multicast).
var nonPublicIPPrefixes = func() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",       // RFC 1122 "this network"
		"100.64.0.0/10",   // RFC 6598 CGNAT
		"192.0.0.0/24",    // RFC 6890 IETF protocol assignments
		"192.0.2.0/24",    // RFC 5737 TEST-NET-1 documentation
		"198.18.0.0/15",   // RFC 2544 benchmarking
		"198.51.100.0/24", // RFC 5737 TEST-NET-2 documentation
		"203.0.113.0/24",  // RFC 5737 TEST-NET-3 documentation
		"240.0.0.0/4",     // RFC 1112 reserved / broadcast
		"100::/64",        // RFC 6666 discard-only
		"2001:db8::/32",   // RFC 3849 documentation
		"2001:2::/48",     // RFC 5180 benchmarking
		"2001:10::/28",    // RFC 4843 ORCHID
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}()

func isPublicRoutableIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonPublicIPPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

var (
	reURL          = regexp.MustCompile(`(?i)\bhttps?://[^\s'"<>` + "`" + `)\]}]+`)
	reIPv4Token    = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reLabeledSHA25 = regexp.MustCompile(`(?i)\bsha[-_]?256\s*[:=]\s*([0-9a-f]{64})\b`)
	reLabeledSHA1  = regexp.MustCompile(`(?i)\bsha[-_]?1\s*[:=]\s*([0-9a-f]{40})\b`)
	reLabeledMD5   = regexp.MustCompile(`(?i)\bmd5\s*[:=]\s*([0-9a-f]{32})\b`)
	reBareSHA256   = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	reWinPath      = regexp.MustCompile(`^[A-Za-z]:\\`)
	reDomainLabel  = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	reDomainTLD    = regexp.MustCompile(`^[a-z]{2,24}$`)
)

// nonDomainTLDs prevents common filenames (e.g. update.exe, invoice.docm) and
// internal-only suffixes from being misclassified as public domain IOCs.
var nonDomainTLDs = map[string]bool{
	"exe": true, "dll": true, "sys": true, "ps1": true, "psm1": true, "psd1": true,
	"bat": true, "cmd": true, "vbs": true, "vbe": true, "js": true, "jse": true,
	"hta": true, "scr": true, "pif": true, "msi": true, "msp": true, "cab": true,
	"doc": true, "docx": true, "docm": true, "xls": true, "xlsx": true, "xlsm": true,
	"ppt": true, "pptx": true, "pdf": true, "rtf": true, "txt": true, "log": true,
	"xml": true, "json": true, "csv": true, "ini": true, "cfg": true, "conf": true,
	"zip": true, "rar": true, "7z": true, "gz": true, "tar": true, "tgz": true,
	"pf": true, "dat": true, "evtx": true, "evt": true, "hve": true, "lnk": true,
	"tmp": true, "bak": true, "old": true, "bin": true, "img": true, "raw": true,
	"iso": true, "vhd": true, "vhdx": true, "vmdk": true, "ad1": true, "e01": true,
	"dmp": true, "mem": true, "vmem": true, "sqlite": true, "db": true, "jar": true,
	"py": true, "pyc": true, "sh": true, "rb": true, "pl": true, "php": true,
	"local": true, "internal": true, "lan": true, "corp": true, "home": true,
	"arpa": true, "localhost": true, "invalid": true, "localdomain": true,
}

var iocHashExtraKeys = []string{
	"content_sha256", "response_sha256", "sha256", "sha1", "md5",
	"file_sha256", "file_sha1", "file_md5", "hashes", "file_hash", "hash",
}

var iocIPExtraKeys = []string{
	"source_ip", "dest_ip", "destination_ip", "remote_ip", "ip", "ip_address",
	"client_ip", "server_ip", "src_ip", "dst_ip",
}

var iocURLExtraKeys = []string{
	"url", "target_url", "request_url", "source_url", "download_url",
	"tab_url", "referrer", "referer",
}

var iocDomainExtraKeys = []string{
	"query_name", "dns_query", "domain", "destination_hostname", "dest_hostname",
	"remote_host", "host_header", "http_host", "sni", "server_name",
}

var iocTextExtraKeys = []string{
	"script_block", "script_block_text", "decoded_command", "command",
	"value_data", "registry_value_data", "action_command", "arguments",
}

// CaseIOCs extracts deduplicated, deterministically sorted IOCs strictly from
// caseID's findings and their cited/correlated events.
func (s *Service) CaseIOCs(caseID string) (CaseIOCsResponse, error) {
	if _, err := s.GetCase(caseID); err != nil {
		return CaseIOCsResponse{}, err
	}
	compute := func() (CaseIOCsResponse, error) {
		findings, err := s.store.ListFindings(caseID)
		if err != nil {
			return CaseIOCsResponse{}, fmt.Errorf("loading findings: %w", err)
		}
		correlations, err := s.store.ListCorrelations(caseID)
		if err != nil {
			return CaseIOCsResponse{}, fmt.Errorf("loading correlations: %w", err)
		}
		evByID, err := s.loadFindingAndCorrelatedEvents(caseID, findings, correlations)
		if err != nil {
			return CaseIOCsResponse{}, err
		}
		lookup := func(id string) (model.Event, bool) {
			e, ok := evByID[id]
			return e, ok
		}
		return extractIOCsFromData(caseID, findings, correlations, lookup), nil
	}
	if s.iocsCache == nil {
		return compute()
	}
	ctx := s.reqCtx
	if ctx == nil {
		ctx = context.Background()
	}
	return s.iocsCache.get(ctx, caseID, s.store.ChangeToken, compute)
}

// loadFindingAndCorrelatedEvents fetches only events cited by caseID's findings
// (and correlations overlapping those findings), filtering strictly by CaseID.
func (s *Service) loadFindingAndCorrelatedEvents(caseID string, findings []model.Finding, correlations []model.Correlation) (map[string]model.Event, error) {
	findingEvSet := map[string]bool{}
	wantSet := map[string]bool{}
	for _, f := range findings {
		if f.CaseID != "" && f.CaseID != caseID {
			continue
		}
		for _, id := range f.SupportingEvents {
			if id != "" {
				findingEvSet[id] = true
				wantSet[id] = true
			}
		}
	}
	for _, corr := range correlations {
		if corr.CaseID != "" && corr.CaseID != caseID {
			continue
		}
		overlaps := false
		for _, id := range corr.EventIDs {
			if findingEvSet[id] {
				overlaps = true
				break
			}
		}
		if !overlaps {
			continue
		}
		for _, id := range corr.EventIDs {
			if id != "" {
				wantSet[id] = true
			}
		}
	}

	ids := make([]string, 0, len(wantSet))
	for id := range wantSet {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	evByID := make(map[string]model.Event, len(ids))
	for start := 0; start < len(ids); start += 500 {
		end := start + 500
		if end > len(ids) {
			end = len(ids)
		}
		batch, err := s.store.EventsByIDs(ids[start:end])
		if err != nil {
			return nil, fmt.Errorf("loading cited events: %w", err)
		}
		for _, e := range batch {
			// Strict case isolation: never admit an event from another case.
			if e.CaseID != caseID {
				continue
			}
			evByID[e.ID] = e
		}
	}
	return evByID, nil
}

type iocKey struct {
	typ string
	key string // normalized dedup key
}

type iocAcc struct {
	typ           string
	value         string
	count         int
	firstSeen     time.Time
	lastSeen      time.Time
	findingIDs    map[string]bool
	findingTitles map[string]bool
	severity      string
}

func extractIOCsFromData(caseID string, findings []model.Finding, correlations []model.Correlation, lookup func(string) (model.Event, bool)) CaseIOCsResponse {
	// Filter findings strictly to caseID and sort for deterministic traversal.
	caseFindings := make([]model.Finding, 0, len(findings))
	for _, f := range findings {
		if f.CaseID != "" && f.CaseID != caseID {
			continue
		}
		caseFindings = append(caseFindings, f)
	}
	sort.Slice(caseFindings, func(i, j int) bool { return caseFindings[i].ID < caseFindings[j].ID })

	directByEvent := map[string][]model.Finding{}
	findingEvSet := map[string]bool{}
	for _, f := range caseFindings {
		for _, eid := range f.SupportingEvents {
			if eid == "" {
				continue
			}
			directByEvent[eid] = append(directByEvent[eid], f)
			findingEvSet[eid] = true
		}
	}

	// Correlated events overlapping at least one finding inherit attribution to
	// the findings connected through that correlation.
	corrByEvent := map[string]map[string]model.Finding{}
	for _, corr := range correlations {
		if corr.CaseID != "" && corr.CaseID != caseID {
			continue
		}
		linked := map[string]model.Finding{}
		for _, eid := range corr.EventIDs {
			for _, f := range directByEvent[eid] {
				linked[f.ID] = f
			}
		}
		if len(linked) == 0 {
			continue
		}
		for _, eid := range corr.EventIDs {
			if eid == "" {
				continue
			}
			if corrByEvent[eid] == nil {
				corrByEvent[eid] = map[string]model.Finding{}
			}
			for fid, f := range linked {
				corrByEvent[eid][fid] = f
			}
		}
	}

	acc := map[iocKey]*iocAcc{}
	record := func(iocType, rawValue string, ts time.Time, citedFindings []model.Finding) {
		val := strings.TrimSpace(rawValue)
		if val == "" {
			return
		}
		normKey := iocDedupKey(iocType, val)
		k := iocKey{typ: iocType, key: normKey}
		a := acc[k]
		if a == nil {
			a = &iocAcc{
				typ:           iocType,
				value:         val,
				findingIDs:    map[string]bool{},
				findingTitles: map[string]bool{},
			}
			acc[k] = a
		} else if val < a.value {
			// Deterministic canonical display form when case-insensitive keys merge.
			a.value = val
		}
		a.count++
		if !ts.IsZero() {
			u := ts.UTC()
			if a.firstSeen.IsZero() || u.Before(a.firstSeen) {
				a.firstSeen = u
			}
			if a.lastSeen.IsZero() || u.After(a.lastSeen) {
				a.lastSeen = u
			}
		}
		for _, f := range citedFindings {
			if f.ID != "" {
				a.findingIDs[f.ID] = true
			}
			if f.Title != "" {
				a.findingTitles[f.Title] = true
			}
			if severityRank[f.Severity] > severityRank[a.severity] {
				a.severity = f.Severity
			}
			// Fallback to finding bounds only if we have no event timestamp yet.
			if a.firstSeen.IsZero() && !f.FirstSeen.IsZero() {
				a.firstSeen = f.FirstSeen.UTC()
			}
			if a.lastSeen.IsZero() && !f.LastSeen.IsZero() {
				a.lastSeen = f.LastSeen.UTC()
			}
		}
	}

	// Collect all relevant event IDs in sorted order for determinism.
	evIDSet := map[string]bool{}
	for eid := range directByEvent {
		evIDSet[eid] = true
	}
	for eid := range corrByEvent {
		evIDSet[eid] = true
	}
	evIDs := make([]string, 0, len(evIDSet))
	for eid := range evIDSet {
		evIDs = append(evIDs, eid)
	}
	sort.Strings(evIDs)

	for _, eid := range evIDs {
		ev, ok := lookup(eid)
		if !ok || (ev.CaseID != "" && ev.CaseID != caseID) {
			continue
		}
		cited := directByEvent[eid]
		if len(cited) == 0 {
			for _, f := range corrByEvent[eid] {
				cited = append(cited, f)
			}
			sort.Slice(cited, func(i, j int) bool { return cited[i].ID < cited[j].ID })
		}
		extractIOCsFromEvent(ev, func(iocType, val string) {
			record(iocType, val, ev.Timestamp, cited)
		})
	}

	// Also inspect each finding's own description for explicit hashes, URLs, or
	// public IPs not already captured from event fields (avoid double-counting
	// an IOC already seen in this finding's events).
	for _, f := range caseFindings {
		seenForFinding := map[iocKey]bool{}
		for k, a := range acc {
			if a.findingIDs[f.ID] {
				seenForFinding[k] = true
			}
		}
		fs := []model.Finding{f}
		extractIOCsFromText(f.Description, func(iocType, val string) {
			k := iocKey{typ: iocType, key: iocDedupKey(iocType, val)}
			if seenForFinding[k] {
				return
			}
			seenForFinding[k] = true
			record(iocType, val, f.FirstSeen, fs)
		})
	}

	counts := map[string]int{}
	out := make([]IOC, 0, len(acc))
	for _, a := range acc {
		fids := make([]string, 0, len(a.findingIDs))
		for id := range a.findingIDs {
			fids = append(fids, id)
		}
		sort.Strings(fids)

		ftitles := make([]string, 0, len(a.findingTitles))
		for t := range a.findingTitles {
			ftitles = append(ftitles, t)
		}
		sort.Strings(ftitles)
		if len(ftitles) > maxIOCFindingTitles {
			ftitles = ftitles[:maxIOCFindingTitles]
		}

		sev := a.severity
		if sev == "" {
			sev = model.SeverityLow
		}
		firstSeen, lastSeen := "", ""
		if !a.firstSeen.IsZero() {
			firstSeen = a.firstSeen.UTC().Format(time.RFC3339)
		}
		if !a.lastSeen.IsZero() {
			lastSeen = a.lastSeen.UTC().Format(time.RFC3339)
		}
		counts[a.typ]++
		out = append(out, IOC{
			Type:          a.typ,
			Value:         a.value,
			Defanged:      defangIOC(a.typ, a.value),
			Count:         a.count,
			FirstSeen:     firstSeen,
			LastSeen:      lastSeen,
			FindingIDs:    fids,
			FindingTitles: ftitles,
			Severity:      sev,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if ri, rj := severityRank[out[i].Severity], severityRank[out[j].Severity]; ri != rj {
			return ri > rj
		}
		if ti, tj := iocTypeOrder[out[i].Type], iocTypeOrder[out[j].Type]; ti != tj {
			return ti < tj
		}
		return out[i].Value < out[j].Value
	})

	return CaseIOCsResponse{
		CaseID: caseID,
		Total:  len(out),
		Counts: counts,
		IOCs:   out,
	}
}

// reportIOCSummary builds the bounded, defanged IOC summary rows for the HTML
// forensic report using the same deterministic extractor as the API endpoints.
func reportIOCSummary(caseID string, findings []model.Finding, correlations []model.Correlation, lookup func(string) (model.Event, bool)) ([]report.IOCRow, int) {
	if len(findings) == 0 {
		return nil, 0
	}
	res := extractIOCsFromData(caseID, findings, correlations, lookup)
	if len(res.IOCs) == 0 {
		return nil, 0
	}
	numByID := make(map[string]string, len(findings))
	for i, f := range findings {
		numByID[f.ID] = fmt.Sprintf("F-%03d", i+1)
	}
	shown := res.IOCs
	omitted := 0
	if len(shown) > maxReportIOCs {
		omitted = len(shown) - maxReportIOCs
		shown = shown[:maxReportIOCs]
	}
	rows := make([]report.IOCRow, 0, len(shown))
	for _, ioc := range shown {
		refs := make([]string, 0, len(ioc.FindingIDs))
		for _, fid := range ioc.FindingIDs {
			if n, ok := numByID[fid]; ok {
				refs = append(refs, n)
			}
		}
		sort.Strings(refs)
		findingsText := strings.Join(refs, ", ")
		if findingsText == "" {
			findingsText = strings.Join(ioc.FindingTitles, "; ")
		}
		rows = append(rows, report.IOCRow{
			Type:     ioc.Type,
			Defanged: ioc.Defanged,
			Severity: ioc.Severity,
			Count:    ioc.Count,
			Findings: findingsText,
		})
	}
	return rows, omitted
}

func iocDedupKey(iocType, val string) string {
	switch iocType {
	case IOCTypeSHA256, IOCTypeSHA1, IOCTypeMD5, IOCTypeDomain, IOCTypeIPv4, IOCTypeIPv6:
		return strings.ToLower(val)
	case IOCTypeFilePath:
		if reWinPath.MatchString(val) || strings.HasPrefix(val, `\\`) {
			return strings.ToLower(val)
		}
		return val
	case IOCTypePersistence:
		return strings.ToLower(val)
	default:
		return val
	}
}

func extractIOCsFromEvent(e model.Event, emit func(iocType, val string)) {
	// Deduplicate within a single event so one event referencing the same IOC in
	// two columns (e.g. NetworkDest and Extra["dest_ip"]) counts once for that event.
	seen := map[iocKey]bool{}
	add := func(iocType, val string) {
		val = strings.TrimSpace(val)
		if val == "" {
			return
		}
		k := iocKey{typ: iocType, key: iocDedupKey(iocType, val)}
		if seen[k] {
			return
		}
		seen[k] = true
		emit(iocType, val)
	}

	// 1. File hashes from structured Extra keys (never NTLM/password hashes).
	for _, k := range iocHashExtraKeys {
		if raw := strings.TrimSpace(e.Extra[k]); raw != "" {
			extractStructuredHashes(raw, add)
		}
	}

	// 2. Network source/dest and Extra IP/domain/URL fields.
	extractEndpointField(e.NetworkSource, add)
	extractEndpointField(e.NetworkDest, add)
	for _, k := range iocIPExtraKeys {
		if raw := strings.TrimSpace(e.Extra[k]); raw != "" {
			extractEndpointField(raw, add)
		}
	}
	for _, k := range iocDomainExtraKeys {
		if raw := strings.TrimSpace(e.Extra[k]); raw != "" {
			if ipType, ipVal, ok := parsePublicIP(raw); ok {
				add(ipType, ipVal)
			} else if d, ok := normalizeDomain(raw); ok {
				add(IOCTypeDomain, d)
			}
		}
	}
	for _, k := range iocURLExtraKeys {
		if raw := strings.TrimSpace(e.Extra[k]); raw != "" {
			extractURLValue(raw, add)
		}
	}

	// 3. Free-text command line and script/data fields.
	if e.CommandLine != "" {
		extractIOCsFromText(e.CommandLine, add)
	}
	for _, k := range iocTextExtraKeys {
		if raw := strings.TrimSpace(e.Extra[k]); raw != "" {
			extractIOCsFromText(raw, add)
		}
	}

	// 4. Suspicious / finding-cited file paths.
	if p := cleanFilePathCandidate(e.FilePath); p != "" && isSuspiciousOrCitedFilePath(p, e.EventType, true) {
		add(IOCTypeFilePath, p)
	}
	if p := cleanFilePathCandidate(e.ProcessPath); p != "" && isSuspiciousOrCitedFilePath(p, e.EventType, false) {
		add(IOCTypeFilePath, p)
	}
	for _, k := range []string{"target_filename", "image_path", "action_command", "value_data", "registry_value_data"} {
		if raw := strings.TrimSpace(e.Extra[k]); raw != "" {
			if p := cleanFilePathCandidate(raw); p != "" && isSuspiciousOrCitedFilePath(p, e.EventType, true) {
				add(IOCTypeFilePath, p)
			}
		}
	}

	// 5. Persistence indicators (scheduled tasks, services, run keys, WMI).
	extractPersistenceIOCs(e, add)
}

func extractStructuredHashes(raw string, add func(iocType, val string)) {
	// Supports plain hex ("abc...") and Sysmon-style "MD5=...,SHA256=...,IMPHASH=..."
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	})
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if idx := strings.IndexAny(part, "=:"); idx > 0 {
			prefix := strings.ToLower(strings.TrimSpace(part[:idx]))
			if strings.Contains(prefix, "ntlm") || strings.Contains(prefix, "imphash") || strings.Contains(prefix, "lm") {
				continue
			}
			part = strings.TrimSpace(part[idx+1:])
		}
		h := strings.ToLower(part)
		if virustotal.ValidHash(h) && !virustotal.TrivialHash(h) {
			if ht := virustotal.HashType(h); ht != "" {
				add(ht, h)
			}
		}
	}
}

func extractEndpointField(raw string, add func(iocType, val string)) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "-" {
		return
	}
	if ipType, ipVal, ok := parsePublicIP(raw); ok {
		add(ipType, ipVal)
		return
	}
	// Strip :port if host:port
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	if d, ok := normalizeDomain(host); ok {
		add(IOCTypeDomain, d)
	}
}

func extractIOCsFromText(text string, add func(iocType, val string)) {
	if text == "" {
		return
	}
	// URLs first (also extracts their host as domain or public IP).
	for _, m := range reURL.FindAllString(text, -1) {
		extractURLValue(m, add)
	}
	// Labeled hashes.
	for _, m := range reLabeledSHA25.FindAllStringSubmatch(text, -1) {
		h := strings.ToLower(m[1])
		if virustotal.ValidHash(h) && !virustotal.TrivialHash(h) {
			add(IOCTypeSHA256, h)
		}
	}
	for _, m := range reLabeledSHA1.FindAllStringSubmatch(text, -1) {
		h := strings.ToLower(m[1])
		if virustotal.ValidHash(h) && !virustotal.TrivialHash(h) {
			add(IOCTypeSHA1, h)
		}
	}
	for _, m := range reLabeledMD5.FindAllStringSubmatch(text, -1) {
		h := strings.ToLower(m[1])
		if virustotal.ValidHash(h) && !virustotal.TrivialHash(h) {
			add(IOCTypeMD5, h)
		}
	}
	// Bare 64-hex SHA-256 tokens.
	for _, m := range reBareSHA256.FindAllString(text, -1) {
		h := strings.ToLower(m)
		if virustotal.ValidHash(h) && !virustotal.TrivialHash(h) {
			add(IOCTypeSHA256, h)
		}
	}
	// Public IPv4 tokens.
	for _, m := range reIPv4Token.FindAllString(text, -1) {
		if ipType, ipVal, ok := parsePublicIP(m); ok {
			add(ipType, ipVal)
		}
	}
}

func extractURLValue(raw string, add func(iocType, val string)) {
	cleaned := strings.TrimSpace(raw)
	cleaned = strings.TrimRight(cleaned, `.,;:'")\]}`)
	u, err := url.Parse(cleaned)
	if err != nil || u.Host == "" {
		return
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" {
		return
	}
	// Ignore standard XML schema namespace URIs that appear in Windows Task XML.
	if host == "schemas.microsoft.com" || host == "www.w3.org" || host == "schemas.xmlsoap.org" {
		return
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsPrivate() {
			return
		}
		if isPublicRoutableIP(addr) {
			if addr.Is4() {
				add(IOCTypeIPv4, addr.String())
			} else {
				add(IOCTypeIPv6, addr.String())
			}
		}
	} else if d, ok := normalizeDomain(host); ok {
		add(IOCTypeDomain, d)
	}
	u.Scheme = scheme
	u.User = nil
	u.Host = strings.ToLower(u.Host)
	add(IOCTypeURL, u.String())
}

func parsePublicIP(raw string) (string, string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "-" {
		return "", "", false
	}
	// Handle [ipv6]:port or ipv4:port.
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if zone := strings.IndexByte(s, '%'); zone > 0 {
		s = s[:zone]
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", "", false
	}
	addr = addr.Unmap()
	if !isPublicRoutableIP(addr) {
		return "", "", false
	}
	if addr.Is4() {
		return IOCTypeIPv4, addr.String(), true
	}
	return IOCTypeIPv6, addr.String(), true
}

func normalizeDomain(raw string) (string, bool) {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > 253 || !strings.Contains(d, ".") {
		return "", false
	}
	if _, err := netip.ParseAddr(d); err == nil {
		return "", false
	}
	if strings.ContainsAny(d, `/\:@?&#% `) {
		return "", false
	}
	labels := strings.Split(d, ".")
	if len(labels) < 2 {
		return "", false
	}
	tld := labels[len(labels)-1]
	if !reDomainTLD.MatchString(tld) || nonDomainTLDs[tld] {
		return "", false
	}
	for _, lbl := range labels {
		if !reDomainLabel.MatchString(lbl) {
			return "", false
		}
	}
	return d, true
}

func cleanFilePathCandidate(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip surrounding quotes and trailing arguments for command-like values.
	if strings.HasPrefix(s, `"`) {
		if end := strings.Index(s[1:], `"`); end > 0 {
			s = s[1 : end+1]
		} else {
			s = strings.Trim(s, `"`)
		}
	} else if reWinPath.MatchString(s) {
		// Trim CLI flags after an executable extension (e.g. "C:\Temp\a.exe -silent").
		lower := strings.ToLower(s)
		for _, ext := range []string{".exe ", ".dll ", ".ps1 ", ".bat ", ".cmd ", ".vbs ", ".js ", ".hta ", ".msi ", ".scr "} {
			if idx := strings.Index(lower, ext); idx > 0 {
				s = s[:idx+len(ext)-1]
				break
			}
		}
	}
	s = strings.TrimSpace(s)
	// Must look like an actual Windows or POSIX path, not arbitrary prose.
	if reWinPath.MatchString(s) || strings.HasPrefix(s, `\\`) {
		return s
	}
	if strings.HasPrefix(s, "/") && len(s) > 2 && !strings.ContainsAny(s, " \t\r\n") && strings.Count(s, "/") >= 2 {
		return s
	}
	return ""
}

func isSuspiciousOrCitedFilePath(p, eventType string, fromFileField bool) bool {
	lower := strings.ToLower(strings.ReplaceAll(p, "/", `\`))
	// Skip Prefetch container files themselves (e.g. C:\Windows\Prefetch\WINWORD.EXE-3F29B2C1.pf).
	if strings.Contains(lower, `\windows\prefetch\`) && strings.HasSuffix(lower, ".pf") {
		return false
	}
	// Skip routine Windows/Office built-in system binaries when they are only
	// the interpreter/parent process (e.g. powershell.exe, winword.exe, explorer.exe).
	standardSystemBins := []string{
		`c:\windows\explorer.exe`,
		`c:\windows\system32\cmd.exe`,
		`c:\windows\syswow64\cmd.exe`,
		`c:\windows\system32\windowspowershell\v1.0\powershell.exe`,
		`c:\windows\syswow64\windowspowershell\v1.0\powershell.exe`,
		`c:\windows\system32\svchost.exe`,
		`c:\windows\system32\services.exe`,
		`c:\windows\system32\userinit.exe`,
		`c:\windows\system32\taskeng.exe`,
		`c:\windows\system32\schtasks.exe`,
		`c:\windows\system32\cleanmgr.exe`,
		`c:\windows\system32\rundll32.exe`,
		`c:\windows\system32\regsvr32.exe`,
		`c:\windows\system32\mshta.exe`,
		`c:\windows\system32\wscript.exe`,
		`c:\windows\system32\cscript.exe`,
		`c:\windows\system32\certutil.exe`,
	}
	for _, b := range standardSystemBins {
		if lower == b {
			return false
		}
	}
	if strings.HasPrefix(lower, `c:\program files\microsoft office\`) || strings.HasPrefix(lower, `c:\program files (x86)\microsoft office\`) {
		return false
	}
	if strings.HasPrefix(lower, `c:\program files\microsoft onedrive\`) {
		return false
	}
	// Suspicious user-writable / staging directories are always kept.
	suspiciousDirs := []string{
		`\appdata\`, `\temp\`, `\tmp\`, `\users\public\`, `\programdata\`,
		`\downloads\`, `\desktop\`, `\recycle.bin\`, `\dev\shm\`, `\var\tmp\`,
	}
	for _, d := range suspiciousDirs {
		if strings.Contains(lower, d) {
			return true
		}
	}
	// File-drop, persistence, antimalware, download, or memory-injection events
	// explicitly cite the file path as the artifact of interest.
	if fromFileField {
		switch eventType {
		case model.EventFileCreate, model.EventRegistryRunKey, model.EventRegistryPersistence,
			model.EventScheduledTaskCreate, model.EventServiceInstall, model.EventAntimalwareDetection,
			model.EventAntimalwareHistory, model.EventBrowserDownload, model.EventMemoryInjection,
			model.EventMemoryFileContent:
			return true
		}
	}
	// Non-system process paths outside C:\Windows\System32 and C:\Windows\SysWOW64.
	if !strings.HasPrefix(lower, `c:\windows\system32\`) && !strings.HasPrefix(lower, `c:\windows\syswow64\`) {
		return true
	}
	return false
}

func extractPersistenceIOCs(e model.Event, add func(iocType, val string)) {
	switch e.EventType {
	case model.EventRegistryRunKey, model.EventRegistryPersistence:
		reg := strings.TrimSpace(e.RegistryPath)
		valName := strings.TrimSpace(e.Extra["value_name"])
		if valName == "" {
			valName = strings.TrimSpace(e.Extra["registry_value_name"])
		}
		if reg != "" {
			if valName != "" && !strings.HasSuffix(strings.ToLower(reg), `\`+strings.ToLower(valName)) {
				reg = reg + `\` + valName
			}
			add(IOCTypePersistence, reg)
		} else if valName != "" {
			add(IOCTypePersistence, "RunKey: "+valName)
		}
	case model.EventScheduledTaskCreate, model.EventTaskCacheEntry:
		name := strings.TrimSpace(e.Extra["task_name"])
		if name == "" {
			name = strings.TrimSpace(e.Extra["name"])
		}
		if name == "" && e.FilePath != "" {
			base := path.Base(strings.ReplaceAll(e.FilePath, `\`, "/"))
			name = strings.TrimSuffix(base, ".xml")
		}
		if name != "" {
			add(IOCTypePersistence, "ScheduledTask: "+name)
		}
	case model.EventServiceInstall, model.EventMemoryService:
		name := strings.TrimSpace(e.Extra["service_name"])
		if name == "" {
			name = strings.TrimSpace(e.Extra["name"])
		}
		if name != "" {
			add(IOCTypePersistence, "Service: "+name)
		}
	case model.EventWMISnapshot:
		for _, k := range []string{"consumer_name", "filter_name", "binding_name"} {
			if v := strings.TrimSpace(e.Extra[k]); v != "" {
				add(IOCTypePersistence, "WMI: "+v)
			}
		}
	}
}

// defangIOC renders an indicator inert so it cannot be accidentally clicked or
// resolved when pasted into reports, tickets, or SIEM notes.
func defangIOC(iocType, value string) string {
	switch iocType {
	case IOCTypeIPv4, IOCTypeDomain:
		return strings.ReplaceAll(value, ".", "[.]")
	case IOCTypeIPv6:
		return strings.ReplaceAll(value, ":", "[:]")
	case IOCTypeURL:
		return defangURL(value)
	default:
		// Guard against any accidental raw http(s):// inside persistence/path text.
		return defangInlineSchemes(value)
	}
}

func defangURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return defangInlineSchemes(strings.ReplaceAll(raw, ".", "[.]"))
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		scheme = "hxxps"
	case "http":
		scheme = "hxxp"
	}
	host := u.Hostname()
	port := u.Port()
	var defangedHost string
	if strings.Contains(host, ":") {
		defangedHost = "[" + strings.ReplaceAll(host, ":", "[:]") + "]"
	} else {
		defangedHost = strings.ReplaceAll(host, ".", "[.]")
	}
	authority := defangedHost
	if port != "" {
		authority += ":" + port
	}
	// Never emit URL userinfo credentials in defanged IOCs or reports.
	rest := u.EscapedPath()
	if u.RawQuery != "" {
		rest += "?" + defangInlineSchemes(u.RawQuery)
	}
	if u.Fragment != "" {
		rest += "#" + defangInlineSchemes(u.Fragment)
	}
	return scheme + "://" + authority + rest
}

func defangInlineSchemes(s string) string {
	s = strings.ReplaceAll(s, "https://", "hxxps://")
	s = strings.ReplaceAll(s, "http://", "hxxp://")
	s = strings.ReplaceAll(s, "HTTPS://", "hxxps://")
	s = strings.ReplaceAll(s, "HTTP://", "hxxp://")
	return s
}

// ---------- Export formatters ----------

// ExportIOCsCSV writes the case's deterministic IOCs as CSV with spreadsheet
// formula-injection neutralization via csvSafeRow.
func (s *Service) ExportIOCsCSV(caseID string, w io.Writer) error {
	res, err := s.CaseIOCs(caseID)
	if err != nil {
		return err
	}
	if err := writeIOCsCSV(res.IOCs, w); err != nil {
		return err
	}
	s.audit(caseID, model.AuditExport, model.TargetCase, caseID, fmt.Sprintf("IOCs exported as CSV (%d indicators)", res.Total))
	return nil
}

func writeIOCsCSV(iocs []IOC, w io.Writer) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(iocCSVHeader); err != nil {
		return err
	}
	for _, ioc := range iocs {
		row := []string{
			ioc.Type,
			ioc.Value,
			ioc.Defanged,
			ioc.Severity,
			fmt.Sprint(ioc.Count),
			ioc.FirstSeen,
			ioc.LastSeen,
			strings.Join(ioc.FindingIDs, ";"),
		}
		if err := cw.Write(csvSafeRow(row)); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// ExportIOCsSTIX builds a deterministic STIX 2.1 Bundle for caseID.
func (s *Service) ExportIOCsSTIX(caseID string) (STIXBundle, error) {
	c, err := s.GetCase(caseID)
	if err != nil {
		return STIXBundle{}, err
	}
	res, err := s.CaseIOCs(caseID)
	if err != nil {
		return STIXBundle{}, err
	}
	fallbackTime := c.CreatedAt.UTC()
	if c.AnalyzedAt != nil && !c.AnalyzedAt.IsZero() {
		fallbackTime = c.AnalyzedAt.UTC()
	}
	bundle := buildSTIXBundle(caseID, fallbackTime, res.IOCs)
	s.audit(caseID, model.AuditExport, model.TargetCase, caseID, fmt.Sprintf("IOCs exported as STIX 2.1 (%d indicators)", res.Total))
	return bundle, nil
}

func buildSTIXBundle(caseID string, fallbackTime time.Time, iocs []IOC) STIXBundle {
	if fallbackTime.IsZero() {
		fallbackTime = time.Unix(0, 0).UTC()
	}
	bundleID := "bundle--" + uuid.NewSHA1(stixIOCNamespace, []byte("bundle:"+caseID)).String()
	objs := make([]STIXIndicator, 0, len(iocs))
	for _, ioc := range iocs {
		created := stixTimestamp(ioc.FirstSeen, fallbackTime)
		modified := stixTimestamp(ioc.LastSeen, fallbackTime)
		if modified < created {
			modified = created
		}
		indType := "anomalous-activity"
		if ioc.Severity == model.SeverityCritical || ioc.Severity == model.SeverityHigh {
			indType = "malicious-activity"
		}
		desc := fmt.Sprintf("Extracted from Tracefall case %s (severity=%s, sightings=%d)", caseID, ioc.Severity, ioc.Count)
		if len(ioc.FindingTitles) > 0 {
			desc += "; findings: " + strings.Join(ioc.FindingTitles, "; ")
		}
		objs = append(objs, STIXIndicator{
			Type:           "indicator",
			SpecVersion:    "2.1",
			ID:             "indicator--" + uuid.NewSHA1(stixIOCNamespace, []byte("indicator:"+caseID+":"+ioc.Type+":"+ioc.Value)).String(),
			Created:        created,
			Modified:       modified,
			Name:           fmt.Sprintf("%s: %s", ioc.Type, ioc.Defanged),
			Description:    desc,
			IndicatorTypes: []string{indType},
			Pattern:        stixPatternForIOC(ioc),
			PatternType:    "stix",
			PatternVersion: "2.1",
			ValidFrom:      created,
			Labels:         []string{"ioc-type:" + ioc.Type, "severity:" + ioc.Severity},
		})
	}
	return STIXBundle{
		Type:        "bundle",
		SpecVersion: "2.1",
		ID:          bundleID,
		Objects:     objs,
	}
}

func stixTimestamp(rfc3339 string, fallback time.Time) string {
	if rfc3339 != "" {
		if t, err := time.Parse(time.RFC3339, rfc3339); err == nil {
			return t.UTC().Format("2006-01-02T15:04:05.000Z")
		}
	}
	return fallback.UTC().Format("2006-01-02T15:04:05.000Z")
}

// escapeSTIXString escapes a string literal for STIX 2.1 single-quoted patterns.
func escapeSTIXString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	s = strings.ReplaceAll(s, "\r", `\r`)
	s = strings.ReplaceAll(s, "\n", `\n`)
	return s
}

func stixPatternForIOC(ioc IOC) string {
	v := escapeSTIXString(ioc.Value)
	switch ioc.Type {
	case IOCTypeSHA256:
		return fmt.Sprintf("[file:hashes.'SHA-256' = '%s']", v)
	case IOCTypeSHA1:
		return fmt.Sprintf("[file:hashes.'SHA-1' = '%s']", v)
	case IOCTypeMD5:
		return fmt.Sprintf("[file:hashes.MD5 = '%s']", v)
	case IOCTypeIPv4:
		return fmt.Sprintf("[ipv4-addr:value = '%s']", v)
	case IOCTypeIPv6:
		return fmt.Sprintf("[ipv6-addr:value = '%s']", v)
	case IOCTypeDomain:
		return fmt.Sprintf("[domain-name:value = '%s']", v)
	case IOCTypeURL:
		return fmt.Sprintf("[url:value = '%s']", v)
	case IOCTypeFilePath:
		return fmt.Sprintf("[file:name = '%s']", v)
	case IOCTypePersistence:
		if strings.Contains(ioc.Value, `\`) && !strings.HasPrefix(ioc.Value, "ScheduledTask:") && !strings.HasPrefix(ioc.Value, "Service:") && !strings.HasPrefix(ioc.Value, "WMI:") {
			return fmt.Sprintf("[windows-registry-key:key = '%s']", v)
		}
		return fmt.Sprintf("[x-tracefall-persistence:value = '%s']", v)
	default:
		return fmt.Sprintf("[x-tracefall-ioc:value = '%s']", v)
	}
}

// ExportIOCsTXT writes a grouped, defanged plain-text IOC summary suitable for
// pasting into incident tickets, SIEM queries, or EDR blocklists.
func (s *Service) ExportIOCsTXT(caseID string, w io.Writer) error {
	c, err := s.GetCase(caseID)
	if err != nil {
		return err
	}
	res, err := s.CaseIOCs(caseID)
	if err != nil {
		return err
	}
	if err := writeIOCsTXT(c, res, w); err != nil {
		return err
	}
	s.audit(caseID, model.AuditExport, model.TargetCase, caseID, fmt.Sprintf("IOCs exported as defanged TXT (%d indicators)", res.Total))
	return nil
}

func writeIOCsTXT(c model.Case, res CaseIOCsResponse, w io.Writer) error {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# Tracefall Indicators of Compromise (Defanged)\n")
	fmt.Fprintf(&buf, "# Case: %s (%s)\n", c.Name, c.ID)
	fmt.Fprintf(&buf, "# Total: %d\n", res.Total)
	if res.Total == 0 {
		fmt.Fprintf(&buf, "\nNo indicators of compromise were extracted from this case's findings.\n")
		_, err := w.Write(buf.Bytes())
		return err
	}

	byType := map[string][]IOC{}
	for _, ioc := range res.IOCs {
		byType[ioc.Type] = append(byType[ioc.Type], ioc)
	}
	orderedTypes := []string{
		IOCTypeSHA256, IOCTypeSHA1, IOCTypeMD5,
		IOCTypeIPv4, IOCTypeIPv6, IOCTypeDomain, IOCTypeURL,
		IOCTypeFilePath, IOCTypePersistence,
	}
	for _, typ := range orderedTypes {
		list := byType[typ]
		if len(list) == 0 {
			continue
		}
		label := iocTypeDisplayLabel[typ]
		if label == "" {
			label = typ
		}
		fmt.Fprintf(&buf, "\n## %s (%d)\n", label, len(list))
		for _, ioc := range list {
			fmt.Fprintf(&buf, "%s  [severity=%s count=%d", ioc.Defanged, ioc.Severity, ioc.Count)
			if len(ioc.FindingIDs) > 0 {
				fmt.Fprintf(&buf, " findings=%s", strings.Join(ioc.FindingIDs, ","))
			}
			fmt.Fprintf(&buf, "]\n")
		}
	}
	_, err := w.Write(buf.Bytes())
	return err
}

// ---------- HTTP handlers ----------

func (h *handlers) caseIOCs(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	res, err := h.as(r).CaseIOCs(id)
	if h.fail(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *handlers) exportIOCsCSV(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var buf bytes.Buffer
	if err := h.as(r).ExportIOCsCSV(id, &buf); h.fail(w, err) {
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="iocs-`+id+`.csv"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (h *handlers) exportIOCsSTIX(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	bundle, err := h.as(r).ExportIOCsSTIX(id)
	if h.fail(w, err) {
		return
	}
	body, err := json.MarshalIndent(bundle, "", "  ")
	if h.fail(w, err) {
		return
	}
	body = append(body, '\n')
	w.Header().Set("Content-Type", "application/stix+json; version=2.1")
	w.Header().Set("Content-Disposition", `attachment; filename="iocs-`+id+`.stix.json"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (h *handlers) exportIOCsTXT(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var buf bytes.Buffer
	if err := h.as(r).ExportIOCsTXT(id, &buf); h.fail(w, err) {
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="iocs-`+id+`.txt"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}
