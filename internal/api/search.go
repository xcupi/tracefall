package api

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"tracefall/internal/model"
	"tracefall/internal/store"
)

const (
	defaultCaseSearchLimit  = 8
	minCaseSearchLimit      = 1
	maxCaseSearchLimit      = 20
	maxCaseSearchQueryChars = 256
	maxSearchSnippetRunes   = 160
)

// CaseSearchCounts reports total matches per forensic category across the case
// (before per-category truncation to Limit), plus the aggregate total.
type CaseSearchCounts struct {
	Findings     int `json:"findings"`
	Events       int `json:"events"`
	Correlations int `json:"correlations"`
	Files        int `json:"files"`
	IOCs         int `json:"iocs"`
	Total        int `json:"total"`
}

// SearchFindingHit is one finding returned by global case quick search.
type SearchFindingHit struct {
	ID        string `json:"id"`
	Severity  string `json:"severity"`
	RuleID    string `json:"rule_id"`
	Title     string `json:"title"`
	Snippet   string `json:"snippet"`
	FirstSeen string `json:"first_seen,omitempty"`
}

// SearchEventHit is one timeline event returned by global case quick search.
type SearchEventHit struct {
	ID           string `json:"id"`
	Timestamp    string `json:"timestamp,omitempty"`
	EventType    string `json:"event_type"`
	ArtifactType string `json:"artifact_type"`
	Host         string `json:"host,omitempty"`
	User         string `json:"user,omitempty"`
	ProcessName  string `json:"process_name,omitempty"`
	FilePath     string `json:"file_path,omitempty"`
	Snippet      string `json:"snippet"`
}

// SearchCorrelationHit is one correlation returned by global case quick search.
type SearchCorrelationHit struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Title     string `json:"title"`
	Snippet   string `json:"snippet"`
	FirstSeen string `json:"first_seen,omitempty"`
}

// SearchFileHit is one source file returned by global case quick search.
type SearchFileHit struct {
	ID               string `json:"id"`
	Path             string `json:"path"`
	OriginalFilename string `json:"original_filename"`
	ArtifactType     string `json:"artifact_type,omitempty"`
	EventCount       int    `json:"event_count"`
	ImportStatus     string `json:"import_status"`
}

// SearchIOCHit is one extracted IOC returned by global case quick search.
type SearchIOCHit struct {
	Type        string `json:"type"`
	Value       string `json:"value"`
	Defanged    string `json:"defanged"`
	Count       int    `json:"count"`
	MaxSeverity string `json:"max_severity"`
}

// CaseSearchResponse is returned by GET /api/cases/{id}/search.
type CaseSearchResponse struct {
	CaseID       string                 `json:"case_id"`
	Query        string                 `json:"query"`
	Limit        int                    `json:"limit"`
	Counts       CaseSearchCounts       `json:"counts"`
	Findings     []SearchFindingHit     `json:"findings"`
	Events       []SearchEventHit       `json:"events"`
	Correlations []SearchCorrelationHit `json:"correlations"`
	Files        []SearchFileHit        `json:"files"`
	IOCs         []SearchIOCHit         `json:"iocs"`
}

// SearchCase performs a literal, case-insensitive substring search strictly
// scoped to caseID across findings, events, correlations, source files, and
// extracted IOCs.
func (s *Service) SearchCase(caseID, query string, limit int) (CaseSearchResponse, error) {
	q := strings.TrimSpace(query)
	if q == "" || utf8.RuneCountInString(q) > maxCaseSearchQueryChars {
		return CaseSearchResponse{}, fmt.Errorf("search query must be 1..%d characters", maxCaseSearchQueryChars)
	}
	if limit <= 0 {
		limit = defaultCaseSearchLimit
	}
	if limit < minCaseSearchLimit {
		limit = minCaseSearchLimit
	}
	if limit > maxCaseSearchLimit {
		limit = maxCaseSearchLimit
	}

	if _, err := s.GetCase(caseID); err != nil {
		return CaseSearchResponse{}, err
	}

	folded := strings.ToLower(q)

	// 1. Findings (strictly caseID)
	findings, err := s.store.ListFindings(caseID)
	if err != nil {
		return CaseSearchResponse{}, fmt.Errorf("searching findings: %w", err)
	}
	matchedFindings := make([]model.Finding, 0)
	for _, f := range findings {
		if f.CaseID != "" && f.CaseID != caseID {
			continue
		}
		if searchContainsFold(f.Title, folded) ||
			searchContainsFold(f.Description, folded) ||
			searchContainsFold(f.RuleID, folded) ||
			searchContainsFold(f.Severity, folded) ||
			searchAnyContainsFold(f.Techniques, folded) {
			matchedFindings = append(matchedFindings, f)
		}
	}
	sort.Slice(matchedFindings, func(i, j int) bool {
		ri := searchSeverityRank(matchedFindings[i].Severity)
		rj := searchSeverityRank(matchedFindings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if !matchedFindings[i].FirstSeen.Equal(matchedFindings[j].FirstSeen) {
			return matchedFindings[i].FirstSeen.After(matchedFindings[j].FirstSeen)
		}
		return matchedFindings[i].ID < matchedFindings[j].ID
	})
	findingHits := make([]SearchFindingHit, 0, minInt(len(matchedFindings), limit))
	for i := 0; i < len(matchedFindings) && i < limit; i++ {
		f := matchedFindings[i]
		hit := SearchFindingHit{
			ID:       f.ID,
			Severity: f.Severity,
			RuleID:   f.RuleID,
			Title:    f.Title,
			Snippet:  findingSearchSnippet(f, folded),
		}
		if !f.FirstSeen.IsZero() {
			hit.FirstSeen = f.FirstSeen.UTC().Format(time.RFC3339)
		}
		findingHits = append(findingHits, hit)
	}

	// 2. Events via SQL-level SearchEvents (strictly caseID, literal LIKE escaping)
	loc, locErr := s.displayLocation()
	if locErr != nil || loc == nil {
		loc = time.UTC
	}
	textFrom, textTo, _ := searchTermMoment(q, loc)
	events, totalEvents, err := s.store.SearchEvents(store.EventQuery{
		CaseID:       caseID,
		Text:         q,
		TextTimeFrom: textFrom,
		TextTimeTo:   textTo,
		Sort:         store.EventSortTimeDesc,
		Limit:        limit,
		Offset:       0,
	})
	if err != nil {
		return CaseSearchResponse{}, fmt.Errorf("searching events: %w", err)
	}
	eventHits := make([]SearchEventHit, 0, len(events))
	for _, e := range events {
		if e.CaseID != caseID {
			continue
		}
		hit := SearchEventHit{
			ID:           e.ID,
			EventType:    e.EventType,
			ArtifactType: e.ArtifactType,
			Host:         e.Host,
			User:         e.User,
			ProcessName:  e.ProcessName,
			FilePath:     e.FilePath,
			Snippet:      eventSearchSnippet(e, folded),
		}
		if !e.Timestamp.IsZero() {
			hit.Timestamp = e.Timestamp.UTC().Format(time.RFC3339)
		}
		eventHits = append(eventHits, hit)
	}

	// 3. Correlations (strictly caseID)
	correlations, err := s.store.ListCorrelations(caseID)
	if err != nil {
		return CaseSearchResponse{}, fmt.Errorf("searching correlations: %w", err)
	}
	matchedCorrs := make([]model.Correlation, 0)
	for _, c := range correlations {
		if c.CaseID != "" && c.CaseID != caseID {
			continue
		}
		if searchContainsFold(c.Title, folded) ||
			searchContainsFold(c.Description, folded) ||
			searchContainsFold(c.Type, folded) {
			matchedCorrs = append(matchedCorrs, c)
		}
	}
	sort.Slice(matchedCorrs, func(i, j int) bool {
		if !matchedCorrs[i].FirstSeen.Equal(matchedCorrs[j].FirstSeen) {
			return matchedCorrs[i].FirstSeen.After(matchedCorrs[j].FirstSeen)
		}
		return matchedCorrs[i].ID < matchedCorrs[j].ID
	})
	corrHits := make([]SearchCorrelationHit, 0, minInt(len(matchedCorrs), limit))
	for i := 0; i < len(matchedCorrs) && i < limit; i++ {
		c := matchedCorrs[i]
		hit := SearchCorrelationHit{
			ID:      c.ID,
			Type:    c.Type,
			Title:   c.Title,
			Snippet: correlationSearchSnippet(c, folded),
		}
		if !c.FirstSeen.IsZero() {
			hit.FirstSeen = c.FirstSeen.UTC().Format(time.RFC3339)
		}
		corrHits = append(corrHits, hit)
	}

	// 4. Source files (strictly caseID)
	sourceFiles, err := s.store.ListSourceFiles(caseID)
	if err != nil {
		return CaseSearchResponse{}, fmt.Errorf("searching source files: %w", err)
	}
	matchedFiles := make([]model.SourceFile, 0)
	for _, sf := range sourceFiles {
		if (sf.CaseID != "" && sf.CaseID != caseID) || sf.ImportStatus == model.SourceFileImporting {
			continue
		}
		if searchContainsFold(sf.Path, folded) ||
			searchContainsFold(sf.OriginalFilename, folded) ||
			searchContainsFold(sf.ArtifactType, folded) ||
			searchContainsFold(sf.SHA256, folded) {
			matchedFiles = append(matchedFiles, sf)
		}
	}
	sort.Slice(matchedFiles, func(i, j int) bool {
		impI := matchedFiles[i].ImportStatus == model.SourceFileImported
		impJ := matchedFiles[j].ImportStatus == model.SourceFileImported
		if impI != impJ {
			return impI
		}
		if matchedFiles[i].EventCount != matchedFiles[j].EventCount {
			return matchedFiles[i].EventCount > matchedFiles[j].EventCount
		}
		if matchedFiles[i].OriginalFilename != matchedFiles[j].OriginalFilename {
			return matchedFiles[i].OriginalFilename < matchedFiles[j].OriginalFilename
		}
		if matchedFiles[i].Path != matchedFiles[j].Path {
			return matchedFiles[i].Path < matchedFiles[j].Path
		}
		return matchedFiles[i].ID < matchedFiles[j].ID
	})
	fileHits := make([]SearchFileHit, 0, minInt(len(matchedFiles), limit))
	for i := 0; i < len(matchedFiles) && i < limit; i++ {
		sf := matchedFiles[i]
		fileHits = append(fileHits, SearchFileHit{
			ID:               sf.ID,
			Path:             sf.Path,
			OriginalFilename: sf.OriginalFilename,
			ArtifactType:     sf.ArtifactType,
			EventCount:       sf.EventCount,
			ImportStatus:     sf.ImportStatus,
		})
	}

	// 5. IOCs via existing deterministic IOC extractor (strictly caseID)
	evByID, err := s.loadFindingAndCorrelatedEvents(caseID, findings, correlations)
	if err != nil {
		return CaseSearchResponse{}, fmt.Errorf("searching IOCs: %w", err)
	}
	iocRes := extractIOCsFromData(caseID, findings, correlations, func(id string) (model.Event, bool) {
		e, ok := evByID[id]
		return e, ok
	})
	matchedIOCs := make([]IOC, 0)
	for _, ioc := range iocRes.IOCs {
		if searchContainsFold(ioc.Value, folded) ||
			searchContainsFold(ioc.Defanged, folded) ||
			searchContainsFold(ioc.Type, folded) ||
			searchAnyContainsFold(ioc.FindingTitles, folded) {
			matchedIOCs = append(matchedIOCs, ioc)
		}
	}
	sort.Slice(matchedIOCs, func(i, j int) bool {
		ri := searchSeverityRank(matchedIOCs[i].Severity)
		rj := searchSeverityRank(matchedIOCs[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if matchedIOCs[i].Count != matchedIOCs[j].Count {
			return matchedIOCs[i].Count > matchedIOCs[j].Count
		}
		return matchedIOCs[i].Value < matchedIOCs[j].Value
	})
	iocHits := make([]SearchIOCHit, 0, minInt(len(matchedIOCs), limit))
	for i := 0; i < len(matchedIOCs) && i < limit; i++ {
		ioc := matchedIOCs[i]
		iocHits = append(iocHits, SearchIOCHit{
			Type:        ioc.Type,
			Value:       ioc.Value,
			Defanged:    ioc.Defanged,
			Count:       ioc.Count,
			MaxSeverity: ioc.Severity,
		})
	}

	counts := CaseSearchCounts{
		Findings:     len(matchedFindings),
		Events:       totalEvents,
		Correlations: len(matchedCorrs),
		Files:        len(matchedFiles),
		IOCs:         len(matchedIOCs),
	}
	counts.Total = counts.Findings + counts.Events + counts.Correlations + counts.Files + counts.IOCs

	return CaseSearchResponse{
		CaseID:       caseID,
		Query:        q,
		Limit:        limit,
		Counts:       counts,
		Findings:     findingHits,
		Events:       eventHits,
		Correlations: corrHits,
		Files:        fileHits,
		IOCs:         iocHits,
	}, nil
}

func searchContainsFold(haystack, needleFold string) bool {
	if haystack == "" || needleFold == "" {
		return false
	}
	return strings.Contains(strings.ToLower(haystack), needleFold)
}

func searchAnyContainsFold(items []string, needleFold string) bool {
	for _, item := range items {
		if searchContainsFold(item, needleFold) {
			return true
		}
	}
	return false
}

func searchSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	default:
		return 0
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func normalizeSnippetSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func excerptAroundMatch(raw, needleFold string, maxRunes int) string {
	s := normalizeSnippetSpace(raw)
	if s == "" {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	if needleFold != "" {
		lowerRunes := []rune(strings.ToLower(s))
		needleRunes := []rune(needleFold)
		if idx := indexRunes(lowerRunes, needleRunes); idx >= 0 {
			start := idx - maxRunes/3
			if start < 0 {
				start = 0
			}
			end := start + maxRunes
			if end > len(runes) {
				end = len(runes)
				start = end - maxRunes
				if start < 0 {
					start = 0
				}
			}
			out := string(runes[start:end])
			if start > 0 {
				out = "..." + out
			}
			if end < len(runes) {
				out += "..."
			}
			return out
		}
	}
	return string(runes[:maxRunes]) + "..."
}

func indexRunes(haystack, needle []rune) int {
	if len(needle) == 0 || len(needle) > len(haystack) {
		return -1
	}
	for i := 0; i <= len(haystack)-len(needle); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			if haystack[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

func findingSearchSnippet(f model.Finding, folded string) string {
	if searchContainsFold(f.Description, folded) {
		return excerptAroundMatch(f.Description, folded, maxSearchSnippetRunes)
	}
	if searchAnyContainsFold(f.Techniques, folded) {
		return excerptAroundMatch("ATT&CK: "+strings.Join(f.Techniques, ", "), folded, maxSearchSnippetRunes)
	}
	if f.Description != "" {
		return excerptAroundMatch(f.Description, folded, maxSearchSnippetRunes)
	}
	return excerptAroundMatch(f.RuleID, folded, maxSearchSnippetRunes)
}

func correlationSearchSnippet(c model.Correlation, folded string) string {
	if c.Description != "" {
		return excerptAroundMatch(c.Description, folded, maxSearchSnippetRunes)
	}
	return excerptAroundMatch(c.Type, folded, maxSearchSnippetRunes)
}

var searchEventExtraPriorityKeys = []string{
	"url", "page_title", "original_path", "original_name", "target_path",
	"file_name", "application", "executable_name", "content_type",
	"content_preview", "payload_text", "primary_id", "search_term",
	"command", "script_block", "decoded_command", "value_data", "query_name",
}

func eventSearchSnippet(e model.Event, folded string) string {
	dest := e.NetworkDest
	if dest != "" && e.NetworkDestPort > 0 {
		dest = fmt.Sprintf("%s:%d", dest, e.NetworkDestPort)
	}

	candidates := make([]string, 0, 16)
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v != "" {
			candidates = append(candidates, v)
		}
	}
	add(e.CommandLine)
	add(e.FilePath)
	add(e.RegistryPath)
	add(dest)
	add(e.NetworkSource)
	add(e.ProcessPath)
	add(e.ParentProcessName)

	if len(e.Extra) > 0 {
		seen := make(map[string]bool, len(searchEventExtraPriorityKeys))
		for _, k := range searchEventExtraPriorityKeys {
			seen[k] = true
			if v, ok := e.Extra[k]; ok {
				add(v)
			}
		}
		rest := make([]string, 0, len(e.Extra))
		for k := range e.Extra {
			if !seen[k] {
				rest = append(rest, k)
			}
		}
		sort.Strings(rest)
		for _, k := range rest {
			add(e.Extra[k])
		}
	}

	add(e.ProcessName)
	add(e.Host)
	add(e.User)
	add(e.Provider)

	for _, c := range candidates {
		if searchContainsFold(c, folded) {
			return excerptAroundMatch(c, folded, maxSearchSnippetRunes)
		}
	}
	if len(candidates) > 0 {
		return excerptAroundMatch(candidates[0], folded, maxSearchSnippetRunes)
	}
	return e.EventType
}

// ---------- HTTP handler ----------

func (h *handlers) caseSearch(w http.ResponseWriter, r *http.Request) {
	caseID := r.PathValue("id")
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeError(w, http.StatusBadRequest, "query parameter q is required")
		return
	}
	if utf8.RuneCountInString(q) > maxCaseSearchQueryChars {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("query parameter q must be at most %d characters", maxCaseSearchQueryChars))
		return
	}

	limit := defaultCaseSearchLimit
	if rawLimit := strings.TrimSpace(r.URL.Query().Get("limit")); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil {
			writeError(w, http.StatusBadRequest, "query parameter limit must be an integer")
			return
		}
		if n < minCaseSearchLimit {
			n = minCaseSearchLimit
		}
		if n > maxCaseSearchLimit {
			n = maxCaseSearchLimit
		}
		limit = n
	}

	res, err := h.as(r).SearchCase(caseID, q, limit)
	if h.fail(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, res)
}
