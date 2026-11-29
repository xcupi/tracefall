package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/detect"
	"tracefall/internal/model"
	"tracefall/internal/novelty"
	"tracefall/internal/report"
)

// The memory-novelty endpoint: what a memory image held that the imported disk
// evidence of the same host did not record.
//
// # Read-only, with one derived write
//
// The endpoint changes no evidence. It reads the memory collection's events and
// streams the selected disk collections' events through an in-memory index. The
// only thing it writes is a per-memory-collection derived document,
// memory-novelty.json, holding the labels keyed by event id. That document is a
// cache of a computation, not evidence: deleting it changes nothing about the
// events, and the next request rebuilds it. Events are never rewritten, on
// either side; in particular no disk event is touched.
//
// # Why a derived document instead of Event.Extra in the database
//
// The brief allows either. Writing Extra["novelty"] back into the events table
// would need a store method that updates an event's extra_json, and the store
// package is outside this task's ownership; an INSERT statement cannot update
// an existing row. The derived document gives the same per-event labels
// (labels[event_id]) without a schema change, and keeps the evidence table
// immutable, which is the stronger forensic property.

// Schema for the derived document.
const memoryNoveltySchema = "tracefall.memory-novelty/1"

// errMemoryNoveltyNotMemory marks a collection that is not a memory image.
var errMemoryNoveltyNotMemory = errors.New("the collection is not a memory image")

// MemoryNoveltyReport is the endpoint's response.
type MemoryNoveltyReport struct {
	CaseID           string                    `json:"case_id"`
	MemoryCollection string                    `json:"memory_collection"`
	DiskCollections  []string                  `json:"disk_collections"`
	ComputedAt       time.Time                 `json:"computed_at"`
	Cached           bool                      `json:"cached"`
	StatusCounts     map[string]int            `json:"status_counts"`
	KindCounts       map[string]map[string]int `json:"kind_counts"`
	MemoryOnly       []MemoryNoveltyItem       `json:"memory_only"`
	MemoryOnlyTotal  int                       `json:"memory_only_total"`
	Caveat           string                    `json:"caveat"`
	Findings         []MemoryNoveltyFinding    `json:"findings,omitempty"`
	Inputs           MemoryNoveltyInputs       `json:"inputs"`
}

// MemoryNoveltyInputs states what was compared.
type MemoryNoveltyInputs struct {
	MemoryEvents int    `json:"memory_events"`
	DiskEvents   int    `json:"disk_events"`
	Fingerprint  string `json:"fingerprint"`
}

// MemoryNoveltyItem is one memory-only observation.
type MemoryNoveltyItem struct {
	Kind         string    `json:"kind"`
	Status       string    `json:"status"`
	Title        string    `json:"title"`
	Detail       string    `json:"detail"`
	EventIDs     []string  `json:"event_ids"`
	DiskEventIDs []string  `json:"disk_event_ids,omitempty"`
	Timestamp    time.Time `json:"timestamp,omitempty"`
}

// MemoryNoveltyFinding is one detection-rule result computed over the labelled
// events. It is returned, not stored: the case's stored findings belong to an
// analysis run, and this endpoint is not an analysis run.
type MemoryNoveltyFinding struct {
	RuleID      string   `json:"rule_id"`
	Title       string   `json:"title"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	Description string   `json:"description"`
	EventIDs    []string `json:"event_ids"`
}

// storedNoveltyResult is one result as written to the derived document.
type storedNoveltyResult struct {
	Kind         string    `json:"kind"`
	Status       string    `json:"status"`
	Key          string    `json:"key"`
	Name         string    `json:"name,omitempty"`
	EventIDs     []string  `json:"event_ids"`
	DiskEventIDs []string  `json:"disk_event_ids,omitempty"`
	Timestamp    time.Time `json:"timestamp,omitempty"`
	Note         string    `json:"note,omitempty"`
}

type storedNoveltyLabel struct {
	Status string `json:"status"`
	Kind   string `json:"kind"`
	Key    string `json:"key,omitempty"`
}

type memoryNoveltyDoc struct {
	Schema           string                        `json:"schema"`
	CaseID           string                        `json:"case_id"`
	MemoryCollection string                        `json:"memory_collection"`
	DiskCollections  []string                      `json:"disk_collections"`
	ComputedAt       time.Time                     `json:"computed_at"`
	Fingerprint      string                        `json:"fingerprint"`
	StatusCounts     map[string]int                `json:"status_counts"`
	Results          []storedNoveltyResult         `json:"results"`
	Labels           map[string]storedNoveltyLabel `json:"labels"`
	Caveat           string                        `json:"caveat"`
}

// MemoryNovelty compares one memory collection with the selected disk
// collections. An empty diskCollections selects the same-host disk collections,
// falling back to every disk collection in the case when the host is unknown.
func (s *Service) MemoryNovelty(caseID, memoryCollectionID string, diskCollections []string, refresh bool) (MemoryNoveltyReport, error) {
	memoryCollectionID = strings.TrimSpace(memoryCollectionID)
	if memoryCollectionID == "" {
		return MemoryNoveltyReport{}, fmt.Errorf("%w: memory_collection is required", ErrEvidencePathNotFound)
	}
	if _, err := s.GetCase(caseID); err != nil {
		return MemoryNoveltyReport{}, err
	}
	col, err := s.store.GetCollection(memoryCollectionID)
	if err != nil {
		return MemoryNoveltyReport{}, fmt.Errorf("%w: %s", ErrCollectionNotFound, memoryCollectionID)
	}
	if col.CaseID != caseID {
		return MemoryNoveltyReport{}, fmt.Errorf("%w: %s", ErrCollectionNotFound, memoryCollectionID)
	}
	if col.SourceType != model.SourceTypeMemoryImage {
		return MemoryNoveltyReport{}, fmt.Errorf("%w: %s is %s", errMemoryNoveltyNotMemory, memoryCollectionID, col.SourceType)
	}

	diskIDs, err := s.noveltyDiskCollections(caseID, memoryCollectionID, diskCollections)
	if err != nil {
		return MemoryNoveltyReport{}, err
	}

	fingerprint, memCount, diskCount, err := s.noveltyFingerprint(caseID, memoryCollectionID, diskIDs)
	if err != nil {
		return MemoryNoveltyReport{}, err
	}
	path := filepath.Join(s.files.CollectionDir(caseID, memoryCollectionID), "memory-novelty.json")
	if !refresh {
		if doc, ok := readMemoryNoveltyDoc(path); ok && doc.Fingerprint == fingerprint {
			rep := memoryNoveltyReportFromDoc(doc, true)
			rep.Inputs = MemoryNoveltyInputs{MemoryEvents: memCount, DiskEvents: diskCount, Fingerprint: fingerprint}
			rep.Findings = s.noveltyFindings(doc, caseID, memoryCollectionID)
			return rep, nil
		}
	}

	memoryEvents, err := s.store.ListEventsByCollection(memoryCollectionID)
	if err != nil {
		return MemoryNoveltyReport{}, fmt.Errorf("loading memory events: %w", err)
	}
	memoryEvents = memoryOnlyEvents(memoryEvents)
	req := novelty.Extract(memoryEvents, novelty.Options{})
	ix := novelty.NewIndex(novelty.Options{}, req.IndicatorPatterns())
	ix.WatchPaths(req.DLLPaths())
	for _, id := range diskIDs {
		collectionID := id
		if err := s.store.ForEachEventInCollection(collectionID, func(e model.Event) error {
			ix.Add(e)
			return nil
		}); err != nil {
			return MemoryNoveltyReport{}, fmt.Errorf("streaming disk collection %s: %w", collectionID, err)
		}
	}
	results := ix.Results(req)
	doc := memoryNoveltyDocFromResults(caseID, memoryCollectionID, diskIDs, fingerprint, results)
	if err := writeMemoryNoveltyDoc(path, doc); err != nil {
		return MemoryNoveltyReport{}, err
	}
	rep := memoryNoveltyReportFromDoc(doc, false)
	rep.Inputs = MemoryNoveltyInputs{MemoryEvents: memCount, DiskEvents: diskCount, Fingerprint: fingerprint}
	rep.Findings = s.noveltyFindings(doc, caseID, memoryCollectionID)
	return rep, nil
}

// noveltyDiskCollections resolves the caller's selection or the default: the
// case's non-memory collections that recorded the same host as the memory
// collection. When the memory collection's host is unknown (no host, or more
// than one), every non-memory collection in the case is used.
func (s *Service) noveltyDiskCollections(caseID, memoryCollectionID string, requested []string) ([]string, error) {
	collections, err := s.store.ListCollections(caseID)
	if err != nil {
		return nil, fmt.Errorf("loading collections: %w", err)
	}
	byID := map[string]model.Collection{}
	var all []string
	for _, c := range collections {
		if c.SourceType == model.SourceTypeMemoryImage {
			continue
		}
		byID[c.ID] = c
		all = append(all, c.ID)
	}
	if len(requested) > 0 {
		seen := map[string]bool{}
		out := make([]string, 0, len(requested))
		for _, id := range requested {
			id = strings.TrimSpace(id)
			if id == "" || seen[id] {
				continue
			}
			if _, ok := byID[id]; !ok {
				return nil, fmt.Errorf("%w: %s is not a disk collection of this case", ErrCollectionNotFound, id)
			}
			seen[id] = true
			out = append(out, id)
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%w: no usable disk collection", ErrEvidencePathNotFound)
		}
		return out, nil
	}
	hosts, err := s.store.CollectionHosts(caseID, memoryCollectionID)
	if err != nil {
		return nil, fmt.Errorf("reading the memory collection's hosts: %w", err)
	}
	if len(hosts) == 1 {
		want := strings.ToLower(strings.TrimSpace(hosts[0]))
		var same []string
		for _, id := range all {
			colHosts, err := s.store.CollectionHosts(caseID, id)
			if err != nil {
				return nil, fmt.Errorf("reading collection hosts: %w", err)
			}
			for _, h := range colHosts {
				if strings.ToLower(strings.TrimSpace(h)) == want {
					same = append(same, id)
					break
				}
			}
		}
		if len(same) > 0 {
			return same, nil
		}
	}
	return all, nil
}

func (s *Service) noveltyFingerprint(caseID, memoryCollectionID string, diskIDs []string) (string, int, int, error) {
	memCount, err := s.store.CountEventsByCollection(memoryCollectionID)
	if err != nil {
		return "", 0, 0, fmt.Errorf("counting memory events: %w", err)
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%d", caseID, memoryCollectionID, memCount)
	diskTotal := 0
	for _, id := range diskIDs {
		n, err := s.store.CountEventsByCollection(id)
		if err != nil {
			return "", 0, 0, fmt.Errorf("counting disk events: %w", err)
		}
		diskTotal += n
		fmt.Fprintf(h, "|%s|%d", id, n)
	}
	return hex.EncodeToString(h.Sum(nil)), memCount, diskTotal, nil
}

func memoryOnlyEvents(events []model.Event) []model.Event {
	out := make([]model.Event, 0, len(events))
	for _, e := range events {
		if e.ArtifactType == model.ArtifactMemoryAnalysis || e.Extra["evidence_kind"] == "memory" || e.Extra["native_scanner"] != "" {
			out = append(out, e)
		}
	}
	return out
}

func memoryNoveltyDocFromResults(caseID, memoryCollectionID string, diskIDs []string, fingerprint string, results []novelty.NoveltyResult) memoryNoveltyDoc {
	doc := memoryNoveltyDoc{
		Schema: memoryNoveltySchema, CaseID: caseID, MemoryCollection: memoryCollectionID,
		DiskCollections: diskIDs, ComputedAt: time.Now().UTC(), Fingerprint: fingerprint,
		StatusCounts: map[string]int{}, Results: make([]storedNoveltyResult, 0, len(results)),
		Labels: map[string]storedNoveltyLabel{}, Caveat: novelty.Caveat,
	}
	for _, r := range results {
		doc.StatusCounts[string(r.Status)]++
		doc.Results = append(doc.Results, storedNoveltyResult{
			Kind: string(r.Kind), Status: string(r.Status), Key: r.Key, Name: r.Name,
			EventIDs: r.EventIDs, DiskEventIDs: r.DiskEventIDs, Timestamp: r.Timestamp, Note: r.Note,
		})
		for _, id := range r.EventIDs {
			doc.Labels[id] = storedNoveltyLabel{Status: string(r.Status), Kind: string(r.Kind), Key: r.Key}
		}
	}
	sort.Strings(doc.DiskCollections)
	return doc
}

func memoryNoveltyReportFromDoc(doc memoryNoveltyDoc, cached bool) MemoryNoveltyReport {
	rep := MemoryNoveltyReport{
		CaseID: doc.CaseID, MemoryCollection: doc.MemoryCollection, DiskCollections: doc.DiskCollections,
		ComputedAt: doc.ComputedAt, Cached: cached,
		StatusCounts: map[string]int{
			string(novelty.StatusAlsoOnDisk):          0,
			string(novelty.StatusNameOnDiskOtherTime): 0,
			string(novelty.StatusMemoryOnly):          0,
			string(novelty.StatusUncomparable):        0,
		},
		KindCounts: map[string]map[string]int{}, Caveat: novelty.Caveat,
	}
	for _, r := range doc.Results {
		rep.StatusCounts[r.Status]++
		if rep.KindCounts[r.Kind] == nil {
			rep.KindCounts[r.Kind] = map[string]int{}
		}
		rep.KindCounts[r.Kind][r.Status]++
	}
	var only []MemoryNoveltyItem
	for _, r := range doc.Results {
		if r.Status != string(novelty.StatusMemoryOnly) {
			continue
		}
		only = append(only, MemoryNoveltyItem{
			Kind: r.Kind, Status: r.Status, Title: noveltyTitle(r), Detail: noveltyDetail(r),
			EventIDs: r.EventIDs, DiskEventIDs: r.DiskEventIDs, Timestamp: r.Timestamp,
		})
	}
	sort.SliceStable(only, func(i, j int) bool {
		pi, pj := novelty.Priority(novelty.Kind(only[i].Kind)), novelty.Priority(novelty.Kind(only[j].Kind))
		if pi != pj {
			return pi < pj
		}
		if !only[i].Timestamp.Equal(only[j].Timestamp) {
			return only[i].Timestamp.Before(only[j].Timestamp)
		}
		return only[i].Title < only[j].Title
	})
	rep.MemoryOnlyTotal = len(only)
	rep.MemoryOnly = only
	return rep
}

func noveltyTitle(r storedNoveltyResult) string {
	name := strings.TrimSpace(r.Name)
	if name == "" {
		name = r.Key
	}
	switch novelty.Kind(r.Kind) {
	case novelty.KindSocketBurst:
		return fmt.Sprintf("%s (%d sockets)", name, len(r.EventIDs))
	case novelty.KindCommandFragment:
		return truncateText(name, 160)
	}
	return truncateText(name, 200)
}

func noveltyDetail(r storedNoveltyResult) string {
	if r.Note != "" {
		return r.Note
	}
	switch novelty.Kind(r.Kind) {
	case novelty.KindProcess:
		return "no disk record of the same image was found within the comparison window"
	case novelty.KindSocket:
		return "no disk network event recorded the same process, address and port"
	case novelty.KindSocketBurst:
		return "no disk network event matched any socket in this burst"
	case novelty.KindEVTXRecord:
		return "no disk event log record with the same channel, record id and event id was found"
	case novelty.KindCommandFragment:
		return "no disk command line matched the normalized text or reached 0.8 token similarity"
	case novelty.KindStringIndicator:
		return "the text was not found in any imported disk event's command line, path or extra fields"
	case novelty.KindScheduledTask:
		return "no disk Task Scheduler record with the same task name and action path was found"
	case novelty.KindService:
		return "no disk service record (System 7045 or the SYSTEM Services key) with the same name and image path was found"
	case novelty.KindAmcache:
		return "no disk Amcache entry with the same path or SHA-1 was found"
	case novelty.KindDLL:
		return "no disk file record ($MFT/USN) or Amcache entry holds the same normalized path"
	case novelty.KindUserAssist:
		return "no disk UserAssist entry with the same item and recorded time was found"
	}
	return "not found in the compared disk evidence"
}

func truncateText(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

// noveltyFindings runs the four detection rules over the labelled copies of
// the memory events. The labels come from the derived document, so the rules
// and the endpoint cannot disagree about what is memory-only.
func (s *Service) noveltyFindings(doc memoryNoveltyDoc, caseID, memoryCollectionID string) []MemoryNoveltyFinding {
	events, err := s.store.ListEventsByCollection(memoryCollectionID)
	if err != nil {
		return nil
	}
	annotated := make([]model.Event, 0, len(events))
	for _, e := range events {
		label, ok := doc.Labels[e.ID]
		if !ok {
			continue
		}
		if e.Extra == nil {
			e.Extra = map[string]string{}
		}
		e.Extra["novelty"] = label.Status
		e.Extra["novelty_kind"] = label.Kind
		if label.Key != "" {
			e.Extra["novelty_key"] = label.Key
		}
		annotated = append(annotated, e)
	}
	var out []MemoryNoveltyFinding
	for _, f := range detect.MemoryNoveltyFindings(annotated) {
		out = append(out, MemoryNoveltyFinding{
			RuleID: f.RuleID, Title: f.Title, Severity: f.Severity, Confidence: f.Confidence,
			Description: f.Description, EventIDs: f.SupportingEvents,
		})
	}
	return out
}

func readMemoryNoveltyDoc(path string) (memoryNoveltyDoc, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return memoryNoveltyDoc{}, false
	}
	var doc memoryNoveltyDoc
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Schema != memoryNoveltySchema {
		return memoryNoveltyDoc{}, false
	}
	if doc.StatusCounts == nil {
		doc.StatusCounts = map[string]int{}
	}
	if doc.Labels == nil {
		doc.Labels = map[string]storedNoveltyLabel{}
	}
	return doc, true
}

// writeMemoryNoveltyDoc writes the derived document atomically. A concurrent
// request either sees the previous complete document or the new one; it never
// sees a partial file.
func writeMemoryNoveltyDoc(path string, doc memoryNoveltyDoc) error {
	raw, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		return fmt.Errorf("encoding the memory novelty document: %w", err)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("creating the collection directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".memory-novelty-*.tmp")
	if err != nil {
		return fmt.Errorf("writing the memory novelty document: %w", err)
	}
	name := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("writing the memory novelty document: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("writing the memory novelty document: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return fmt.Errorf("writing the memory novelty document: %w", err)
	}
	return nil
}

// ExportData maps the report to the memory-collection export document.
func (r MemoryNoveltyReport) ExportData(caseName string) report.MemoryNoveltyData {
	data := report.MemoryNoveltyData{
		CaseName: caseName, MemoryCollection: r.MemoryCollection, DiskCollections: r.DiskCollections,
		GeneratedAt: r.ComputedAt.UTC().Format(time.RFC3339),
	}
	for _, it := range r.MemoryOnly {
		when := ""
		if !it.Timestamp.IsZero() {
			when = it.Timestamp.UTC().Format(time.RFC3339)
		}
		data.Items = append(data.Items, report.MemoryNoveltyItem{
			Kind: it.Kind, Title: it.Title, Time: when,
			EventIDs: strings.Join(it.EventIDs, ", "), Detail: it.Detail,
		})
	}
	for _, name := range []string{"also_on_disk", "name_on_disk_other_time", "memory_only", "uncomparable"} {
		if n := r.StatusCounts[name]; n > 0 || name == "memory_only" {
			data.StatusCounts = append(data.StatusCounts, report.Count{Name: name, N: n})
		}
	}
	return data
}

// ---------------------------------------------------------------- handlers

func noveltyQuery(r *http.Request) (memoryCollection string, diskCollections []string, refresh bool, err error) {
	q := r.URL.Query()
	memoryCollection = strings.TrimSpace(q.Get("memory_collection"))
	if memoryCollection == "" {
		return "", nil, false, fmt.Errorf("memory_collection is required")
	}
	for _, part := range strings.Split(q.Get("disk_collections"), ",") {
		if part = strings.TrimSpace(part); part != "" {
			diskCollections = append(diskCollections, part)
		}
	}
	refresh = q.Get("refresh") == "1" || strings.EqualFold(q.Get("refresh"), "true")
	return memoryCollection, diskCollections, refresh, nil
}

func (h *handlers) memoryNovelty(w http.ResponseWriter, r *http.Request) {
	caseID := r.PathValue("id")
	memCol, disks, refresh, err := noveltyQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	rep, err := h.as(r).MemoryNovelty(caseID, memCol, disks, refresh)
	if errors.Is(err, errMemoryNoveltyNotMemory) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.fail(w, err) {
		return
	}
	if limit := strings.TrimSpace(r.URL.Query().Get("limit")); limit != "" {
		if n, convErr := strconv.Atoi(limit); convErr == nil && n > 0 && n < len(rep.MemoryOnly) {
			rep.MemoryOnly = rep.MemoryOnly[:n]
		}
	}
	writeJSON(w, http.StatusOK, rep)
}

func (h *handlers) memoryNoveltyExport(w http.ResponseWriter, r *http.Request) {
	caseID := r.PathValue("id")
	memCol, disks, refresh, err := noveltyQuery(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	svc := h.as(r)
	rep, err := svc.MemoryNovelty(caseID, memCol, disks, refresh)
	if errors.Is(err, errMemoryNoveltyNotMemory) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if h.fail(w, err) {
		return
	}
	c, err := svc.GetCase(caseID)
	if h.fail(w, err) {
		return
	}
	doc := report.RenderMemoryNoveltyExport(rep.ExportData(c.Name))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
	w.Header().Set("Content-Disposition", `inline; filename="tracefall-memory-novelty-`+memCol+`.html"`)
	_, _ = w.Write(doc)
}
