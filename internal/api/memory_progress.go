package api

import (
	"errors"
	"math"
	"net/http"
	"sort"
	"time"

	"tracefall/internal/model"
)

// Memory-scan progress that exists before a collection does.
//
// Discovery of a memory image from a local path cannot commit its collection
// row before the one sequential pass has produced the hash: the row's
// archive_hash is the collection's identity (see commitMemoryCatalogLater in
// memoryimage.go). For a multi-terabyte image that pass runs for hours, so
// between the ingest request and the commit there is real work, a real plan
// (collection id, path, byte counts) and -- until this file existed -- no
// readable surface at all: GET /cases/{id}/evidence answered [] and the
// collection's other endpoints were unavailable.
//
// This file adds that surface, read-only and in memory only:
//
//	GET /cases/{id}/memory-scans  every pass this process knows, with bytes
//	                              read, percent, phase, error and an ETA
//	                              derived from the measured rate
//	GET /cases/{id}/evidence      one extra CARD per plan that has no row
//	                              (pending_scan), so the dashboard can show
//	                              progress without inventing a collection
//
// Nothing here writes a collection, a source file or a memory report. A scan
// that fails leaves no row either: the failure is a fact about the scan and is
// reported as one, exactly as markMemoryScanFailed already records it in
// memory.json when a report exists.

// MemoryScanInfo is one memory coverage pass as the progress endpoint returns
// it. Every number is either measured by the pass or -1 when it cannot be
// measured yet; none is estimated from elapsed time.
type MemoryScanInfo struct {
	CollectionID string    `json:"collection_id"`
	CaseID       string    `json:"case_id"`
	Path         string    `json:"path"`
	Phase        string    `json:"phase"`
	StartedAt    time.Time `json:"started_at"`

	ElapsedSeconds int   `json:"elapsed_seconds"`
	BytesRead      int64 `json:"bytes_read"`
	BytesTotal     int64 `json:"bytes_total"`
	// Percent is 0-100 from bytes actually read, or -1 when the total size
	// is not known yet.
	Percent int `json:"percent"`
	// BytesPerSecond is the average rate measured over the pass so far.
	// Zero means no rate could be measured yet.
	BytesPerSecond int64 `json:"bytes_per_second"`
	// ETASeconds is the remaining time at the measured average rate.
	// -1 means it cannot be estimated yet (no reads or no known size);
	// 0 means no work remains.
	ETASeconds int64 `json:"eta_seconds"`

	Done  bool   `json:"done"`
	Error string `json:"error,omitempty"`
}

// MemoryScans returns every in-process memory coverage pass for one case --
// running, finished or failed -- ordered by start time. It touches no
// database and no evidence file, so it answers while the image is being read.
func (s *Service) MemoryScans(caseID string) []MemoryScanInfo {
	memoryScans.Lock()
	jobs := make([]*memoryScanJob, 0, len(memoryScans.byCollection))
	for _, job := range memoryScans.byCollection {
		jobs = append(jobs, job)
	}
	memoryScans.Unlock()

	out := make([]MemoryScanInfo, 0, len(jobs))
	for _, job := range jobs {
		p := job.snapshot()
		if p.CaseID != caseID {
			continue
		}
		rate, eta := scanRateAndETA(p)
		out = append(out, MemoryScanInfo{
			CollectionID:   p.CollectionID,
			CaseID:         p.CaseID,
			Path:           p.Path,
			Phase:          p.Phase,
			StartedAt:      p.StartedAt,
			ElapsedSeconds: p.ElapsedSeconds,
			BytesRead:      p.BytesRead,
			BytesTotal:     p.BytesTotal,
			Percent:        p.Percent,
			BytesPerSecond: rate,
			ETASeconds:     eta,
			Done:           p.Done,
			Error:          p.Error,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].CollectionID < out[j].CollectionID
		}
		return out[i].StartedAt.Before(out[j].StartedAt)
	})
	return out
}

// scanRateAndETA turns the pass's counters into a measured rate and a
// remaining-time estimate. Elapsed time is taken from the wall clock while
// the pass runs (a sub-second pass still has a rate), and from the frozen
// elapsed counter once it is done.
func scanRateAndETA(p MemoryScanProgress) (rate, eta int64) {
	elapsed := time.Since(p.StartedAt).Seconds()
	if p.Done {
		elapsed = float64(p.ElapsedSeconds)
	}
	if elapsed > 0 && p.BytesRead > 0 {
		rate = int64(float64(p.BytesRead) / elapsed)
	}
	if p.Done {
		return rate, 0
	}
	if rate <= 0 || p.BytesTotal <= 0 {
		return rate, -1
	}
	remaining := p.BytesTotal - p.BytesRead
	if remaining <= 0 {
		return rate, 0
	}
	return rate, int64(math.Ceil(float64(remaining) / float64(rate)))
}

// attachPendingMemoryScans appends one synthetic card per memory pass that
// has no collection row. The card is not a collection: PendingScan is set and
// the UI renders it as progress, so an analyst sees the hours-long hash
// without a fake row ever reaching the store.
//
// A completed pass without a row is deliberately NOT shown: either its commit
// is in flight (the next poll shows the real collection) or its collection was
// deleted after the pass finished, and neither is a pending plan.
func (s *Service) attachPendingMemoryScans(caseID string, cards []CollectionCard) []CollectionCard {
	present := make(map[string]bool, len(cards))
	for _, card := range cards {
		present[card.ID] = true
	}
	for _, info := range s.MemoryScans(caseID) {
		if present[info.CollectionID] || info.Phase == PhaseComplete {
			continue
		}
		status := model.CollectionStatusPending
		if info.Phase == PhaseFailed || info.Phase == PhaseCancelled {
			status = model.CollectionStatusFailed
		}
		cards = append(cards, CollectionCard{
			Collection: model.Collection{
				ID:               info.CollectionID,
				CaseID:           caseID,
				CreatedAt:        info.StartedAt,
				SourceType:       model.SourceTypeMemoryImage,
				OriginalFilename: info.Path,
				IngestionStatus:  status,
			},
			PendingScan: &info,
		})
	}
	return cards
}

// abandon ends a pass that discovery gave up on and leaves it in the registry
// as a terminal, visible fact. Discovery calls this (instead of a bare
// cancel) when it refuses the plan after the pass started -- a duplicate
// image, an unreadable collection directory, an identification error -- so
// the progress endpoint can say the pass was cancelled and why, rather than
// the plan silently disappearing.
func (m *memScan) abandon(reason error) {
	if m == nil {
		return
	}
	if reason == nil {
		reason = errors.New("discovery stopped before the scan finished")
	}
	msg := "the memory scan was cancelled because discovery stopped: " + reason.Error()
	m.job.update(func(p *MemoryScanProgress) {
		p.Phase, p.Done = PhaseCancelled, true
		if p.Error == "" {
			p.Error = msg
		}
	})
	m.cancel()
}

// memoryScansHandler is the read-only case-scoped progress endpoint. It is
// registered on the same mux as every other route, so it inherits the same
// authentication and case-ownership checks.
func (h *handlers) memoryScansHandler(w http.ResponseWriter, r *http.Request) {
	scans := h.as(r).MemoryScans(r.PathValue("id"))
	if scans == nil {
		scans = []MemoryScanInfo{}
	}
	writeJSON(w, http.StatusOK, scans)
}
