package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/archive"
	"tracefall/internal/egress"
	"tracefall/internal/memory"
	"tracefall/internal/model"
	"tracefall/internal/store"
)

// Server-side ingest pipeline (roadmap item 2).
//
// One job takes a piece of evidence from "bytes on the server" to
// "analysed case" with no analyst interaction and no browser attached:
//
//	discover -> import (everything supported) -> analyze
//
// # Why it is persisted
//
// The previous automatic flow lived in browser JavaScript and died with
// the tab. A job is a row in SQLite. Its (stage, collection_id) pair is a
// checkpoint, written as each stage begins, so after a restart the job
// continues instead of starting over.
//
// # Resume is idempotent by construction
//
//   - discover: skipped once a collection is recorded. If the server died
//     AFTER the collection was committed but BEFORE the checkpoint was
//     saved, the second attempt's discover reports a duplicate of that
//     very collection, and a resumed job (attempts > 1) adopts it. A
//     FIRST attempt that hits a duplicate is a user submitting the same
//     evidence twice, and fails with the duplicate message instead.
//   - import: only files still in the "discovered" state are selected,
//     and importing is already per-file idempotent.
//   - analyze: AnalyzeCase clears and recomputes, so repeating it yields
//     the same result.
//
// # Concurrency
//
// A single worker runs one job at a time. Import and analysis are heavy
// and already hold the case's data; overlapping them would trade
// predictability for throughput, and the host is one machine.
//
// Cancellation is checked between stages. A stage already running is
// allowed to finish, because stopping import mid-file would leave a
// partially parsed file, which the analyst-driven path goes out of its
// way to avoid.

// maxPipelineAttempts bounds how many times a job may be started. A job
// that has taken the server down this many times is failed, not retried.
const maxPipelineAttempts = 3

type pipelineManager struct {
	poll    time.Duration
	uploads uploadLocks
	wake    chan struct{}
}

func newPipelineManager() *pipelineManager {
	return &pipelineManager{poll: time.Second, wake: make(chan struct{}, 1)}
}

func (p *pipelineManager) kick() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// IngestJobParams describe what an ingest job should process. Exactly one
// source mode is given: UploadID, UploadIDs, LocalPath, or LocalPaths.
type IngestJobParams struct {
	UploadID   string   `json:"upload_id,omitempty"`
	UploadIDs  []string `json:"upload_ids,omitempty"`
	LocalPath  string   `json:"local_path,omitempty"`
	LocalPaths []string `json:"local_paths,omitempty"`
	// Analyze defaults to true. A pointer so "absent" and "false" differ.
	Analyze *bool `json:"analyze,omitempty"`
	// IncludeAI controls optional StageEnrich narrative synthesis.
	// If false, AI is skipped ("skipped_disabled"). If nil or true, AI runs
	// only when an LLM is configured, egress permits (or the model is local),
	// and findings exist.
	IncludeAI *bool `json:"include_ai,omitempty"`
	// AllowPseudonymizedAI is an explicit analyst opt-in (default false).
	// When true, if the case's egress level is below "pseudonymized" (e.g.
	// "none"), the pipeline raises it to "pseudonymized" through the audited
	// SetEgressLevel path before StageEnrich runs.
	AllowPseudonymizedAI bool `json:"allow_pseudonymized_ai,omitempty"`
}

func (p IngestJobParams) analyze() bool { return p.Analyze == nil || *p.Analyze }

func (p IngestJobParams) uploadIDs() []string {
	if len(p.UploadIDs) > 0 {
		return p.UploadIDs
	}
	if p.UploadID != "" {
		return []string{p.UploadID}
	}
	return nil
}

func (p IngestJobParams) localPaths() []string {
	if len(p.LocalPaths) > 0 {
		return p.LocalPaths
	}
	if p.LocalPath != "" {
		return []string{p.LocalPath}
	}
	return nil
}

// UploadInit is the body that opens a resumable upload.
type UploadInit struct {
	Filename string `json:"filename"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256,omitempty"`
}

// PipelineProgress is what a running job reports.
type PipelineProgress struct {
	Stage         string `json:"stage"`
	FilesImported int    `json:"files_imported,omitempty"`
	FilesSkipped  int    `json:"files_skipped,omitempty"`
	FilesFailed   int    `json:"files_failed,omitempty"`
	ItemsTotal    int    `json:"items_total,omitempty"`
	ItemsDone     int    `json:"items_done,omitempty"`
	// CollectionIDs checkpoints discovered collection IDs by source index so
	// a resumed multi-file batch never re-discovers items already committed.
	CollectionIDs []string `json:"collection_ids,omitempty"`
}

// PipelineResult is what a finished job reports.
type PipelineResult struct {
	CollectionID  string   `json:"collection_id,omitempty"`
	CollectionIDs []string `json:"collection_ids,omitempty"`
	FilesImported int      `json:"files_imported"`
	FilesSkipped  int      `json:"files_skipped"`
	FilesFailed   int      `json:"files_failed"`
	// FilesFailedByCategory breaks FilesFailed down by the persisted failure
	// category of the collection's failed sources (e.g. corrupt_or_truncated,
	// optional_reader_unavailable, empty), so "succeeded" with failures says
	// which failures are damaged evidence and which are tool limits.
	FilesFailedByCategory map[string]int `json:"files_failed_by_category,omitempty"`
	Events                int            `json:"events"`
	Analyzed              bool           `json:"analyzed"`
	Findings              int            `json:"findings"`
	Correlations          int            `json:"correlations"`
	// AIStatus records the outcome of the optional StageEnrich narrative step.
	AIStatus       string `json:"ai_status,omitempty"`
	AIInsightAdded bool   `json:"ai_insight_added"`
	// AIReviewStatus records the outcome of the optional StageEnrich additional
	// AI case review step (bounded parsed-case review with value-add gate).
	AIReviewStatus       string `json:"ai_review_status,omitempty"`
	AIReviewInsightAdded bool   `json:"ai_review_insight_added,omitempty"`
	// ReportFile, ReportSHA256 and the ready-to-use report paths describe the
	// report bundle produced when analysis ran.
	ReportFile     string `json:"report_file,omitempty"`
	ReportSHA256   string `json:"report_sha256,omitempty"`
	ReportHTMLPath string `json:"report_html_path,omitempty"`
	ReportZipPath  string `json:"report_zip_path,omitempty"`
	ReportPDFPath  string `json:"report_pdf_path,omitempty"`
	Resumed        bool   `json:"resumed,omitempty"`
}

// normalizeUniqueList trims entries and rejects blanks or duplicates.
func normalizeUniqueList(in []string, field string) ([]string, error) {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		v := strings.TrimSpace(raw)
		if v == "" {
			return nil, fmt.Errorf("%w: %s cannot contain an empty entry", ErrUploadInvalid, field)
		}
		if _, dup := seen[v]; dup {
			return nil, fmt.Errorf("%w: duplicate entry in %s", ErrUploadInvalid, field)
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out, nil
}

// EnqueueIngest validates a request and queues it. Everything that can be
// refused immediately is refused here, so the analyst hears it now rather
// than from a failed job later.
func (s *Service) EnqueueIngest(caseID string, p IngestJobParams) (model.PipelineJob, error) {
	if _, err := s.requireEvidenceMutable(caseID); err != nil {
		return model.PipelineJob{}, err
	}
	p.UploadID, p.LocalPath = strings.TrimSpace(p.UploadID), strings.TrimSpace(p.LocalPath)
	modes := 0
	if p.UploadID != "" {
		modes++
	}
	if len(p.UploadIDs) > 0 {
		modes++
	}
	if p.LocalPath != "" {
		modes++
	}
	if len(p.LocalPaths) > 0 {
		modes++
	}
	if modes != 1 {
		return model.PipelineJob{}, fmt.Errorf("%w: give exactly one of upload_id, upload_ids, local_path, or local_paths", ErrUploadInvalid)
	}
	if len(p.UploadIDs) > 0 {
		norm, err := normalizeUniqueList(p.UploadIDs, "upload_ids")
		if err != nil {
			return model.PipelineJob{}, err
		}
		p.UploadIDs = norm
	}
	if len(p.LocalPaths) > 0 {
		norm, err := normalizeUniqueList(p.LocalPaths, "local_paths")
		if err != nil {
			return model.PipelineJob{}, err
		}
		p.LocalPaths = norm
	}

	uids := p.uploadIDs()
	if len(uids) > 0 {
		// Lock in sorted order to avoid deadlock if two batches overlap.
		sorted := append([]string(nil), uids...)
		sort.Strings(sorted)
		locks := make([]*sync.Mutex, len(sorted))
		for i, uid := range sorted {
			l := s.pipe.uploads.get(uid)
			l.Lock()
			locks[i] = l
		}
		defer func() {
			for i := len(locks) - 1; i >= 0; i-- {
				locks[i].Unlock()
			}
		}()
		for _, uid := range uids {
			u, err := s.loadUpload(caseID, uid)
			if err != nil {
				return model.PipelineJob{}, err
			}
			if u.Status != model.UploadComplete {
				return model.PipelineJob{}, fmt.Errorf("%w (status is %q)", ErrUploadNotReady, u.Status)
			}
		}
	}
	params, _ := json.Marshal(p)
	now := time.Now().UTC()
	job := model.PipelineJob{
		ID: uuid.NewString(), CaseID: caseID, Kind: model.JobKindIngest, Status: model.JobQueued,
		Stage: model.StageQueued, Params: string(params), CreatedBy: s.auditActor(), CreatedAt: now, UpdatedAt: now,
	}
	if err := s.store.CreatePipelineJob(job); err != nil {
		return model.PipelineJob{}, err
	}
	for _, uid := range uids {
		// Claimed for this job so the same bytes cannot be queued twice.
		if err := s.store.SetUploadStatus(uid, model.UploadConsumed, now); err != nil {
			return model.PipelineJob{}, err
		}
	}
	s.audit(caseID, model.AuditPipelineQueued, "pipeline_job", job.ID, "ingest pipeline queued")
	s.pipe.kick()
	return job, nil
}

// GetPipelineJob returns a job that belongs to caseID.
func (s *Service) GetPipelineJob(caseID, jobID string) (model.PipelineJob, error) {
	j, err := s.store.GetPipelineJob(jobID)
	if err != nil {
		return model.PipelineJob{}, err
	}
	if j.CaseID != caseID {
		return model.PipelineJob{}, store.ErrJobNotFound
	}
	return j, nil
}

// ListPipelineJobs lists a case's jobs, newest first.
func (s *Service) ListPipelineJobs(caseID string) ([]model.PipelineJob, error) {
	if _, err := s.store.GetCase(caseID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrCaseNotFound
		}
		return nil, err
	}
	return s.store.ListPipelineJobs(caseID)
}

// CancelPipelineJob stops a queued job outright, or asks a running one to
// stop at its next stage boundary. Cancelling a finished job is a no-op.
func (s *Service) CancelPipelineJob(caseID, jobID string) error {
	j, err := s.GetPipelineJob(caseID, jobID)
	if err != nil {
		return err
	}
	if model.IsTerminalJobStatus(j.Status) {
		return nil
	}
	now := time.Now().UTC()
	if err := s.store.RequestPipelineJobCancel(jobID, now); err != nil {
		return err
	}
	if j.Status == model.JobQueued {
		if err := s.store.FinishPipelineJob(jobID, model.JobCancelled, model.StageCancelled, "", "cancelled before it started", now); err != nil {
			return err
		}
		s.releaseUpload(j)
		s.audit(caseID, model.AuditPipelineFinished, "pipeline_job", jobID, "ingest pipeline cancelled before it started")
	}
	return nil
}

// RecoverPipeline is called once at startup, before the worker: jobs a
// dead process left running go back to the queue (or fail if they keep
// killing the server).
func (s *Service) RecoverPipeline() (requeued, failed int, err error) {
	return s.store.RequeueInterruptedPipelineJobs(maxPipelineAttempts, time.Now().UTC())
}

// StartPipeline runs the worker until ctx is cancelled or the returned
// stop function is called, and waits for the current job's stage to end.
func (s *Service) StartPipeline(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		lastPurge := time.Time{}
		for {
			if ctx.Err() != nil {
				return
			}
			if time.Since(lastPurge) > time.Hour {
				lastPurge = time.Now()
				if n, err := s.PurgeStaleUploads(staleUploadAge); err == nil && n > 0 {
					slog.Info("discarded abandoned uploads", "count", n)
				}
			}
			job, ok, err := s.store.ClaimNextPipelineJob(time.Now().UTC())
			if err != nil {
				slog.Error("pipeline: claiming a job", "error", err)
			}
			if ok {
				s.runPipelineJob(ctx, job)
				continue
			}
			select {
			case <-ctx.Done():
				return
			case <-s.pipe.wake:
			case <-time.After(s.pipe.poll):
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { cancel(); wg.Wait() }) }
}

// pipelineStop is how a stage ends the job early.
type pipelineStop struct {
	status string
	msg    string
}

func (s *Service) runPipelineJob(parentCtx context.Context, job model.PipelineJob) {
	var res PipelineResult
	stop := func() (st *pipelineStop) {
		defer func() {
			if r := recover(); r != nil {
				slog.Error("pipeline: panic", "job", job.ID, "panic", r)
				st = &pipelineStop{model.JobFailed, "the pipeline hit an internal error; see the server log"}
			}
		}()
		return s.executeIngest(parentCtx, job, &res)
	}()

	now := time.Now().UTC()
	status, stage, msg := model.JobSucceeded, model.StageComplete, ""
	if stop != nil {
		status, msg = stop.status, stop.msg
		stage = model.StageFailed
		if status == model.JobCancelled {
			stage = model.StageCancelled
		}
	}
	out, _ := json.Marshal(res)
	if err := s.store.FinishPipelineJob(job.ID, status, stage, string(out), msg, now); err != nil {
		slog.Error("pipeline: recording the outcome", "job", job.ID, "error", err)
	}
	s.releaseUpload(job)
	summary := "ingest pipeline " + status
	if msg != "" {
		summary += ": " + msg
	}
	s.WithActor(Principal{Username: job.CreatedBy}).audit(job.CaseID, model.AuditPipelineFinished, "pipeline_job", job.ID, summary)
}

// releaseUpload deletes a job's uploaded bytes. The evidence has by now
// been copied into the collection (or the job will never use it), so the
// staging copy would only waste disk. A failed job's upload is therefore
// also gone: retrying means uploading again.
func (s *Service) releaseUpload(job model.PipelineJob) {
	var p IngestJobParams
	if json.Unmarshal([]byte(job.Params), &p) != nil {
		return
	}
	for _, uid := range p.uploadIDs() {
		_ = os.Remove(s.files.UploadSessionPath(job.CaseID, uid))
		s.pipe.uploads.forget(uid)
	}
}

func (s *Service) cancelRequested(jobID string) bool {
	j, err := s.store.GetPipelineJob(jobID)
	return err == nil && j.CancelRequested
}

func (s *Service) setStage(jobID, stage string, collectionID *string, progress *PipelineProgress) {
	var prog *string
	if progress != nil {
		b, _ := json.Marshal(progress)
		str := string(b)
		prog = &str
	}
	_ = s.store.UpdatePipelineJob(jobID, store.JobUpdate{Stage: &stage, CollectionID: collectionID, Progress: prog}, time.Now().UTC())
}

// executeIngest runs the stages. It returns nil on success.
func (s *Service) executeIngest(parentCtx context.Context, job model.PipelineJob, res *PipelineResult) *pipelineStop {
	var p IngestJobParams
	if err := json.Unmarshal([]byte(job.Params), &p); err != nil {
		return &pipelineStop{model.JobFailed, "the job's parameters are unreadable"}
	}
	svc := s.WithActor(Principal{Username: job.CreatedBy})
	res.Resumed = job.Attempts > 1
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	jobCtx, cancelJob := context.WithCancel(parentCtx)
	defer cancelJob()
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		tick := time.NewTicker(150 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-jobCtx.Done():
				return
			case <-tick.C:
				if svc.cancelRequested(job.ID) {
					cancelJob()
					return
				}
			}
		}
	}()
	defer func() {
		cancelJob()
		<-watchDone
	}()

	uids := p.uploadIDs()
	lpaths := p.localPaths()
	totalItems := len(uids)
	if totalItems == 0 {
		totalItems = len(lpaths)
	}
	if totalItems == 0 {
		return &pipelineStop{model.JobFailed, "the job has no evidence source"}
	}

	discovered := make([]string, totalItems)
	if job.Progress != "" {
		var prev PipelineProgress
		if json.Unmarshal([]byte(job.Progress), &prev) == nil {
			for i := 0; i < len(prev.CollectionIDs) && i < totalItems; i++ {
				discovered[i] = prev.CollectionIDs[i]
			}
		}
	}
	if job.CollectionID != "" && discovered[0] == "" {
		discovered[0] = job.CollectionID
	}

	primaryColPtr := func() *string {
		if discovered[0] == "" {
			return nil
		}
		id := discovered[0]
		return &id
	}

	cancelled := func() *pipelineStop {
		if svc.cancelRequested(job.ID) {
			return &pipelineStop{model.JobCancelled, "cancelled by an analyst"}
		}
		return nil
	}
	fail := func(err error) *pipelineStop {
		return &pipelineStop{model.JobFailed, pipelineErrorMessage(err)}
	}

	// ---- discover (every source item in this job -> separate collections in the same case)
	relatedByCol := map[string][]string{}
	for i := 0; i < totalItems; i++ {
		if discovered[i] != "" {
			continue
		}
		if st := cancelled(); st != nil {
			return st
		}
		svc.setStage(job.ID, model.StageDiscover, primaryColPtr(), &PipelineProgress{
			Stage: model.StageDiscover, ItemsTotal: totalItems, ItemsDone: i, CollectionIDs: append([]string(nil), discovered...),
		})
		var disc DiscoverResult
		var err error
		if len(uids) > 0 {
			disc, err = svc.discoverUploadSession(job.CaseID, uids[i])
		} else {
			disc, err = svc.DiscoverEvidenceFromPath(job.CaseID, lpaths[i])
		}
		var dup *DuplicateEvidenceError
		switch {
		case err == nil:
			discovered[i] = disc.Collection.ID
			for _, rc := range disc.RelatedCollections {
				if rc.CollectionID != "" {
					relatedByCol[disc.Collection.ID] = append(relatedByCol[disc.Collection.ID], rc.CollectionID)
				}
			}
		case errors.As(err, &dup) && job.Attempts > 1:
			discovered[i] = dup.CollectionID // committed before the crash
		default:
			slog.Warn("pipeline: discover failed", "job", job.ID, "item", i, "error", err)
			return fail(err)
		}
		nextStage := model.StageDiscover
		if i == totalItems-1 {
			nextStage = model.StageImport
		}
		svc.setStage(job.ID, nextStage, primaryColPtr(), &PipelineProgress{
			Stage: nextStage, ItemsTotal: totalItems, ItemsDone: i + 1, CollectionIDs: append([]string(nil), discovered...),
		})
	}
	collectionID := discovered[0]
	res.CollectionID = collectionID
	res.CollectionIDs = append([]string(nil), discovered...)

	// ---- import (every discovered collection in the batch)
	filesFailedByCat := map[string]int{}
	for i, colID := range discovered {
		// Large memory images finish hashing/catalog commit asynchronously
		// after DiscoverEvidenceFromPath returns. Wait for that scan/commit to
		// finish before attempting to reconcile or import the collection.
		if st := svc.waitForMemoryScanCommit(job.ID, colID, cancelled); st != nil {
			return st
		}
		// Repair a committed source even if no IDs remain, or cancellation was
		// requested after admission. Never leave counts/analysis stale on resume.
		if err := svc.store.ReconcileCollectionImports(job.CaseID, colID); err != nil {
			return fail(err)
		}
		if st := cancelled(); st != nil {
			return st
		}
		svc.setStage(job.ID, model.StageImport, &collectionID, &PipelineProgress{
			Stage: model.StageImport, FilesImported: res.FilesImported, FilesSkipped: res.FilesSkipped, FilesFailed: res.FilesFailed,
			ItemsTotal: totalItems, ItemsDone: i, CollectionIDs: append([]string(nil), discovered...),
		})
		ids, err := svc.EvidenceFileIDs(job.CaseID, colID, EvidenceFilter{})
		if err != nil {
			return fail(err)
		}
		if job.Attempts > 1 {
			failedIDs, err := svc.store.FailedSourceFileIDs(colID)
			if err != nil {
				return fail(err)
			}
			ids = append(ids, failedIDs...)
		}
		colFailed := 0
		if len(ids) > 0 {
			imp, err := svc.ImportEvidenceContext(jobCtx, job.CaseID, colID, ids)
			if err != nil {
				if st := cancelled(); st != nil {
					return st
				}
				slog.Warn("pipeline: import failed", "job", job.ID, "collection", colID, "error", err)
				return fail(err)
			}
			res.FilesImported += len(imp.Imported)
			res.FilesSkipped += len(imp.Skipped)
			colFailed = len(imp.ParseFailures)
			if imp.Cancelled {
				if st := cancelled(); st != nil {
					return st
				}
			}
			// A refused retry of historical partial evidence is counted below
			// as failed, not also as skipped. Keep file outcomes disjoint.
			for _, skipped := range imp.Skipped {
				sf, err := svc.store.GetSourceFile(skipped.SourceFileID)
				if err != nil {
					return fail(err)
				}
				if sf.ImportStatus == model.SourceFileFailed {
					res.FilesSkipped--
				}
			}
		}
		// Persisted failures may predate this attempt (including a crash after
		// recording failure but before finishing the job). Never report zero
		// failures merely because the importable-ID filter omitted those sources.
		failedCount, err := svc.store.CountFailedSourceFiles(colID)
		if err != nil {
			return fail(err)
		}
		if failedCount > colFailed {
			colFailed = failedCount
		}
		res.FilesFailed += colFailed
		if byCat, err := svc.store.CountFailedSourceFilesByCategory(colID); err == nil {
			for k, v := range byCat {
				filesFailedByCat[k] += v
			}
		}
		// A memory image or forensic container (AD1, disk image, .img.gz) found
		// inside a local folder or extracted ZIP archive is its own collection;
		// import it alongside the parent collection so an unattended run does
		// not leave it unanalysed. Derived from the case's committed collections,
		// so a resumed job finds them too. One container that fails to import is
		// a warning on that container: it must not stop the rest of the evidence.
		// Wait for any nested large memory images discovered inside this
		// collection to finish their asynchronous hash/extent scan and commit
		// their collection row before listing nested related collections.
		for _, rcID := range relatedByCol[colID] {
			if st := svc.waitForMemoryScanCommit(job.ID, rcID, cancelled); st != nil {
				return st
			}
		}
		for _, rc := range svc.nestedRelatedCollections(job.CaseID, colID) {
			if st := cancelled(); st != nil {
				return st
			}
			if st := svc.waitForMemoryScanCommit(job.ID, rc.CollectionID, cancelled); st != nil {
				return st
			}
			if err := svc.store.ReconcileCollectionImports(job.CaseID, rc.CollectionID); err != nil {
				return fail(err)
			}
			rids, err := svc.EvidenceFileIDs(job.CaseID, rc.CollectionID, EvidenceFilter{})
			if err != nil || len(rids) == 0 {
				if err != nil {
					slog.Warn("pipeline: nested container not listed", "job", job.ID, "path", rc.Path, "error", err)
					res.FilesFailed++
				}
				continue
			}
			imp, err := svc.ImportEvidenceContext(jobCtx, job.CaseID, rc.CollectionID, rids)
			if err != nil {
				if st := cancelled(); st != nil {
					return st
				}
				slog.Warn("pipeline: nested container import failed", "job", job.ID, "path", rc.Path, "error", err)
				res.FilesFailed++
				continue
			}
			res.FilesImported += len(imp.Imported)
			res.FilesSkipped += len(imp.Skipped)
			res.FilesFailed += len(imp.ParseFailures)
			if imp.Cancelled {
				if st := cancelled(); st != nil {
					return st
				}
			}
		}
	}
	if len(filesFailedByCat) > 0 {
		res.FilesFailedByCategory = filesFailedByCat
	}
	if n, err := s.store.CountEvents(job.CaseID); err == nil {
		res.Events = n
	}
	svc.setStage(job.ID, model.StageImport, &collectionID, &PipelineProgress{
		Stage: model.StageImport, FilesImported: res.FilesImported, FilesSkipped: res.FilesSkipped, FilesFailed: res.FilesFailed,
		ItemsTotal: totalItems, ItemsDone: totalItems, CollectionIDs: append([]string(nil), discovered...),
	})

	// ---- analyze (one deterministic detection + cross-collection correlation pass across the case)
	if !p.analyze() {
		return nil
	}
	if st := cancelled(); st != nil {
		return st
	}
	svc.setStage(job.ID, model.StageAnalyze, &collectionID, &PipelineProgress{
		Stage: model.StageAnalyze, ItemsTotal: totalItems, ItemsDone: totalItems, CollectionIDs: append([]string(nil), discovered...),
	})
	sum, err := svc.AnalyzeCase(job.CaseID)
	if err != nil {
		slog.Warn("pipeline: analysis failed", "job", job.ID, "error", err)
		return fail(err)
	}
	res.Analyzed, res.Findings, res.Correlations = true, len(sum.Findings), len(sum.Correlations)

	// ---- enrich (optional pseudonymized AI narrative + additional case review; always non-fatal)
	if st := cancelled(); st != nil {
		return st
	}
	if p.IncludeAI != nil && !*p.IncludeAI {
		res.AIStatus = PipelineAISkippedDisabled
		res.AIInsightAdded = false
		res.AIReviewStatus = PipelineAISkippedDisabled
		res.AIReviewInsightAdded = false
	} else {
		if p.AllowPseudonymizedAI {
			if lvl, err := svc.EgressLevel(job.CaseID); err == nil && !lvl.AtLeast(egress.Pseudonymized) {
				if _, err := svc.SetEgressLevel(job.CaseID, string(egress.Pseudonymized)); err != nil {
					slog.Warn("pipeline: failed to apply explicit pseudonymized AI opt-in", "job", job.ID, "case", job.CaseID, "error", err)
				}
			}
		}
		enrichCtx, enrichCancel := context.WithTimeout(context.Background(), 2*time.Minute)
		res.AIStatus, res.AIInsightAdded = svc.runNarrativeForPipeline(enrichCtx, job.CaseID, func() {
			svc.setStage(job.ID, model.StageEnrich, &collectionID, &PipelineProgress{
				Stage: model.StageEnrich, ItemsTotal: totalItems, ItemsDone: totalItems, CollectionIDs: append([]string(nil), discovered...),
			})
		})
		res.AIReviewStatus, res.AIReviewInsightAdded = svc.runCaseReviewForPipeline(enrichCtx, job.CaseID)
		enrichCancel()
	}

	// ---- report: the analysed case is written out as a bundle, so it
	// exists on disk without anyone asking for it.
	if st := cancelled(); st != nil {
		return st
	}
	svc.setStage(job.ID, model.StageReport, &collectionID, &PipelineProgress{
		Stage: model.StageReport, ItemsTotal: totalItems, ItemsDone: totalItems, CollectionIDs: append([]string(nil), discovered...),
	})
	stored, err := svc.GenerateCaseReport(job.CaseID, job.ID)
	if err != nil {
		slog.Warn("pipeline: report generation failed", "job", job.ID, "error", err)
		return fail(err)
	}
	res.ReportFile, res.ReportSHA256 = stored.File, stored.SHA256
	res.ReportHTMLPath = "/api/cases/" + job.CaseID + "/report.html"
	res.ReportZipPath = "/api/cases/" + job.CaseID + "/report.zip"
	res.ReportPDFPath = "/api/cases/" + job.CaseID + "/report.pdf"
	return nil
}

// waitForMemoryScanCommit waits for an in-process asynchronous memory-image
// coverage/hashing scan (commitMemoryCatalogLater) to finish committing the
// collection row in SQLite before the pipeline proceeds to StageImport.
func (s *Service) waitForMemoryScanCommit(jobID, collectionID string, cancelled func() *pipelineStop) *pipelineStop {
	p, started := s.MemoryScanProgress(collectionID)
	if !started {
		return nil
	}
	var doneSince time.Time
	for {
		if st := cancelled(); st != nil {
			return st
		}
		if p.Error != "" {
			return &pipelineStop{model.JobFailed, p.Error}
		}
		if p.Done {
			if _, err := s.store.GetCollection(collectionID); err == nil {
				return nil
			}
			if doneSince.IsZero() {
				doneSince = time.Now()
			} else if time.Since(doneSince) > 10*time.Second {
				// Re-check once more in case commitMemoryCatalogLater recorded a failure.
				if latest, ok := s.MemoryScanProgress(collectionID); ok && latest.Error != "" {
					return &pipelineStop{model.JobFailed, latest.Error}
				}
				return &pipelineStop{model.JobFailed, "memory image discovery did not commit its collection"}
			}
		}
		time.Sleep(250 * time.Millisecond)
		var ok bool
		p, ok = s.MemoryScanProgress(collectionID)
		if !ok {
			return nil
		}
	}
}

// discoverUploadSession verifies an uploaded file against the digest the
// client declared (if any) and feeds it to the same discovery code a
// single-request upload uses.
func (s *Service) discoverUploadSession(caseID, uploadID string) (DiscoverResult, error) {
	u, err := s.store.GetUploadSession(uploadID)
	if err != nil {
		return DiscoverResult{}, err
	}
	f, err := os.Open(s.files.UploadSessionPath(caseID, uploadID))
	if err != nil {
		return DiscoverResult{}, fmt.Errorf("the uploaded file is no longer on the server: %w", ErrUploadNotReady)
	}
	defer f.Close()
	if u.ClientSHA256 != "" {
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return DiscoverResult{}, err
		}
		if hex.EncodeToString(h.Sum(nil)) != u.ClientSHA256 {
			return DiscoverResult{}, ErrUploadHashMismatch
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return DiscoverResult{}, err
		}
	}
	return s.DiscoverEvidenceFromUpload(caseID, f, u.Filename)
}

// pipelineErrorMessage turns an error into text safe to show a client.
// Errors the analyst can act on are passed through; anything else is
// reduced to a generic sentence, with the detail left in the server log.
func pipelineErrorMessage(err error) string {
	var dup *DuplicateEvidenceError
	var locked *EvidenceLockedError
	switch {
	case errors.As(err, &dup), errors.As(err, &locked),
		errors.Is(err, ErrUploadHashMismatch), errors.Is(err, ErrUploadNotReady),
		errors.Is(err, ErrUploadTooLarge), errors.Is(err, ErrUnsupportedEvidence),
		errors.Is(err, ErrInvalidAD1), errors.Is(err, ErrInvalidDiskImage), errors.Is(err, ErrMemoryNotConfigured), errors.Is(err, memory.ErrSymbols), errors.Is(err, memory.ErrUnrecognised), errors.Is(err, memory.ErrTimeout), errors.Is(err, ErrEvidencePathNotFound),
		errors.Is(err, ErrNoEvidenceFound), errors.Is(err, ErrNotIngested),
		errors.Is(err, ErrCaseNotFound), errors.Is(err, ErrCollectionNotFound):
		return err.Error()
	}
	if errors.Is(err, archive.ErrLimitExceeded) || errors.Is(err, archive.ErrInvalidArchive) || errors.Is(err, archive.ErrUnsafeEntry) {
		return err.Error()
	}
	return "the pipeline failed; see the server log for details"
}
