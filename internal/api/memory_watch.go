package api

// Memory-image watches: wait for a file that is still being written, verify
// its hash once it is complete, and then run the existing memory ingest,
// import and analysis without an analyst having to watch the clock.
//
// # Why this is not just "call discovery when the file exists"
//
// The image this exists for is 4.4 TB on a CIFS share. Its logical size is
// final the moment the writer creates it, so `stat.size` alone says
// "finished" while most of the file is still holes; what changes is the
// number of allocated blocks and the mtime. And hashing it takes hours, so a
// manual "is it done yet?" loop costs a full read plus the analyst's
// attention. A watch therefore requires ALL of logical size, mtime and
// st_blocks to be unchanged for stable_minutes before it reads a byte, and it
// keeps that decision in the database so a reboot does not restart the
// waiting period.
//
// # Ownership
//
// This file is new code. The only edits outside it are:
//   - service.go: one field + its initialiser in NewService (the runtime).
//   - handlers.go: the four route registrations, the memory-scans route now
//     points at memoryScansWithWatches below, and the evidence list appends
//     active watches as cards (listCollections).
//   - store/memory_watch.go: the table and its CRUD (new file).
//   - cmd/tracefall/main.go: the memory-watch dispatch line and the startup
//     ResumeMemoryWatches call; the command itself is
//     cmd/tracefall/memorywatch.go.
//   - app.js: the watch card only.
//
// internal/memory and internal/parsers/volatility are untouched.

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/memory"
	"tracefall/internal/memory/sevenzip"
	"tracefall/internal/model"
	"tracefall/internal/store"
)

// Watch phases. They are persisted, and are the vocabulary the API and the
// dashboard use. "hash_verified"/"hash_mismatch"/"hash_unverified" are the
// hash decision; the watch moves on to importing/analyzing when the analyst
// asked for analysis.
const (
	memoryWatchPhaseWaiting        = "waiting_for_writer"
	memoryWatchPhaseStableCheck    = "stable_check"
	memoryWatchPhaseHashing        = "hashing"
	memoryWatchPhaseHashVerified   = "hash_verified"
	memoryWatchPhaseHashMismatch   = "hash_mismatch"
	memoryWatchPhaseHashUnverified = "hash_unverified"
	memoryWatchPhaseImporting      = "importing"
	memoryWatchPhaseAnalyzing      = "analyzing"
	memoryWatchPhaseDone           = "done"
	memoryWatchPhaseFailed         = "failed"
	memoryWatchPhaseCancelled      = "cancelled"
)

// Hash statuses. They are the comparison outcome, separately from the phase,
// so a finished watch still says whether the image's identity was checked.
const (
	memoryWatchHashVerified   = "verified"
	memoryWatchHashMismatch   = "mismatch"
	memoryWatchHashUnverified = "unverified"
)

// ErrMemoryWatchExists means another non-terminal watch already covers this
// case and path. Two watchers on one file would race to ingest it.
var ErrMemoryWatchExists = errors.New("a watch for this path is already active in this case")

// memoryWatchBadRequest marks an invalid watch request. The handler maps it
// to 400 with its message, which names the field that is wrong.
type memoryWatchBadRequest struct{ msg string }

func (e *memoryWatchBadRequest) Error() string { return e.msg }

func badWatchRequest(format string, args ...any) error {
	return &memoryWatchBadRequest{msg: fmt.Sprintf(format, args...)}
}

// watchFileStamp is one observation of the watched file. blocks is
// st_blocks: the allocated 512-byte blocks, which on a sparse or
// still-being-written file is the number that actually moves.
type watchFileStamp struct {
	size   int64
	mtime  time.Time
	blocks int64
}

func sameWatchStamp(a, b watchFileStamp) bool {
	return a.size == b.size && a.mtime.Equal(b.mtime) && a.blocks == b.blocks
}

// memoryWatchRuntime is the per-service watcher machinery: the loop
// interval, the injectable clock/stat (tests drive the state machine
// directly), and the set of running loops.
type memoryWatchRuntime struct {
	mu      sync.Mutex
	running map[string]context.CancelFunc

	// interval is how often a waiting watch looks at the file. Sixty
	// seconds is enough for a multi-hour write and costs one stat per
	// minute; the file is NOT read while waiting.
	interval time.Duration
	// jobPoll is how often the watch mirrors the import job's phase.
	jobPoll time.Duration
	// manual stops the automatic loop. Tests set it so every step is
	// explicit and there is no goroutine racing the assertions.
	manual bool
	now    func() time.Time
	stat   func(string) (watchFileStamp, error)
}

func newMemoryWatchRuntime() *memoryWatchRuntime {
	return &memoryWatchRuntime{
		running:  map[string]context.CancelFunc{},
		interval: 60 * time.Second,
		jobPoll:  2 * time.Second,
		now:      time.Now,
		stat:     statWatchTarget,
	}
}

// MemoryWatchRequest is the create-watch body. StableMinutes zero means
// "proceed on the second observation"; the HTTP layer applies the documented
// default of 30 only when the field is absent.
type MemoryWatchRequest struct {
	Path              string `json:"path"`
	ExpectedSHA256    string `json:"expected_sha256"`
	ExpectedMD5       string `json:"expected_md5"`
	ExpectedSHA1      string `json:"expected_sha1"`
	StableMinutes     int    `json:"stable_minutes"`
	AutoAnalyze       *bool  `json:"auto_analyze"`
	AnalyzeOnMismatch bool   `json:"analyze_on_mismatch"`
}

// CreateMemoryWatch validates the request, persists the watch and (outside
// tests) starts its background loop.
func (s *Service) CreateMemoryWatch(caseID string, req MemoryWatchRequest) (store.MemoryWatch, error) {
	if _, err := s.requireEvidenceMutable(caseID); err != nil {
		return store.MemoryWatch{}, err
	}
	path := strings.TrimSpace(req.Path)
	if path == "" {
		return store.MemoryWatch{}, badWatchRequest("path is required: the memory image to watch")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return store.MemoryWatch{}, badWatchRequest("path is not usable: %v", err)
	}
	resolved, err := s.checkServerPath(abs)
	switch {
	case err == nil:
		abs = resolved
	case errors.Is(err, ErrEvidencePathNotFound):
		// The writer may not have created the file yet, which is the
		// normal case for this feature. When evidence roots are
		// configured, the lexical path must still sit inside one; the
		// actual read is re-checked once the file exists.
		if len(s.pathPolicy.roots) > 0 {
			allowed := false
			for _, root := range s.pathPolicy.roots {
				if pathWithin(abs, root) {
					allowed = true
					break
				}
			}
			if !allowed {
				return store.MemoryWatch{}, fmt.Errorf("%w: %s is outside the configured evidence roots", ErrServerPathRefused, abs)
			}
		}
	default:
		return store.MemoryWatch{}, err
	}
	if info, statErr := os.Stat(abs); statErr == nil && info.IsDir() {
		return store.MemoryWatch{}, badWatchRequest("%s is a directory; a memory image is a regular file", abs)
	}

	sha, err := normalizeExpectedHash("expected_sha256", req.ExpectedSHA256, 64)
	if err != nil {
		return store.MemoryWatch{}, err
	}
	md5sum, err := normalizeExpectedHash("expected_md5", req.ExpectedMD5, 32)
	if err != nil {
		return store.MemoryWatch{}, err
	}
	sha1sum, err := normalizeExpectedHash("expected_sha1", req.ExpectedSHA1, 40)
	if err != nil {
		return store.MemoryWatch{}, err
	}
	if req.StableMinutes < 0 {
		return store.MemoryWatch{}, badWatchRequest("stable_minutes cannot be negative")
	}
	if req.StableMinutes > 7*24*60 {
		return store.MemoryWatch{}, badWatchRequest("stable_minutes is at most 10080 (one week)")
	}
	autoAnalyze := true
	if req.AutoAnalyze != nil {
		autoAnalyze = *req.AutoAnalyze
	}

	if existing, found, err := s.store.FindUnfinishedMemoryWatchByPath(caseID, abs); err != nil {
		return store.MemoryWatch{}, err
	} else if found {
		return store.MemoryWatch{}, fmt.Errorf("%w: watch %s is still %s for %s", ErrMemoryWatchExists, existing.ID, existing.Phase, abs)
	}

	now := s.memoryWatch.now().UTC()
	w := store.MemoryWatch{
		ID: uuid.NewString(), CaseID: caseID, Path: abs,
		ExpectedSHA256: sha, ExpectedMD5: md5sum, ExpectedSHA1: sha1sum,
		StableMinutes: req.StableMinutes, AutoAnalyze: autoAnalyze, AnalyzeOnMismatch: req.AnalyzeOnMismatch,
		Phase:     memoryWatchPhaseWaiting,
		Message:   "waiting for the writer: the file is considered finished only when its size, modification time and allocated blocks stop changing",
		CreatedAt: now, UpdatedAt: now,
	}
	if err := s.store.CreateMemoryWatch(w); err != nil {
		return store.MemoryWatch{}, fmt.Errorf("recording the memory watch: %w", err)
	}
	s.audit(caseID, "memory_watch.created", model.TargetCollection, w.ID,
		fmt.Sprintf("memory watch created for %q; stable window %d minute(s), auto_analyze=%v, expected SHA-256 %q", abs, w.StableMinutes, w.AutoAnalyze, w.ExpectedSHA256))
	s.startMemoryWatchLoop(w.ID)
	return w, nil
}

func normalizeExpectedHash(field, value string, hexLen int) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return "", nil
	}
	if len(v) != hexLen {
		return "", badWatchRequest("%s must be %d hex characters (got %d)", field, hexLen, len(v))
	}
	if _, err := hex.DecodeString(v); err != nil {
		return "", badWatchRequest("%s is not hexadecimal", field)
	}
	return v, nil
}

// MemoryWatches lists a case's watches, oldest first.
func (s *Service) MemoryWatches(caseID string) ([]store.MemoryWatch, error) {
	if _, err := s.GetCase(caseID); err != nil {
		return nil, err
	}
	return s.store.ListMemoryWatches(caseID)
}

// MemoryWatch returns one watch belonging to the case.
func (s *Service) MemoryWatch(caseID, watchID string) (store.MemoryWatch, error) {
	w, found, err := s.store.GetMemoryWatch(watchID)
	if err != nil {
		return store.MemoryWatch{}, err
	}
	if !found || w.CaseID != caseID {
		return store.MemoryWatch{}, store.ErrNoteNotFound
	}
	return w, nil
}

// CancelMemoryWatch stops a watch and its running loop.
func (s *Service) CancelMemoryWatch(caseID, watchID string) (store.MemoryWatch, error) {
	w, err := s.MemoryWatch(caseID, watchID)
	if err != nil {
		return store.MemoryWatch{}, err
	}
	now := s.memoryWatch.now().UTC()
	if _, err := s.store.CancelMemoryWatch(watchID, now); err != nil {
		return store.MemoryWatch{}, err
	}
	// A running import belongs to this watch: stop it too, or "cancel"
	// would leave the very work it was asked to stop running.
	if w.ImportJobID != "" {
		_, _ = s.CancelImport(caseID, w.ImportJobID)
	}
	s.memoryWatch.mu.Lock()
	if cancel, ok := s.memoryWatch.running[watchID]; ok {
		cancel()
	}
	s.memoryWatch.mu.Unlock()
	s.audit(caseID, "memory_watch.cancelled", model.TargetCollection, watchID,
		fmt.Sprintf("memory watch for %q cancelled by the analyst", w.Path))
	return s.MemoryWatch(caseID, watchID)
}

// ResumeMemoryWatches starts a loop for every watch whose work is unfinished.
// It is called once at server startup, before requests are served, and is
// what makes a reboot continue the watch instead of forgetting it.
func (s *Service) ResumeMemoryWatches(ctx context.Context) (int, error) {
	watches, err := s.store.ListResumableMemoryWatches()
	if err != nil {
		return 0, err
	}
	for _, w := range watches {
		s.startMemoryWatchLoop(w.ID)
	}
	return len(watches), nil
}

func (s *Service) startMemoryWatchLoop(watchID string) {
	rt := s.memoryWatch
	if rt.manual {
		return
	}
	rt.mu.Lock()
	if _, running := rt.running[watchID]; running {
		rt.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	rt.running[watchID] = cancel
	rt.mu.Unlock()

	go func() {
		defer func() {
			rt.mu.Lock()
			delete(rt.running, watchID)
			rt.mu.Unlock()
			cancel()
		}()
		for {
			// A step error is a store failure, not a business outcome: keep
			// the watch alive and retry on the next tick rather than
			// abandoning it until the next server start.
			_ = s.memoryWatchStep(ctx, watchID)
			w, found, err := s.store.GetMemoryWatch(watchID)
			if err == nil && (!found || memoryWatchTerminal(w)) {
				return
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(rt.interval):
			}
		}
	}()
}

// memoryWatchTerminal reports whether a watch has no further work. The hash
// phases are terminal exactly when the flags say the next step was not asked
// for; everything else terminal is self-evident.
func memoryWatchTerminal(w store.MemoryWatch) bool {
	switch w.Phase {
	case memoryWatchPhaseDone, memoryWatchPhaseFailed, memoryWatchPhaseCancelled:
		return true
	case memoryWatchPhaseHashMismatch:
		return !(w.AutoAnalyze && w.AnalyzeOnMismatch)
	case memoryWatchPhaseHashVerified, memoryWatchPhaseHashUnverified:
		return !w.AutoAnalyze
	}
	return false
}

// memoryWatchStep advances one watch by one observation. It is the whole
// state machine; the loop merely calls it, and tests call it directly.
func (s *Service) memoryWatchStep(ctx context.Context, watchID string) error {
	w, found, err := s.store.GetMemoryWatch(watchID)
	if err != nil {
		return err
	}
	if !found || memoryWatchTerminal(w) {
		return nil
	}
	// A watch whose case was deleted is a fact worth recording, not a
	// reason to keep polling forever.
	if _, err := s.store.GetCase(w.CaseID); err != nil {
		return s.failWatch(w, "the case this watch belongs to no longer exists", nil)
	}

	switch w.Phase {
	case memoryWatchPhaseWaiting, memoryWatchPhaseStableCheck:
		return s.observeMemoryWatch(ctx, w)
	case memoryWatchPhaseHashing:
		return s.hashWatchedImage(ctx, w)
	case memoryWatchPhaseHashVerified, memoryWatchPhaseHashMismatch, memoryWatchPhaseHashUnverified:
		return s.continueWatchedHash(ctx, w)
	case memoryWatchPhaseImporting, memoryWatchPhaseAnalyzing:
		return s.continueMemoryImport(ctx, w)
	default:
		return s.failWatch(w, "the watch is in an unknown phase ("+w.Phase+")", nil)
	}
}

// observeMemoryWatch implements the stability rule. Nothing is read from the
// file here beyond stat and a read-only open when the window has elapsed.
func (s *Service) observeMemoryWatch(ctx context.Context, w store.MemoryWatch) error {
	rt := s.memoryWatch
	now := rt.now().UTC()
	stamp, err := rt.stat(w.Path)
	if err != nil {
		return s.resetWatchStability(w, watchFileStamp{}, now,
			"the file is not readable yet ("+err.Error()+"); waiting for the writer")
	}
	if w.LastMTimeUnixNano == 0 {
		// The first observation starts the window. The phase is
		// stable_check, not waiting_for_writer: nothing has been seen to
		// move yet, and the window is what decides.
		w.LastSize, w.LastMTimeUnixNano, w.LastBlocks = stamp.size, stamp.mtime.UnixNano(), stamp.blocks
		w.StableSince = &now
		w.Phase = memoryWatchPhaseStableCheck
		w.Message = fmt.Sprintf("first observation recorded; waiting for the %d-minute stable window to elapse", w.StableMinutes)
		w.UpdatedAt = now
		return s.store.UpdateMemoryWatch(w)
	}
	if !sameWatchStamp(watchFileStamp{
		size: w.LastSize, mtime: time.Unix(0, w.LastMTimeUnixNano), blocks: w.LastBlocks,
	}, stamp) {
		what := "the file changed"
		switch {
		case w.LastSize != stamp.size:
			what = fmt.Sprintf("the file is still growing (%d -> %d bytes)", w.LastSize, stamp.size)
		case w.LastBlocks != stamp.blocks:
			what = fmt.Sprintf("allocated blocks are still changing (%d -> %d)", w.LastBlocks, stamp.blocks)
		case !time.Unix(0, w.LastMTimeUnixNano).Equal(stamp.mtime):
			what = "the modification time moved"
		}
		return s.resetWatchStability(w, stamp, now, what+"; the stable window starts again")
	}

	// The triple is unchanged. The first unchanged observation starts the
	// window; only a LATER observation can satisfy it, so a zero-minute
	// window still means "unchanged across two polls".
	if w.StableSince == nil {
		w.StableSince = &now
		w.Phase = memoryWatchPhaseStableCheck
		w.Message = fmt.Sprintf("unchanged; waiting for the %d-minute stable window to elapse", w.StableMinutes)
		w.UpdatedAt = now
		return s.store.UpdateMemoryWatch(w)
	}
	stableFor := now.Sub(*w.StableSince)
	if stableFor < time.Duration(w.StableMinutes)*time.Minute {
		w.Phase = memoryWatchPhaseStableCheck
		w.Message = fmt.Sprintf("unchanged for %s of the required %d minute(s)", stableFor.Round(time.Second), w.StableMinutes)
		w.UpdatedAt = now
		return s.store.UpdateMemoryWatch(w)
	}

	// The window elapsed. The file must also be openable read-only; opening
	// and closing is the whole check -- no byte is read. For an archive
	// this also parses the header, so a still-growing volume cannot look
	// like a finished archive.
	img, err := memory.OpenImage(w.Path)
	if err != nil {
		w.Phase = memoryWatchPhaseStableCheck
		w.Message = "the file cannot be opened read-only yet (" + err.Error() + "); not treating it as finished"
		w.UpdatedAt = now
		return s.store.UpdateMemoryWatch(w)
	}
	_ = img.Close()

	w.Phase = memoryWatchPhaseHashing
	w.BytesRead, w.BytesTotal = 0, stamp.size
	w.Message = "the file is stable and readable; reading it once for SHA-256/SHA-512, the data map, and MD5/SHA-1 when an expected value was supplied"
	w.UpdatedAt = now
	if err := s.store.UpdateMemoryWatch(w); err != nil {
		return err
	}
	return s.hashWatchedImage(ctx, w)
}

// statWatchTarget observes what the stability rule needs for an image path:
// a plain file, or every volume of a split archive. For an archive the stamp
// is the sum of the volumes' sizes and allocated blocks, and the newest
// mtime, so a volume that is still being written keeps the watch waiting --
// and a gap in the numbering is an error rather than a finished archive.
//
// It deliberately does not read the 7z header: a growing archive's header is
// written at its end, so an unreadable header here would say "not finished"
// about a file that is simply still arriving. OpenImage is the gate at hash
// time, and it does check the header against the volumes' sizes.
func statWatchTarget(path string) (watchFileStamp, error) {
	if !memory.LooksLikeArchive(path) {
		return statWatchFile(path)
	}
	paths, err := sevenzip.VolumePaths(path)
	if err != nil {
		return watchFileStamp{}, err
	}
	var out watchFileStamp
	for _, p := range paths {
		st, err := statWatchFile(p)
		if err != nil {
			return watchFileStamp{}, err
		}
		out.size += st.size
		out.blocks += st.blocks
		if st.mtime.After(out.mtime) {
			out.mtime = st.mtime
		}
	}
	return out, nil
}

func (s *Service) resetWatchStability(w store.MemoryWatch, stamp watchFileStamp, now time.Time, message string) error {
	w.Phase = memoryWatchPhaseWaiting
	w.Message = message
	if stamp.mtime.IsZero() {
		// Nothing could be observed (the file is unreadable), so the
		// window cannot have started.
		w.StableSince = nil
	} else {
		w.LastSize, w.LastMTimeUnixNano, w.LastBlocks = stamp.size, stamp.mtime.UnixNano(), stamp.blocks
		w.StableSince = &now
	}
	w.UpdatedAt = now
	return s.store.UpdateMemoryWatch(w)
}

// watchDigests is what one sequential read produced.
type watchDigests struct {
	sha256, sha512, md5, sha1 string
}

var errWatchFileChangedDuringHash = errors.New("the watched file changed while it was being hashed")

// hashWatchedImage runs the one sequential pass and then the existing catalog
// path. The hash is computed exactly once: memory.Scan is the same function
// beginMemoryScan uses, and catalogMemoryImage receives its finished result
// instead of scanning again.
func (s *Service) hashWatchedImage(ctx context.Context, w store.MemoryWatch) error {
	rt := s.memoryWatch
	// Re-apply the server path policy NOW, when the file exists. A roots
	// policy resolves symlinks; doing this only at creation would let a
	// link swapped in later redirect the read outside the permitted
	// folders.
	if resolved, err := s.checkServerPath(w.Path); err != nil {
		return s.failWatch(w, "the evidence path policy refuses this path now", err)
	} else if resolved != w.Path {
		w.Path = resolved
		w.UpdatedAt = rt.now().UTC()
		if err := s.store.UpdateMemoryWatch(w); err != nil {
			return err
		}
	}
	stamp, err := rt.stat(w.Path)
	if err != nil {
		return s.resetWatchStability(w, watchFileStamp{}, rt.now().UTC(),
			"the file became unreadable before hashing ("+err.Error()+"); waiting for the writer")
	}
	if !sameWatchStamp(watchFileStamp{
		size: w.LastSize, mtime: time.Unix(0, w.LastMTimeUnixNano), blocks: w.LastBlocks,
	}, stamp) {
		return s.resetWatchStability(w, stamp, rt.now().UTC(),
			"the file changed after the stable window; the stable window starts again")
	}

	img, err := memory.OpenImage(w.Path)
	if err != nil {
		return s.resetWatchStability(w, stamp, rt.now().UTC(),
			"the file cannot be opened read-only ("+err.Error()+"); waiting for the writer")
	}
	defer img.Close()
	if img.TotalBytes != w.LastSize {
		return s.resetWatchStability(w, stamp, rt.now().UTC(),
			"the file size changed after the stable window; the stable window starts again")
	}

	hMD5, hSHA1 := md5.New(), sha1.New()
	lastProgress := rt.now()
	cov, scanErr := memory.ScanImage(ctx, img, memory.DefaultGranularity, func(read, total int64) {
		if now := rt.now(); now.Sub(lastProgress) >= 5*time.Second {
			lastProgress = now
			_ = s.store.UpdateMemoryWatchProgress(w.ID, read, total, now.UTC())
		}
	}, io.MultiWriter(hMD5, hSHA1))
	if scanErr != nil {
		if ctx.Err() != nil {
			// Shutdown or analyst cancellation: leave the phase as it
			// is. A restart rehashes; a cancellation is already
			// terminal in the database and this cannot overwrite it.
			return nil
		}
		return s.resetWatchStability(w, watchFileStamp{}, rt.now().UTC(),
			"reading the image failed ("+scanErr.Error()+"); the stable window starts again")
	}

	// The bytes that were read must still be the bytes the file holds. A
	// growth during the pass means the hash is of a prefix and the file is
	// still being written.
	after, statErr := rt.stat(w.Path)
	if statErr != nil || !sameWatchStamp(stamp, after) {
		return s.resetWatchStability(w, after, rt.now().UTC(),
			"the file changed while it was being hashed; the hash was discarded and the stable window starts again")
	}

	dig := watchDigests{
		sha256: cov.SHA256, sha512: cov.SHA512,
		md5: hex.EncodeToString(hMD5.Sum(nil)), sha1: hex.EncodeToString(hSHA1.Sum(nil)),
	}
	w.ObservedSHA256, w.ObservedMD5, w.ObservedSHA1 = dig.sha256, dig.md5, dig.sha1
	w.BytesRead, w.BytesTotal = img.Size, img.Size
	w.HashStatus = compareWatchHashes(w, dig)

	if w.HashStatus == memoryWatchHashMismatch && !w.AnalyzeOnMismatch {
		w.Phase = memoryWatchPhaseHashMismatch
		w.Message = "the image does not match the expected hash (expected " + expectedWatchHashes(w) + "; observed " + observedWatchHashes(w) + "); it was NOT ingested or analysed"
		w.UpdatedAt = rt.now().UTC()
		return s.store.UpdateMemoryWatch(w)
	}

	collectionID, sourceFileID, err := s.catalogWatchedImage(w, cov)
	if err != nil {
		return s.failWatch(w, "ingesting the stable image failed", err)
	}
	w.CollectionID, w.SourceFileID = collectionID, sourceFileID

	switch w.HashStatus {
	case memoryWatchHashVerified:
		w.Phase = memoryWatchPhaseHashVerified
		w.Message = "SHA-256 verified against the expected value; the image is catalogued"
	case memoryWatchHashUnverified:
		w.Phase = memoryWatchPhaseHashUnverified
		w.Message = "no expected hash was supplied; the image is catalogued with its observed hashes and an unverified label"
	case memoryWatchHashMismatch:
		w.Phase = memoryWatchPhaseHashMismatch
		w.Message = "the image does not match the expected hash; it is analysed only because analyze_on_mismatch was set, and every result is labelled"
	}
	w.UpdatedAt = rt.now().UTC()
	if err := s.store.UpdateMemoryWatch(w); err != nil {
		return err
	}
	if !w.AutoAnalyze {
		w.Message += "; automatic import and analysis were not requested"
		w.UpdatedAt = rt.now().UTC()
		return s.store.UpdateMemoryWatch(w)
	}
	if w.HashStatus == memoryWatchHashMismatch && !w.AnalyzeOnMismatch {
		return nil
	}

	w.Phase = memoryWatchPhaseImporting
	w.Message = "importing the memory analysis"
	w.UpdatedAt = rt.now().UTC()
	if err := s.store.UpdateMemoryWatch(w); err != nil {
		return err
	}
	return s.continueMemoryImport(ctx, w)
}

// expectedWatchHashes lists the expectations the analyst actually supplied.
func expectedWatchHashes(w store.MemoryWatch) string {
	parts := make([]string, 0, 3)
	if w.ExpectedSHA256 != "" {
		parts = append(parts, "SHA-256 "+w.ExpectedSHA256)
	}
	if w.ExpectedMD5 != "" {
		parts = append(parts, "MD5 "+w.ExpectedMD5)
	}
	if w.ExpectedSHA1 != "" {
		parts = append(parts, "SHA-1 "+w.ExpectedSHA1)
	}
	if len(parts) == 0 {
		return "nothing"
	}
	return strings.Join(parts, ", ")
}

// observedWatchHashes lists the hashes the one pass measured.
func observedWatchHashes(w store.MemoryWatch) string {
	return "SHA-256 " + w.ObservedSHA256 + ", MD5 " + w.ObservedMD5 + ", SHA-1 " + w.ObservedSHA1
}

func compareWatchHashes(w store.MemoryWatch, dig watchDigests) string {
	if w.ExpectedSHA256 == "" && w.ExpectedMD5 == "" && w.ExpectedSHA1 == "" {
		return memoryWatchHashUnverified
	}
	if w.ExpectedSHA256 != "" && !strings.EqualFold(strings.TrimSpace(w.ExpectedSHA256), dig.sha256) {
		return memoryWatchHashMismatch
	}
	if w.ExpectedMD5 != "" && !strings.EqualFold(strings.TrimSpace(w.ExpectedMD5), dig.md5) {
		return memoryWatchHashMismatch
	}
	if w.ExpectedSHA1 != "" && !strings.EqualFold(strings.TrimSpace(w.ExpectedSHA1), dig.sha1) {
		return memoryWatchHashMismatch
	}
	return memoryWatchHashVerified
}

// catalogWatchedImage records the image through the existing memory catalog
// path. It adopts an existing collection with the same hash instead of
// failing on a duplicate: a crash between the commit and the watch-row update
// must not turn a successful ingest into an error.
func (s *Service) catalogWatchedImage(w store.MemoryWatch, cov memory.Coverage) (string, string, error) {
	if dup, found, err := s.store.FindCollectionByHash(w.CaseID, cov.SHA256); err != nil {
		return "", "", err
	} else if found {
		sf, err := s.memoryAnalysisSourceFile(dup.ID)
		if err != nil {
			return "", "", err
		}
		return dup.ID, sf.ID, nil
	}

	collectionID := uuid.NewString()
	collection := model.Collection{
		ID: collectionID, CaseID: w.CaseID, CreatedAt: s.memoryWatch.now().UTC(),
		SourceType: model.SourceTypeMemoryImage, ArchiveHash: cov.SHA256, IntegritySHA512: cov.SHA512,
		OriginalFilename:  w.Path,
		EvidenceDirectory: s.files.EvidenceDir(w.CaseID, collectionID),
		IngestionStatus:   model.CollectionStatusPending,
	}
	if err := s.files.EnsureCollectionDir(w.CaseID, collectionID); err != nil {
		return "", "", fmt.Errorf("preparing collection storage: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = s.files.RemoveCollectionDir(w.CaseID, collectionID)
		}
	}()
	scan := completedMemoryScan(w.CaseID, collectionID, w.Path, cov)
	res, _, err := s.catalogMemoryImage(w.CaseID, collection, w.Path, scan)
	if err != nil {
		return "", "", err
	}
	sf, err := s.memoryAnalysisSourceFile(res.Collection.ID)
	if err != nil {
		return "", "", err
	}
	committed = true
	s.audit(w.CaseID, model.AuditEvidenceDiscovered, model.TargetCollection, res.Collection.ID,
		fmt.Sprintf("memory image discovered by watch from %q: %s of %s holds data in %d extent(s), SHA-256 %s",
			w.Path, humanData(cov.DataBytes), humanData(cov.Size), len(cov.Extents), cov.SHA256))
	s.labelWatchedReport(w, res.Collection.ID)
	return res.Collection.ID, sf.ID, nil
}

// completedMemoryScan presents a finished one-pass result to the existing
// catalog function. catalogMemoryImage only re-reads when the scan is still
// running; a closed done channel and a stored Coverage mean "use this".
func completedMemoryScan(caseID, collectionID, path string, cov memory.Coverage) *memScan {
	job := &memoryScanJob{}
	job.p = MemoryScanProgress{
		ImportProgress: ImportProgress{
			JobID: collectionID, CaseID: caseID, CollectionID: collectionID,
			Phase: PhaseComplete, StartedAt: time.Now().UTC(), Done: true, Percent: 100,
		},
		Path: path, BytesRead: cov.Size, BytesTotal: cov.Size,
	}
	m := &memScan{job: job, image: path, size: cov.Size, done: make(chan struct{})}
	m.cov = cov
	close(m.done)
	return m
}

func (s *Service) memoryAnalysisSourceFile(collectionID string) (model.SourceFile, error) {
	files, err := s.store.ListSourceFilesByCollection(collectionID)
	if err != nil {
		return model.SourceFile{}, err
	}
	for _, sf := range files {
		if sf.ArtifactType == model.ArtifactMemoryAnalysis {
			return sf, nil
		}
	}
	return model.SourceFile{}, fmt.Errorf("collection %s has no memory-analysis source file", collectionID)
}

// labelWatchedReport states the hash outcome on the collection's own record:
// the card, the report and later readers all see it there.
func (s *Service) labelWatchedReport(w store.MemoryWatch, collectionID string) {
	rep, ok := s.loadMemoryReport(w.CaseID, collectionID)
	if !ok {
		return
	}
	if rep.Info == nil {
		rep.Info = map[string]string{}
	}
	rep.Info["hash_status"] = w.HashStatus
	rep.Info["observed_sha256"] = w.ObservedSHA256
	if w.ExpectedSHA256 != "" {
		rep.Info["expected_sha256"] = w.ExpectedSHA256
	}
	var note string
	switch w.HashStatus {
	case memoryWatchHashMismatch:
		note = "the image does not match the expected hash (expected " + expectedWatchHashes(w) + "; observed " + observedWatchHashes(w) + "). Every result from this collection describes bytes that do NOT match the expected evidence."
	case memoryWatchHashUnverified:
		note = "no expected hash was supplied, so the image's identity was not checked against an acquisition record; the observed hashes are " + observedWatchHashes(w) + "."
	}
	if note != "" && !containsString(rep.Notes, note) {
		rep.Notes = append(rep.Notes, note)
	}
	_ = s.writeMemoryReport(w.CaseID, collectionID, rep)
}

// continueWatchedHash is the restart path for a watch that was persisted in
// one of the hash-decision phases. If its collection is missing, the ingest
// did not finish and the hash is recomputed (idempotently); otherwise the
// import continues.
func (s *Service) continueWatchedHash(ctx context.Context, w store.MemoryWatch) error {
	if w.CollectionID == "" {
		w.Phase = memoryWatchPhaseHashing
		w.UpdatedAt = s.memoryWatch.now().UTC()
		if err := s.store.UpdateMemoryWatch(w); err != nil {
			return err
		}
		return s.hashWatchedImage(ctx, w)
	}
	return s.continueMemoryImport(ctx, w)
}

// continueMemoryImport drives the existing background import (which analyses
// a memory collection as part of the import) and mirrors its phase onto the
// watch, so "importing" and "analyzing" are visible while they happen.
func (s *Service) continueMemoryImport(ctx context.Context, w store.MemoryWatch) error {
	rt := s.memoryWatch
	if w.CollectionID == "" {
		w.Phase = memoryWatchPhaseHashing
		w.UpdatedAt = rt.now().UTC()
		if err := s.store.UpdateMemoryWatch(w); err != nil {
			return err
		}
		return s.hashWatchedImage(ctx, w)
	}
	sf, err := s.memoryAnalysisSourceFile(w.CollectionID)
	if err != nil {
		return s.failWatch(w, "the watched collection has no memory-analysis source", err)
	}
	switch sf.ImportStatus {
	case model.SourceFileImported:
		return s.finishWatchedAnalysis(ctx, w)
	case model.SourceFileFailed:
		return s.failWatch(w, "the memory analysis source failed to import", nil)
	}

	// A job id from a previous process is stale: jobs are in-memory only.
	if w.ImportJobID != "" {
		if _, err := s.ImportJob(w.CaseID, w.ImportJobID); err != nil {
			w.ImportJobID = ""
			if err := s.store.UpdateMemoryWatch(w); err != nil {
				return err
			}
		}
	}
	if w.ImportJobID == "" {
		jobID, err := s.StartImport(w.CaseID, w.CollectionID, []string{sf.ID})
		if err != nil {
			if errors.Is(err, ErrImportInProgress) {
				s.jobs.mu.Lock()
				jobID = s.jobs.active[w.CollectionID]
				s.jobs.mu.Unlock()
			} else {
				return s.failWatch(w, "starting the memory import failed", err)
			}
		}
		w.ImportJobID = jobID
	}
	if w.Phase != memoryWatchPhaseImporting {
		w.Phase = memoryWatchPhaseImporting
	}
	w.Message = "importing the memory analysis"
	w.UpdatedAt = rt.now().UTC()
	if err := s.store.UpdateMemoryWatch(w); err != nil {
		return err
	}
	if w.ImportJobID == "" {
		return nil // the next poll retries
	}

	for {
		p, err := s.ImportJob(w.CaseID, w.ImportJobID)
		if err != nil {
			// The job vanished (restart). Fall back to the source state
			// on the next step instead of looping here.
			w.ImportJobID = ""
			w.UpdatedAt = rt.now().UTC()
			return s.store.UpdateMemoryWatch(w)
		}
		if p.Phase == PhaseAnalyzing && w.Phase != memoryWatchPhaseAnalyzing {
			w.Phase = memoryWatchPhaseAnalyzing
			w.Message = "the import finished; analysing the case"
			w.UpdatedAt = rt.now().UTC()
			if err := s.store.UpdateMemoryWatch(w); err != nil {
				return err
			}
		}
		if p.Done {
			if p.Phase == PhaseFailed || p.Error != "" {
				var cause error
				if p.Error != "" {
					cause = errors.New(p.Error)
				}
				return s.failWatch(w, "the memory import failed", cause)
			}
			return s.finishWatchedAnalysis(ctx, w)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(rt.jobPoll):
		}
	}
}

// finishWatchedAnalysis records the terminal state and, for a mismatch or an
// unverified identity, labels every event the collection produced.
func (s *Service) finishWatchedAnalysis(ctx context.Context, w store.MemoryWatch) error {
	rt := s.memoryWatch
	if w.HashStatus == memoryWatchHashMismatch || w.HashStatus == memoryWatchHashUnverified {
		if _, err := s.store.LabelCollectionEvents(w.CollectionID, "hash_status", w.HashStatus); err != nil {
			return s.failWatch(w, "labelling the collection's events failed", err)
		}
	}
	if w.AutoAnalyze {
		caze, err := s.store.GetCase(w.CaseID)
		if err == nil && caze.Status != model.CaseStatusAnalyzed {
			w.Phase = memoryWatchPhaseAnalyzing
			w.Message = "analysing the case"
			w.UpdatedAt = rt.now().UTC()
			if err := s.store.UpdateMemoryWatch(w); err != nil {
				return err
			}
			if _, err := s.AnalyzeCase(w.CaseID); err != nil {
				return s.failWatch(w, "the automatic analysis failed", err)
			}
		}
	}
	w.Phase = memoryWatchPhaseDone
	switch w.HashStatus {
	case memoryWatchHashVerified:
		w.Message = "batch complete: hash verified, memory analysis imported and the case analysed"
	case memoryWatchHashUnverified:
		w.Message = "batch complete: no expected hash was supplied (unverified), memory analysis imported and the case analysed"
	case memoryWatchHashMismatch:
		w.Message = "batch complete: the image does NOT match the expected hash, but analyze_on_mismatch was set; every result is labelled with the mismatch"
	}
	w.UpdatedAt = rt.now().UTC()
	return s.store.UpdateMemoryWatch(w)
}

func (s *Service) failWatch(w store.MemoryWatch, message string, err error) error {
	if err != nil {
		message += ": " + err.Error()
	}
	w.Phase = memoryWatchPhaseFailed
	w.Message = message
	w.Error = message
	w.UpdatedAt = s.memoryWatch.now().UTC()
	return s.store.UpdateMemoryWatch(w)
}

// ---------- HTTP surface ----------

type memoryWatchCreateBody struct {
	Path              string `json:"path"`
	ExpectedSHA256    string `json:"expected_sha256"`
	ExpectedMD5       string `json:"expected_md5"`
	ExpectedSHA1      string `json:"expected_sha1"`
	StableMinutes     *int   `json:"stable_minutes"`
	AutoAnalyze       *bool  `json:"auto_analyze"`
	AnalyzeOnMismatch bool   `json:"analyze_on_mismatch"`
}

func (h *handlers) createMemoryWatch(w http.ResponseWriter, r *http.Request) {
	caseID := r.PathValue("id")
	var body memoryWatchCreateBody
	if !decodeJSON(w, r, &body) {
		return
	}
	stable := 30
	if body.StableMinutes != nil {
		stable = *body.StableMinutes
	}
	watch, err := h.as(r).CreateMemoryWatch(caseID, MemoryWatchRequest{
		Path: body.Path, ExpectedSHA256: body.ExpectedSHA256, ExpectedMD5: body.ExpectedMD5, ExpectedSHA1: body.ExpectedSHA1,
		StableMinutes: stable, AutoAnalyze: body.AutoAnalyze, AnalyzeOnMismatch: body.AnalyzeOnMismatch,
	})
	if h.memoryWatchFail(w, err) {
		return
	}
	writeJSON(w, http.StatusCreated, watch)
}

func (h *handlers) listMemoryWatches(w http.ResponseWriter, r *http.Request) {
	watches, err := h.as(r).MemoryWatches(r.PathValue("id"))
	if h.memoryWatchFail(w, err) {
		return
	}
	if watches == nil {
		watches = []store.MemoryWatch{}
	}
	writeJSON(w, http.StatusOK, watches)
}

func (h *handlers) getMemoryWatch(w http.ResponseWriter, r *http.Request) {
	watch, err := h.as(r).MemoryWatch(r.PathValue("id"), r.PathValue("watchID"))
	if h.memoryWatchFail(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, watch)
}

func (h *handlers) deleteMemoryWatch(w http.ResponseWriter, r *http.Request) {
	watch, err := h.as(r).CancelMemoryWatch(r.PathValue("id"), r.PathValue("watchID"))
	if h.memoryWatchFail(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, watch)
}

// memoryWatchFail maps this file's errors onto status codes; everything else
// keeps the API's existing classification.
func (h *handlers) memoryWatchFail(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var bad *memoryWatchBadRequest
	switch {
	case errors.As(err, &bad):
		writeError(w, http.StatusBadRequest, bad.Error())
	case errors.Is(err, ErrMemoryWatchExists):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrNoteNotFound):
		writeError(w, http.StatusNotFound, "memory watch not found")
	default:
		return h.fail(w, err)
	}
	return true
}

// memoryWatchScanEntry is one watch as GET /memory-scans presents it. The
// "kind" and "watch_id" fields let a reader tell a watch from a coverage pass
// without guessing at the shape.
type memoryWatchScanEntry struct {
	Kind    string `json:"kind"`
	WatchID string `json:"watch_id"`
	store.MemoryWatch
}

// memoryWatchCard is one active watch as GET /evidence presents it. It embeds
// a CollectionCard so every existing consumer keeps its shape, and adds the
// watch object the dashboard renders. It is NOT a collection: no row exists
// for it, exactly like pending_scan.
type memoryWatchCard struct {
	CollectionCard
	MemoryWatch *store.MemoryWatch `json:"memory_watch"`
}

// attachMemoryWatchCards appends one card per active watch. Terminal watches
// stay on GET /memory-watch (they are history, not pending work) and are not
// repeated in the evidence list forever.
func (s *Service) attachMemoryWatchCards(caseID string, cards []CollectionCard) ([]any, error) {
	out := make([]any, 0, len(cards)+1)
	for _, card := range cards {
		out = append(out, card)
	}
	watches, err := s.store.ListMemoryWatches(caseID)
	if err != nil {
		return nil, err
	}
	for i := range watches {
		w := watches[i]
		if memoryWatchTerminal(w) {
			continue
		}
		out = append(out, memoryWatchCard{
			CollectionCard: CollectionCard{Collection: model.Collection{
				ID: "watch:" + w.ID, CaseID: w.CaseID, CreatedAt: w.CreatedAt,
				SourceType: model.SourceTypeMemoryImage, OriginalFilename: w.Path,
				IngestionStatus: model.CollectionStatusPending,
			}},
			MemoryWatch: &w,
		})
	}
	return out, nil
}

// memoryScansWithWatches is the memory-scans surface: the process's live
// coverage passes, followed by the durable watches. The scan entries are
// passed through unchanged, so every existing consumer keeps its shape.
//
// The scan half is still memory-only and answers while an image is being
// read. The watch half reads the database, because watch state is durable by
// design; on a server whose single SQLite connection is held by a running
// import, that read waits like every other query does. The memory-watch
// endpoint and the evidence list are the same trade.
func (h *handlers) memoryScansWithWatches(w http.ResponseWriter, r *http.Request) {
	caseID := r.PathValue("id")
	svc := h.as(r)
	out := make([]any, 0)
	for _, scan := range svc.MemoryScans(caseID) {
		out = append(out, scan)
	}
	if watches, err := svc.MemoryWatches(caseID); err == nil {
		for _, watch := range watches {
			out = append(out, memoryWatchScanEntry{Kind: "memory_watch", WatchID: watch.ID, MemoryWatch: watch})
		}
	}
	writeJSON(w, http.StatusOK, out)
}
