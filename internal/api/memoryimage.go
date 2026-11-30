package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/memory"
	"tracefall/internal/memory/sevenzip"
	"tracefall/internal/model"
	"tracefall/internal/parsers/volatility"
	"tracefall/internal/report"
	"tracefall/internal/store"
)

// Memory images (roadmap item 4).
//
//	image file  -> sniff (magic or memory-style extension)
//	discovery   -> ONE sequential pass: hash + map of the data extents
//	               -> Volatility 3 identifies the OS (windows.info), in a sandbox
//	               -> or, when Volatility is absent or cannot match symbols,
//	                  recorded as native_only
//	catalog     -> ONE entry, memory/volatility-analysis.json
//	import      -> the plugin set and/or the native scanner run, output is
//	               saved, and the volatility parser turns it into events
//	detect, correlate, report: unmodified
//
// The analysis is one file on purpose (see internal/parsers/volatility): the
// events join across plugins, and a join across separately imported files
// would depend on extraction order.
//
// The SHA-256 recorded on the catalog entry is of the extracted analysis
// JSON, which is Volatility's output, not the image. The image's own hash is
// the collection's ArchiveHash.
//
// # Why discovery does not refuse an unanalysable image any more
//
// A memory image that Volatility cannot match to a kernel symbol table is
// still evidence: its bytes, its strings and its embedded structures are
// there whether or not a symbol table is installed. Refusing it (the
// previous behaviour: ErrSymbols surfaced as HTTP 422 and nothing was
// recorded) threw away the only copy of that evidence Tracefall had
// catalogued. Discovery now records the collection with
// analysis_mode=native_only and the reason, so the image can be scanned by
// Tracefall's own scanner and re-analysed later once symbols are available.
//
// # Why the coverage pass is a job
//
// Hashing a multi-TB image at the ~100 MB/s an evidence share delivers takes
// hours. That pass is unavoidable -- duplicate detection needs the hash --
// but it must not run inside the HTTP request that asked for discovery.
// Discovery therefore starts it as a background job, waits a short, fixed
// grace period for small images (the common case: a 2 GiB dump finishes
// inside it and the request answers with the final hash), and otherwise
// returns the collection as pending while the job keeps reporting bytes
// read. See beginMemoryScan and MemoryScanProgress.

// ErrMemoryNotConfigured means no Volatility runner is set up. It no longer
// stops a memory image from being catalogued (see analysis_mode), but is
// still returned by callers that specifically require Volatility.
var ErrMemoryNotConfigured = errors.New("memory analysis is not configured: set TRACEFALL_VOLATILITY to the path of the Volatility 3 `vol` executable (see docs/memory-analysis.md)")

const memoryAnalysisPath = "memory/" + "volatility-analysis.json"

// memoryExtentsName is the per-collection extent map: which byte ranges of
// the image hold data. It lives beside memory.json in the collection's own
// directory, never inside the evidence directory, so it can never be
// mistaken for evidence.
const (
	memoryExtentsName   = "memory-extents.json"
	memoryExtentsSchema = "tracefall.memory-extents/1"
)

// memoryCoverageParser names the code that produced the coverage event and
// any event the API layer normalises on a scanner's behalf.
const memoryCoverageParser = "memory_coverage@1"

// How the image was analysed. These strings are recorded in memory.json and
// carried on the coverage event, so a reader of either can tell what ran.
const (
	memoryModeVolatility = "volatility"
	memoryModeNativeOnly = "native_only"
	memoryModeBoth       = "volatility+native"
)

// memoryScanGrace is how long a discovery request waits for the coverage
// pass before answering "pending" and letting it finish in the background.
// It is a variable so tests can drop it to zero instead of timing a real
// multi-gigabyte read.
var memoryScanGrace = 2 * time.Second

// maxNativeEvents bounds how many events one scanner may contribute to an
// import. The scanner caps itself too (see NativeReport.Capped); this is the
// API layer's own bound, because a scanner is code that can be added later
// and an unbounded emit would be an unbounded import.
const maxNativeEvents = 100_000

// nativeScanner is the registered native scanner, if any.
//
// It is a package-level value rather than a Service field because Service is
// defined in service.go, which this change does not own (see the ownership
// note in REPORT_ID.md). It is set once at startup, before requests are
// served, and read-only afterwards -- the same contract SetMemoryRunner has.
var (
	nativeScannerMu sync.RWMutex
	nativeScanner   memory.NativeScanner
)

// SetMemoryRunner enables memory analysis. Call it before the service
// starts handling requests.
func (s *Service) SetMemoryRunner(r *memory.Runner) { s.mem = r }

// SetNativeScanner registers the native memory scanner. With one registered,
// every memory import is scanned natively -- in addition to Volatility when
// that ran, instead of it when it did not. Without one, an import still
// records the image's coverage (memory_image_coverage) and says in the
// report that no native scanner was configured.
func (s *Service) SetNativeScanner(n memory.NativeScanner) {
	nativeScannerMu.Lock()
	nativeScanner = n
	nativeScannerMu.Unlock()
}

func registeredNativeScanner() memory.NativeScanner {
	nativeScannerMu.RLock()
	defer nativeScannerMu.RUnlock()
	return nativeScanner
}

// NativeScannerName returns the registered native scanner's name, or "" when
// none is registered.
//
// The server logs it at startup, and it is how a test can tell that the
// production construction path (cmd/tracefall.newServerService) really
// registered a scanner rather than merely compiling against the setter.
func (s *Service) NativeScannerName() string {
	if sc := registeredNativeScanner(); sc != nil {
		return sc.Name()
	}
	return ""
}

// MemoryCardSummary is the memory-analysis part of one collection card in the
// evidence list. It states what the image's coverage pass measured, how the
// image was analysed, and -- while this process is still reading it -- how far
// the pass has got. Every number is either measured by the coverage pass or
// omitted; nothing here is estimated.
type MemoryCardSummary struct {
	SizeBytes   int64   `json:"size_bytes"`
	DataBytes   int64   `json:"data_bytes"`
	ZeroBytes   int64   `json:"zero_bytes"`
	ZeroRatio   float64 `json:"zero_ratio"`
	Granularity int64   `json:"granularity"`
	ExtentCount int     `json:"extent_count"`
	LastDataEnd int64   `json:"last_data_end"`
	// ScanStatus is the coverage pass's own status: complete, pending or
	// failed, or "scanning" while a job in this process is still reading.
	ScanStatus string `json:"scan_status"`
	// BytesRead/BytesTotal/Percent are the live pass's progress. They are
	// zero when this process did not start the pass (after a restart, the
	// durable record is ScanStatus in memory.json).
	BytesRead  int64 `json:"bytes_read"`
	BytesTotal int64 `json:"bytes_total"`
	Percent    int   `json:"percent"`
	// NativeScanner and NativeEvents say what the native pass was and what
	// it found. NativeEvents counts what the scanner emitted (the memory
	// report's per-type counts), not what survived event deduplication.
	NativeScanner string `json:"native_scanner,omitempty"`
	NativeEvents  int    `json:"native_events"`
}

// CollectionCard is one collection as GET /cases/{id}/evidence returns it.
//
// It embeds model.Collection, so every field the dashboard already reads keeps
// its name and meaning; the memory fields are additive and omitted for
// collections that are not memory images. Exposing them on the LIST response
// (not only on the detail endpoint) is deliberate: the card is the surface an
// analyst scans, and a memory image whose data stops 3.5 GiB before its end
// must not look like a complete capture there.
type CollectionCard struct {
	model.Collection
	CoverageWarning string             `json:"coverage_warning,omitempty"`
	AnalysisMode    string             `json:"analysis_mode,omitempty"`
	AnalysisReason  string             `json:"analysis_reason,omitempty"`
	Memory          *MemoryCardSummary `json:"memory,omitempty"`
	// PendingScan, when set, marks this card as a memory coverage pass
	// that has no collection row: the image is still being hashed and
	// mapped, or the pass failed before a row could be committed. The
	// card is a progress view, not evidence -- see memory_progress.go.
	PendingScan *MemoryScanInfo `json:"pending_scan,omitempty"`
}

// CollectionCards returns the evidence list with the memory analysis folded
// in. It reads one memory.json per memory collection, which is small and local
// (the SQLite connection is not touched beyond ListCollections).
func (s *Service) CollectionCards(caseID string) ([]CollectionCard, error) {
	collections, err := s.store.ListCollections(caseID)
	if err != nil {
		return nil, err
	}
	cards := make([]CollectionCard, 0, len(collections))
	for _, col := range collections {
		card := CollectionCard{Collection: col}
		if col.SourceType == model.SourceTypeMemoryImage {
			s.fillMemoryCard(caseID, col, &card)
		}
		cards = append(cards, card)
	}
	return cards, nil
}

// fillMemoryCard folds what memory.json recorded, and what the live coverage
// pass is doing, into one card. A collection with no memory report (discovery
// did not finish) simply carries no memory object -- the card then shows the
// status it already shows, rather than a summary nothing measured.
func (s *Service) fillMemoryCard(caseID string, col model.Collection, card *CollectionCard) {
	rep, ok := s.loadMemoryReport(caseID, col.ID)
	if !ok {
		return
	}
	card.CoverageWarning = rep.CoverageWarning
	card.AnalysisMode = rep.AnalysisMode
	card.AnalysisReason = rep.AnalysisReason
	m := &MemoryCardSummary{}
	if rep.Coverage != nil {
		m.SizeBytes = rep.Coverage.SizeBytes
		m.DataBytes = rep.Coverage.DataBytes
		m.ZeroBytes = rep.Coverage.ZeroBytes
		m.ZeroRatio = rep.Coverage.ZeroRatio
		m.Granularity = rep.Coverage.Granularity
		m.ExtentCount = rep.Coverage.ExtentCount
		m.LastDataEnd = rep.Coverage.LastDataEnd
		m.ScanStatus = rep.Coverage.ScanStatus
	}
	if rep.Native != nil {
		m.NativeScanner = rep.Native.Scanner
		m.NativeEvents = countNativeEvents(rep.Native)
	}
	if p, started := s.MemoryScanProgress(col.ID); started {
		m.BytesRead, m.BytesTotal, m.Percent = p.BytesRead, p.BytesTotal, p.Percent
		if !p.Done {
			m.ScanStatus = "scanning"
		}
	}
	// A report with neither a coverage measurement nor a native report says
	// nothing measurable; showing zeroes would read as "an empty image".
	if rep.Coverage == nil && rep.Native == nil && m.BytesTotal == 0 {
		return
	}
	card.Memory = m
}

// memoryImageReport is memory.json: what was learned about one image at
// discovery, and what each analysis pass did with it.
type memoryImageReport struct {
	Volatility   string            `json:"volatility_version"`
	Isolation    string            `json:"isolation"`
	ImageName    string            `json:"image_name"`
	ImageSize    int64             `json:"image_size"`
	Info         map[string]string `json:"info"`
	IdentifiedAt time.Time         `json:"identified_at"`
	Notes        []string          `json:"notes,omitempty"`

	// AnalysisMode is one of memoryModeVolatility, memoryModeNativeOnly or
	// memoryModeBoth: what actually analysed this image. AnalysisReason
	// says why, in the analyst's words, whenever the mode is not plain
	// volatility.
	AnalysisMode   string `json:"analysis_mode"`
	AnalysisReason string `json:"analysis_reason,omitempty"`

	// Coverage is what the image's one sequential pass measured. A nil
	// Coverage means the pass has not run at all; ScanStatus inside says
	// whether a running one has finished.
	Coverage *memoryImageCoverage `json:"coverage,omitempty"`
	// CoverageWarning is the sentence the report and the timeline repeat
	// when the image does not look like a complete capture. It is also
	// appended to Notes so an existing report surface shows it.
	CoverageWarning string `json:"coverage_warning,omitempty"`
	// Archive describes the container when the image was read from a 7z
	// archive: the entry, the volume count, and whether the header's CRC32
	// matched the bytes read. Nil for a plain file.
	Archive *memory.ArchiveInfo `json:"archive,omitempty"`

	// Native is the native scanner's own report, when one ran. NativeError
	// says why it did not produce one.
	Native      *memory.NativeReport `json:"native,omitempty"`
	NativeError string               `json:"native_error,omitempty"`
}

// memoryImageCoverage is the report's summary of the extent map. The map
// itself is in memory-extents.json; this is the part an analyst reads.
type memoryImageCoverage struct {
	SizeBytes   int64   `json:"size_bytes"`
	DataBytes   int64   `json:"data_bytes"`
	ZeroBytes   int64   `json:"zero_bytes"`
	ZeroRatio   float64 `json:"zero_ratio"`
	Granularity int64   `json:"granularity"`
	ExtentCount int     `json:"extent_count"`
	LastDataEnd int64   `json:"last_data_end"`
	SHA256      string  `json:"sha256"`
	SHA512      string  `json:"sha512"`
	ExtentsFile string  `json:"extents_file,omitempty"`
	// ScanStatus is "complete", "pending" or "failed".
	ScanStatus string `json:"scan_status"`
	ScanError  string `json:"scan_error,omitempty"`
}

func coverageSummary(cov memory.Coverage, extentsFile, status string) *memoryImageCoverage {
	return &memoryImageCoverage{
		SizeBytes: cov.Size, DataBytes: cov.DataBytes, ZeroBytes: cov.ZeroBytes,
		ZeroRatio: cov.ZeroRatio, Granularity: cov.Granularity,
		ExtentCount: len(cov.Extents), LastDataEnd: cov.LastDataEnd,
		SHA256: cov.SHA256, SHA512: cov.SHA512,
		ExtentsFile: extentsFile, ScanStatus: status,
	}
}

// memoryExtentMap is memory-extents.json.
type memoryExtentMap struct {
	Schema      string          `json:"schema"`
	Image       string          `json:"image"`
	Size        int64           `json:"size"`
	Granularity int64           `json:"granularity"`
	DataBytes   int64           `json:"data_bytes"`
	ZeroBytes   int64           `json:"zero_bytes"`
	LastDataEnd int64           `json:"last_data_end"`
	SHA256      string          `json:"sha256"`
	SHA512      string          `json:"sha512"`
	Warning     string          `json:"coverage_warning,omitempty"`
	GeneratedAt time.Time       `json:"generated_at"`
	Extents     []memory.Extent `json:"extents"`
}

// ---------- the coverage pass as a background job ----------

// MemoryScanProgress is a point-in-time snapshot of a running coverage pass.
//
// It embeds ImportProgress so it travels through the SAME job-progress
// mechanism the dashboard already polls (job id, phase, started/elapsed,
// done, error); the byte counters are the only addition, because
// ImportProgress counts files and a memory pass counts bytes. Percent is
// derived from bytes actually read, never from elapsed time.
type MemoryScanProgress struct {
	ImportProgress
	// Path is the image the pass reads. It is what the progress endpoint
	// names so an analyst can tell two concurrent scans apart; a pending
	// scan has no collection row to carry the name.
	Path       string `json:"path,omitempty"`
	BytesRead  int64  `json:"bytes_read"`
	BytesTotal int64  `json:"bytes_total"`
}

// memoryScanJob is the mutable state behind a MemoryScanProgress.
type memoryScanJob struct {
	mu sync.Mutex
	p  MemoryScanProgress
}

func (j *memoryScanJob) update(fn func(*MemoryScanProgress)) {
	j.mu.Lock()
	defer j.mu.Unlock()
	fn(&j.p)
	j.p.ElapsedSeconds = int(time.Since(j.p.StartedAt).Seconds())
	j.p.Percent = scanPercent(j.p)
}

// scanPercent is 0-100 from bytes read. Like the import bar it never shows
// 100 while work remains: "done" is only set once the pass has finished.
func scanPercent(p MemoryScanProgress) int {
	if p.Done {
		return 100
	}
	if p.BytesTotal <= 0 {
		return -1
	}
	pct := int(p.BytesRead * 100 / p.BytesTotal)
	if pct >= 100 {
		pct = 99
	}
	return pct
}

func (j *memoryScanJob) setRead(read, total int64) {
	j.update(func(p *MemoryScanProgress) { p.BytesRead, p.BytesTotal = read, total })
}

func (j *memoryScanJob) complete() {
	j.update(func(p *MemoryScanProgress) {
		if p.Phase == PhaseCancelled && p.Done {
			return // discovery's cancellation is the terminal fact
		}
		p.Phase, p.Done = PhaseComplete, true
	})
}

func (j *memoryScanJob) fail(err error) {
	j.update(func(p *MemoryScanProgress) {
		if p.Phase == PhaseCancelled && p.Done {
			return // discovery's cancellation is the terminal fact
		}
		p.Phase, p.Done = PhaseFailed, true
		// Keep the first error: when discovery cancels a pass it records
		// WHY (a duplicate image, an unreadable directory) before the
		// reader goroutine reports context.Canceled, and the reason is
		// the useful one.
		if err != nil && p.Error == "" {
			p.Error = err.Error()
		}
	})
}

func (j *memoryScanJob) snapshot() MemoryScanProgress {
	j.mu.Lock()
	defer j.mu.Unlock()
	p := j.p
	if !p.Done {
		p.ElapsedSeconds = int(time.Since(p.StartedAt).Seconds())
	}
	return p
}

// memoryScans holds running and finished passes, keyed by collection, in
// memory only: progress is transient UI state, not evidence (the same
// reasoning as the import job registry).
var memoryScans = struct {
	sync.Mutex
	byCollection map[string]*memoryScanJob
}{byCollection: map[string]*memoryScanJob{}}

// MemoryScanProgress reports the coverage pass of one collection, if this
// process started one. It never touches the database, so it cannot block
// behind the import that is holding the only connection.
func (s *Service) MemoryScanProgress(collectionID string) (MemoryScanProgress, bool) {
	memoryScans.Lock()
	job := memoryScans.byCollection[collectionID]
	memoryScans.Unlock()
	if job == nil {
		return MemoryScanProgress{}, false
	}
	return job.snapshot(), true
}

// memScan is one in-flight coverage pass.
type memScan struct {
	job    *memoryScanJob
	image  string
	size   int64
	done   chan struct{}
	cancel context.CancelFunc

	mu  sync.Mutex
	cov memory.Coverage
	err error
}

// memoryImageView is one opened view of a memory image: the bytes a pass may
// read, how many of them there are, and how to release them.
//
// It exists so the coverage pass, the import-time coverage lookup and the
// native scan all read the SAME bytes. Production opens the file itself; a
// test that must analyse a bounded window of a multi-terabyte evidence file
// replaces openMemoryImage with a ReaderAt over exactly that window (see
// memory_integration_view_test.go). The evidence is only ever read.
type memoryImageView struct {
	r     io.ReaderAt
	size  int64
	close func() error
	// img is set when the view came from memory.OpenImage. It carries the
	// archive the image lives in, when it does, so the coverage pass can
	// verify the container's CRC32 in the same read and the report can say
	// where the image came from. Nil for a test's bounded window.
	img *memory.Image
}

// openMemoryImage is how the memory pipeline opens an image. It is a variable
// so a test can supply a bounded view; nothing else may change it.
var openMemoryImage = func(path string) (memoryImageView, error) {
	img, err := memory.OpenImage(path)
	if err != nil {
		return memoryImageView{}, err
	}
	return memoryImageView{r: img.Reader, size: img.Size, img: img, close: img.Close}, nil
}

// beginMemoryScan starts the one sequential pass over image and returns a
// handle to it. The pass outlives the request: cancelling it is the
// caller's job if discovery does not go on to record anything.
func (s *Service) beginMemoryScan(caseID, collectionID, image string) *memScan {
	ctx, cancel := context.WithCancel(context.Background())
	job := &memoryScanJob{}
	job.p = MemoryScanProgress{
		ImportProgress: ImportProgress{
			JobID: collectionID, CaseID: caseID, CollectionID: collectionID,
			Phase: "scanning", StartedAt: time.Now().UTC(), Percent: -1,
		},
		Path: image,
	}
	memoryScans.Lock()
	memoryScans.byCollection[collectionID] = job
	memoryScans.Unlock()

	m := &memScan{job: job, image: image, done: make(chan struct{}), cancel: cancel}
	view, err := openMemoryImage(image)
	if err != nil {
		// The pass never started. The handle is closed so a caller that
		// waits on it gets the real error instead of hanging.
		m.err = err
		job.fail(err)
		close(m.done)
		return m
	}
	m.size = view.size
	job.update(func(p *MemoryScanProgress) { p.BytesTotal = view.size })
	go func() {
		defer close(m.done)
		defer view.close()
		var cov memory.Coverage
		var err error
		if view.img != nil {
			cov, err = memory.ScanImage(ctx, view.img, memory.DefaultGranularity, job.setRead)
		} else {
			cov, err = memory.Scan(ctx, view.r, view.size, memory.DefaultGranularity, job.setRead)
		}
		m.mu.Lock()
		m.cov, m.err = cov, err
		m.mu.Unlock()
		if err != nil {
			job.fail(err)
			return
		}
		job.complete()
	}()
	return m
}

// waitFor waits up to d for the pass to finish. A negative d waits until it
// does; zero does not wait at all (the request answers "pending").
func (m *memScan) waitFor(d time.Duration) bool {
	if m == nil {
		return false
	}
	if d < 0 {
		<-m.done
		return true
	}
	if d == 0 {
		select {
		case <-m.done:
			return true
		default:
			return false
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-m.done:
		return true
	case <-t.C:
		return false
	}
}

// result reports the finished pass's coverage. ok is false while it runs.
func (m *memScan) result() (memory.Coverage, error, bool) {
	if m == nil {
		return memory.Coverage{}, nil, false
	}
	select {
	case <-m.done:
	default:
		return memory.Coverage{}, nil, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cov, m.err, true
}

// ---------- extents and coverage on disk ----------

func (s *Service) writeMemoryExtents(caseID, collectionID, imagePath string, cov memory.Coverage) error {
	imageName := filepath.Base(imagePath)
	if cov.Archive != nil && cov.Archive.Entry != "" {
		imageName = cov.Archive.Entry
	}
	em := memoryExtentMap{
		Schema: memoryExtentsSchema, Image: imageName, Size: cov.Size,
		Granularity: cov.Granularity, DataBytes: cov.DataBytes, ZeroBytes: cov.ZeroBytes,
		LastDataEnd: cov.LastDataEnd, SHA256: cov.SHA256, SHA512: cov.SHA512,
		Warning: cov.Warning, GeneratedAt: time.Now().UTC(),
		Extents: cov.Extents,
	}
	if em.Extents == nil {
		em.Extents = []memory.Extent{}
	}
	b, err := json.MarshalIndent(em, "", " ")
	if err != nil {
		return fmt.Errorf("recording the image's data ranges: %w", err)
	}
	if err := os.WriteFile(filepath.Join(s.files.CollectionDir(caseID, collectionID), memoryExtentsName), b, 0o644); err != nil {
		return fmt.Errorf("recording the image's data ranges: %w", err)
	}
	return nil
}

// loadMemoryExtents reads a collection's extent map back. It refuses a map
// that was measured from a file of a different size, so a changed image is
// rescanned rather than scanned with the wrong map.
func (s *Service) loadMemoryExtents(caseID, collectionID string, imageSize int64) (memory.Coverage, bool) {
	b, err := os.ReadFile(filepath.Join(s.files.CollectionDir(caseID, collectionID), memoryExtentsName))
	if err != nil {
		return memory.Coverage{}, false
	}
	var em memoryExtentMap
	if json.Unmarshal(b, &em) != nil || em.Schema != memoryExtentsSchema || em.Size != imageSize {
		return memory.Coverage{}, false
	}
	return memory.Coverage{
		Size: em.Size, Granularity: em.Granularity, DataBytes: em.DataBytes, ZeroBytes: em.ZeroBytes,
		ZeroRatio: func() float64 {
			if em.Size == 0 {
				return 0
			}
			return float64(em.ZeroBytes) / float64(em.Size)
		}(),
		LastDataEnd: em.LastDataEnd, Extents: em.Extents, SHA256: em.SHA256, SHA512: em.SHA512,
		Warning: em.Warning,
	}, true
}

// coverageWarningNote is the sentence kept in the report's notes and in the
// coverage event, so the same fact is stated wherever the image is shown.
func coverageWarningNote(cov memory.Coverage) string {
	if cov.Warning == "" {
		return ""
	}
	return cov.Warning + " (" + humanData(cov.DataBytes) + " of " + humanData(cov.Size) + " holds data)"
}

// humanData is the coverage packages's formatter; re-stated here so the
// report's sentences and the event's numbers agree.
func humanData(n int64) string {
	switch {
	case n >= 1<<40:
		return fmt.Sprintf("%.1f TiB", float64(n)/float64(1<<40))
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/float64(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/float64(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", n)
	}
}

// recordMemoryCoverage writes the extent map and folds its summary, and any
// warning, into the collection's memory report.
func (s *Service) recordMemoryCoverage(caseID, collectionID, imagePath string, cov memory.Coverage) error {
	if err := s.writeMemoryExtents(caseID, collectionID, imagePath, cov); err != nil {
		return err
	}
	rep, ok := s.loadMemoryReport(caseID, collectionID)
	if !ok {
		return nil
	}
	rep.Coverage = coverageSummary(cov, memoryExtentsName, "complete")
	rep.CoverageWarning = cov.Warning
	if cov.Archive != nil {
		info := *cov.Archive
		rep.Archive = &info
	}
	if note := coverageWarningNote(cov); note != "" && !containsString(rep.Notes, note) {
		rep.Notes = append(rep.Notes, note)
	}
	if cov.Archive != nil && cov.Archive.CRC32Verified {
		note := "the archive header's CRC32 for the entry matches the bytes read (" + cov.Archive.CRC32Computed + "); the entry is the file its header describes"
		if !containsString(rep.Notes, note) {
			rep.Notes = append(rep.Notes, note)
		}
	}
	return s.writeMemoryReport(caseID, collectionID, rep)
}

func (s *Service) writeMemoryReport(caseID, collectionID string, rep memoryImageReport) error {
	raw, err := json.MarshalIndent(rep, "", " ")
	if err != nil {
		return fmt.Errorf("recording the memory report: %w", err)
	}
	if err := os.WriteFile(s.files.MemoryReportPath(caseID, collectionID), raw, 0o644); err != nil {
		return fmt.Errorf("recording the memory report: %w", err)
	}
	return nil
}

func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// markMemoryScanFailed records a coverage pass that could not finish. The
// collection stays: the image is still evidence, and "the scan failed" is a
// fact about the scan, not about the evidence.
func (s *Service) markMemoryScanFailed(caseID, collectionID string, err error) {
	rep, ok := s.loadMemoryReport(caseID, collectionID)
	if !ok {
		return
	}
	if rep.Coverage == nil {
		rep.Coverage = &memoryImageCoverage{Granularity: memory.DefaultGranularity}
	}
	rep.Coverage.ScanStatus = "failed"
	if err != nil {
		rep.Coverage.ScanError = err.Error()
		note := "the image's data ranges could not be measured: " + err.Error() + "; no native scan can be limited to its data"
		if !containsString(rep.Notes, note) {
			rep.Notes = append(rep.Notes, note)
		}
	}
	_ = s.writeMemoryReport(caseID, collectionID, rep)
}

// finishMemoryScanLater completes a discovery whose coverage pass was still
// running when the request returned, for a collection whose identity did not
// depend on that pass.
//
// The uploaded image was hashed while it was received, so its row already
// exists with its final hash; only the extent map and the coverage summary
// arrive here. The scan's hash is compared with the upload's, because a
// mismatch means the bytes changed between being received and being read,
// which is a fact about the evidence and is recorded as one.
func (s *Service) finishMemoryScanLater(caseID string, collection model.Collection, imagePath string, scan *memScan, knownHash string) {
	go func() {
		scan.waitFor(-1)
		cov, err, ok := scan.result()
		if !ok || err != nil {
			s.markMemoryScanFailed(caseID, collection.ID, err)
			scan.job.fail(err)
			return
		}
		if err := s.recordMemoryCoverage(caseID, collection.ID, imagePath, cov); err != nil {
			scan.job.fail(err)
			return
		}
		if knownHash != "" && cov.SHA256 != knownHash {
			s.noteMemoryReport(caseID, collection.ID, fmt.Sprintf(
				"the image changed after it was uploaded: the upload's SHA-256 is %s but a full read now gives %s; the collection keeps the hash of the bytes as received", knownHash, cov.SHA256))
		}
	}()
}

// commitMemoryCatalogLater commits a local-path memory collection once its
// one sequential pass has produced the hash the collection is identified by.
//
// Discovery cannot commit before then: archive_hash is the collection's
// identity and the duplicate index is built on it, and the store deliberately
// offers no way to set it after the row exists (see Store.UpdateCollection).
// So a request that outruns its scan answers with the collection's ID, its
// catalog and a report that says the scan is running, and the row itself
// appears -- with its hash, its integrity digest and its extent map --
// when the pass finishes. Nothing is written that would have to be corrected
// afterwards, and a process that stops in between leaves nothing behind
// rather than a collection whose hash is a lie.
func (s *Service) commitMemoryCatalogLater(caseID string, collection model.Collection, sf model.SourceFile, imagePath string, scan *memScan) {
	go func() {
		scan.waitFor(-1)
		cov, err, ok := scan.result()
		if !ok || err != nil {
			s.markMemoryScanFailed(caseID, collection.ID, err)
			scan.job.fail(err)
			return
		}
		if dup, found, ferr := s.store.FindCollectionByHash(caseID, cov.SHA256); ferr == nil && found {
			_ = s.files.RemoveCollectionDir(caseID, collection.ID)
			scan.job.fail(fmt.Errorf("this image is already evidence in this case (collection %s); nothing was recorded for it here", dup.ID))
			return
		}
		if err := s.recordMemoryCoverage(caseID, collection.ID, imagePath, cov); err != nil {
			scan.job.fail(err)
			return
		}
		collection.ArchiveHash, collection.IntegritySHA512 = cov.SHA256, cov.SHA512
		if _, err := s.commitDiscovery(collection, []model.SourceFile{sf}); err != nil {
			_ = s.files.RemoveCollectionDir(caseID, collection.ID)
			scan.job.fail(err)
			return
		}
		s.audit(caseID, model.AuditEvidenceDiscovered, model.TargetCollection, collection.ID,
			fmt.Sprintf("memory image discovery finished reading the image: %s of %s holds data in %d extent(s), SHA-256 %s",
				humanData(cov.DataBytes), humanData(cov.Size), len(cov.Extents), cov.SHA256))
	}()
}

func (s *Service) noteMemoryReport(caseID, collectionID, note string) {
	rep, ok := s.loadMemoryReport(caseID, collectionID)
	if !ok {
		return
	}
	if !containsString(rep.Notes, note) {
		rep.Notes = append(rep.Notes, note)
	}
	_ = s.writeMemoryReport(caseID, collectionID, rep)
}

// minRawBinMemoryBytes is the minimum size required before a .bin file without
// an explicit memory-dump header (PAGEDU64/PAGEDUMP/EMiL/ELF core) is treated
// as a raw physical memory dump (e.g. FTK Imager / DumpIt / Belkasoft). Small
// firmware, resource, or data .bin files inside disk triages are never
// misclassified as RAM dumps.
const minRawBinMemoryBytes = 64 << 20

// sniffMemoryImage reports whether a regular file looks like a memory
// image Tracefall hands to Volatility. Known magics are decisive; for a raw
// dump, which has none, the file name (and size threshold for .bin) is the
// only hint, so a wrong guess fails clearly at identification instead of
// being treated as evidence.
func sniffMemoryImage(path, name string) bool {
	if memory.LooksLikeArchive(path) || memory.LooksLikeArchive(name) {
		// A 7z archive is treated as a wrapped memory image only when it is
		// one stored file of the kind this reader supports: a data archive
		// holding several files is refused rather than catalogued as a
		// memory image nobody can read.
		_, ok := sevenzip.Probe(path)
		return ok
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() || st.Size() == 0 {
		return false
	}
	var head [24]byte
	n, _ := f.ReadAt(head[:], 0)
	h := head[:n]
	has := func(p string) bool { return len(h) >= len(p) && string(h[:len(p)]) == p }
	switch {
	case has("EMiL"), has("PAGEDU64"), has("PAGEDUMP"):
		return true
	case has("\x7fELF"):
		// Accept ELF core dumps (e.g. winpmem / LiME ELF) and reject
		// regular ELF executables, shared objects, and relocatables.
		return len(h) >= 18 && h[16] == 4
	case has("PK\x03\x04"), has("PK\x05\x06"),
		has("EVF\x09"), has("EVF2"),
		has("MDMP"),
		has("MZ"),
		has("7z\xbc\xaf"),
		has("\x1f\x8b"),
		has("SQLite format 3"),
		has("ElfFile\x00"),
		has("regf"),
		has("ADSEGMENTEDFILE"), has("ADCRYPT\x00"),
		has("vhdxfile"),
		has("KDMV"),
		has("%PDF"):
		return false // archive, disk/AD1 image, executable, document, or artifact format (not a full memory dump)
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".vmem", ".mem", ".dmp", ".dump", ".lime", ".raw":
		return true
	case ".bin":
		return st.Size() >= minRawBinMemoryBytes
	}
	return false
}

func (s *Service) discoverMemoryImageFromPath(caseID, path string) (DiscoverResult, error) {
	if _, err := os.Stat(path); err != nil {
		return DiscoverResult{}, err
	}
	collectionID := uuid.NewString()
	// The hash and the extent map come out of one pass. It starts before
	// anything else so its time overlaps the identification below, and the
	// request waits for it only briefly (see memoryScanGrace).
	scan := s.beginMemoryScan(caseID, collectionID, path)
	scan.waitFor(memoryScanGrace)

	hash, integrity := "", ""
	if cov, covErr, ok := scan.result(); ok {
		if covErr != nil {
			scan.abandon(fmt.Errorf("hashing the memory image: %w", covErr))
			return DiscoverResult{}, fmt.Errorf("hashing the memory image: %w", covErr)
		}
		hash, integrity = cov.SHA256, cov.SHA512
		if err := s.checkDuplicateEvidence(caseID, hash); err != nil {
			scan.abandon(err)
			return DiscoverResult{}, err
		}
	}
	collection := model.Collection{
		ID: collectionID, CaseID: caseID, CreatedAt: time.Now().UTC(),
		SourceType: model.SourceTypeMemoryImage, ArchiveHash: hash, IntegritySHA512: integrity,
		OriginalFilename:  path,
		EvidenceDirectory: s.files.EvidenceDir(caseID, collectionID),
		IngestionStatus:   model.CollectionStatusPending,
	}
	if err := s.files.EnsureCollectionDir(caseID, collectionID); err != nil {
		scan.abandon(fmt.Errorf("preparing collection storage: %w", err))
		return DiscoverResult{}, fmt.Errorf("preparing collection storage: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = s.files.RemoveCollectionDir(caseID, collectionID)
		}
	}()
	res, rep, err := s.catalogMemoryImage(caseID, collection, path, scan)
	if err != nil {
		scan.abandon(err)
		return DiscoverResult{}, err
	}
	ok = true
	s.audit(caseID, model.AuditEvidenceDiscovered, model.TargetCollection, collectionID,
		fmt.Sprintf("memory image discovered from local path %q: %s; coverage %s of %s in %d extent(s) (isolation: %s)",
			path, analysisSentence(rep), humanData(dataBytesOf(rep)), humanData(rep.ImageSize), extentCountOf(rep), rep.Isolation))
	return res, nil
}

func (s *Service) discoverMemoryImageUpload(caseID, stagingPath string, stagingClaimed *bool, uploadSize int64, archiveHash, integrity, filename string) (DiscoverResult, error) {
	if filename == "" {
		filename = "Memory image"
	}
	collectionID := uuid.NewString()
	collection := model.Collection{
		ID: collectionID, CaseID: caseID, CreatedAt: time.Now().UTC(),
		SourceType: model.SourceTypeMemoryImage, ArchiveHash: archiveHash, IntegritySHA512: integrity,
		OriginalFilename:  filename,
		EvidenceDirectory: s.files.EvidenceDir(caseID, collectionID),
		IngestionStatus:   model.CollectionStatusPending,
	}
	if err := s.files.EnsureCollectionDir(caseID, collectionID); err != nil {
		return DiscoverResult{}, fmt.Errorf("preparing collection storage: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			_ = s.files.RemoveCollectionDir(caseID, collectionID)
		}
	}()
	dest := s.files.MemoryImagePath(caseID, collectionID)
	if err := os.Rename(stagingPath, dest); err != nil {
		return DiscoverResult{}, fmt.Errorf("finalizing uploaded memory image: %w", err)
	}
	*stagingClaimed = true
	// The upload was hashed while it was written, so the hash is already
	// known; the pass here exists for the extent map.
	scan := s.beginMemoryScan(caseID, collectionID, dest)
	scan.waitFor(memoryScanGrace)
	res, rep, err := s.catalogMemoryImage(caseID, collection, dest, scan)
	if err != nil {
		scan.abandon(err)
		return DiscoverResult{}, err
	}
	res.UploadSizeBytes = uploadSize
	ok = true
	s.audit(caseID, model.AuditEvidenceDiscovered, model.TargetCollection, collectionID,
		fmt.Sprintf("memory image discovered from upload: %s; coverage %s of %s in %d extent(s) (isolation: %s)",
			analysisSentence(rep), humanData(dataBytesOf(rep)), humanData(rep.ImageSize), extentCountOf(rep), rep.Isolation))
	return res, nil
}

func dataBytesOf(rep memoryImageReport) int64 {
	if rep.Coverage == nil {
		return 0
	}
	return rep.Coverage.DataBytes
}

func extentCountOf(rep memoryImageReport) int {
	if rep.Coverage == nil {
		return 0
	}
	return rep.Coverage.ExtentCount
}

// analysisSentence states which analysis ran, for the audit line.
func analysisSentence(rep memoryImageReport) string {
	osLabel := rep.Info["NTBuildLab"]
	if osLabel == "" {
		osLabel = rep.Info["LinuxBanner"]
	}
	if osLabel == "" {
		osLabel = rep.Info["OS"]
	}
	switch rep.AnalysisMode {
	case memoryModeNativeOnly:
		return "analysed natively (Volatility did not identify it)"
	case memoryModeBoth:
		return fmt.Sprintf("Volatility %s identified %s and the native scanner also ran", rep.Volatility, osLabel)
	default:
		return fmt.Sprintf("Volatility %s identified %s", rep.Volatility, osLabel)
	}
}

// catalogMemoryImage identifies the image (when Volatility is available),
// records the one catalog entry, and folds the coverage pass into the report.
func (s *Service) catalogMemoryImage(caseID string, collection model.Collection, imagePath string, scan *memScan) (DiscoverResult, memoryImageReport, error) {
	st, err := os.Stat(imagePath)
	if err != nil {
		return DiscoverResult{}, memoryImageReport{}, err
	}
	// An image inside a 7z archive is the entry, not the container: its
	// size and name are the entry's. This opens the path directly rather
	// than through openMemoryImage: that hook is a test's bounded view of
	// the bytes, and closing a second view of it would close the view the
	// scan is reading.
	imageSize, imageName := st.Size(), filepath.Base(collection.OriginalFilename)
	var archive *memory.ArchiveInfo
	if img, verr := memory.OpenImage(imagePath); verr == nil {
		if img.Archive != nil {
			imageSize, imageName = img.Size, filepath.Base(img.Name)
			info := *img.Archive
			archive = &info
		}
		_ = img.Close()
	}
	rep := memoryImageReport{
		ImageName: imageName, ImageSize: imageSize,
		IdentifiedAt: time.Now().UTC(), Info: map[string]string{}, AnalysisMode: memoryModeVolatility,
		Archive: archive,
	}
	if rep.ImageName == "" || rep.ImageName == "." {
		rep.ImageName = filepath.Base(imagePath)
	}
	if archive != nil {
		rep.Notes = append(rep.Notes, fmt.Sprintf("the image is stored inside a 7z Copy archive (%d volume(s), %s in total); it was read in place and nothing was extracted beside it",
			archive.Volumes, humanData(archive.TotalBytes)))
	}

	// ---- coverage. A pass still running leaves the summary pending and
	// the report says so; the numbers arrive when it finishes.
	cov, covErr, covDone := scan.result()
	switch {
	case covDone && covErr == nil:
		if err := s.writeMemoryExtents(caseID, collection.ID, imagePath, cov); err != nil {
			return DiscoverResult{}, memoryImageReport{}, err
		}
		rep.Coverage = coverageSummary(cov, memoryExtentsName, "complete")
		rep.CoverageWarning = cov.Warning
		if note := coverageWarningNote(cov); note != "" {
			rep.Notes = append(rep.Notes, note)
		}
		if cov.Archive != nil {
			info := *cov.Archive
			rep.Archive = &info
			if info.CRC32Verified {
				rep.Notes = append(rep.Notes, "the archive header's CRC32 for the entry matches the bytes read ("+info.CRC32Computed+"); the entry is the file its header describes")
			} else if info.CRC32Stored == "" {
				rep.Notes = append(rep.Notes, "the archive header carries no CRC32 for the entry, so the container could not check the bytes it stored")
			}
		}
	case covDone && covErr != nil:
		rep.Coverage = &memoryImageCoverage{SizeBytes: imageSize, Granularity: memory.DefaultGranularity, ScanStatus: "failed", ScanError: covErr.Error()}
		rep.Notes = append(rep.Notes, "the image's data ranges could not be measured: "+covErr.Error()+"; nothing has been read from it yet")
	default:
		rep.Coverage = &memoryImageCoverage{SizeBytes: imageSize, Granularity: memory.DefaultGranularity, ScanStatus: "pending"}
		rep.Notes = append(rep.Notes, "the image's hash and data ranges are still being read; the number of bytes read is reported as the scan's progress")
	}

	// ---- identification. Volatility is best-effort: the image is recorded
	// either way, because its bytes are evidence whether or not a symbol
	// table is installed on this workstation.
	switch {
	case s.mem == nil:
		rep.AnalysisMode = memoryModeNativeOnly
		rep.AnalysisReason = "Volatility is not configured (" + ErrMemoryNotConfigured.Error() + "), so this image was recorded for native analysis only"
	default:
		id, idErr := memory.Identify(context.Background(), s.mem, imagePath)
		if idErr != nil && errors.Is(idErr, memory.ErrSymbols) {
			rep.AnalysisMode = memoryModeNativeOnly
			rep.AnalysisReason = idErr.Error() + "; the image was recorded for native analysis only"
			break
		}
		if idErr != nil {
			// Anything else (a timeout, a runner that cannot start, an
			// unreadable image) is still a failure the analyst must see:
			// silently downgrading those would hide a broken setup.
			return DiscoverResult{}, memoryImageReport{}, idErr
		}
		rep.Volatility, rep.Isolation, rep.Info = id.Volatility, id.Isolation, id.Info
		if id.Isolation == string(memory.IsolationNone) {
			rep.Notes = append(rep.Notes, "Volatility ran WITHOUT a sandbox: parsing this image was not contained")
		}
		if _, hasSys := id.Info["SystemTime"]; !hasSys {
			if _, hasBoot := id.Info["BootTime"]; !hasBoot {
				rep.Notes = append(rep.Notes, "the image carries no system time, so findings that have no time of their own cannot be placed on the timeline")
			}
		}
	}
	if rep.AnalysisMode == memoryModeNativeOnly {
		rep.Volatility, rep.Isolation = "not used", "n/a (native only)"
		note := "This image was analysed WITHOUT Volatility: " + rep.AnalysisReason + ". Only Tracefall's native scanner can run, so process lists, injected regions and network sockets are absent by construction -- not because nothing was there."
		if !containsString(rep.Notes, note) {
			rep.Notes = append(rep.Notes, note)
		}
	}

	// ---- the catalog entry and the report
	if err := s.writeMemoryReport(caseID, collection.ID, rep); err != nil {
		return DiscoverResult{}, memoryImageReport{}, err
	}
	sf := model.SourceFile{
		ID: uuid.NewString(), CaseID: caseID, CollectionID: collection.ID,
		OriginalFilename: filepath.Base(memoryAnalysisPath), Path: memoryAnalysisPath,
		ArtifactType: model.ArtifactMemoryAnalysis, Parser: volatility.New().Name(), Supported: true,
		SizeBytes: st.Size(), DiscoveredAt: time.Now().UTC(), ImportStatus: model.SourceFileDiscovered,
	}
	collection.IngestionStatus = model.CollectionStatusPending
	collection.FileCount, collection.SupportedFileCount, collection.UnsupportedFileCount = 1, 1, 0
	triaged := triageAll([]model.SourceFile{sf})
	pendingDiscovery := DiscoverResult{
		Collection: collection, SourceFiles: firstEvidencePage(triaged), Coverage: computeCoverage(triaged),
		SourceFilesTotal: 1, SourceFilesPageSize: defaultEvidencePageSize,
		DiscoveredCount: 1, SupportedCount: 1,
	}
	// A local-path image has no hash until the pass produces it, and a
	// collection row without its hash would be a collection whose identity
	// is not yet known. It is committed when the pass finishes; an uploaded
	// image was hashed as it arrived and is committed now.
	if !covDone && collection.ArchiveHash == "" {
		s.commitMemoryCatalogLater(caseID, collection, sf, imagePath, scan)
		return pendingDiscovery, rep, nil
	}
	full, err := s.commitDiscovery(collection, []model.SourceFile{sf})
	if err != nil {
		return DiscoverResult{}, memoryImageReport{}, err
	}
	if !covDone {
		s.finishMemoryScanLater(caseID, full, imagePath, scan, collection.ArchiveHash)
	}
	pendingDiscovery.Collection = full
	return pendingDiscovery, rep, nil
}

func (s *Service) memoryImageSegmentPaths(caseID, collectionID string) ([]string, error) {
	c, err := s.store.GetCollection(collectionID)
	if err != nil || c.CaseID != caseID {
		return nil, ErrCollectionNotFound
	}
	if up := s.files.MemoryImagePath(caseID, collectionID); fileExists(up) {
		return []string{up}, nil
	}
	return []string{c.OriginalFilename}, nil
}

func (s *Service) loadMemoryReport(caseID, collectionID string) (memoryImageReport, bool) {
	b, err := os.ReadFile(s.files.MemoryReportPath(caseID, collectionID))
	if err != nil {
		return memoryImageReport{}, false
	}
	var r memoryImageReport
	if json.Unmarshal(b, &r) != nil {
		return memoryImageReport{}, false
	}
	if r.AnalysisMode == "" {
		r.AnalysisMode = memoryModeVolatility // a report written before analysis_mode existed
	}
	return r, true
}

// extractMemoryAnalysis runs the analysis passes against the collection's
// image and writes the document the volatility parser reads.
//
// Which passes run is decided by the mode discovery recorded: Volatility
// when it identified the image, native only when it could not, and both when
// a native scanner is registered. The coverage event is always produced,
// with or without a scanner, so an image whose only record is its extent map
// still says so on the timeline.
//
// It returns how many events it actually wrote (the coverage row plus what
// the scanner emitted), so the import result can count them. Those events are
// not parser output and the caller keeps them in a separate count.
func (s *Service) extractMemoryAnalysis(caseID, collectionID string, sf model.SourceFile) (int, error) {
	paths, err := s.memoryImageSegmentPaths(caseID, collectionID)
	if err != nil {
		return 0, err
	}
	imagePath := paths[0]
	rep, haveRep := s.loadMemoryReport(caseID, collectionID)
	mode := memoryModeVolatility
	if haveRep && rep.AnalysisMode != "" {
		mode = rep.AnalysisMode
	}

	var analysis memory.Analysis
	volatilityRan := false
	if s.mem != nil && mode != memoryModeNativeOnly {
		analysis, err = memory.Collect(context.Background(), s.mem, imagePath, nil)
		if err != nil && errors.Is(err, memory.ErrSymbols) {
			// Symbols were available at discovery and gone now, or the
			// image was truncated after it was catalogued. Fall back to
			// the native path rather than failing the import: the image
			// is still evidence.
			mode = memoryModeNativeOnly
			rep.AnalysisMode = memoryModeNativeOnly
			rep.AnalysisReason = err.Error() + "; this import fell back to native analysis"
			s.noteMemoryReport(caseID, collectionID, "Volatility could not identify the image at import time ("+err.Error()+"); this import ran the native path only")
		} else if err != nil {
			return 0, err
		} else {
			volatilityRan = true
		}
	}
	if !volatilityRan {
		analysis = nativeOnlyAnalysis(imagePath, rep, haveRep)
	}
	if err := s.writeMemoryAnalysis(caseID, collectionID, sf, analysis); err != nil {
		return 0, err
	}

	cov, covErr := s.ensureMemoryCoverage(caseID, collectionID, imagePath)
	if covErr != nil {
		return 0, fmt.Errorf("measuring the image's data ranges: %w", covErr)
	}
	// How the image is analysed is decided before any event is built, so
	// the coverage row on the timeline states what actually ran.
	switch {
	case volatilityRan && registeredNativeScanner() != nil:
		rep.AnalysisMode = memoryModeBoth
	case volatilityRan:
		rep.AnalysisMode = memoryModeVolatility
	default:
		rep.AnalysisMode = memoryModeNativeOnly
	}
	if rep.AnalysisMode != memoryModeVolatility && rep.AnalysisReason == "" {
		rep.AnalysisReason = "the image was analysed natively; no Volatility pass ran"
	}
	events, native, nativeErr := s.nativeMemoryEvents(caseID, collectionID, sf, imagePath, rep, cov)
	if nativeErr != nil {
		return 0, nativeErr
	}
	saved, err := s.persistMemoryEvents(caseID, collectionID, sf, events)
	if err != nil {
		return 0, fmt.Errorf("saving native memory events: %w", err)
	}
	rep.Native = native
	if nativeErr != nil {
		rep.NativeError = nativeErr.Error()
	}
	if err := s.writeMemoryReport(caseID, collectionID, rep); err != nil {
		return 0, err
	}
	return saved, nil
}

// nativeOnlyAnalysis is the document written when Volatility did not run. It
// carries the schema marker the volatility parser checks, so the catalog
// entry still parses, and states in-band why it holds no plugin output.
func nativeOnlyAnalysis(imagePath string, rep memoryImageReport, haveRep bool) memory.Analysis {
	a := memory.Analysis{
		Schema: memory.AnalysisSchema, ImageName: filepath.Base(imagePath),
		CollectedAt: time.Now().UTC(), Info: map[string]string{}, Plugins: []memory.PluginResult{},
	}
	if img, err := memory.OpenImage(imagePath); err == nil {
		a.ImageSize, a.ImageName = img.Size, filepath.Base(img.Name)
		_ = img.Close()
	}
	if haveRep {
		if rep.ImageName != "" {
			a.ImageName = rep.ImageName
		}
		if rep.ImageSize != 0 {
			a.ImageSize = rep.ImageSize
		}
		for k, v := range rep.Info {
			a.Info[k] = v
		}
		a.Info["analysis_mode"] = memoryModeNativeOnly
		if rep.AnalysisReason != "" {
			a.Info["analysis_reason"] = rep.AnalysisReason
		}
	}
	return a
}

// writeMemoryAnalysis writes the parser's input document and records its
// SHA-256 on the catalog entry.
func (s *Service) writeMemoryAnalysis(caseID, collectionID string, sf model.SourceFile, analysis memory.Analysis) error {
	root, err := filepath.Abs(s.files.EvidenceDir(caseID, collectionID))
	if err != nil {
		return err
	}
	dest := filepath.Join(root, filepath.FromSlash(sf.Path))
	if rel, relErr := filepath.Rel(root, dest); relErr != nil || strings.HasPrefix(rel, "..") {
		return fmt.Errorf("analysis path %q would resolve outside the evidence directory", sf.Path)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(analysis)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dest, b, 0o644); err != nil {
		return err
	}
	h := sha256.New()
	if _, err := io.Copy(h, strings.NewReader(string(b))); err != nil {
		return err
	}
	if err := s.store.SetSourceFileSHA256(sf.ID, hex.EncodeToString(h.Sum(nil))); err != nil {
		return fmt.Errorf("recording extracted file hash: %w", err)
	}
	return nil
}

// ensureMemoryCoverage returns the collection's extent map, measuring and
// recording it when discovery's pass has not finished (or failed). It reads
// the same view the discovery pass read, so a bounded view is never silently
// replaced by the whole file.
func (s *Service) ensureMemoryCoverage(caseID, collectionID, imagePath string) (memory.Coverage, error) {
	view, err := openMemoryImage(imagePath)
	if err != nil {
		return memory.Coverage{}, err
	}
	defer view.close()
	if cov, ok := s.loadMemoryExtents(caseID, collectionID, view.size); ok {
		return cov, nil
	}
	cov, err := memory.Scan(context.Background(), view.r, view.size, memory.DefaultGranularity, nil)
	if err != nil {
		s.markMemoryScanFailed(caseID, collectionID, err)
		return memory.Coverage{}, err
	}
	if err := s.recordMemoryCoverage(caseID, collectionID, imagePath, cov); err != nil {
		return memory.Coverage{}, err
	}
	return cov, nil
}

// memorySnapshotBasis is the time an event without a time of its own is
// dated to: the system clock recorded in the image, else the moment the
// collection was recorded in this case. When neither exists the event is
// left undated -- no time is invented for it.
func memorySnapshotBasis(rep memoryImageReport, col model.Collection) (time.Time, bool) {
	if v := strings.TrimSpace(rep.Info["SystemTime"]); v != "" {
		for _, layout := range []string{"2006-01-02 15:04:05-07:00", "2006-01-02 15:04:05.999999999-07:00", time.RFC3339, "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, v); err == nil {
				if y := t.UTC().Year(); y >= 1990 && y <= 2100 {
					return t.UTC(), true
				}
			}
		}
	}
	if !col.CreatedAt.IsZero() {
		return col.CreatedAt.UTC(), true
	}
	return time.Time{}, false
}

// coverageEvent records what the image's pass measured. It is produced even
// when no scanner is registered, so an image that was only mapped still has
// a row on the timeline saying how much of it holds data.
func (s *Service) coverageEvent(caseID, collectionID string, sf model.SourceFile, rep memoryImageReport, cov memory.Coverage, basis time.Time, haveBasis bool) model.Event {
	extra := map[string]string{
		"timestamp_basis": "memory_snapshot",
		"image_size":      strconv.FormatInt(cov.Size, 10),
		"data_bytes":      strconv.FormatInt(cov.DataBytes, 10),
		"zero_bytes":      strconv.FormatInt(cov.ZeroBytes, 10),
		"zero_ratio":      strconv.FormatFloat(cov.ZeroRatio, 'f', 4, 64),
		"last_data_end":   strconv.FormatInt(cov.LastDataEnd, 10),
		"granularity":     strconv.FormatInt(cov.Granularity, 10),
		"extents":         strconv.Itoa(len(cov.Extents)),
		"analysis_mode":   rep.AnalysisMode,
		"extents_file":    memoryExtentsName,
	}
	if cov.Warning != "" {
		extra["coverage_warning"] = cov.Warning
	}
	if sc := registeredNativeScanner(); sc != nil {
		extra["native_scanner"] = sc.Name()
	}
	ev := model.Event{
		// The emitter assigns IDs to scanner events; this one is built here,
		// so it needs its own. Without it the row is stored with an empty id,
		// which collides with the next coverage row and breaks that import.
		ID:           uuid.NewString(),
		CaseID:       caseID,
		CollectionID: collectionID, SourceFileID: sf.ID,
		EventType: memory.EventMemoryImageCoverage, Confidence: 1.0, Extra: extra,
		ArtifactType: model.ArtifactMemoryAnalysis, Parser: memoryCoverageParser,
		SourceReference: "memory/coverage",
	}
	if haveBasis {
		ev.Timestamp = basis
		extra["snapshot_time_from"] = "the clock recorded in the image or the collection's recorded time"
	} else {
		extra["timestamp_unknown"] = "neither the image nor the collection records a time, so this event is undated"
	}
	return ev
}

// nativeMemoryEvents builds the coverage event and, when a scanner is
// registered, everything the scanner emitted. Every event is normalised here
// so the provenance and the timestamp basis are the API layer's decision, not
// each scanner's.
func (s *Service) nativeMemoryEvents(caseID, collectionID string, sf model.SourceFile, imagePath string, rep memoryImageReport, cov memory.Coverage) ([]model.Event, *memory.NativeReport, error) {
	col, _ := s.store.GetCollection(collectionID)
	basis, haveBasis := memorySnapshotBasis(rep, col)
	events := []model.Event{s.coverageEvent(caseID, collectionID, sf, rep, cov, basis, haveBasis)}

	sc := registeredNativeScanner()
	if sc == nil {
		return events, nil, nil
	}
	view, err := openMemoryImage(imagePath)
	if err != nil {
		return events, nil, fmt.Errorf("opening the image for the native scan: %w", err)
	}
	defer view.close()
	capped := false
	emit := func(ev model.Event) error {
		if len(events) >= maxNativeEvents {
			capped = true
			return nil
		}
		ev.ID = uuid.NewString()
		ev.CaseID, ev.CollectionID, ev.SourceFileID = caseID, collectionID, sf.ID
		ev.ArtifactType = model.ArtifactMemoryAnalysis
		if ev.Parser == "" {
			ev.Parser = sc.Name()
		}
		if ev.Confidence == 0 {
			ev.Confidence = 1.0
		}
		if ev.Extra == nil {
			ev.Extra = map[string]string{}
		}
		if ev.Extra["timestamp_basis"] == "" {
			ev.Extra["timestamp_basis"] = "memory_snapshot"
		}
		ev.Extra["native_scanner"] = sc.Name()
		if ev.Timestamp.IsZero() {
			if haveBasis {
				ev.Timestamp = basis
				if ev.Extra["snapshot_time_from"] == "" {
					ev.Extra["snapshot_time_from"] = "the clock recorded in the image or the collection's recorded time"
				}
			} else if ev.Extra["timestamp_unknown"] == "" {
				ev.Extra["timestamp_unknown"] = "neither the image nor the collection records a time, so this event is undated"
			}
		}
		events = append(events, ev)
		return nil
	}
	report, err := sc.Scan(context.Background(), view.r, view.size, cov.Extents, emit)
	if capped {
		report.Notes = append(report.Notes, fmt.Sprintf("Tracefall recorded at most %d native events from this image; the scanner's own report says what it found", maxNativeEvents))
		report.Capped = map[string]bool{"all": true}
	}
	if err != nil {
		// A scan that failed part way is recorded, and the events it did
		// emit are kept: they were really seen in memory. The report says
		// the scan did not complete.
		report.Notes = append(report.Notes, "the native scan did not complete: "+err.Error())
		return events, &report, nil
	}
	return events, &report, nil
}

// persistMemoryEvents saves the coverage/native events for this source. They
// go through the same deduplication and observation bookkeeping as parsed
// events, so a re-import of the same image does not double them.
func (s *Service) persistMemoryEvents(caseID, collectionID string, sf model.SourceFile, events []model.Event) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	saved := 0
	err := s.store.WithSourceTransaction(context.Background(), func(st *store.Store) error {
		newEvents, observations, err := deduplicateIn(st, caseID, collectionID, events, nil)
		if err != nil {
			return err
		}
		if err := st.SaveEvents(newEvents); err != nil {
			return err
		}
		if err := st.SaveEventObservations(observations); err != nil {
			return err
		}
		saved = len(newEvents)
		return nil
	})
	return saved, err
}

// attachMemoryInfo adds the memory analysis details to the report's
// evidence list. The plugin outcomes come from the extracted analysis, so
// a plugin that failed is named in the report rather than silently absent.
func (s *Service) attachMemoryInfo(ev []report.Evidence, collections []model.Collection) {
	for i, col := range collections {
		if i >= len(ev) || col.SourceType != model.SourceTypeMemoryImage {
			continue
		}
		r, ok := s.loadMemoryReport(col.CaseID, col.ID)
		if !ok {
			ev[i].Memory = &report.MemoryInfo{Volatility: "unknown", Isolation: "unknown",
				Notes: []string{"The memory record for this collection is missing, so how it was analysed cannot be shown."}}
			continue
		}
		m := &report.MemoryInfo{Volatility: r.Volatility, Isolation: r.Isolation, Size: humanBytes(r.ImageSize), Notes: r.Notes}
		for _, k := range []string{"NTBuildLab", "Major/Minor", "Is64Bit", "SystemTime", "Kernel Base", "NtProductType", "NtMajorVersion", "NtMinorVersion"} {
			if v := r.Info[k]; v != "" {
				m.Info = append(m.Info, report.KV{Key: k, Value: v})
			}
		}
		// The coverage facts use the same key/value surface as the OS
		// facts, so a reader of the report sees how much of the image was
		// actually there next to what was identified in it.
		if r.Coverage != nil {
			m.Info = append(m.Info,
				report.KV{Key: "Analysis", Value: analysisModeSentence(r)},
				report.KV{Key: "Image data", Value: fmt.Sprintf("%s of %s in %d extent(s) of %s", humanData(r.Coverage.DataBytes), humanData(r.Coverage.SizeBytes), r.Coverage.ExtentCount, humanData(r.Coverage.Granularity))},
				report.KV{Key: "Last data ends", Value: fmt.Sprintf("%s of %s", humanData(r.Coverage.LastDataEnd), humanData(r.Coverage.SizeBytes))},
				report.KV{Key: "Zero", Value: fmt.Sprintf("%.1f%%", r.Coverage.ZeroRatio*100)},
			)
			if r.Coverage.ScanStatus != "complete" {
				m.Info = append(m.Info, report.KV{Key: "Coverage scan", Value: r.Coverage.ScanStatus + ": data ranges are not final"})
			}
		}
		if r.Native != nil {
			m.Plugins = append(m.Plugins, report.KV{Key: r.Native.Scanner,
				Value: fmt.Sprintf("ok, %s read, %s skipped, %d event(s)", humanData(r.Native.Scanned), humanData(r.Native.Skipped), countNativeEvents(r.Native))})
		} else if registeredNativeScanner() != nil && r.AnalysisMode != memoryModeVolatility {
			m.Plugins = append(m.Plugins, report.KV{Key: registeredNativeScanner().Name(), Value: "not run yet; import the evidence to scan it"})
		}
		if b, err := os.ReadFile(filepath.Join(s.files.EvidenceDir(col.CaseID, col.ID), filepath.FromSlash(memoryAnalysisPath))); err == nil {
			var a memory.Analysis
			if json.Unmarshal(b, &a) == nil {
				for _, p := range a.Plugins {
					out := fmt.Sprintf("ok, %d row(s)", len(p.Rows))
					if p.Status != memory.StatusOK {
						out = "FAILED: " + p.Error
					}
					m.Plugins = append(m.Plugins, report.KV{Key: p.Plugin, Value: out})
				}
			}
		} else {
			m.Notes = append(m.Notes, "The plugin set has not been run yet; import the evidence to analyse it.")
		}
		ev[i].Memory = m
	}
}

func analysisModeSentence(r memoryImageReport) string {
	switch r.AnalysisMode {
	case memoryModeNativeOnly:
		return "native scanner only; Volatility did not identify the image"
	case memoryModeBoth:
		return "Volatility and the native scanner"
	default:
		return "Volatility 3"
	}
}

func countNativeEvents(r *memory.NativeReport) int {
	n := 0
	for _, c := range r.Counts {
		n += c
	}
	return n
}
