// AD1 forensic image ingestion (Phase 7). This file is the adapter layer
// between internal/ad1 (which only knows how to read the container
// format) and the rest of this package's existing Discover/Select/Import
// evidence workflow -- see docs/ad1-ingestion.md for the full design
// writeup. Nothing here duplicates that workflow: an AD1 collection is
// cataloged the same way a ZIP/local-path one is (a Collection row plus
// one SourceFile row per contained file, see catalogAD1), and imported
// the same way too (ImportEvidence's existing loop, with one small
// adapter -- extractAD1Entry, called from ImportEvidence -- that
// materializes exactly the selected entry's bytes on disk immediately
// before internal/ingest.ParseFile reads them, exactly as ParseFile
// already expects for every other collection type).
package api

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/ad1"
	"tracefall/internal/evidencepath"
	"tracefall/internal/ingest"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
	"tracefall/internal/wmirepo"
)

// sniffStagedFile peeks at a file already written to disk (an uploaded
// evidence package staged by stageUpload) and reports whether it's an
// AD1 image, and separately whether it's ADCRYPT-encrypted -- see
// ad1.Sniff. Errors opening the file are treated as "not AD1" by the
// caller (DiscoverEvidenceFromUpload falls through to the existing ZIP
// path, which will fail with its own clear error if the file isn't a
// zip either).
func sniffStagedFile(path string) (isAD1, isEncrypted bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return false, false, err
	}
	defer f.Close()
	return ad1.Sniff(f)
}

// discoverAD1Upload is DiscoverEvidenceFromUpload's AD1 branch: the
// upload has already been staged and hashed (stagingPath, uploadSize,
// archiveHash) and checked for duplicates by the caller. It takes
// ownership of stagingPath (renaming it into the collection's own
// directory, via casefiles.AD1Path) and sets *stagingClaimed so the
// caller's own deferred staging cleanup doesn't also try to remove it.
//
// Unlike the ZIP path, nothing is extracted here -- see catalogAD1's doc
// comment for why cataloging an AD1 is cheap by design (Phase 7
// requirement: discovery must stay cheap even for a large image).
//
// filename (the investigator's own name for the uploaded file, e.g.
// "DiskDrigger.ad1") is stored as OriginalFilename purely for display --
// it is NEVER used to relocate the container on disk. At import time,
// ad1SegmentPathsForCollection reopens an upload-sourced AD1 by its
// deterministic staged location (casefiles.AD1Path(caseID,
// collectionID)), not by this name, so a blank, missing, or
// attacker-influenced filename here can't affect where Tracefall reads
// evidence bytes from -- see that function's doc comment.
func (s *Service) discoverAD1Upload(caseID string, stagingPath string, stagingClaimed *bool, uploadSize int64, archiveHash, integrity, filename string) (DiscoverResult, error) {
	collectionID := uuid.NewString()
	ad1Path := s.files.AD1Path(caseID, collectionID)
	if filename == "" {
		filename = "AD1 forensic image"
	}
	collection := model.Collection{
		ID: collectionID, CaseID: caseID, CreatedAt: time.Now().UTC(),
		SourceType: model.SourceTypeAD1, ArchiveHash: archiveHash, IntegritySHA512: integrity,
		OriginalFilename:  filename, // display only -- see doc comment above
		EvidenceDirectory: s.files.EvidenceDir(caseID, collectionID),
		IngestionStatus:   model.CollectionStatusPending,
	}
	// The uploaded image needs a home on disk before it can be read, but
	// the collection ROW is committed only once the catalog is complete
	// (see catalogAD1). A corrupt or unreadable image therefore leaves
	// nothing behind in the database -- not even a "failed" collection.
	if err := s.files.EnsureCollectionDir(caseID, collectionID); err != nil {
		return DiscoverResult{}, fmt.Errorf("preparing collection storage: %w", err)
	}

	succeeded := false
	defer func() {
		if !succeeded {
			_ = s.files.RemoveCollectionDir(caseID, collectionID)
		}
	}()

	if err := os.Rename(stagingPath, ad1Path); err != nil {
		return DiscoverResult{}, fmt.Errorf("finalizing uploaded AD1 image: %w", err)
	}
	*stagingClaimed = true

	res, err := s.catalogAD1(caseID, collection, []string{ad1Path})
	if err != nil {
		return DiscoverResult{}, err
	}
	res.UploadSizeBytes = uploadSize

	_ = s.files.WriteMetadata(caseID, collectionID, res.Collection)

	succeeded = true
	s.audit(caseID, model.AuditEvidenceDiscovered, model.TargetCollection, collectionID,
		fmt.Sprintf("AD1 forensic image discovered from upload: %d file(s), %d supported", res.DiscoveredCount, res.SupportedCount))
	return res, nil
}

// discoverAD1FromPath is DiscoverEvidenceFromPath's AD1 branch: path
// already sniffed as AD1 by the caller. Unlike an uploaded AD1, nothing
// is copied -- the segment file(s) stay exactly where the investigator
// put them (matching every other local-path collection's behavior;
// Tracefall never takes ownership of an investigator's own files) --
// findSiblingSegments locates any additional .ad2/.ad3/... segments next
// to path so a segmented local-path image can be opened in full, which
// an uploaded single-multipart-file AD1 cannot (see
// docs/ad1-ingestion.md's "Segmented images" section).
func (s *Service) discoverAD1FromPath(caseID, path string) (DiscoverResult, error) {
	segmentPaths, err := ad1SegmentPathsForLocalFile(path)
	if err != nil {
		return DiscoverResult{}, fmt.Errorf("locating AD1 segment files: %w", err)
	}

	hash, integrity, err := hashAD1Segments(segmentPaths)
	if err != nil {
		return DiscoverResult{}, fmt.Errorf("fingerprinting AD1 image: %w", err)
	}
	if err := s.checkDuplicateEvidence(caseID, hash); err != nil {
		return DiscoverResult{}, err
	}

	collectionID := uuid.NewString()
	collection := model.Collection{
		ID: collectionID, CaseID: caseID, CreatedAt: time.Now().UTC(),
		SourceType: model.SourceTypeAD1, ArchiveHash: hash, IntegritySHA512: integrity,
		OriginalFilename:  path, // the investigator's own first segment, reopened at import time -- never modified, never copied
		EvidenceDirectory: s.files.EvidenceDir(caseID, collectionID),
		IngestionStatus:   model.CollectionStatusPending,
	}

	// The collection directory holds files extracted from the image at
	// import time, so it has to exist; the collection ROW is committed
	// only once the catalog is complete (see catalogAD1). A corrupt image
	// leaves neither the directory nor any database row behind.
	if err := s.files.EnsureCollectionDir(caseID, collectionID); err != nil {
		return DiscoverResult{}, fmt.Errorf("preparing collection storage: %w", err)
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = s.files.RemoveCollectionDir(caseID, collectionID)
		}
	}()

	res, err := s.catalogAD1(caseID, collection, segmentPaths)
	if err != nil {
		return DiscoverResult{}, err
	}
	succeeded = true
	s.audit(caseID, model.AuditEvidenceDiscovered, model.TargetCollection, collectionID,
		fmt.Sprintf("AD1 forensic image discovered from local path %q: %d file(s), %d supported", path, res.DiscoveredCount, res.SupportedCount))
	return res, nil
}

// ad1SegmentPathsForLocalFile returns the full ordered segment list for a
// local-path AD1 (first segment always first).
func ad1SegmentPathsForLocalFile(first string) ([]string, error) {
	return ad1.FindSiblingSegments(first)
}

// hashAD1Segments computes a deterministic SHA-256 across every segment
// file's raw bytes in order -- the AD1 analog of hashDirectory, streamed
// rather than loaded into memory (see internal/ad1's package doc comment
// on why an AD1 image is never fully buffered).
func hashAD1Segments(segmentPaths []string) (sha256Hex, sha512Hex string, err error) {
	// Segments are hashed in order as one continuous byte stream: a
	// segmented AD1 is one logical evidence object, so its integrity
	// hash covers the whole image, not each part separately.
	h256, h512 := sha256.New(), sha512.New()
	h := io.MultiWriter(h256, h512)
	for _, p := range segmentPaths {
		f, err := os.Open(p)
		if err != nil {
			return "", "", err
		}
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return "", "", err
		}
	}
	return hex.EncodeToString(h256.Sum(nil)), hex.EncodeToString(h512.Sum(nil)), nil
}

// catalogAD1 opens the AD1 image at segmentPaths and walks it
// (internal/ad1.Container.Walk), turning each FILE entry (directories
// aren't modeled as SourceFile rows, matching ingest.Discover's identical
// choice for ZIP/local-path collections) into a model.SourceFile row --
// classified against the same parser registry ingest.Discover uses, so
// an EvtxECmd CSV found inside an AD1 is recognized exactly as it would
// be if it had arrived in a KAPE ZIP. This is deliberately as cheap as
// internal/ad1 can make it: Walk only reads each entry's fixed-size
// header and small metadata items, never decompresses file content, so
// cataloging a large image stays fast (Phase 7 requirement 8) --
// SHA-256 is left blank here (see model.SourceFile.SHA256's doc comment)
// and only computed once a file is actually selected and imported
// (extractAD1Entry). Any MD5/SHA1 AD1 itself recorded is surfaced
// immediately, in EmbeddedHash, since that costs nothing extra to read.
func (s *Service) catalogAD1(caseID string, collection model.Collection, segmentPaths []string) (DiscoverResult, error) {
	collectionID := collection.ID
	c, err := ad1.Open(segmentPaths, s.ad1Limits)
	if err != nil {
		return DiscoverResult{}, fmt.Errorf("%w: %v", ErrInvalidAD1, err)
	}
	defer c.Close()

	registry := ingest.Registry()
	now := time.Now().UTC()
	seenHashes := map[string]bool{}
	// make(...,0,...), not `var`: DiscoverResult.SourceFiles has no
	// `omitempty`, so an AD1 with zero entries (TestAD1_EmptyImage) would
	// otherwise serialize this as JSON `null` -- the frontend already
	// guards this specific field defensively (`disc.source_files || []`,
	// see internal/web/static/app.js), so this isn't a live crash, just
	// bringing it in line with the fix applied to the equivalent nil-slice
	// bug class found elsewhere (internal/api/service.go's Investigation
	// and ImportEvidence) during Phase 7 browser verification.
	sourceFiles := make([]model.SourceFile, 0, 16)
	var supported, unsupported, duplicate int
	// hiveByLower and logRows let the catalog label a transaction log as the
	// companion of the hive beside it once the container has been walked.
	hiveByLower := map[string]string{}
	var logRows []int

	walkErr := c.Walk(func(e ad1.Entry) error {
		if e.IsDir {
			return nil
		}
		// Identified by NAME AND CONTENT, exactly as a walked directory
		// is -- ingest.MatchParser is the one place that decision lives.
		//
		// Cataloging used to look only at the name here, which meant a
		// hive renamed inside a triage image was invisible: catalogued
		// unsupported, never importable, and absent from a case that
		// contained it. It also meant a text file named SAM was still
		// claimed as a hive from an AD1 after the directory path had
		// stopped doing that. Reading a bounded 512-byte prefix costs
		// about 0.6s over a 7,000-entry, 720 MB image and finds the
		// hives -- measured, not assumed.
		header, _ := c.ExtractPrefix(e, parsers.SniffLength)
		var artifactType, parserName string
		supportedFile := false
		if p := ingest.MatchParser(e.Path, header, registry); p != nil {
			artifactType, parserName, supportedFile = p.ArtifactType(), p.Name(), true
		} else {
			// Nothing claimed it. Say what it IS anyway where the bytes
			// allow -- a registry transaction log, a browser database
			// Tracefall does not parse, a cached response body. Same
			// call a walked directory makes, so the two paths cannot
			// disagree about the same file.
			artifactType = ingest.RecognizeUnparsed(e.Path, header)
		}
		embedded := embeddedHashString(e)

		sf := model.SourceFile{
			ID: uuid.NewString(), CaseID: caseID, CollectionID: collectionID,
			OriginalFilename: e.Name, Path: e.Path, ArtifactType: artifactType, Parser: parserName,
			Supported: supportedFile, SizeBytes: e.SizeBytes, EmbeddedHash: embedded, DiscoveredAt: now,
		}
		switch {
		case !supportedFile:
			sf.ImportStatus = model.SourceFileUnsupported
			unsupported++
		case artifactType != model.ArtifactWMIRepository && embedded != "" && seenHashes[embedded]:
			// Best-effort intra-batch duplicate detection using AD1's own
			// embedded hash, when it recorded one -- see this file's doc
			// comment on why a true SHA-256 (what ingest.Discover uses
			// for this same check on a ZIP/local-path collection) isn't
			// affordable here. An AD1 with no embedded hashes at all
			// simply doesn't get this check; that's a narrower guarantee
			// than the ZIP path's, documented in docs/ad1-ingestion.md.
			sf.ImportStatus = model.SourceFileDuplicate
			duplicate++
			supported++
		default:
			sf.ImportStatus = model.SourceFileDiscovered
			supported++
		}
		if embedded != "" {
			seenHashes[embedded] = true
		}
		if supportedFile && artifactType == model.ArtifactRegistryHive {
			hiveByLower[strings.ToLower(e.Path)] = e.Path
		} else if !supportedFile && companionLogName(e.Name) {
			logRows = append(logRows, len(sourceFiles))
		}
		sourceFiles = append(sourceFiles, sf)
		return nil
	})
	if walkErr != nil {
		return DiscoverResult{}, fmt.Errorf("%w: %v", ErrInvalidAD1, walkErr)
	}
	for _, i := range logRows {
		if hive, ok := companionHiveOf(sourceFiles[i].Path, hiveByLower); ok {
			sourceFiles[i].ParseCoverage = &model.ParseCoverage{CompanionOf: hive}
		}
	}

	if len(sourceFiles) == 0 {
		return DiscoverResult{}, fmt.Errorf("%w: the AD1 image contains no files", ErrNoEvidenceFound)
	}

	// Nothing above wrote to the database, so a corrupt, empty or
	// unreadable image returns having created no collection at all.
	collection.IngestionStatus = model.CollectionStatusPending
	collection.FileCount = len(sourceFiles)
	collection.SupportedFileCount = supported
	collection.UnsupportedFileCount = unsupported
	full, err := s.commitDiscovery(collection, sourceFiles)
	if err != nil {
		return DiscoverResult{}, err
	}

	triaged := triageAll(sourceFiles)
	return DiscoverResult{
		Collection: full, SourceFiles: firstEvidencePage(triaged), Coverage: computeCoverage(triaged),
		SourceFilesTotal: len(triaged), SourceFilesPageSize: defaultEvidencePageSize,
		DiscoveredCount: len(sourceFiles), SupportedCount: supported, UnsupportedCount: unsupported, DuplicateCount: duplicate,
	}, nil
}

// embeddedHashString formats an AD1 entry's own reported hash (preferring
// SHA-1 over MD5 when both are present, the stronger of the two) as
// "algo:hexdigest", or "" if AD1 recorded neither -- see
// model.SourceFile.EmbeddedHash's doc comment.
func embeddedHashString(e ad1.Entry) string {
	if e.SHA1 != "" {
		return "sha1:" + e.SHA1
	}
	if e.MD5 != "" {
		return "md5:" + e.MD5
	}
	return ""
}

// extractAD1Entry is ImportEvidence's adapter for an AD1-sourced
// collection: it materializes exactly the one requested file's bytes
// under the collection's EvidenceDirectory (creating parent directories
// as needed, the same layout ingest.ParseFile already expects for every
// other collection type), computes Tracefall's own SHA-256 while writing
// it (a natural byproduct of the copy, not an extra pass over the data),
// and records that hash via Store.SetSourceFileSHA256. It never modifies
// the original AD1 -- every read goes through internal/ad1's read-only
// Container.Extract. Called once per selected file, immediately before
// ingest.ParseFile reads that same path -- see ImportEvidence.
func (s *Service) extractAD1Entry(caseID, collectionID string, sf model.SourceFile) error {
	x, err := s.newAD1Extractor(caseID, collectionID)
	if err != nil {
		return err
	}
	defer x.Close()
	return x.extract(sf)
}

// ad1Extractor materializes AD1 entries by INDEX LOOKUP rather than by
// searching the image for each one.
//
// # Why it exists
//
// extractAD1Entry used to open the container and walk the whole entry
// tree once per file, stopping at nothing: the callback recorded a match
// and let the traversal run to the end. On a 720 MB image of 8,241
// entries one full walk costs 1.55 s, so importing 1,474 files performed
// about 12.1 million entry reads and spent ~22 minutes doing it -- the
// dominant cost of ingestion, and an accidental O(files x entries).
//
// Opening once and indexing by path makes it O(entries + files): one
// 1.55 s walk for the whole import, then a map lookup per file. The
// index holds entry metadata only -- offsets, names, sizes, hashes --
// never file CONTENT, so a 720 MB image costs a couple of megabytes of
// index and the evidence is still streamed one entry at a time.
//
// # What it does not change
//
// The selection rule is preserved exactly: an AD1 may hold more than one
// entry for the same path (a real image had both a 29,880-byte and a
// 0-byte CHROME.EXE-5A1054B7.pf), so the entry whose size matches the
// catalogued size wins, and the LAST path match is the fallback when
// none matches. Extraction, path containment and SHA-256 recording are
// the same code as before.
type ad1Extractor struct {
	svc          *Service
	caseID       string
	collectionID string
	container    *ad1.Container
	// byPath holds every non-directory entry for a path, in the order
	// the walk found them -- which is what makes "first size match, else
	// last path match" reproducible from the index.
	byPath map[string][]ad1.Entry
	// logs indexes every non-directory entry named like a registry transaction
	// log (*.LOG1, *.LOG2, *.LOG), by lower-cased cataloged path.
	logs                map[string][]ad1.Entry
	sqliteSidecars      map[string][]ad1.Entry
	logsTruncated       bool
	logCount            int
	companionIndexLimit int
	companionBytes      int64
	companions          map[string][]model.HiveCompanion
	rows                map[string]model.SourceFile
}

// newAD1Extractor opens the collection's image once and indexes it.
func (s *Service) newAD1Extractor(caseID, collectionID string) (*ad1Extractor, error) {
	segmentPaths, err := s.ad1SegmentPathsForCollection(caseID, collectionID)
	if err != nil {
		return nil, err
	}
	c, err := ad1.Open(segmentPaths, s.ad1Limits)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAD1, err)
	}

	x := &ad1Extractor{
		svc: s, caseID: caseID, collectionID: collectionID,
		container: c, byPath: make(map[string][]ad1.Entry, 1024),
		logs:                map[string][]ad1.Entry{},
		sqliteSidecars:      map[string][]ad1.Entry{},
		companions:          map[string][]model.HiveCompanion{},
		companionIndexLimit: maxCompanionIndex,
	}
	if err := c.Walk(func(e ad1.Entry) error {
		if e.IsDir {
			return nil
		}
		x.byPath[e.Path] = append(x.byPath[e.Path], e)
		if companionLogName(e.Name) {
			if x.logCount >= x.companionIndexLimit {
				x.logsTruncated = true
			} else {
				x.logCount++
				lk := strings.ToLower(e.Path)
				x.logs[lk] = append(x.logs[lk], e)
			}
		}
		if sqliteSidecarName(e.Name) && len(x.sqliteSidecars) < maxCompanionIndex {
			lk := strings.ToLower(e.Path)
			x.sqliteSidecars[lk] = append(x.sqliteSidecars[lk], e)
		}
		return nil
	}); err != nil {
		c.Close()
		return nil, fmt.Errorf("%w: %v", ErrInvalidAD1, err)
	}
	return x, nil
}

func (x *ad1Extractor) Close() error {
	if x == nil || x.container == nil {
		return nil
	}
	return x.container.Close()
}

// entryFor picks the indexed entry for a catalogued source file, using
// the same rule the per-file walk used.
func (x *ad1Extractor) entryFor(sf model.SourceFile) (ad1.Entry, bool) {
	candidates := x.byPath[sf.Path]
	if len(candidates) == 0 {
		return ad1.Entry{}, false
	}
	for _, e := range candidates {
		if e.SizeBytes == sf.SizeBytes {
			return e, true
		}
	}
	return candidates[len(candidates)-1], true
}

// extract materializes one entry's bytes under the collection's evidence
// directory and records Tracefall's own SHA-256 of what it wrote. When the
// entry is a registry hive, sibling transaction logs (.LOG1/.LOG2/.LOG) are
// extracted beside it so regf.OpenReplayed automatically replays them.
func (x *ad1Extractor) extract(sf model.SourceFile) error {
	entry, found := x.entryFor(sf)
	if !found {
		return fmt.Errorf("%w: %q no longer found in AD1 image", ad1.ErrNotFound, sf.Path)
	}
	sum, _, err := x.writeEntry(sf.Path, sf.OriginalFilename, entry, -1)
	if err != nil {
		return err
	}
	if err := x.svc.store.SetSourceFileSHA256(sf.ID, sum); err != nil {
		return fmt.Errorf("recording extracted file hash: %w", err)
	}
	if sf.ArtifactType == model.ArtifactRegistryHive {
		x.extractCompanions(sf)
	}
	x.extractSQLiteSidecars(sf)
	return nil
}

// writeEntry copies one AD1 entry's bytes to its place under the collection's
// evidence directory and returns its SHA-256 and byte count. When maxBytes >= 0,
// extraction stops with errCompanionOversize if the decompressed stream exceeds
// maxBytes (protecting against a container whose declared size is smaller than
// its decompressed payload).
func (x *ad1Extractor) writeEntry(relPath, originalFilename string, entry ad1.Entry, maxBytes int64) (string, int64, error) {
	evidenceDirAbs, err := filepath.Abs(x.svc.files.EvidenceDir(x.caseID, x.collectionID))
	if err != nil {
		return "", 0, fmt.Errorf("resolving evidence directory: %w", err)
	}
	dest := filepath.Join(evidenceDirAbs, filepath.FromSlash(relPath))
	// Belt-and-suspenders, mirroring internal/archive's safeJoin: entry
	// names are already validated component-by-component during Walk
	// (see ad1.validateEntryName), so relPath can't actually contain a
	// ".." segment -- but a corrupt/hostile AD1 is exactly the situation
	// where trusting only one layer of validation is the wrong call.
	if rel, relErr := filepath.Rel(evidenceDirAbs, dest); relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", 0, fmt.Errorf("%w: entry path %q would resolve outside the extraction directory", ad1.ErrCorrupt, relPath)
	}
	var out *os.File
	if wmirepo.BundleRole(strings.ToUpper(originalFilename)) {
		out, err = evidencepath.Create(evidenceDirAbs, relPath)
	} else {
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return "", 0, fmt.Errorf("creating destination directory for extracted AD1 entry: %w", err)
		}
		out, err = os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	}
	if err != nil {
		return "", 0, fmt.Errorf("creating extracted file: %w", err)
	}
	defer out.Close()

	h := sha256.New()
	dst := io.MultiWriter(out, h)
	if maxBytes >= 0 {
		dst = &boundedCompanionWriter{w: dst, remaining: maxBytes}
	}
	written, err := x.container.Extract(entry, dst)
	if err != nil {
		return "", written, err
	}
	return hex.EncodeToString(h.Sum(nil)), written, nil
}

// ad1SegmentPathsForCollection re-resolves an AD1 collection's segment
// files at import time.
//
// An uploaded collection's original bytes always live at the
// deterministic path casefiles.AD1Path(caseID, collectionID) (see
// discoverAD1Upload) -- checked first, and used whenever it exists,
// regardless of whatever Collection.OriginalFilename says (that field is
// upload-sourced collections' display name only, e.g. "DiskDrigger.ad1",
// never a real filesystem path -- see discoverAD1Upload's doc comment).
//
// Otherwise this is a local-path collection, whose OriginalFilename IS
// the investigator's own real first-segment path (never copied, per
// discoverAD1FromPath) -- sibling .ad2/.ad3/... segments are re-derived
// from it the same way discovery did (never recorded individually; the
// sibling set is a deterministic function of the first segment's path
// and is re-validated by ad1.Open regardless).
func (s *Service) ad1SegmentPathsForCollection(caseID, collectionID string) ([]string, error) {
	collection, err := s.store.GetCollection(collectionID)
	if err != nil || collection.CaseID != caseID {
		return nil, ErrCollectionNotFound
	}
	if uploaded := s.files.AD1Path(caseID, collectionID); fileExists(uploaded) {
		return []string{uploaded}, nil
	}
	return ad1SegmentPathsForLocalFile(collection.OriginalFilename)
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
