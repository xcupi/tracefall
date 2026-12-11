package api

import (
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/ad1"
	"tracefall/internal/archive"
	"tracefall/internal/ingest"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	// maxNestedForensicContainers bounds how many heavy forensic disk/AD1 images
	// one evidence directory or archive may automatically unpack into related
	// collections.
	maxNestedForensicContainers = 4

	// maxNestedTriageArchives bounds how many lightweight nested triage archives
	// (.tar/.tar.gz/.zip, such as multi-bundle Linux/Windows collector outputs)
	// may unpack in one parent folder without truncating sub-archives like cron
	// or SSH bundles.
	maxNestedTriageArchives = 12

	// maxNestedContainerDepth limits container discovery to top-level paths
	// (depth 0 = root/file, depth 1 = root/dir/file, depth 2 = root/a/b/file).
	maxNestedContainerDepth = 2

	// maxNestedZipDepth limits recursive nested .zip unpacking (e.g. folder ->
	// outer.zip [depth 1] -> inner.zip [depth 2]; further nested zips stop).
	maxNestedZipDepth = 2

	// minNestedRawDiskBytes rejects tiny .img/.raw/.dd files inside a folder.
	minNestedRawDiskBytes = 4096
)

// maxGzipDiskImageBytes bounds decompressed bytes written when unpacking a
// gzip-compressed disk image (.img.gz / .raw.gz / .dd.gz). A variable so
// tests can exercise the cap cheaply.
var maxGzipDiskImageBytes int64 = 2 << 30 // 2 GiB

// Nested .zip safety bounds (variables so unit tests can exercise caps cheaply).
var (
	maxNestedZipEntries          = 50_000
	maxNestedZipBytes      int64 = 4 << 30 // 4 GiB total uncompressed cap
	maxNestedZipFileBytes  int64 = 1 << 30 // 1 GiB per-file uncompressed cap
	maxNestedZipRatio            = 300.0
	nestedZipRatioMinBytes int64 = 10 << 20 // 10 MiB threshold for ratio check
)

type nestedContainerKind int

const (
	nestedContainerNone nestedContainerKind = iota
	nestedContainerAD1
	nestedContainerDisk
	nestedContainerGzipDisk
	nestedContainerTarGz
	nestedContainerTar
	nestedContainerZip
)

func isGzipDiskImageName(path string) bool {
	lower := strings.ToLower(filepath.Base(strings.ReplaceAll(path, `\`, "/")))
	return strings.HasSuffix(lower, ".img.gz") ||
		strings.HasSuffix(lower, ".raw.gz") ||
		strings.HasSuffix(lower, ".dd.gz")
}

func hasGzipMagic(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var head [2]byte
	n, _ := f.ReadAt(head[:], 0)
	return n == 2 && head[0] == 0x1f && head[1] == 0x8b
}

func sniffGzipDiskImage(path, name string) bool {
	if !isGzipDiskImageName(name) && !isGzipDiskImageName(path) {
		return false
	}
	return hasGzipMagic(path)
}

func classifyNestedForensicContainer(path, name string) (nestedContainerKind, bool) {
	lower := strings.ToLower(name)

	if isGzipDiskImageName(lower) {
		if hasGzipMagic(path) {
			return nestedContainerGzipDisk, true
		}
		return nestedContainerNone, false
	}

	if archive.IsTarGzName(lower) {
		if archive.SniffTarGzFile(path, name) {
			return nestedContainerTarGz, true
		}
		return nestedContainerNone, false
	}

	if archive.IsTarName(lower) {
		if archive.SniffTarFile(path, name) {
			return nestedContainerTar, true
		}
		return nestedContainerNone, false
	}

	ext := strings.ToLower(filepath.Ext(lower))
	switch ext {
	case ".ad1":
		// Only primary .ad1 segments; sibling .ad2/.ad3 segments are resolved
		// automatically by ad1.FindSiblingSegments.
		isAD1, _, err := sniffStagedFile(path)
		if err == nil && isAD1 {
			return nestedContainerAD1, true
		}
		return nestedContainerNone, false

	case ".e01", ".ex01", ".vhd", ".vhdx":
		if sniffDiskImage(path) {
			return nestedContainerDisk, true
		}
		return nestedContainerNone, false

	case ".vmdk":
		// Skip flat/split extent data files; the descriptor .vmdk opens them.
		if strings.HasSuffix(lower, "-flat.vmdk") || isVMDKSplitExtent(lower) {
			return nestedContainerNone, false
		}
		if sniffDiskImage(path) {
			return nestedContainerDisk, true
		}
		return nestedContainerNone, false

	case ".img", ".raw", ".dd":
		st, err := os.Stat(path)
		if err != nil || st.Size() < minNestedRawDiskBytes {
			return nestedContainerNone, false
		}
		if sniffDiskImage(path) {
			return nestedContainerDisk, true
		}
		return nestedContainerNone, false

	case ".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm",
		".apk", ".jar", ".xpi", ".crx",
		".odt", ".ods", ".odp", ".epub",
		".war", ".ear", ".nupkg", ".whl", ".vsix", ".ipa", ".appx", ".msix":
		// Never unpack Office OOXML documents, Android APKs, browser
		// extensions, or package archives as forensic evidence ZIPs.
		return nestedContainerNone, false

	case ".zip":
		if hasZipMagic(path) && isNestedForensicZip(path) {
			return nestedContainerZip, true
		}
		return nestedContainerNone, false

	default:
		return nestedContainerNone, false
	}
}

func hasZipMagic(filePath string) bool {
	f, err := os.Open(filePath)
	if err != nil {
		return false
	}
	defer f.Close()
	var head [4]byte
	n, _ := f.ReadAt(head[:], 0)
	if n < 4 {
		return false
	}
	h := string(head[:4])
	return h == "PK\x03\x04" || h == "PK\x05\x06" || h == "PK\x07\x08"
}

var nestedZipDriveLetterRe = regexp.MustCompile(`^[A-Za-z]:[\\/]`)

// cleanSafeNestedZipPath validates a ZIP entry name against ZipSlip path
// traversal and absolute/UNC paths, returning a clean forward-slash relative
// path or an error if unsafe.
func cleanSafeNestedZipPath(name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", errors.New("empty or NUL entry name")
	}
	norm := strings.ReplaceAll(name, `\`, "/")
	if strings.HasPrefix(norm, "/") || nestedZipDriveLetterRe.MatchString(norm) {
		return "", errors.New("absolute path")
	}
	cleaned := path.Clean(norm)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", errors.New("path traversal")
	}
	return cleaned, nil
}

func safeNestedZipJoin(destAbs, name string) (string, error) {
	cleaned, err := cleanSafeNestedZipPath(name)
	if err != nil {
		return "", err
	}
	target := filepath.Join(destAbs, filepath.FromSlash(cleaned))
	rel, err := filepath.Rel(destAbs, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("resolved outside destination directory")
	}
	return target, nil
}

var nestedZipForensicExts = map[string]bool{
	".evtx": true, ".evt": true, ".pcap": true, ".pcapng": true, ".cap": true,
	".pf": true, ".lnk": true, ".reg": true, ".hive": true, ".hve": true,
	".dat": true, ".db": true, ".sqlite": true, ".sqlite3": true,
	".log": true, ".txt": true, ".csv": true, ".tsv": true, ".json": true,
	".jsonl": true, ".ndjson": true, ".xml": true, ".plist": true,
	".ps1": true, ".psm1": true, ".psd1": true, ".bat": true, ".cmd": true,
	".vbs": true, ".vbe": true, ".js": true, ".jse": true, ".wsf": true,
	".hta": true, ".sh": true, ".bash": true, ".py": true, ".php": true,
	".aspx": true, ".jsp": true, ".eml": true, ".msg": true, ".wer": true,
	".etl": true, ".dmp": true, ".mdmp": true, ".kdump": true, ".tracev3": true,
	".ips": true, ".ad1": true, ".e01": true, ".vhdx": true, ".vhd": true,
	".vmdk": true, ".tar": true, ".gz": true, ".tgz": true, ".zip": true,
}

// isNestedForensicZip inspects a .zip file's central directory (and sniffs a
// bounded sample of candidate headers) to confirm it contains supported
// forensic artifacts or nested forensic containers while rejecting OOXML
// documents, APKs, or archives with no safe forensic entries.
func isNestedForensicZip(zipPath string) bool {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return false
	}
	defer zr.Close()
	if len(zr.File) == 0 {
		return false
	}
	if len(zr.File) > maxNestedZipEntries {
		// Let discoverNestedZipFromPath record an explicit limit-exceeded note.
		return true
	}

	var hasContentTypes, hasOfficeDoc, hasAndroidManifest, hasClassesDex bool
	var hasForensicCandidate bool
	var sniffCandidates []*zip.File

	for _, f := range zr.File {
		cleaned, err := cleanSafeNestedZipPath(f.Name)
		if err != nil || f.Mode()&os.ModeSymlink != 0 {
			continue
		}
		lower := strings.ToLower(cleaned)
		switch lower {
		case "[content_types].xml":
			hasContentTypes = true
		case "word/document.xml", "xl/workbook.xml", "ppt/presentation.xml":
			hasOfficeDoc = true
		case "androidmanifest.xml":
			hasAndroidManifest = true
		case "classes.dex":
			hasClassesDex = true
		}
		if strings.HasSuffix(f.Name, "/") || f.FileInfo().IsDir() || f.Flags&0x1 != 0 {
			continue
		}
		ext := strings.ToLower(path.Ext(lower))
		if nestedZipForensicExts[ext] {
			hasForensicCandidate = true
			continue
		}
		if len(sniffCandidates) < 64 && f.UncompressedSize64 > 0 && f.UncompressedSize64 <= uint64(maxNestedZipFileBytes) {
			sniffCandidates = append(sniffCandidates, f)
		}
	}

	// Reject OOXML documents and Android APKs even if renamed to .zip.
	if (hasContentTypes && hasOfficeDoc) || (hasAndroidManifest && hasClassesDex) {
		return false
	}
	if hasForensicCandidate {
		return true
	}
	if len(sniffCandidates) == 0 {
		return false
	}

	registry := ingest.Registry()
	buf := make([]byte, parsers.SniffLength)
	for _, f := range sniffCandidates {
		cleaned, err := cleanSafeNestedZipPath(f.Name)
		if err != nil {
			continue
		}
		if ingest.MatchParser(cleaned, nil, registry) != nil {
			return true
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		n, _ := io.ReadFull(rc, buf)
		_ = rc.Close()
		if n > 0 && ingest.MatchParser(cleaned, buf[:n], registry) != nil {
			return true
		}
	}
	return false
}

func isVMDKSplitExtent(lower string) bool {
	// Matches "...-s001.vmdk", "...-s002.vmdk", etc.
	if !strings.HasSuffix(lower, ".vmdk") || len(lower) < len("-s001.vmdk") {
		return false
	}
	stem := strings.TrimSuffix(lower, ".vmdk")
	idx := strings.LastIndex(stem, "-s")
	if idx < 0 || len(stem)-idx != 5 {
		return false
	}
	for i := idx + 2; i < len(stem); i++ {
		if stem[i] < '0' || stem[i] > '9' {
			return false
		}
	}
	return true
}

// discoverNestedForensicContainers scans top-level paths (depth <= 2) inside
// an evidence directory or extracted archive for forensic containers (.ad1,
// .e01, .vhd, .vhdx, .vmdk, .img, .raw, .dd, .img.gz/.raw.gz/.dd.gz,
// .tar/.tar.gz, and forensic .zip archives) and catalogs each as its own
// related collection in the same case. Failures on an individual container are
// recorded in the returned RelatedCollection note and never fail discovery of
// the parent directory/archive.
func (s *Service) discoverNestedForensicContainers(caseID, root string) []RelatedCollection {
	return s.discoverNestedForensicContainersAtDepth(caseID, root, 0)
}

func (s *Service) discoverNestedForensicContainersAtDepth(caseID, root string, nestDepth int) []RelatedCollection {
	type candidate struct {
		path string
		rel  string
		kind nestedContainerKind
		size int64
	}
	var found []candidate
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		rel, relErr := filepath.Rel(root, p)
		if relErr != nil || rel == "." {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		depth := strings.Count(relSlash, "/")
		if d.IsDir() {
			if depth >= maxNestedContainerDepth {
				return fs.SkipDir
			}
			return nil
		}
		if depth > maxNestedContainerDepth || !d.Type().IsRegular() {
			return nil
		}
		kind, ok := classifyNestedForensicContainer(p, d.Name())
		if !ok {
			return nil
		}
		var sz int64
		if info, ierr := d.Info(); ierr == nil {
			sz = info.Size()
		}
		found = append(found, candidate{path: p, rel: relSlash, kind: kind, size: sz})
		return nil
	})
	if len(found) == 0 {
		return nil
	}

	sort.Slice(found, func(i, j int) bool {
		if found[i].size != found[j].size {
			return found[i].size > found[j].size
		}
		return found[i].rel < found[j].rel
	})

	var out []RelatedCollection
	var heavyCount, archiveCount int
	for _, cand := range found {
		rc := RelatedCollection{Path: cand.rel}
		isLightweightArchive := cand.kind == nestedContainerTarGz || cand.kind == nestedContainerTar || cand.kind == nestedContainerZip
		if isLightweightArchive {
			if archiveCount >= maxNestedTriageArchives {
				rc.Status = "not_analyzed"
				rc.Note = "more forensic containers than one folder may add; add this one by path on its own"
				out = append(out, rc)
				continue
			}
			archiveCount++
		} else {
			if heavyCount >= maxNestedForensicContainers {
				rc.Status = "not_analyzed"
				rc.Note = "more forensic containers than one folder may add; add this one by path on its own"
				out = append(out, rc)
				continue
			}
			heavyCount++
		}

		var (
			res DiscoverResult
			err error
		)
		switch cand.kind {
		case nestedContainerAD1:
			if _, isEnc, sniffErr := sniffStagedFile(cand.path); sniffErr == nil && isEnc {
				err = fmt.Errorf("%w: %v", ErrInvalidAD1, ad1.ErrEncrypted)
			} else {
				res, err = s.discoverAD1FromPath(caseID, cand.path)
			}
		case nestedContainerDisk:
			res, err = s.discoverDiskImageFromPath(caseID, cand.path)
		case nestedContainerGzipDisk:
			res, err = s.discoverGzipDiskImageFromPath(caseID, cand.path)
		case nestedContainerTarGz, nestedContainerTar:
			res, err = s.discoverNestedTarGzFromPath(caseID, cand.path)
		case nestedContainerZip:
			if nestDepth >= maxNestedZipDepth {
				err = fmt.Errorf("nested zip exceeds maximum nesting depth (%d)", maxNestedZipDepth)
			} else {
				res, err = s.discoverNestedZipFromPath(caseID, cand.path, nestDepth+1)
			}
		}

		if err != nil {
			rc.Status = "not_analyzed"
			rc.Note = err.Error()
		} else {
			rc.Status = "discovered"
			rc.CollectionID = res.Collection.ID
		}
		out = append(out, rc)
		if err == nil && len(res.RelatedCollections) > 0 {
			for _, child := range res.RelatedCollections {
				child.Path = cand.rel + "/" + child.Path
				out = append(out, child)
			}
		}
	}
	return out
}

type nestedZipExtractResult struct {
	FilesExtracted   int
	TotalBytes       int64
	SkippedUnsafe    int
	SkippedEncrypted int
	SkippedSymlinks  int
}

// extractNestedZipSafe unpacks a nested .zip archive into destDir with strict
// ZipSlip path validation, symlink rejection, bounded entry count and
// uncompressed size caps, zip-bomb ratio enforcement, and graceful skipping of
// password-encrypted or unsafe entries without aborting the parent import.
func extractNestedZipSafe(zipPath, destDir string) (nestedZipExtractResult, error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return nestedZipExtractResult{}, fmt.Errorf("%w: %v", archive.ErrInvalidArchive, err)
	}
	defer zr.Close()

	if len(zr.File) > maxNestedZipEntries {
		return nestedZipExtractResult{}, fmt.Errorf("%w: nested zip contains %d entries, limit is %d",
			archive.ErrLimitExceeded, len(zr.File), maxNestedZipEntries)
	}

	destAbs, err := filepath.Abs(destDir)
	if err != nil {
		return nestedZipExtractResult{}, fmt.Errorf("resolving destination directory: %w", err)
	}

	var res nestedZipExtractResult
	for _, f := range zr.File {
		target, err := safeNestedZipJoin(destAbs, f.Name)
		if err != nil {
			res.SkippedUnsafe++
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			res.SkippedSymlinks++
			continue
		}
		if strings.HasSuffix(f.Name, "/") || f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return res, fmt.Errorf("creating directory %s: %w", f.Name, err)
			}
			continue
		}
		// Skip password-encrypted entries gracefully (ZIP general-purpose bit 0).
		if f.Flags&0x1 != 0 {
			res.SkippedEncrypted++
			continue
		}
		if f.UncompressedSize64 > uint64(maxNestedZipFileBytes) {
			return res, fmt.Errorf("%w: %s: declared uncompressed size %d exceeds per-file limit %d",
				archive.ErrLimitExceeded, f.Name, f.UncompressedSize64, maxNestedZipFileBytes)
		}
		if f.UncompressedSize64 >= uint64(nestedZipRatioMinBytes) {
			comp := f.CompressedSize64
			if comp == 0 {
				comp = 1
			}
			if float64(f.UncompressedSize64)/float64(comp) > maxNestedZipRatio {
				return res, fmt.Errorf("%w: %s: compression ratio too high", archive.ErrLimitExceeded, f.Name)
			}
		}

		rc, err := f.Open()
		if err != nil {
			if errors.Is(err, zip.ErrAlgorithm) {
				res.SkippedEncrypted++
				continue
			}
			res.SkippedEncrypted++
			continue
		}

		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			_ = rc.Close()
			return res, fmt.Errorf("creating parent directory for %s: %w", f.Name, err)
		}
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			_ = rc.Close()
			return res, fmt.Errorf("creating %s: %w", f.Name, err)
		}

		remaining := maxNestedZipBytes - res.TotalBytes
		capBytes := maxNestedZipFileBytes
		if remaining < capBytes {
			capBytes = remaining
		}
		if capBytes < 0 {
			capBytes = 0
		}
		n, copyErr := io.Copy(out, io.LimitReader(rc, capBytes+1))
		closeOutErr := out.Close()
		_ = rc.Close()
		if copyErr != nil {
			_ = os.Remove(target)
			// Corrupt/encrypted deflate stream on one entry should not abort sibling entries.
			res.SkippedEncrypted++
			continue
		}
		if closeOutErr != nil {
			_ = os.Remove(target)
			return res, closeOutErr
		}
		if n > capBytes {
			_ = os.Remove(target)
			return res, fmt.Errorf("%w: nested zip extracted size exceeds limit (%d bytes)",
				archive.ErrLimitExceeded, maxNestedZipBytes)
		}
		res.TotalBytes += n
		res.FilesExtracted++
	}
	return res, nil
}

// discoverNestedZipFromPath safely unpacks a nested .zip archive containing
// supported forensic artifacts into its own related collection while keeping
// its source path in OriginalFilename so pipeline resume and
// nestedRelatedCollections can track it.
func (s *Service) discoverNestedZipFromPath(caseID, zipPath string, nestDepth int) (DiscoverResult, error) {
	hash, integrity, err := hashAD1Segments([]string{zipPath})
	if err != nil {
		return DiscoverResult{}, fmt.Errorf("fingerprinting nested zip archive: %w", err)
	}
	if err := s.checkDuplicateEvidence(caseID, hash); err != nil {
		return DiscoverResult{}, err
	}

	collectionID := uuid.NewString()
	evidenceDir := s.files.EvidenceDir(caseID, collectionID)
	collection := model.Collection{
		ID: collectionID, CaseID: caseID, CreatedAt: time.Now().UTC(),
		SourceType: model.SourceTypeUpload, OriginalFilename: zipPath,
		ArchiveHash: hash, IntegritySHA512: integrity,
		EvidenceDirectory: evidenceDir, IngestionStatus: model.CollectionStatusPending,
	}
	if err := s.files.EnsureCollectionDir(caseID, collectionID); err != nil {
		return DiscoverResult{}, fmt.Errorf("preparing collection storage: %w", err)
	}
	succeeded := false
	defer func() {
		if !succeeded {
			_ = s.files.RemoveCollectionDir(caseID, collectionID)
		}
	}()

	extractRes, err := extractNestedZipSafe(zipPath, evidenceDir)
	if err != nil {
		return DiscoverResult{}, err
	}
	if extractRes.FilesExtracted == 0 {
		return DiscoverResult{}, errors.New("nested zip archive contained no safe unencrypted files to extract")
	}

	res, err := s.catalogEvidenceDirectory(caseID, collection, evidenceDir)
	if err != nil {
		return DiscoverResult{}, err
	}
	res.ExtractedFiles = extractRes.FilesExtracted
	res.ExtractedBytes = extractRes.TotalBytes
	res.SkippedSymlinks = extractRes.SkippedSymlinks
	if extractRes.SkippedEncrypted > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("skipped %d encrypted/unreadable nested zip entry(ies)", extractRes.SkippedEncrypted))
	}
	if extractRes.SkippedUnsafe > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("skipped %d unsafe path nested zip entry(ies)", extractRes.SkippedUnsafe))
	}

	_ = s.files.WriteMetadata(caseID, collectionID, res.Collection)
	succeeded = true
	s.audit(caseID, model.AuditEvidenceDiscovered, model.TargetCollection, collectionID,
		fmt.Sprintf("nested zip archive discovered from %q: %d file(s), %d supported (skipped encrypted=%d, unsafe=%d)",
			zipPath, res.DiscoveredCount, res.SupportedCount, extractRes.SkippedEncrypted, extractRes.SkippedUnsafe))

	if nestDepth < maxNestedZipDepth {
		if nested := s.discoverNestedForensicContainersAtDepth(caseID, evidenceDir, nestDepth); len(nested) > 0 {
			res.RelatedCollections = append(res.RelatedCollections, nested...)
		}
	}
	return res, nil
}

// discoverGzipDiskImageFromPath safely decompresses a gzip-compressed disk
// image (.img.gz, .raw.gz, .dd.gz) with a strict byte ceiling into the new
// collection's storage and catalogs it as a SourceTypeDiskImage collection.
func (s *Service) discoverGzipDiskImageFromPath(caseID, path string) (DiscoverResult, error) {
	hash, integrity, err := hashAD1Segments([]string{path})
	if err != nil {
		return DiscoverResult{}, fmt.Errorf("fingerprinting compressed disk image: %w", err)
	}
	if err := s.checkDuplicateEvidence(caseID, hash); err != nil {
		return DiscoverResult{}, err
	}

	collectionID := uuid.NewString()
	collection := model.Collection{
		ID: collectionID, CaseID: caseID, CreatedAt: time.Now().UTC(),
		SourceType: model.SourceTypeDiskImage, ArchiveHash: hash, IntegritySHA512: integrity,
		OriginalFilename:  path,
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

	dest := s.files.DiskImagePath(caseID, collectionID)
	if err := decompressGzipBounded(path, dest, maxGzipDiskImageBytes); err != nil {
		return DiscoverResult{}, fmt.Errorf("%w: %v", ErrInvalidDiskImage, err)
	}
	if !sniffDiskImage(dest) {
		return DiscoverResult{}, fmt.Errorf("%w: decompressed gzip stream is not a recognized disk image", ErrInvalidDiskImage)
	}

	res, rep, err := s.catalogDiskImage(caseID, collection, []string{dest})
	if err != nil {
		return DiscoverResult{}, err
	}
	ok = true
	s.audit(caseID, model.AuditEvidenceDiscovered, model.TargetCollection, collectionID,
		fmt.Sprintf("compressed disk image discovered from local path %q: %s, %d file(s) cataloged, %d supported; %s",
			path, strings.ToUpper(rep.Format), res.DiscoveredCount, res.SupportedCount, rep.verificationSummary()))
	return res, nil
}

func (s *Service) discoverGzipDiskImageUpload(caseID, stagingPath string, stagingClaimed *bool, uploadSize int64, archiveHash, integrity, filename string) (DiscoverResult, error) {
	collectionID := uuid.NewString()
	if filename == "" {
		filename = "Compressed disk image"
	}
	collection := model.Collection{
		ID: collectionID, CaseID: caseID, CreatedAt: time.Now().UTC(),
		SourceType: model.SourceTypeDiskImage, ArchiveHash: archiveHash, IntegritySHA512: integrity,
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

	dest := s.files.DiskImagePath(caseID, collectionID)
	if err := decompressGzipBounded(stagingPath, dest, maxGzipDiskImageBytes); err != nil {
		return DiscoverResult{}, fmt.Errorf("%w: %v", ErrInvalidDiskImage, err)
	}
	if !sniffDiskImage(dest) {
		return DiscoverResult{}, fmt.Errorf("%w: decompressed gzip stream is not a recognized disk image", ErrInvalidDiskImage)
	}

	res, rep, err := s.catalogDiskImage(caseID, collection, []string{dest})
	if err != nil {
		return DiscoverResult{}, err
	}
	res.UploadSizeBytes = uploadSize
	ok = true
	s.audit(caseID, model.AuditEvidenceDiscovered, model.TargetCollection, collectionID,
		fmt.Sprintf("compressed disk image discovered from upload %q: %s, %d file(s) cataloged, %d supported; %s",
			filename, strings.ToUpper(rep.Format), res.DiscoveredCount, res.SupportedCount, rep.verificationSummary()))
	return res, nil
}

func decompressGzipBounded(srcPath, dstPath string, maxBytes int64) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	gz, err := gzip.NewReader(src)
	if err != nil {
		return fmt.Errorf("opening gzip stream: %w", err)
	}
	defer gz.Close()

	dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	n, copyErr := io.Copy(dst, io.LimitReader(gz, maxBytes+1))
	closeErr := dst.Close()
	if copyErr != nil {
		_ = os.Remove(dstPath)
		return fmt.Errorf("decompressing gzip stream: %w", copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(dstPath)
		return closeErr
	}
	if n > maxBytes {
		_ = os.Remove(dstPath)
		return fmt.Errorf("decompressed disk image exceeds maximum allowed size of %d bytes", maxBytes)
	}
	if n < 512 {
		_ = os.Remove(dstPath)
		return errors.New("decompressed gzip stream is too small to be a disk image")
	}
	return nil
}

// discoverNestedTarGzFromPath safely unpacks a gzip-compressed tar archive
// (such as a UAC uac-*.tar.gz Linux triage package) discovered inside an
// evidence folder as its own related collection while preserving its source
// path in OriginalFilename so pipeline resume and nestedRelatedCollections can
// track it.
func (s *Service) discoverNestedTarGzFromPath(caseID, path string) (DiscoverResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return DiscoverResult{}, err
	}
	defer f.Close()
	return s.DiscoverEvidenceFromUpload(caseID, f, path)
}

// nestedRelatedCollections lists every nested container collection (memory
// image, AD1 image, disk image, nested .tar/.tar.gz, or nested forensic .zip
// archive — including transitive depth-2 nested zips) discovered inside
// parentColID's evidence directory that still has unimported discovered source
// files. Works for both local-path directories and extracted archive upload
// collections, and survives pipeline resume.
func (s *Service) nestedRelatedCollections(caseID, parentColID string) []RelatedCollection {
	parent, err := s.store.GetCollection(parentColID)
	if err != nil || parent.CaseID != caseID {
		return nil
	}
	if parent.EvidenceDirectory == "" {
		return nil
	}
	cols, err := s.store.ListCollections(caseID)
	if err != nil {
		return nil
	}

	resolveDir := func(dir string) string {
		if dir == "" {
			return ""
		}
		if resolved, err := filepath.EvalSymlinks(dir); err == nil {
			dir = resolved
		}
		return filepath.Clean(dir)
	}

	type queueItem struct {
		col        model.Collection
		pathPrefix string
		depth      int
	}

	visited := map[string]bool{parentColID: true}
	queue := []queueItem{{col: parent, pathPrefix: "", depth: 0}}
	var out []RelatedCollection

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.depth > maxNestedZipDepth {
			continue
		}
		folder := resolveDir(cur.col.EvidenceDirectory)
		if folder == "" {
			continue
		}
		prefix := folder + string(filepath.Separator)

		for _, c := range cols {
			if visited[c.ID] {
				continue
			}
			switch c.SourceType {
			case model.SourceTypeMemoryImage, model.SourceTypeAD1, model.SourceTypeDiskImage, model.SourceTypeUpload:
			default:
				continue
			}
			orig := resolveDir(c.OriginalFilename)
			if orig == "" || !strings.HasPrefix(orig, prefix) {
				continue
			}
			visited[c.ID] = true

			rel, _ := filepath.Rel(folder, orig)
			relSlash := filepath.ToSlash(rel)
			if cur.pathPrefix != "" {
				relSlash = cur.pathPrefix + "/" + relSlash
			}
			if c.SourceType == model.SourceTypeUpload && c.EvidenceDirectory != "" && cur.depth < maxNestedZipDepth {
				queue = append(queue, queueItem{col: c, pathPrefix: relSlash, depth: cur.depth + 1})
			}

			files, err := s.store.ListSourceFilesByCollection(c.ID)
			if err != nil {
				continue
			}
			pending := false
			for _, sf := range files {
				if sf.ImportStatus == model.SourceFileDiscovered {
					pending = true
					break
				}
			}
			if !pending {
				continue
			}
			out = append(out, RelatedCollection{
				CollectionID: c.ID,
				Path:         relSlash,
				Status:       "discovered",
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
