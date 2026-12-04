package api

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"tracefall/internal/ad1"
	"tracefall/internal/archive"
	"tracefall/internal/model"
)

const (
	// maxNestedForensicContainers bounds how many forensic container images
	// (AD1, E01/VHD/VHDX/VMDK/raw, or .img.gz) one evidence directory or ZIP
	// archive may automatically unpack into related collections.
	maxNestedForensicContainers = 4

	// maxNestedContainerDepth limits container discovery to top-level paths
	// (depth 0 = root/file, depth 1 = root/dir/file, depth 2 = root/a/b/file).
	maxNestedContainerDepth = 2

	// minNestedRawDiskBytes rejects tiny .img/.raw/.dd files inside a folder.
	minNestedRawDiskBytes = 4096
)

// maxGzipDiskImageBytes bounds decompressed bytes written when unpacking a
// gzip-compressed disk image (.img.gz / .raw.gz / .dd.gz). A variable so
// tests can exercise the cap cheaply.
var maxGzipDiskImageBytes int64 = 2 << 30 // 2 GiB

type nestedContainerKind int

const (
	nestedContainerNone nestedContainerKind = iota
	nestedContainerAD1
	nestedContainerDisk
	nestedContainerGzipDisk
	nestedContainerTarGz
	nestedContainerTar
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

	default:
		return nestedContainerNone, false
	}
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
// an evidence directory or extracted ZIP for forensic container images (.ad1,
// .e01, .vhd, .vhdx, .vmdk, .img, .raw, .dd, and .img.gz/.raw.gz/.dd.gz) and
// catalogs each as its own related collection in the same case. Failures on an
// individual container are recorded in the returned RelatedCollection note and
// never fail discovery of the parent directory/archive.
func (s *Service) discoverNestedForensicContainers(caseID, root string) []RelatedCollection {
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
	for i, cand := range found {
		rc := RelatedCollection{Path: cand.rel}
		if i >= maxNestedForensicContainers {
			rc.Status = "not_analyzed"
			rc.Note = "more forensic containers than one folder may add; add this one by path on its own"
			out = append(out, rc)
			continue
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
		}

		if err != nil {
			rc.Status = "not_analyzed"
			rc.Note = err.Error()
		} else {
			rc.Status = "discovered"
			rc.CollectionID = res.Collection.ID
		}
		out = append(out, rc)
	}
	return out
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
// image, AD1 image, disk image, or nested .tar.gz triage archive) discovered
// inside parentColID's evidence directory that still has unimported discovered
// source files. Works for both local-path directories and extracted ZIP upload
// collections, and survives pipeline resume.
func (s *Service) nestedRelatedCollections(caseID, parentColID string) []RelatedCollection {
	parent, err := s.store.GetCollection(parentColID)
	if err != nil || parent.CaseID != caseID {
		return nil
	}
	folder := parent.EvidenceDirectory
	if folder == "" {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(folder); err == nil {
		folder = resolved
	}
	prefix := filepath.Clean(folder) + string(filepath.Separator)

	cols, err := s.store.ListCollections(caseID)
	if err != nil {
		return nil
	}
	var out []RelatedCollection
	for _, c := range cols {
		if c.ID == parentColID {
			continue
		}
		switch c.SourceType {
		case model.SourceTypeMemoryImage, model.SourceTypeAD1, model.SourceTypeDiskImage, model.SourceTypeUpload:
		default:
			continue
		}
		orig := c.OriginalFilename
		if orig == "" {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(orig); err == nil {
			orig = resolved
		}
		orig = filepath.Clean(orig)
		if !strings.HasPrefix(orig, prefix) {
			continue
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
		rel, _ := filepath.Rel(folder, orig)
		out = append(out, RelatedCollection{
			CollectionID: c.ID,
			Path:         filepath.ToSlash(rel),
			Status:       "discovered",
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}
