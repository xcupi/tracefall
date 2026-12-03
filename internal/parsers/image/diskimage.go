package image

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/ext4"
	"tracefall/internal/fat"
	"tracefall/internal/fsvol"
	diskimg "tracefall/internal/image"
	"tracefall/internal/model"
	"tracefall/internal/ntfsvol"
	"tracefall/internal/parsers"
	"tracefall/internal/partition"
	"tracefall/internal/xfs"
)

const (
	diskImageParserName = "diskimage@1"

	// ArtifactDiskImageTriage is the artifact type for direct disk-image
	// container triage (VHDX, VHD, VMDK, E01, raw/dd/img).
	ArtifactDiskImageTriage = "disk_image_triage"

	// Event types emitted by DiskImageParser.
	EventDiskImageInspected          = "disk_image_inspected"
	EventDiskImagePartition          = "disk_image_partition"
	EventDiskImageArtifactDiscovered = "disk_image_artifact_discovered"

	maxDiskArtifactEvents   = 500
	maxExtractFileBytes     = 512 << 20 // 512 MiB per extracted artifact
	maxExtractTotalBytes    = 2 << 30   // 2 GiB total per ExtractKeyArtifacts call
	maxExtractArtifactCount = 2000

	vhdxMagicBytes = "vhdxfile"
	ewf1MagicBytes = "EVF\x09\x0d\x0a\xff\x00"
	vhdMagicBytes  = "conectix"
	vmdkMagicBytes = "KDMV"
	usnStreamName  = "$J"
)

// ErrNotDiskImage indicates the file is not a supported disk image container
// or recognizable raw disk/volume image.
var ErrNotDiskImage = errors.New("diskimage: file is not a recognized disk image container")

// DiskImageParser implements parsers.ArtifactParser, parsers.ContentDetector,
// parsers.ContentConfirmer, and parsers.ContextualParser for forensic disk
// image containers (.vhdx, .vhd, .vmdk, .e01, .raw, .dd, .img).
//
// It inspects container geometry, partition tables (GPT, MBR, or bare/superfloppy
// volumes with 512B or 4096B sectors), opens readable filesystems (NTFS, FAT/exFAT,
// ext2/3/4, XFS), and emits structured inventory events for the container, each
// partition/volume, and discovered high-value DFIR artifacts.
type DiskImageParser struct{}

var (
	_ parsers.ArtifactParser   = DiskImageParser{}
	_ parsers.ContentDetector  = DiskImageParser{}
	_ parsers.ContentConfirmer = DiskImageParser{}
	_ parsers.ContextualParser = DiskImageParser{}
)

// NewDiskImage returns a new diskimage@1 parser instance.
func NewDiskImage() *DiskImageParser { return &DiskImageParser{} }

func (DiskImageParser) Name() string         { return diskImageParserName }
func (DiskImageParser) ArtifactType() string { return ArtifactDiskImageTriage }

// Detect matches forensic disk image container extensions (.vhdx, .vhd, .vmdk,
// .e01, .raw, .dd, .img) case-insensitively while skipping VMDK flat/split
// extent data files and AppleDouble sidecars.
func (DiskImageParser) Detect(relPath string) bool {
	norm := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/")
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := strings.ToLower(path.Base(norm))
	if base == "" || base == "." || base == ".." || strings.HasPrefix(base, "._") {
		return false
	}
	switch path.Ext(base) {
	case ".vhdx", ".vhd", ".e01", ".raw", ".dd", ".img":
		return true
	case ".vmdk":
		if strings.HasSuffix(base, "-flat.vmdk") || isVMDKSplitExtentName(base) {
			return false
		}
		return true
	default:
		return false
	}
}

func isVMDKSplitExtentName(lowerBase string) bool {
	if !strings.HasSuffix(lowerBase, ".vmdk") || len(lowerBase) < len("-s001.vmdk") {
		return false
	}
	stem := strings.TrimSuffix(lowerBase, ".vmdk")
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

// DetectContent matches unambiguous disk-container magic signatures (VHDX,
// EWF1/E01, dynamic/differencing VHD, sparse VMDK, and VMDK text descriptor).
func (DiskImageParser) DetectContent(header []byte) bool {
	if len(header) >= 8 {
		sig8 := string(header[:8])
		if sig8 == vhdxMagicBytes || sig8 == ewf1MagicBytes || sig8 == vhdMagicBytes {
			return true
		}
	}
	if len(header) >= 4 && string(header[:4]) == vmdkMagicBytes {
		return true
	}
	trimmed := bytes.TrimLeft(header, " \t\r\n\xef\xbb\xbf")
	return bytes.HasPrefix(trimmed, []byte("# Disk DescriptorFile"))
}

// ConfirmContent validates name-matched disk image files against their leading
// bytes so non-disk files (ZIP, RAR, PE, ELF, PDF, SQLite, text) carrying a
// misleading extension are not claimed.
func (p DiskImageParser) ConfirmContent(header []byte) bool {
	if p.DetectContent(header) {
		return true
	}
	if len(header) < 512 {
		return false
	}
	if hasObviousNonDiskMagic(header) {
		return false
	}
	// Bare filesystem boot sectors (NTFS, BitLocker, exFAT, FAT32, FAT16/12, XFS).
	if sniffBootSectorFS(header) != "" {
		return true
	}
	// MBR / GPT protective MBR boot signature (also covers fixed VHDs with MBR/GPT).
	if header[510] == 0x55 && header[511] == 0xAA {
		return true
	}
	// Bare ext2/3/4 (or fixed VHD wrapping ext4) begins with 1024 zero bytes
	// before the superblock at offset 1024.
	return allZeroBytes(header[:512])
}

func hasObviousNonDiskMagic(h []byte) bool {
	if len(h) < 4 {
		return false
	}
	switch {
	case bytes.HasPrefix(h, []byte("PK\x03\x04")),
		bytes.HasPrefix(h, []byte("PK\x05\x06")),
		bytes.HasPrefix(h, []byte("Rar!\x1a\x07")),
		bytes.HasPrefix(h, []byte("\x7fELF")),
		bytes.HasPrefix(h, []byte("MZ")),
		bytes.HasPrefix(h, []byte("%PDF-")),
		bytes.HasPrefix(h, []byte("\x89PNG\r\n\x1a\n")),
		bytes.HasPrefix(h, []byte{0xFF, 0xD8, 0xFF}),
		bytes.HasPrefix(h, []byte("SQLite format 3\x00")),
		bytes.HasPrefix(h, []byte("regf")),
		bytes.HasPrefix(h, []byte("ElfFile\x00")):
		return true
	}
	trimmed := bytes.TrimLeft(h, " \t\r\n\xef\xbb\xbf")
	if bytes.HasPrefix(trimmed, []byte("<?xml")) || bytes.HasPrefix(trimmed, []byte("{")) || bytes.HasPrefix(trimmed, []byte("[")) {
		return true
	}
	return false
}

func sniffBootSectorFS(b []byte) string {
	if len(b) < 512 {
		return ""
	}
	switch {
	case string(b[3:11]) == "NTFS    ":
		return "ntfs"
	case string(b[3:11]) == "-FVE-FS-":
		return "bitlocker"
	case string(b[3:11]) == "EXFAT   ":
		return "exfat"
	case string(b[82:90]) == "FAT32   ":
		return "fat32"
	case string(b[54:62]) == "FAT16   " || string(b[54:62]) == "FAT12   ":
		return "fat"
	case len(b) >= 208 && binary.BigEndian.Uint32(b[0:4]) == 0x58465342:
		bs := binary.BigEndian.Uint32(b[4:8])
		if bs >= 512 && bs <= 65536 && bs&(bs-1) == 0 {
			return "xfs"
		}
	}
	return ""
}

func allZeroBytes(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// Parse inspects absPath without collection context.
func (p DiskImageParser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

type diskArtifactHit struct {
	PartitionIndex int
	VolumePrefix   string
	Filesystem     string
	Category       string
	InnerPath      string
	StreamName     string
	Record         uint64
	Size           int64
	InUse          bool
	Modified       time.Time
	ADSStreams     []string
}

type diskPartitionSummary struct {
	Partition         partition.Partition `json:"partition"`
	VolumeLabel       string              `json:"volume_label,omitempty"`
	VolumeVersion     string              `json:"volume_version,omitempty"`
	VolumeSerial      string              `json:"volume_serial,omitempty"`
	ClusterSize       int                 `json:"cluster_size,omitempty"`
	FilesInUse        int                 `json:"files_in_use"`
	DeletedEntries    int                 `json:"deleted_entries"`
	HighValueCount    int                 `json:"high_value_artifacts"`
	VolumeOpened      bool                `json:"volume_opened"`
	VolumeOpenWarning string              `json:"volume_open_warning,omitempty"`
}

// ParseWithContext opens absPath via internal/image, enumerates partitions and
// readable filesystems (including 512B/4096B sector and superfloppy/bare-volume
// fallbacks), and emits structured container, partition, and high-value DFIR
// artifact discovery events.
func (p DiskImageParser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	logicalPath := ctx.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}

	segs, err := diskimg.FindSegments(absPath)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrNotDiskImage, err)
	}
	img, err := diskimg.Open(segs...)
	if err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrNotDiskImage, err)
	}
	defer img.Close()

	info := img.Info()
	tb, warnings, tbErr := readPartitionsWithFallback(img)
	if tbErr != nil {
		if info.Format == diskimg.FormatRaw {
			return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrNotDiskImage, tbErr)
		}
		warnings = append(warnings, fmt.Sprintf("no partition table or recognizable volume found: %v", tbErr))
		tb = partition.Table{Scheme: partition.SchemeNone, SectorSize: info.SectorSize}
	}

	var partSummaries []diskPartitionSummary
	var allHits []diskArtifactHit
	volumesOpened := 0

	for _, part := range tb.Partitions {
		ps := diskPartitionSummary{Partition: part}
		vol, openWarn := openPartitionVolume(img, part)
		if openWarn != "" {
			ps.VolumeOpenWarning = openWarn
			warnings = append(warnings, openWarn)
		}
		if vol != nil {
			volumesOpened++
			ps.VolumeOpened = true
			vi := vol.Info()
			ps.VolumeLabel = vi.Label
			ps.VolumeVersion = vi.Version
			if vi.Serial != 0 {
				ps.VolumeSerial = fmt.Sprintf("%016X", vi.Serial)
			}
			ps.ClusterSize = vi.ClusterSize
			prefix := fmt.Sprintf("vol%d", part.Index)
			stats, walkErr := vol.Walk(func(f fsvol.File) error {
				if f.IsDir || !f.InUse || f.Orphan {
					return nil
				}
				hits := collectFileArtifactHits(part.Index, prefix, part.FS, f)
				if len(hits) > 0 {
					ps.HighValueCount += len(hits)
					allHits = append(allHits, hits...)
				}
				return nil
			})
			ps.FilesInUse = stats.InUse
			ps.DeletedEntries = stats.Deleted
			if walkErr != nil {
				warnings = append(warnings, fmt.Sprintf("partition %d walk error: %v", part.Index, walkErr))
			}
		}
		partSummaries = append(partSummaries, ps)
	}

	// Deterministic ordering for artifact hits before applying the emission cap.
	sort.Slice(allHits, func(i, j int) bool {
		if allHits[i].PartitionIndex != allHits[j].PartitionIndex {
			return allHits[i].PartitionIndex < allHits[j].PartitionIndex
		}
		if allHits[i].InnerPath != allHits[j].InnerPath {
			return allHits[i].InnerPath < allHits[j].InnerPath
		}
		return allHits[i].StreamName < allHits[j].StreamName
	})

	totalHighValue := len(allHits)
	truncatedHits := 0
	emittedHits := allHits
	if len(emittedHits) > maxDiskArtifactEvents {
		truncatedHits = len(emittedHits) - maxDiskArtifactEvents
		emittedHits = emittedHits[:maxDiskArtifactEvents]
	}

	var res parsers.ParseResult

	// 1. Container summary event.
	containerExtra := map[string]string{
		"container_format":          string(info.Format),
		"disk_size_bytes":           strconv.FormatInt(info.Size, 10),
		"sector_size":               strconv.Itoa(info.SectorSize),
		"segments":                  strconv.Itoa(info.Segments),
		"partition_scheme":          string(tb.Scheme),
		"partition_count":           strconv.Itoa(len(tb.Partitions)),
		"volume_count":              strconv.Itoa(volumesOpened),
		"high_value_artifact_count": strconv.Itoa(totalHighValue),
		"claim_note":                "Read-only disk image container and filesystem inventory; container metadata carries no execution or acquisition timestamp.",
	}
	if tb.DiskGUID != "" {
		containerExtra["disk_guid"] = tb.DiskGUID
	}
	if info.StoredMD5 != "" {
		containerExtra["stored_md5"] = info.StoredMD5
	}
	if info.StoredSHA1 != "" {
		containerExtra["stored_sha1"] = info.StoredSHA1
	}
	if truncatedHits > 0 {
		containerExtra["artifacts_truncated"] = strconv.Itoa(truncatedHits)
	}
	for k, v := range info.Meta {
		if v != "" {
			containerExtra[k] = v
		}
	}
	if len(warnings) > 0 {
		containerExtra["warnings"] = strings.Join(warnings, "; ")
	}
	containerRef := "diskimage:container"
	containerEv := model.Event{
		Timestamp:       time.Time{},
		EventType:       EventDiskImageInspected,
		ArtifactType:    ArtifactDiskImageTriage,
		Parser:          diskImageParserName,
		FilePath:        logicalPath,
		Confidence:      1.0,
		SourceReference: containerRef,
		Extra:           containerExtra,
	}
	containerRaw, _ := json.Marshal(map[string]any{
		"file_path":           logicalPath,
		"info":                info,
		"partition_scheme":    tb.Scheme,
		"disk_guid":           tb.DiskGUID,
		"partition_count":     len(tb.Partitions),
		"volumes_opened":      volumesOpened,
		"high_value_count":    totalHighValue,
		"warnings":            warnings,
		"partition_summaries": partSummaries,
	})
	res.Events = append(res.Events, containerEv)
	res.Raw = append(res.Raw, model.RawEvidence{SourceReference: containerRef, Raw: string(containerRaw)})

	// 2. Partition / volume summary events.
	for _, ps := range partSummaries {
		pt := ps.Partition
		pRef := fmt.Sprintf("diskimage:part:%d", pt.Index)
		pExtra := map[string]string{
			"container_format":           string(info.Format),
			"partition_index":            strconv.Itoa(pt.Index),
			"partition_scheme":           string(pt.Scheme),
			"partition_type_id":          pt.TypeID,
			"partition_type_name":        pt.TypeName,
			"start_lba":                  strconv.FormatUint(pt.StartLBA, 10),
			"sector_count":               strconv.FormatUint(pt.SectorCount, 10),
			"start_byte":                 strconv.FormatInt(pt.StartByte, 10),
			"size_bytes":                 strconv.FormatInt(pt.SizeBytes, 10),
			"filesystem":                 pt.FS,
			"volume_opened":              strconv.FormatBool(ps.VolumeOpened),
			"files_in_use":               strconv.Itoa(ps.FilesInUse),
			"deleted_entries":            strconv.Itoa(ps.DeletedEntries),
			"high_value_artifacts_found": strconv.Itoa(ps.HighValueCount),
		}
		if pt.Name != "" {
			pExtra["partition_name"] = pt.Name
		}
		if ps.VolumeLabel != "" {
			pExtra["volume_label"] = ps.VolumeLabel
		}
		if ps.VolumeVersion != "" {
			pExtra["volume_version"] = ps.VolumeVersion
		}
		if ps.VolumeSerial != "" {
			pExtra["volume_serial"] = ps.VolumeSerial
		}
		if ps.ClusterSize > 0 {
			pExtra["cluster_size"] = strconv.Itoa(ps.ClusterSize)
		}
		if ps.VolumeOpenWarning != "" {
			pExtra["warning"] = ps.VolumeOpenWarning
		}
		pEv := model.Event{
			Timestamp:       time.Time{},
			EventType:       EventDiskImagePartition,
			ArtifactType:    ArtifactDiskImageTriage,
			Parser:          diskImageParserName,
			FilePath:        logicalPath,
			Confidence:      1.0,
			SourceReference: pRef,
			Extra:           pExtra,
		}
		pRaw, _ := json.Marshal(ps)
		res.Events = append(res.Events, pEv)
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: pRef, Raw: string(pRaw)})
	}

	// 3. High-value forensic artifact discovery events.
	for _, hit := range emittedHits {
		refPath := hit.InnerPath
		if hit.StreamName != "" {
			refPath += ":" + hit.StreamName
		}
		aRef := fmt.Sprintf("diskimage:%s:%s", hit.VolumePrefix, refPath)
		aExtra := map[string]string{
			"container_format":  string(info.Format),
			"partition_index":   strconv.Itoa(hit.PartitionIndex),
			"volume_prefix":     hit.VolumePrefix,
			"filesystem":        hit.Filesystem,
			"artifact_category": hit.Category,
			"inner_path":        hit.InnerPath,
			"size_bytes":        strconv.FormatInt(hit.Size, 10),
			"record_number":     strconv.FormatUint(hit.Record, 10),
			"in_use":            strconv.FormatBool(hit.InUse),
		}
		if hit.StreamName != "" {
			aExtra["stream_name"] = hit.StreamName
		}
		if len(hit.ADSStreams) > 0 {
			aExtra["has_ads"] = "true"
			aExtra["ads_streams"] = strings.Join(hit.ADSStreams, ",")
		}
		var ts time.Time
		if !hit.Modified.IsZero() {
			ts = hit.Modified.UTC()
			aExtra["timestamp_source"] = "filesystem_mtime"
		}
		aEv := model.Event{
			Timestamp:       ts,
			EventType:       EventDiskImageArtifactDiscovered,
			ArtifactType:    ArtifactDiskImageTriage,
			Parser:          diskImageParserName,
			FilePath:        hit.VolumePrefix + "/" + hit.InnerPath,
			Confidence:      1.0,
			SourceReference: aRef,
			Extra:           aExtra,
		}
		aRaw, _ := json.Marshal(hit)
		res.Events = append(res.Events, aEv)
		res.Raw = append(res.Raw, model.RawEvidence{SourceReference: aRef, Raw: string(aRaw)})
	}

	res.Coverage = &model.ParseCoverage{
		RecordsRead: 1 + len(partSummaries) + totalHighValue,
		Mapped:      len(res.Events),
	}
	return res, nil
}

// ExtractKeyArtifacts opens a forensic disk image container (.vhdx, .vhd,
// .vmdk, .e01, .raw, .dd, .img), enumerates readable partitions/volumes (with
// 512B/4096B sector and bare/superfloppy NTFS fallbacks), and extracts
// high-value DFIR artifacts (EVTX, registry hives, Prefetch, $MFT, $UsnJrnl:$J,
// $LogFile, browser history, ActivitiesCache.db, SRUDB.dat, PowerShell history,
// scheduled tasks, Defender logs, Recycle Bin $I, Jump Lists, LNK, Linux logs)
// into destDir/vol<N>/<relative-path>.
//
// All destination paths are sanitized against path traversal and bounded by
// per-file and total extraction caps. Returns the sorted list of extracted
// file paths written under destDir.
func ExtractKeyArtifacts(imagePath, destDir string) ([]string, error) {
	if strings.TrimSpace(destDir) == "" {
		return nil, errors.New("diskimage: destDir must not be empty")
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, fmt.Errorf("diskimage: resolving destDir: %w", err)
	}
	if err := os.MkdirAll(absDest, 0o750); err != nil {
		return nil, fmt.Errorf("diskimage: creating destDir: %w", err)
	}

	segs, err := diskimg.FindSegments(imagePath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotDiskImage, err)
	}
	img, err := diskimg.Open(segs...)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotDiskImage, err)
	}
	defer img.Close()

	tb, _, err := readPartitionsWithFallback(img)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotDiskImage, err)
	}

	var extracted []string
	var totalWritten int64

	for _, part := range tb.Partitions {
		vol, _ := openPartitionVolume(img, part)
		if vol == nil {
			continue
		}
		prefix := fmt.Sprintf("vol%d", part.Index)
		_, _ = vol.Walk(func(f fsvol.File) error {
			if f.IsDir || !f.InUse || f.Orphan {
				return nil
			}
			hits := collectFileArtifactHits(part.Index, prefix, part.FS, f)
			for _, hit := range hits {
				if len(extracted) >= maxExtractArtifactCount || totalWritten >= maxExtractTotalBytes {
					return nil
				}
				if hit.Size < 0 || hit.Size > maxExtractFileBytes {
					continue
				}
				if totalWritten+hit.Size > maxExtractTotalBytes {
					continue
				}
				relOut := hit.InnerPath
				if hit.StreamName == usnStreamName {
					relOut = hit.InnerPath + "/" + usnStreamName
				} else if hit.StreamName != "" {
					relOut = hit.InnerPath + "__ads_" + sanitizeFilenameSegment(hit.StreamName)
				}
				target, ok := safeJoinUnder(absDest, prefix, relOut)
				if !ok {
					continue
				}
				reader, rerr := vol.OpenStream(hit.Record, hit.StreamName)
				if rerr != nil {
					continue
				}
				n, werr := writeStreamToFile(target, reader, maxExtractFileBytes)
				if werr != nil {
					continue
				}
				totalWritten += n
				extracted = append(extracted, target)
			}
			return nil
		})
	}

	sort.Strings(extracted)
	return extracted, nil
}

func hasKnownFilesystem(parts []partition.Partition) bool {
	for _, p := range parts {
		if p.FS != "" && p.FS != "unknown" {
			return true
		}
	}
	return false
}

// readPartitionsWithFallback parses GPT/MBR/bare partition tables using the
// container's declared logical sector size, falling back cleanly to alternate
// sector sizes (512 <-> 4096) and common volume start offsets (0, 1 MiB, 63*512,
// 128 KiB) when a KAPE or superfloppy VHDX lacks an MBR 55 AA signature or
// mixes 4K container geometry with 512B partition LBAs.
func readPartitionsWithFallback(img diskimg.Image) (partition.Table, []string, error) {
	var warnings []string
	secSize := img.Info().SectorSize
	if secSize != 512 && secSize != 4096 {
		secSize = 512
	}

	tb, err := partition.Read(img, img.Size(), secSize)
	if err == nil && len(tb.Partitions) > 0 && hasKnownFilesystem(tb.Partitions) {
		warnings = append(warnings, tb.Warnings...)
		return tb, warnings, nil
	}

	altSec := 4096
	if secSize == 4096 {
		altSec = 512
	}
	if tb2, err2 := partition.Read(img, img.Size(), altSec); err2 == nil && len(tb2.Partitions) > 0 && hasKnownFilesystem(tb2.Partitions) {
		warnings = append(warnings, fmt.Sprintf("partition table parsed using %d-byte sector fallback (container reported %d bytes)", altSec, secSize))
		warnings = append(warnings, tb2.Warnings...)
		return tb2, warnings, nil
	}

	// If the primary sector size found partitions (even with unknown/unreadable FS)
	// and the alternate sector size did not find any recognizable FS, return the
	// primary table rather than discarding it.
	if err == nil && len(tb.Partitions) > 0 {
		warnings = append(warnings, tb.Warnings...)
		return tb, warnings, nil
	}

	// Superfloppy / KAPE VHDX without MBR 55 AA boot signature fallback:
	// probe standard volume offsets directly for NTFS/FAT/exFAT/ext/XFS.
	for _, off := range []int64{0, 1 << 20, 63 * 512, 128 << 10} {
		if off >= img.Size() || img.Size()-off < 512 {
			continue
		}
		cand := partition.Partition{
			Index:       1,
			Scheme:      partition.SchemeNone,
			TypeName:    "recovered bare volume",
			StartLBA:    uint64(off / int64(secSize)),
			SectorCount: uint64((img.Size() - off) / int64(secSize)),
			StartByte:   off,
			SizeBytes:   img.Size() - off,
			SectorSize:  secSize,
		}
		fs := partition.Probe(img, cand)
		if fs != "unknown" {
			cand.FS = fs
			warnings = append(warnings, fmt.Sprintf("no MBR/GPT table present; recovered %s volume directly at byte offset %d", fs, off))
			return partition.Table{
				Scheme:     partition.SchemeNone,
				SectorSize: secSize,
				Partitions: []partition.Partition{cand},
				Warnings:   warnings,
			}, warnings, nil
		}
	}

	if err != nil {
		return partition.Table{}, warnings, err
	}
	return partition.Table{}, warnings, partition.ErrNoTable
}

func openPartitionVolume(img diskimg.Image, p partition.Partition) (fsvol.Volume, string) {
	switch p.FS {
	case "ntfs":
		v, err := ntfsvol.Open(p.Reader(img), p.SizeBytes)
		if err != nil {
			return nil, fmt.Sprintf("partition %d: NTFS volume unreadable (%v)", p.Index, err)
		}
		return v.AsVolume(), ""
	case "fat", "fat32", "exfat":
		v, err := fat.Open(p.Reader(img), p.SizeBytes)
		if err != nil {
			return nil, fmt.Sprintf("partition %d: %s volume unreadable (%v)", p.Index, p.FS, err)
		}
		return v, ""
	case "ext":
		v, err := ext4.Open(p.Reader(img), p.SizeBytes)
		if err != nil {
			return nil, fmt.Sprintf("partition %d: ext volume unreadable (%v)", p.Index, err)
		}
		return v, ""
	case "xfs":
		v, err := xfs.Open(p.Reader(img), p.SizeBytes)
		if err != nil {
			return nil, fmt.Sprintf("partition %d: xfs volume unreadable (%v)", p.Index, err)
		}
		return v, ""
	case "bitlocker":
		return nil, fmt.Sprintf("partition %d is BitLocker-encrypted; volume contents require a recovery key", p.Index)
	default:
		return nil, ""
	}
}

func collectFileArtifactHits(partIndex int, volPrefix, fsName string, f fsvol.File) []diskArtifactHit {
	rel := strings.TrimPrefix(strings.ReplaceAll(f.Path, `\`, "/"), "/")
	if rel == "" || strings.EqualFold(rel, "$MFTMirr") {
		return nil
	}

	var adsNames []string
	var usnSize int64
	hasUsnJ := false
	for _, st := range f.Streams {
		if st.Name == "" {
			continue
		}
		if st.Name == usnStreamName && strings.EqualFold(rel, "$Extend/$UsnJrnl") && st.Size > 0 {
			hasUsnJ = true
			usnSize = st.Size
			continue
		}
		adsNames = append(adsNames, st.Name)
	}

	var hits []diskArtifactHit
	if hasUsnJ {
		hits = append(hits, diskArtifactHit{
			PartitionIndex: partIndex,
			VolumePrefix:   volPrefix,
			Filesystem:     fsName,
			Category:       "ntfs_usnjrnl",
			InnerPath:      rel,
			StreamName:     usnStreamName,
			Record:         f.Record,
			Size:           usnSize,
			InUse:          f.InUse,
			Modified:       f.Modified,
		})
	}

	if cat, ok := classifyHighValueArtifact(rel); ok {
		hits = append(hits, diskArtifactHit{
			PartitionIndex: partIndex,
			VolumePrefix:   volPrefix,
			Filesystem:     fsName,
			Category:       cat,
			InnerPath:      rel,
			StreamName:     "",
			Record:         f.Record,
			Size:           f.Size,
			InUse:          f.InUse,
			Modified:       f.Modified,
			ADSStreams:     adsNames,
		})
	} else if len(adsNames) > 0 {
		// Surface non-Zone.Identifier NTFS Alternate Data Streams on arbitrary
		// files so hidden payloads inside VHDX NTFS volumes are not missed.
		var notableADS []string
		for _, s := range adsNames {
			if !strings.EqualFold(s, "Zone.Identifier") {
				notableADS = append(notableADS, s)
			}
		}
		if len(notableADS) > 0 {
			hits = append(hits, diskArtifactHit{
				PartitionIndex: partIndex,
				VolumePrefix:   volPrefix,
				Filesystem:     fsName,
				Category:       "ntfs_ads",
				InnerPath:      rel,
				StreamName:     notableADS[0],
				Record:         f.Record,
				Size:           streamSize(f.Streams, notableADS[0]),
				InUse:          f.InUse,
				Modified:       f.Modified,
				ADSStreams:     notableADS,
			})
		}
	}
	return hits
}

func streamSize(streams []fsvol.Stream, name string) int64 {
	for _, s := range streams {
		if s.Name == name {
			return s.Size
		}
	}
	return 0
}

// classifyHighValueArtifact identifies key DFIR artifact paths inside a disk
// image volume (NTFS, FAT, ext4, XFS).
func classifyHighValueArtifact(rel string) (string, bool) {
	low := strings.ToLower(strings.TrimPrefix(strings.ReplaceAll(rel, `\`, "/"), "/"))
	base := path.Base(low)

	switch {
	case low == "$mft":
		return "ntfs_mft", true
	case low == "$logfile":
		return "ntfs_logfile", true
	case strings.HasSuffix(base, ".evtx"):
		return "evtx", true
	case strings.HasSuffix(base, ".pf") && strings.Contains(low, "prefetch/"):
		return "prefetch", true
	case base == "ntuser.dat" || base == "usrclass.dat" || base == "amcache.hve":
		return "registry_hive", true
	case strings.Contains(low, "windows/system32/config/") && (base == "system" || base == "software" || base == "sam" || base == "security" || base == "default"):
		return "registry_hive", true
	case base == "srudb.dat":
		return "srum", true
	case base == "activitiescache.db":
		return "activities_cache", true
	case base == "webcachev01.dat" || base == "places.sqlite":
		return "browser_history", true
	case base == "history" && (strings.Contains(low, "/edge/user data/") || strings.Contains(low, "/chrome/user data/") || strings.Contains(low, "/chromium/user data/") || strings.Contains(low, "/brave-browser/user data/")):
		return "browser_history", true
	case base == "consolehost_history.txt":
		return "powershell_history", true
	case strings.Contains(low, "windows/system32/tasks/"):
		return "scheduled_task", true
	case strings.HasPrefix(base, "mplog-") && strings.HasSuffix(base, ".log"),
		strings.HasPrefix(base, "mpdetection-") && strings.HasSuffix(base, ".log"),
		base == "mpcmdrun.log":
		return "windows_defender", true
	case strings.Contains(low, "$recycle.bin/") && strings.HasPrefix(base, "$i"):
		return "recycle_bin", true
	case strings.HasSuffix(base, ".automaticdestinations-ms") || strings.HasSuffix(base, ".customdestinations-ms"):
		return "jumplist", true
	case strings.HasSuffix(base, ".lnk") && (strings.Contains(low, "users/") || strings.Contains(low, "start menu/")):
		return "windows_lnk", true
	case base == "wpndatabase.db":
		return "windows_notification", true
	case strings.Contains(low, "windows/appcompat/pca/") && strings.HasSuffix(base, ".txt"):
		return "windows_pca", true
	case strings.HasSuffix(low, "windows/inf/setupapi.dev.log"):
		return "windows_setupapi", true
	case strings.HasSuffix(low, "windows/system32/drivers/etc/hosts") || low == "etc/hosts":
		return "hosts_file", true
	case strings.HasPrefix(low, "var/log/auth.log") || strings.HasPrefix(low, "var/log/secure") ||
		strings.HasPrefix(low, "var/log/syslog") || strings.HasPrefix(low, "var/log/audit/audit.log") ||
		low == "var/log/wtmp" || base == ".bash_history" || base == ".zsh_history" ||
		strings.HasSuffix(low, "/.ssh/authorized_keys") || low == "etc/crontab" ||
		strings.HasPrefix(low, "etc/cron.d/") || low == "etc/passwd":
		return "linux_forensic_artifact", true
	default:
		return "", false
	}
}

func sanitizeFilenameSegment(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '.', r == '_', r == '-', r == '$':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "stream"
	}
	return out
}

func safeJoinUnder(absDest, volPrefix, rel string) (string, bool) {
	parts := strings.Split(strings.ReplaceAll(rel, `\`, "/"), "/")
	cleanParts := []string{volPrefix}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		if strings.ContainsRune(seg, 0) {
			return "", false
		}
		cleanParts = append(cleanParts, seg)
	}
	if len(cleanParts) <= 1 {
		return "", false
	}
	joined := filepath.Join(append([]string{absDest}, cleanParts...)...)
	cleanTarget := filepath.Clean(joined)
	if !strings.HasPrefix(cleanTarget, absDest+string(filepath.Separator)) {
		return "", false
	}
	return cleanTarget, true
}

func writeStreamToFile(target string, r fsvol.Reader, maxBytes int64) (int64, error) {
	size := r.Size()
	if size < 0 || size > maxBytes {
		return 0, fmt.Errorf("stream size %d exceeds limit %d", size, maxBytes)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return 0, err
	}
	f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, err
	}
	buf := make([]byte, 256<<10)
	var off int64
	for off < size {
		want := int64(len(buf))
		if size-off < want {
			want = size - off
		}
		n, rerr := r.ReadAt(buf[:want], off)
		if n > 0 {
			if _, werr := f.Write(buf[:n]); werr != nil {
				f.Close()
				_ = os.Remove(target)
				return off, werr
			}
			off += int64(n)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) && off == size {
				break
			}
			f.Close()
			_ = os.Remove(target)
			return off, rerr
		}
		if n == 0 {
			break
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(target)
		return off, err
	}
	return off, nil
}
