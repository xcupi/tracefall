// Package kdump reads metadata from Linux kernel crash dumps produced by
// makedumpfile (flattened format, magic "makedumpfile\x00") or standard
// diskdump/kdump compressed format (magic "KDUMP   ").
//
// Only bounded header and VMCOREINFO segments are inspected (never loading full
// multi-hundred-megabyte memory dumps into RAM). Extracted metadata includes
// utsname (sysname, nodename, release, version, machine, domainname), panic
// timestamp, CPU count, block size, and VMCOREINFO fields (OSRELEASE,
// KERNELOFFSET, CRASHTIME, PAGESIZE).
package kdump

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const parserName = "kdump@1"

var (
	magicMakedumpfile = []byte("makedumpfile\x00")
	magicKdump        = []byte("KDUMP   ")

	// ErrInvalidKdump is returned when a file does not carry a valid kdump or
	// makedumpfile flattened header.
	ErrInvalidKdump = errors.New("kdump: invalid or unsupported crash dump header")
)

const (
	flatHeaderSize       = 4096
	maxFlatSegments      = 64
	maxTotalScanBytes    = 2 << 20   // 2 MiB bounded scan cap
	maxSingleSegmentRead = 512 << 10 // 512 KiB max buffer per segment
	maxVmcoreinfoBytes   = 256 << 10 // 256 KiB max VMCOREINFO block
)

// Parser implements parsers.ArtifactParser, parsers.ContextualParser,
// parsers.ContentConfirmer, and parsers.ContentDetector.
type Parser struct{}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ContentDetector  = Parser{}
)

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactLinuxKdump }

// Detect matches .kdump / .vmcore files and bare vmcore filenames.
func (Parser) Detect(relPath string) bool {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(relPath, `\`, "/")))
	if base == "vmcore" {
		return true
	}
	ext := filepath.Ext(base)
	return ext == ".kdump" || ext == ".vmcore"
}

// ConfirmContent checks for the makedumpfile flattened signature or standard
// KDUMP disk_dump_header signature.
func (Parser) ConfirmContent(header []byte) bool {
	return hasKdumpMagic(header)
}

// DetectContent recognizes renamed kdump / makedumpfile crash dumps strictly
// by their unambiguous magic headers.
func (Parser) DetectContent(header []byte) bool {
	return hasKdumpMagic(header)
}

func hasKdumpMagic(header []byte) bool {
	if len(header) >= 16 && bytes.HasPrefix(header, magicMakedumpfile) {
		// makedumpfile header pads signature to 16 bytes with NULs.
		return header[12] == 0 && header[13] == 0 && header[14] == 0 && header[15] == 0
	}
	if len(header) >= len(magicKdump) && bytes.HasPrefix(header, magicKdump) {
		return true
	}
	return false
}

type dumpMetadata struct {
	DumpFormat    string            `json:"dump_format"`
	FlatType      int64             `json:"flat_type,omitempty"`
	FlatVersion   int64             `json:"flat_version,omitempty"`
	HeaderVersion int32             `json:"header_version,omitempty"`
	Sysname       string            `json:"sysname,omitempty"`
	Nodename      string            `json:"nodename,omitempty"`
	Release       string            `json:"release,omitempty"`
	Version       string            `json:"version,omitempty"`
	Machine       string            `json:"machine,omitempty"`
	Domainname    string            `json:"domainname,omitempty"`
	Timestamp     time.Time         `json:"timestamp,omitempty"`
	NrCPUs        int32             `json:"nr_cpus,omitempty"`
	BlockSize     int32             `json:"block_size,omitempty"`
	SubHdrSize    int32             `json:"sub_hdr_size,omitempty"`
	SegmentsRead  int               `json:"segments_read,omitempty"`
	BytesScanned  int64             `json:"bytes_scanned"`
	FileSizeBytes int64             `json:"file_size_bytes"`
	VmcoreInfo    map[string]string `json:"vmcoreinfo,omitempty"`
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}

	var lead [32]byte
	n, err := io.ReadFull(f, lead[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
		return parsers.ParseResult{}, err
	}
	if !hasKdumpMagic(lead[:n]) {
		return parsers.ParseResult{}, ErrInvalidKdump
	}

	var meta dumpMetadata
	meta.FileSizeBytes = st.Size()
	meta.VmcoreInfo = map[string]string{}

	if bytes.HasPrefix(lead[:n], magicMakedumpfile) {
		meta.DumpFormat = "makedumpfile_flattened"
		if err := parseFlattened(f, &meta); err != nil {
			return parsers.ParseResult{}, err
		}
	} else {
		meta.DumpFormat = "kdump"
		if err := parseStandardKdump(f, st.Size(), &meta); err != nil {
			return parsers.ParseResult{}, err
		}
	}

	// Derive panic timestamp from disk_dump_header or fallback to VMCOREINFO CRASHTIME.
	panicTS := meta.Timestamp
	if panicTS.IsZero() {
		if rawCT := meta.VmcoreInfo["CRASHTIME"]; rawCT != "" {
			if sec, err := strconv.ParseInt(rawCT, 10, 64); err == nil && sec > 0 {
				t := time.Unix(sec, 0).UTC()
				if t.Year() >= 1980 && t.Year() <= 2100 {
					panicTS = t
					meta.Timestamp = t
				}
			}
		}
	}

	osRelease := meta.VmcoreInfo["OSRELEASE"]
	if osRelease == "" {
		osRelease = meta.Release
	}

	extra := map[string]string{
		"category":        "linux_kernel_crash_dump",
		"dump_format":     meta.DumpFormat,
		"file_size_bytes": strconv.FormatInt(meta.FileSizeBytes, 10),
		"bytes_scanned":   strconv.FormatInt(meta.BytesScanned, 10),
	}
	if meta.Sysname != "" {
		extra["sysname"] = meta.Sysname
	}
	if meta.Nodename != "" {
		extra["nodename"] = meta.Nodename
	}
	if meta.Release != "" {
		extra["release"] = meta.Release
	}
	if meta.Version != "" {
		extra["version"] = meta.Version
	}
	if meta.Machine != "" {
		extra["machine"] = meta.Machine
	}
	if meta.Domainname != "" && meta.Domainname != "(none)" {
		extra["domainname"] = meta.Domainname
	}
	if meta.NrCPUs > 0 {
		extra["nr_cpus"] = strconv.Itoa(int(meta.NrCPUs))
	}
	if meta.BlockSize > 0 {
		extra["block_size"] = strconv.Itoa(int(meta.BlockSize))
	}
	if osRelease != "" {
		extra["os_release"] = osRelease
	}
	if ko := meta.VmcoreInfo["KERNELOFFSET"]; ko != "" {
		extra["kernel_offset"] = ko
	}
	if ct := meta.VmcoreInfo["CRASHTIME"]; ct != "" {
		extra["crashtime"] = ct
	}
	if ps := meta.VmcoreInfo["PAGESIZE"]; ps != "" {
		extra["pagesize"] = ps
	}
	if bid := meta.VmcoreInfo["BUILD-ID"]; bid != "" {
		extra["build_id"] = bid
	}

	var summaryParts []string
	summaryParts = append(summaryParts, "format="+meta.DumpFormat)
	if meta.Nodename != "" {
		summaryParts = append(summaryParts, "host="+meta.Nodename)
	}
	if osRelease != "" {
		summaryParts = append(summaryParts, "kernel="+osRelease)
	}
	if meta.Machine != "" {
		summaryParts = append(summaryParts, "arch="+meta.Machine)
	}
	if meta.NrCPUs > 0 {
		summaryParts = append(summaryParts, fmt.Sprintf("cpus=%d", meta.NrCPUs))
	}
	if !panicTS.IsZero() {
		summaryParts = append(summaryParts, "crash_time="+panicTS.Format(time.RFC3339))
	}
	if ko := meta.VmcoreInfo["KERNELOFFSET"]; ko != "" {
		summaryParts = append(summaryParts, "kernel_offset="+ko)
	}
	extra["message"] = "Linux kernel crash dump: " + strings.Join(summaryParts, ", ")

	filePath := pc.EvidencePath
	if filePath == "" {
		filePath = filepath.Base(absPath)
	}

	ev := model.Event{
		Timestamp:       panicTS,
		Host:            meta.Nodename,
		EventType:       model.EventServiceMessage,
		ProcessName:     "kernel",
		FilePath:        filePath,
		ArtifactType:    model.ArtifactLinuxKdump,
		Parser:          parserName,
		Confidence:      1.0,
		SourceReference: "header:0",
		Extra:           extra,
	}

	rawJSON, _ := json.Marshal(meta)
	cov := &model.ParseCoverage{
		RecordsRead: 1,
		Mapped:      1,
	}
	return parsers.ParseResult{
		Coverage: cov,
		Events:   []model.Event{ev},
		Raw: []model.RawEvidence{{
			SourceReference: ev.SourceReference,
			Raw:             string(rawJSON),
		}},
	}, nil
}

func parseFlattened(f *os.File, meta *dumpMetadata) error {
	hdr := make([]byte, flatHeaderSize)
	n, err := f.ReadAt(hdr, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("kdump: reading flattened header: %w", err)
	}
	if n < 32 {
		return ErrInvalidKdump
	}
	meta.BytesScanned += int64(n)
	meta.FlatType = int64(binary.BigEndian.Uint64(hdr[16:24]))
	meta.FlatVersion = int64(binary.BigEndian.Uint64(hdr[24:32]))

	if _, err := f.Seek(flatHeaderSize, io.SeekStart); err != nil {
		return err
	}

	var segHdr [16]byte
	haveDiskHdr := false
	for segIdx := 0; segIdx < maxFlatSegments && meta.BytesScanned < maxTotalScanBytes; segIdx++ {
		if _, err := io.ReadFull(f, segHdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				break
			}
			return fmt.Errorf("kdump: reading flattened segment header %d: %w", segIdx, err)
		}
		meta.BytesScanned += 16
		offset := int64(binary.BigEndian.Uint64(segHdr[0:8]))
		bufSize := int64(binary.BigEndian.Uint64(segHdr[8:16]))

		// End-of-stream marker: offset == -1 && buf_size == -1.
		if offset == -1 && bufSize == -1 {
			break
		}
		if bufSize < 0 {
			break
		}
		meta.SegmentsRead++
		if bufSize == 0 {
			continue
		}

		// Bound how much of each segment we actually read into RAM.
		readLen := bufSize
		if readLen > maxSingleSegmentRead {
			readLen = maxSingleSegmentRead
		}
		remainingBudget := maxTotalScanBytes - meta.BytesScanned
		if remainingBudget <= 0 {
			break
		}
		if readLen > remainingBudget {
			readLen = remainingBudget
		}

		// Only read segments that could hold disk_dump_header or VMCOREINFO;
		// if bufSize exceeds our cap, read the bounded prefix and seek past the rest.
		buf := make([]byte, readLen)
		got, err := io.ReadFull(f, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return fmt.Errorf("kdump: reading flattened segment %d: %w", segIdx, err)
		}
		buf = buf[:got]
		meta.BytesScanned += int64(got)

		if skip := bufSize - int64(got); skip > 0 {
			if _, serr := f.Seek(skip, io.SeekCurrent); serr != nil {
				break
			}
		}

		if !haveDiskHdr && (offset == 0 || bytes.HasPrefix(buf, magicKdump)) {
			if parseDiskDumpHeader(buf, meta) {
				haveDiskHdr = true
			}
		}
		extractVmcoreinfo(buf, meta.VmcoreInfo)

		if haveDiskHdr && meta.VmcoreInfo["OSRELEASE"] != "" && meta.VmcoreInfo["CRASHTIME"] != "" && meta.VmcoreInfo["KERNELOFFSET"] != "" {
			break
		}
	}
	return nil
}

func parseStandardKdump(f *os.File, fileSize int64, meta *dumpMetadata) error {
	hdr := make([]byte, 4096)
	n, err := f.ReadAt(hdr, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("kdump: reading disk_dump_header: %w", err)
	}
	meta.BytesScanned += int64(n)
	if !parseDiskDumpHeader(hdr[:n], meta) {
		return ErrInvalidKdump
	}

	// Read kdump_sub_header at block_size (typically 4096) to locate VMCOREINFO directly.
	blockSize := int64(meta.BlockSize)
	if blockSize < 512 || blockSize > 65536 {
		blockSize = 4096
	}
	subHdr := make([]byte, 512)
	if sn, serr := f.ReadAt(subHdr, blockSize); sn >= 48 && (serr == nil || errors.Is(serr, io.EOF)) {
		meta.BytesScanned += int64(sn)
		vmOff := int64(binary.LittleEndian.Uint64(subHdr[32:40]))
		vmSize := int64(binary.LittleEndian.Uint64(subHdr[40:48]))
		if vmOff > 0 && vmOff < fileSize && vmSize > 0 && vmSize <= maxVmcoreinfoBytes {
			vmBuf := make([]byte, vmSize)
			if vn, verr := f.ReadAt(vmBuf, vmOff); vn > 0 && (verr == nil || errors.Is(verr, io.EOF)) {
				meta.BytesScanned += int64(vn)
				extractVmcoreinfo(vmBuf[:vn], meta.VmcoreInfo)
			}
		}
	}

	// Bounded fallback scan of the first <= 2 MiB if VMCOREINFO wasn't found via sub_header.
	if len(meta.VmcoreInfo) == 0 && fileSize > blockSize {
		scanSize := fileSize - blockSize
		remaining := maxTotalScanBytes - meta.BytesScanned
		if remaining > 0 {
			if scanSize > remaining {
				scanSize = remaining
			}
			buf := make([]byte, scanSize)
			if sn, serr := f.ReadAt(buf, blockSize); sn > 0 && (serr == nil || errors.Is(serr, io.EOF)) {
				meta.BytesScanned += int64(sn)
				extractVmcoreinfo(buf[:sn], meta.VmcoreInfo)
			}
		}
	}
	return nil
}

// parseDiskDumpHeader decodes a Linux disk_dump_header starting with "KDUMP   ".
func parseDiskDumpHeader(buf []byte, meta *dumpMetadata) bool {
	if len(buf) < 452 || !bytes.HasPrefix(buf, magicKdump) {
		return false
	}
	meta.HeaderVersion = int32(binary.LittleEndian.Uint32(buf[8:12]))
	meta.Sysname = cString(buf[12:77])
	meta.Nodename = cString(buf[77:142])
	meta.Release = cString(buf[142:207])
	meta.Version = cString(buf[207:272])
	meta.Machine = cString(buf[272:337])
	meta.Domainname = cString(buf[337:402])

	// Try 64-bit alignment first (struct timeval at offset 408, block_size at 428, nr_cpus at 460).
	if len(buf) >= 464 {
		blockSize64 := int32(binary.LittleEndian.Uint32(buf[428:432]))
		subHdr64 := int32(binary.LittleEndian.Uint32(buf[432:436]))
		nrCPUs64 := int32(binary.LittleEndian.Uint32(buf[460:464]))
		if isValidBlockSize(blockSize64) && nrCPUs64 >= 0 && nrCPUs64 <= 16384 {
			meta.BlockSize = blockSize64
			meta.SubHdrSize = subHdr64
			meta.NrCPUs = nrCPUs64
			tvSec := int64(binary.LittleEndian.Uint64(buf[408:416]))
			tvUsec := int64(binary.LittleEndian.Uint64(buf[416:424]))
			if ts, ok := unixTimeval(tvSec, tvUsec); ok {
				meta.Timestamp = ts
			}
			return true
		}
	}

	// Fallback: 32-bit alignment (struct timeval at offset 404, block_size at 416, nr_cpus at 448).
	if len(buf) >= 452 {
		blockSize32 := int32(binary.LittleEndian.Uint32(buf[416:420]))
		subHdr32 := int32(binary.LittleEndian.Uint32(buf[420:424]))
		nrCPUs32 := int32(binary.LittleEndian.Uint32(buf[448:452]))
		if isValidBlockSize(blockSize32) && nrCPUs32 >= 0 && nrCPUs32 <= 16384 {
			meta.BlockSize = blockSize32
			meta.SubHdrSize = subHdr32
			meta.NrCPUs = nrCPUs32
			tvSec := int64(int32(binary.LittleEndian.Uint32(buf[404:408])))
			tvUsec := int64(int32(binary.LittleEndian.Uint32(buf[408:412])))
			if ts, ok := unixTimeval(tvSec, tvUsec); ok {
				meta.Timestamp = ts
			}
			return true
		}
	}
	return true
}

func isValidBlockSize(n int32) bool {
	return n >= 512 && n <= 65536 && (n&(n-1)) == 0
}

func unixTimeval(sec, usec int64) (time.Time, bool) {
	if sec <= 0 || usec < 0 || usec >= 1_000_000 {
		return time.Time{}, false
	}
	t := time.Unix(sec, usec*1000).UTC()
	if t.Year() < 1980 || t.Year() > 2100 {
		return time.Time{}, false
	}
	return t, true
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		b = b[:idx]
	}
	return strings.TrimSpace(string(b))
}

var vmcoreKeyRe = regexp.MustCompile(`^(OSRELEASE|PAGESIZE|KERNELOFFSET|CRASHTIME|BUILD-ID|KERNELVERSION|CONFIG_[A-Z0-9_]+|NUMBER\([A-Za-z0-9_]+\))=([^\x00\r\n]{1,256})$`)

// extractVmcoreinfo scans a bounded byte slice for embedded VMCOREINFO
// key=value metadata lines (OSRELEASE=, KERNELOFFSET=, CRASHTIME=, PAGESIZE=, etc.).
func extractVmcoreinfo(buf []byte, out map[string]string) {
	// Fast pre-check before splitting lines.
	if !bytes.Contains(buf, []byte("OSRELEASE=")) &&
		!bytes.Contains(buf, []byte("CRASHTIME=")) &&
		!bytes.Contains(buf, []byte("KERNELOFFSET=")) &&
		!bytes.Contains(buf, []byte("PAGESIZE=")) {
		return
	}
	for _, anchor := range [][]byte{[]byte("OSRELEASE="), []byte("PAGESIZE="), []byte("KERNELOFFSET="), []byte("CRASHTIME=")} {
		idx := bytes.Index(buf, anchor)
		if idx < 0 {
			continue
		}
		// Walk backward up to 256 bytes to the start of the VMCOREINFO block.
		start := idx
		for back := 0; back < 256 && start > 0; back++ {
			c := buf[start-1]
			if c == 0 || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c > 0x7e {
				break
			}
			start--
		}
		// Walk forward up to 8192 bytes over printable ASCII VMCOREINFO lines.
		end := idx
		for step := 0; step < 8192 && end < len(buf); step++ {
			c := buf[end]
			if c == 0 || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c > 0x7e {
				break
			}
			end++
		}
		block := string(buf[start:end])
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimSpace(strings.TrimRight(line, "\r"))
			if m := vmcoreKeyRe.FindStringSubmatch(line); m != nil {
				if _, exists := out[m[1]]; !exists {
					out[m[1]] = strings.TrimSpace(m[2])
				}
			}
		}
	}
}
