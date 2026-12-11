// Package procmon parses Sysinternals Process Monitor (.PML) binary trace logs
// (format version 9) in pure Go without external tools.
//
// Each PML file stores a header, event records, a 5-byte-per-record event index,
// a process table, and a UTF-16LE string table. High-volume kernel profiling
// ticks (class 4) are skipped and counted in ParseCoverage.Unmapped so the
// timeline focuses on process, filesystem, registry, and network activity.
package procmon

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/normalize"
	"tracefall/internal/parsers"
)

const (
	parserName      = "procmon@1"
	pmlMagic        = "PML_"
	minHeaderSize   = 0x268
	eventHeaderSize = 52
	maxFileBytes    = 512 << 20 // 512 MiB safety bound
	maxStrings      = 500_000
	maxProcs        = 100_000
	maxEvents       = 50_000
	maxRawStringLen = 4096
	filetimeEpoch   = uint64(116444736000000000)
	minValidFT      = uint64(124333920000000000) // 1995-01-01 UTC
	maxValidFT      = uint64(135379296000000000) // 2030-01-01 UTC
)

// PML event classes.
const (
	classProcess   uint32 = 1
	classRegistry  uint32 = 2
	classFile      uint32 = 3
	classProfiling uint32 = 4
	classNetwork   uint32 = 5
)

// ErrInvalidPML indicates a file is not a valid Sysinternals PML v9 log.
var ErrInvalidPML = errors.New("procmon: invalid PML binary log")

// Parser implements parsers.ArtifactParser, parsers.ContextualParser, and
// parsers.ContentConfirmer for Sysinternals Process Monitor .PML files.
type Parser struct {
	maxEvents int
}

var (
	_ parsers.ArtifactParser   = Parser{}
	_ parsers.ContextualParser = Parser{}
	_ parsers.ContentConfirmer = Parser{}
	_ parsers.ArtifactParser   = (*Parser)(nil)
)

// New returns a new procmon@1 parser instance.
func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactProcmon }

// Detect matches .pml files by extension. ConfirmContent verifies the PML_ magic.
func (Parser) Detect(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(relPath), `\`, "/"))
	if norm == "" || strings.HasSuffix(norm, "/") {
		return false
	}
	base := path.Base(norm)
	if strings.HasPrefix(base, "._") {
		return false
	}
	return path.Ext(base) == ".pml"
}

// ConfirmContent checks for the 4-byte "PML_" header magic and plausible header size.
func (Parser) ConfirmContent(header []byte) bool {
	if len(header) < 12 {
		return false
	}
	if !bytes.Equal(header[:4], []byte(pmlMagic)) {
		return false
	}
	ver := binary.LittleEndian.Uint32(header[4:8])
	return ver >= 7 && ver <= 12
}

// Parse parses absPath without collection context.
func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

type pmlProcess struct {
	index       uint32
	pid         uint32
	ppid        uint32
	session     uint32
	integrity   string
	user        string
	name        string
	imagePath   string
	commandLine string
	company     string
	version     string
	description string
}

// ParseWithContext reads a Sysinternals .PML trace log and emits normalized
// process, network, file, and registry events with full coverage accounting.
func (p Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	if !st.Mode().IsRegular() || st.Size() < minHeaderSize {
		return parsers.ParseResult{}, fmt.Errorf("%w: file too small (%d bytes)", ErrInvalidPML, st.Size())
	}
	if st.Size() > maxFileBytes {
		return parsers.ParseResult{}, fmt.Errorf("%w: file exceeds %d byte safety cap", ErrInvalidPML, maxFileBytes)
	}
	fileSize := st.Size()

	hdr := make([]byte, minHeaderSize)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("%w: %v", ErrInvalidPML, err)
	}
	if !bytes.Equal(hdr[:4], []byte(pmlMagic)) {
		return parsers.ParseResult{}, fmt.Errorf("%w: bad magic", ErrInvalidPML)
	}
	version := binary.LittleEndian.Uint32(hdr[4:8])
	is64 := binary.LittleEndian.Uint32(hdr[8:12]) != 0
	ptrSize := 4
	if is64 {
		ptrSize = 8
	}
	host := decodeUTF16Z(hdr[0x0c:0x2c])
	numEvents := binary.LittleEndian.Uint32(hdr[0x234:0x238])
	eventsOff := binary.LittleEndian.Uint64(hdr[0x240:0x248])
	indexOff := binary.LittleEndian.Uint64(hdr[0x248:0x250])
	procOff := binary.LittleEndian.Uint64(hdr[0x250:0x258])
	strOff := binary.LittleEndian.Uint64(hdr[0x258:0x260])

	if indexOff == 0 || procOff == 0 || strOff == 0 ||
		int64(indexOff) >= fileSize || int64(procOff) >= fileSize || int64(strOff) >= fileSize {
		return parsers.ParseResult{}, fmt.Errorf("%w: invalid section offsets", ErrInvalidPML)
	}

	stringsTable, err := readStringTable(f, int64(strOff), fileSize)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	procs, err := readProcessTable(f, int64(procOff), fileSize, stringsTable)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	limit := p.maxEvents
	if limit <= 0 {
		limit = maxEvents
	}

	cov := model.ParseCoverage{}
	var events []model.Event
	var raws []model.RawEvidence
	var profilingSkipped int
	var readErrors int

	logicalPath := ctx.EvidencePath
	if logicalPath == "" {
		logicalPath = filepath.ToSlash(absPath)
	}

	// Read 5-byte index table entries in bounded chunks.
	const idxBatch = 4096
	idxBuf := make([]byte, idxBatch*5)
	evHdr := make([]byte, eventHeaderSize)
	netSeen := make(map[string]bool)
	fileSeen := make(map[string]bool)
	regSeen := make(map[string]bool)

	for baseIdx := uint32(0); baseIdx < numEvents; baseIdx += idxBatch {
		batchN := numEvents - baseIdx
		if batchN > idxBatch {
			batchN = idxBatch
		}
		need := int(batchN) * 5
		readPos := int64(indexOff) + int64(baseIdx)*5
		if readPos+int64(need) > fileSize {
			avail := fileSize - readPos
			if avail < 5 {
				break
			}
			batchN = uint32(avail / 5)
			need = int(batchN) * 5
		}
		if _, err := f.ReadAt(idxBuf[:need], readPos); err != nil && !errors.Is(err, io.EOF) {
			readErrors++
			break
		}

		for j := uint32(0); j < batchN; j++ {
			evSeq := baseIdx + j
			cov.RecordsRead++
			eoff := int64(binary.LittleEndian.Uint32(idxBuf[j*5 : j*5+4]))
			if eoff < int64(eventsOff) || eoff+eventHeaderSize > fileSize {
				cov.RecordsFailed++
				continue
			}
			if _, err := f.ReadAt(evHdr, eoff); err != nil {
				cov.RecordsFailed++
				continue
			}

			pidx := binary.LittleEndian.Uint32(evHdr[0:4])
			tid := binary.LittleEndian.Uint32(evHdr[4:8])
			evClass := binary.LittleEndian.Uint32(evHdr[8:12])
			op := binary.LittleEndian.Uint16(evHdr[12:14])
			tsRaw := binary.LittleEndian.Uint64(evHdr[28:36])
			resultCode := binary.LittleEndian.Uint32(evHdr[36:40])
			stackDepth := int(binary.LittleEndian.Uint16(evHdr[40:42]))
			detailSize := int(binary.LittleEndian.Uint32(evHdr[44:48]))

			if evClass == classProfiling {
				profilingSkipped++
				cov.Unmapped++
				continue
			}
			if len(events) >= limit {
				cov.LimitReached = true
				cov.Unmapped++
				continue
			}

			var detail []byte
			if detailSize > 0 {
				if detailSize > maxRawStringLen*4 {
					detailSize = maxRawStringLen * 4
				}
				detOff := eoff + eventHeaderSize + int64(stackDepth)*int64(ptrSize)
				if detOff >= 0 && detOff < fileSize {
					if detOff+int64(detailSize) > fileSize {
						detailSize = int(fileSize - detOff)
					}
					if detailSize > 0 {
						detail = make([]byte, detailSize)
						if _, err := f.ReadAt(detail, detOff); err != nil && !errors.Is(err, io.EOF) {
							detail = nil
						}
					}
				}
			}

			proc := procs[pidx]
			ts := filetimeToUTC(tsRaw)
			ev, rawObj, ok := buildEvent(evSeq, host, logicalPath, proc, tid, evClass, op, ts, resultCode, detail, netSeen, fileSeen, regSeen)
			if !ok {
				cov.Unmapped++
				continue
			}
			events = append(events, ev)
			cov.Mapped++
			rawJSON, _ := json.Marshal(rawObj)
			raws = append(raws, model.RawEvidence{
				SourceReference: ev.SourceReference,
				Raw:             string(rawJSON),
			})
		}
	}

	cov.Notes = append(cov.Notes, fmt.Sprintf("PML v%d (%s): %d processes, %d total records, %d profiling ticks skipped",
		version, archLabel(is64), len(procs), numEvents, profilingSkipped))
	if readErrors > 0 {
		cov.Notes = append(cov.Notes, fmt.Sprintf("%d index read error(s) encountered", readErrors))
	}
	if cov.LimitReached {
		cov.Notes = append(cov.Notes, fmt.Sprintf("event emission capped at %d records", limit))
	}

	return parsers.ParseResult{
		Events:   events,
		Raw:      raws,
		Coverage: &cov,
	}, nil
}

func buildEvent(
	seq uint32,
	host string,
	logicalPath string,
	proc pmlProcess,
	tid uint32,
	evClass uint32,
	op uint16,
	ts time.Time,
	resultCode uint32,
	detail []byte,
	netSeen map[string]bool,
	fileSeen map[string]bool,
	regSeen map[string]bool,
) (model.Event, map[string]any, bool) {
	className := classLabel(evClass)
	opName := operationLabel(evClass, op)
	resName := ntStatusLabel(resultCode)
	ref := fmt.Sprintf("pml:event:%d", seq)

	extra := map[string]string{
		"procmon_class":     className,
		"procmon_operation": opName,
		"procmon_result":    resName,
		"thread_id":         strconv.FormatUint(uint64(tid), 10),
		"source_file":       logicalPath,
	}
	if proc.integrity != "" {
		extra["integrity_level"] = proc.integrity
	}
	if proc.company != "" {
		extra["company"] = proc.company
	}

	ev := model.Event{
		Timestamp:       ts,
		Host:            host,
		User:            proc.user,
		EventType:       model.EventProcmonActivity,
		Provider:        "Sysinternals-ProcessMonitor",
		ProcessName:     normalize.ProcessName(firstNonEmpty(proc.name, proc.imagePath)),
		ProcessPath:     proc.imagePath,
		CommandLine:     proc.commandLine,
		PID:             int64(proc.pid),
		PPID:            int64(proc.ppid),
		ArtifactType:    model.ArtifactProcmon,
		SourceReference: ref,
		Parser:          parserName,
		Confidence:      0.95,
		Extra:           extra,
	}

	rawObj := map[string]any{
		"seq":       seq,
		"class":     className,
		"operation": opName,
		"result":    resName,
		"pid":       proc.pid,
		"ppid":      proc.ppid,
		"tid":       tid,
		"process":   proc.name,
		"path":      proc.imagePath,
	}

	switch evClass {
	case classProcess:
		switch op {
		case 1, 7: // Process Create / Process Start
			ev.EventType = model.EventProcessCreate
			if op == 7 && len(detail) >= 14 {
				// Process Start detail contains child PID, PPID, and UTF-16LE command line.
				childPID := binary.LittleEndian.Uint32(detail[0:4])
				parentPID := binary.LittleEndian.Uint32(detail[8:12])
				if childPID > 0 && ev.PID == 0 {
					ev.PID = int64(childPID)
				}
				if parentPID > 0 && ev.PPID == 0 {
					ev.PPID = int64(parentPID)
				}
				if cmd := extractDetailCommandLine(detail[12:]); cmd != "" {
					ev.CommandLine = cmd
				}
			}
			extra["evidence_meaning"] = "Process Monitor captured a process start/creation trace event."
			rawObj["command_line"] = ev.CommandLine
			return ev, rawObj, true

		case 5: // Load Image
			if img := extractPMLStringAt(detail, 12, 16); img != "" {
				ev.FilePath = img
				extra["loaded_image"] = img
				rawObj["loaded_image"] = img
				return ev, rawObj, true
			}
			return model.Event{}, nil, false

		case 2: // Process Exit
			return ev, rawObj, true

		default:
			// Thread Create/Exit/Profile are noisy; skip unless needed.
			return model.Event{}, nil, false
		}

	case classNetwork:
		srcIP, dstIP, srcPort, dstPort, proto, dataLen, ok := parseNetworkDetail(detail)
		if !ok {
			return model.Event{}, nil, false
		}
		dedupKey := fmt.Sprintf("%d|%s|%s:%d|%s:%d", proc.pid, opName, srcIP, srcPort, dstIP, dstPort)
		if netSeen[dedupKey] {
			return model.Event{}, nil, false
		}
		netSeen[dedupKey] = true
		ev.NetworkSource = srcIP
		ev.NetworkDest = dstIP
		ev.NetworkDestPort = int(dstPort)
		extra["source_port"] = strconv.Itoa(int(srcPort))
		extra["protocol"] = proto
		extra["bytes_transferred"] = strconv.FormatUint(uint64(dataLen), 10)
		if op == 5 || op == 2 || op == 10 {
			ev.EventType = model.EventNetworkConnection
		}
		rawObj["src_ip"] = srcIP
		rawObj["src_port"] = srcPort
		rawObj["dst_ip"] = dstIP
		rawObj["dst_port"] = dstPort
		rawObj["protocol"] = proto
		return ev, rawObj, true

	case classFile:
		// Focus on high-signal file creation, writes, deletes, renames, and
		// non-system executable/script accesses; deduplicate repetitive I/O per (pid, op, path).
		if !isInterestingFileOp(op) {
			return model.Event{}, nil, false
		}
		fpath := extractFileDetailPath(detail)
		if fpath == "" {
			return model.Event{}, nil, false
		}
		dedupKey := fmt.Sprintf("%d|%d|%s", proc.pid, op, strings.ToLower(fpath))
		if fileSeen[dedupKey] {
			return model.Event{}, nil, false
		}
		fileSeen[dedupKey] = true
		ev.FilePath = fpath
		rawObj["file_path"] = fpath
		return ev, rawObj, true

	case classRegistry:
		// Focus on registry writes/creations/deletions/renames plus persistence-key opens/queries.
		rpath := extractRegistryDetailPath(detail)
		if rpath == "" {
			return model.Event{}, nil, false
		}
		if !isInterestingRegistryOp(op) && !isPersistenceRegistryPath(rpath) {
			return model.Event{}, nil, false
		}
		dedupKey := fmt.Sprintf("%d|%d|%s", proc.pid, op, strings.ToLower(rpath))
		if regSeen[dedupKey] {
			return model.Event{}, nil, false
		}
		regSeen[dedupKey] = true
		ev.RegistryPath = rpath
		rawObj["registry_path"] = rpath
		return ev, rawObj, true

	default:
		return model.Event{}, nil, false
	}
}

func readStringTable(f *os.File, baseOff, fileSize int64) ([]string, error) {
	var cntBuf [4]byte
	if _, err := f.ReadAt(cntBuf[:], baseOff); err != nil {
		return nil, fmt.Errorf("%w: string table header: %v", ErrInvalidPML, err)
	}
	count := int(binary.LittleEndian.Uint32(cntBuf[:]))
	if count < 0 || count > maxStrings {
		return nil, fmt.Errorf("%w: implausible string table count %d", ErrInvalidPML, count)
	}
	offBytes := make([]byte, count*4)
	if _, err := f.ReadAt(offBytes, baseOff+4); err != nil {
		return nil, fmt.Errorf("%w: string table offsets: %v", ErrInvalidPML, err)
	}
	out := make([]string, count)
	var lenBuf [4]byte
	for i := 0; i < count; i++ {
		rel := int64(binary.LittleEndian.Uint32(offBytes[i*4 : i*4+4]))
		pos := baseOff + rel
		if pos < baseOff || pos+4 > fileSize {
			continue
		}
		if _, err := f.ReadAt(lenBuf[:], pos); err != nil {
			continue
		}
		slen := int(binary.LittleEndian.Uint32(lenBuf[:]))
		if slen <= 0 || slen > maxRawStringLen*2 || pos+4+int64(slen) > fileSize {
			continue
		}
		raw := make([]byte, slen)
		if _, err := f.ReadAt(raw, pos+4); err != nil {
			continue
		}
		out[i] = decodeUTF16Z(raw)
	}
	return out, nil
}

func readProcessTable(f *os.File, baseOff, fileSize int64, strs []string) (map[uint32]pmlProcess, error) {
	var cntBuf [4]byte
	if _, err := f.ReadAt(cntBuf[:], baseOff); err != nil {
		return nil, fmt.Errorf("%w: process table header: %v", ErrInvalidPML, err)
	}
	count := int(binary.LittleEndian.Uint32(cntBuf[:]))
	if count < 0 || count > maxProcs {
		return nil, fmt.Errorf("%w: implausible process count %d", ErrInvalidPML, count)
	}
	// Layout: count (u32), process_indices[count] (u32), process_offsets[count] (u32)
	metaLen := count * 8
	if baseOff+4+int64(metaLen) > fileSize {
		return nil, fmt.Errorf("%w: truncated process table", ErrInvalidPML)
	}
	meta := make([]byte, metaLen)
	if _, err := f.ReadAt(meta, baseOff+4); err != nil {
		return nil, fmt.Errorf("%w: process table entries: %v", ErrInvalidPML, err)
	}

	getStr := func(idx uint32) string {
		if int(idx) < len(strs) {
			return strs[idx]
		}
		return ""
	}

	out := make(map[uint32]pmlProcess, count)
	var rec [0x60]byte
	for i := 0; i < count; i++ {
		rel := int64(binary.LittleEndian.Uint32(meta[(count+i)*4 : (count+i+1)*4]))
		pos := baseOff + rel
		if pos < baseOff || pos+0x58 > fileSize {
			continue
		}
		if _, err := f.ReadAt(rec[:], pos); err != nil && !errors.Is(err, io.EOF) {
			continue
		}
		pidx := binary.LittleEndian.Uint32(rec[0x00:0x04])
		pid := binary.LittleEndian.Uint32(rec[0x04:0x08])
		ppid := binary.LittleEndian.Uint32(rec[0x08:0x0c])
		sess := binary.LittleEndian.Uint32(rec[0x18:0x1c])
		out[pidx] = pmlProcess{
			index:       pidx,
			pid:         pid,
			ppid:        ppid,
			session:     sess,
			integrity:   getStr(binary.LittleEndian.Uint32(rec[0x38:0x3c])),
			user:        getStr(binary.LittleEndian.Uint32(rec[0x3c:0x40])),
			name:        getStr(binary.LittleEndian.Uint32(rec[0x40:0x44])),
			imagePath:   getStr(binary.LittleEndian.Uint32(rec[0x44:0x48])),
			commandLine: getStr(binary.LittleEndian.Uint32(rec[0x48:0x4c])),
			company:     getStr(binary.LittleEndian.Uint32(rec[0x4c:0x50])),
			version:     getStr(binary.LittleEndian.Uint32(rec[0x50:0x54])),
			description: getStr(binary.LittleEndian.Uint32(rec[0x54:0x58])),
		}
	}
	return out, nil
}

func parseNetworkDetail(det []byte) (srcIP, dstIP string, srcPort, dstPort uint16, proto string, dataLen uint32, ok bool) {
	if len(det) < 44 {
		return "", "", 0, 0, "", 0, false
	}
	flags := binary.LittleEndian.Uint16(det[0:2])
	dataLen = binary.LittleEndian.Uint32(det[4:8])
	isTCP := (flags & 0x02) != 0
	isIPv4 := (flags & 0x04) != 0
	if isTCP {
		proto = "TCP"
	} else {
		proto = "UDP"
	}
	if isIPv4 {
		srcAddr := netip.AddrFrom4([4]byte{det[8], det[9], det[10], det[11]})
		dstAddr := netip.AddrFrom4([4]byte{det[24], det[25], det[26], det[27]})
		srcIP = srcAddr.String()
		dstIP = dstAddr.String()
	} else {
		var s16, d16 [16]byte
		copy(s16[:], det[8:24])
		copy(d16[:], det[24:40])
		srcIP = netip.AddrFrom16(s16).String()
		dstIP = netip.AddrFrom16(d16).String()
	}
	srcPort = binary.LittleEndian.Uint16(det[40:42])
	dstPort = binary.LittleEndian.Uint16(det[42:44])
	if srcIP == "" || dstIP == "" {
		return "", "", 0, 0, "", 0, false
	}
	return srcIP, dstIP, srcPort, dstPort, proto, dataLen, true
}

func extractPMLStringAt(det []byte, lfOff, strOff int) string {
	if lfOff+2 > len(det) || strOff >= len(det) {
		return ""
	}
	lf := binary.LittleEndian.Uint16(det[lfOff : lfOff+2])
	isASCII := (lf & 0x8000) != 0
	nChars := int(lf & 0x7fff)
	if nChars == 0 || nChars > maxRawStringLen {
		return ""
	}
	if isASCII {
		end := strOff + nChars
		if end > len(det) {
			end = len(det)
		}
		return sanitizePMLText(string(det[strOff:end]))
	}
	end := strOff + nChars*2
	if end > len(det) {
		end = len(det)
	}
	return sanitizePMLText(decodeUTF16Z(det[strOff:end]))
}

func extractDetailCommandLine(b []byte) string {
	// Process Start command line is stored as UTF-16LE starting near +12.
	s := decodeUTF16Z(b)
	return sanitizePMLText(s)
}

func extractRegistryDetailPath(det []byte) string {
	if len(det) < 6 {
		return ""
	}
	lf := binary.LittleEndian.Uint16(det[0:2])
	isASCII := (lf & 0x8000) != 0
	nChars := int(lf & 0x7fff)
	if nChars >= 4 && nChars <= maxRawStringLen {
		byteLen := nChars
		if !isASCII {
			byteLen = nChars * 2
		}
		// PML registry detail places the path right after an operation-specific
		// fixed header; look for a registry hive root marker inside det.
		for _, root := range [][]byte{[]byte("HKLM\\"), []byte("HKCU\\"), []byte("HKCR\\"), []byte("HKU\\"), []byte("HKCC\\")} {
			if isASCII {
				if idx := bytes.Index(det, root); idx >= 2 {
					end := idx + byteLen
					if end > len(det) {
						end = len(det)
					}
					return sanitizePMLText(string(det[idx:end]))
				}
			} else {
				u16Root := asciiToUTF16LE(root)
				if idx := bytes.Index(det, u16Root); idx >= 2 {
					end := idx + byteLen
					if end > len(det) {
						end = len(det)
					}
					return sanitizePMLText(decodeUTF16Z(det[idx:end]))
				}
			}
		}
	}
	return ""
}

func extractFileDetailPath(det []byte) string {
	if len(det) < 68 {
		return ""
	}
	// Standard PML v9 File System detail has a 64-byte subheader, followed by
	// u16 len_flags at +64, u16 reserved at +66, and the path at +68.
	if s := extractPMLStringAt(det, 64, 68); looksLikeWinPath(s) {
		return s
	}
	// Fallback: scan for ASCII or UTF-16LE drive/UNC/device path inside detail.
	for i := 0; i+3 < len(det); i++ {
		if ((det[i] >= 'A' && det[i] <= 'Z') || (det[i] >= 'a' && det[i] <= 'z')) &&
			det[i+1] == ':' && det[i+2] == '\\' {
			end := i
			for end < len(det) && det[end] >= 0x20 && det[end] <= 0x7e {
				end++
			}
			if end-i >= 4 {
				return sanitizePMLText(string(det[i:end]))
			}
		}
	}
	return ""
}

func looksLikeWinPath(s string) bool {
	if len(s) < 3 {
		return false
	}
	if len(s) >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':' && s[2] == '\\' {
		return true
	}
	return strings.HasPrefix(s, `\\`) || strings.HasPrefix(s, `\Device\`)
}

func isInterestingFileOp(op uint16) bool {
	switch op {
	case 20, // CreateFile
		24, // WriteFile
		26, // SetInformationFile (delete/rename/disposition)
		35: // FileSystemControl
		return true
	}
	return false
}

func isInterestingRegistryOp(op uint16) bool {
	switch op {
	case 1, // RegCreateKey
		4,  // RegSetValue
		9,  // RegDeleteKey
		10, // RegDeleteValue
		12, // RegLoadKey
		14: // RegRenameKey
		return true
	}
	return false
}

func isPersistenceRegistryPath(p string) bool {
	lo := strings.ToLower(p)
	for _, kw := range []string{
		`\currentversion\run`,
		`\winlogon`,
		`\image file execution options`,
		`\services\`,
		`\appinit_dlls`,
		`\inprocserver32`,
		`\shell\open\command`,
	} {
		if strings.Contains(lo, kw) {
			return true
		}
	}
	return false
}

func classLabel(c uint32) string {
	switch c {
	case classProcess:
		return "Process"
	case classRegistry:
		return "Registry"
	case classFile:
		return "File System"
	case classProfiling:
		return "Profiling"
	case classNetwork:
		return "Network"
	default:
		return fmt.Sprintf("Class_%d", c)
	}
}

func operationLabel(cls uint32, op uint16) string {
	switch cls {
	case classProcess:
		names := map[uint16]string{
			0: "Process Defined", 1: "Process Create", 2: "Process Exit",
			3: "Thread Create", 4: "Thread Exit", 5: "Load Image",
			6: "Thread Profile", 7: "Process Start",
		}
		if n, ok := names[op]; ok {
			return n
		}
	case classRegistry:
		names := map[uint16]string{
			0: "RegOpenKey", 1: "RegCreateKey", 2: "RegCloseKey", 3: "RegQueryKey",
			4: "RegSetValue", 5: "RegQueryValue", 6: "RegEnumValue", 7: "RegEnumKey",
			8: "RegSetInfoKey", 9: "RegDeleteKey", 10: "RegDeleteValue", 11: "RegFlushKey",
			12: "RegLoadKey", 13: "RegUnloadKey", 14: "RegRenameKey",
		}
		if n, ok := names[op]; ok {
			return n
		}
	case classFile:
		names := map[uint16]string{
			19: "QueryOpen", 20: "CreateFile", 23: "ReadFile", 24: "WriteFile",
			25: "QueryInformationFile", 26: "SetInformationFile", 32: "DirectoryControl",
			35: "FileSystemControl", 38: "CloseFile", 40: "Cleanup",
		}
		if n, ok := names[op]; ok {
			return n
		}
	case classNetwork:
		names := map[uint16]string{
			2: "TCP Send", 3: "TCP Receive", 4: "TCP Accept", 5: "TCP Connect",
			6: "TCP Disconnect", 7: "TCP Reconnect", 8: "TCP Retransmit",
			10: "UDP Send", 11: "UDP Receive",
		}
		if n, ok := names[op]; ok {
			return n
		}
	}
	return fmt.Sprintf("Op_%d", op)
}

func ntStatusLabel(code uint32) string {
	switch code {
	case 0x00000000:
		return "SUCCESS"
	case 0xC0000022:
		return "ACCESS DENIED"
	case 0xC0000034:
		return "NAME NOT FOUND"
	case 0xC000003A:
		return "PATH NOT FOUND"
	case 0xC0000035:
		return "NAME COLLISION"
	case 0x8000001A:
		return "NO MORE ENTRIES"
	default:
		return fmt.Sprintf("0x%08X", code)
	}
}

func filetimeToUTC(ft uint64) time.Time {
	if ft < minValidFT || ft > maxValidFT {
		return time.Time{}
	}
	return time.Unix(0, int64(ft-filetimeEpoch)*100).UTC()
}

func decodeUTF16Z(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u := make([]uint16, 0, n)
	for i := 0; i < n; i++ {
		v := binary.LittleEndian.Uint16(b[i*2 : i*2+2])
		if v == 0 {
			break
		}
		u = append(u, v)
	}
	return string(utf16.Decode(u))
}

func asciiToUTF16LE(b []byte) []byte {
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2] = c
	}
	return out
}

func sanitizePMLText(s string) string {
	s = strings.TrimRight(s, "\x00")
	s = strings.TrimSpace(s)
	if len(s) > maxRawStringLen {
		s = s[:maxRawStringLen]
	}
	return s
}

func archLabel(is64 bool) string {
	if is64 {
		return "x64"
	}
	return "x86"
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
