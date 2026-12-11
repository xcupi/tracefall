package memscan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"time"
)

const (
	defaultMaxPoolTagHits = 2048
	poolTagScanStride     = 16 // x64 kernel POOL_HEADER is 16-byte aligned
)

var (
	tagTcpE = []byte{'T', 'c', 'p', 'E'}
	tagTcpL = []byte{'T', 'c', 'p', 'L'}
	tagProc = []byte{'P', 'r', 'o', 'c'}
	tagProE = []byte{'P', 'r', 'o', 0xE3} // protected pool bit set in Windows 7-11 EPROCESS
)

type poolTagHit struct {
	tag        string
	kind       string // "tcp_endpoint", "tcp_listener", "eprocess_stub"
	offset     int64
	createTime time.Time
	localAddr  string
	remoteAddr string
	localPort  uint16
	remotePort uint16
	imageName  string
	pid        uint32
	ppid       uint32
	summary    string
}

// scanPoolTags performs conservative, symbol-free Windows kernel pool-tag
// carving over owned window range [lo, hi) for:
//   - TcpE / TcpL (Windows 10/11 TCPIP endpoint/listener pool blocks)
//   - Proc / Pro\xE3 (Windows EPROCESS pool allocations with ImageFileName +
//     CreateTime FILETIME)
//
// Every candidate must satisfy strict structural invariants (16-byte aligned
// x64 POOL_HEADER with valid non-zero BlockSize, coherent Windows FILETIME in
// 1995..2030, valid AF_INET/IPv4/port or NUL-bounded ASCII executable
// ImageFileName within ImageFileName[15]) to prevent false positives on
// arbitrary memory buffers.
func (st *scanState) scanPoolTags(b []byte, lo, hi int, base int64) {
	if st.poolCapped || hi <= lo || len(b) < 256 {
		return
	}

	// Scan for TcpE, TcpL, Proc, Pro\xE3 using fast SIMD bytes.Index.
	tags := [][]byte{tagTcpE, tagTcpL, tagProc, tagProE}
	for _, tg := range tags {
		pos := lo
		for pos < hi && !st.poolCapped {
			idx := bytes.Index(b[pos:hi], tg)
			if idx < 0 {
				break
			}
			at := pos + idx
			pos = at + 4

			// In x64 POOL_HEADER (16 bytes), PoolTag sits at offset +4.
			hdrOff := at - 4
			if hdrOff < 0 || hdrOff+256 > len(b) {
				continue
			}
			absOff := base + int64(hdrOff)
			if absOff%poolTagScanStride != 0 {
				continue
			}
			// Validate PoolHeader.BlockSize (uint8 at +2) >= 8 (128 bytes) and PoolType (at +3) != 0.
			blockSize := b[hdrOff+2]
			poolType := b[hdrOff+3]
			if blockSize < 8 || poolType == 0 {
				continue
			}

			switch {
			case bytes.Equal(tg, tagTcpE):
				if hit, ok := parseTcpEPool(b[hdrOff:], absOff); ok {
					st.recordPoolHit(hit)
				}
			case bytes.Equal(tg, tagTcpL):
				if hit, ok := parseTcpLPool(b[hdrOff:], absOff); ok {
					st.recordPoolHit(hit)
				}
			default:
				if hit, ok := parseProcPool(b[hdrOff:], absOff, tg); ok {
					st.recordPoolHit(hit)
				}
			}
		}
	}
}

// parseTcpEPool validates a symbol-free TcpE allocation layout carrying
// AF_INET (2), local/remote IPv4 + ports, and a valid CreateTime FILETIME.
// Supports both standard Win10/11 offsets and compact pool layouts via strict
// field invariant validation.
func parseTcpEPool(blk []byte, absOff int64) (poolTagHit, bool) {
	if len(blk) < 256 {
		return poolTagHit{}, false
	}
	// Look for AF_INET (0x0002) followed by coherent ports + IPv4 + FILETIME
	// within the pool body [16..224].
	maxScan := len(blk) - 24
	if maxScan > 224 {
		maxScan = 224
	}
	for off := 16; off <= maxScan; off += 2 {
		if binary.LittleEndian.Uint16(blk[off:off+2]) != 2 { // AF_INET
			continue
		}
		lPort := binary.BigEndian.Uint16(blk[off+2 : off+4])
		rPort := binary.BigEndian.Uint16(blk[off+4 : off+6])
		if lPort == 0 || rPort == 0 {
			continue
		}
		lIP := netip.AddrFrom4([4]byte{blk[off+8], blk[off+9], blk[off+10], blk[off+11]})
		rIP := netip.AddrFrom4([4]byte{blk[off+12], blk[off+13], blk[off+14], blk[off+15]})
		if !isPlausibleSocketIP(lIP) || !isPlausibleSocketIP(rIP) {
			continue
		}
		ts := findValidFiletime(blk[16:minInt(len(blk), 320)])
		if ts.IsZero() {
			continue
		}
		return poolTagHit{
			tag:        "TcpE",
			kind:       "tcp_endpoint",
			offset:     absOff,
			createTime: ts,
			localAddr:  lIP.String(),
			remoteAddr: rIP.String(),
			localPort:  lPort,
			remotePort: rPort,
			summary:    fmt.Sprintf("Carved TcpE socket %s:%d -> %s:%d (created %s)", lIP, lPort, rIP, rPort, ts.Format(time.RFC3339)),
		}, true
	}
	return poolTagHit{}, false
}

// parseTcpLPool validates a symbol-free TcpL listener pool allocation.
func parseTcpLPool(blk []byte, absOff int64) (poolTagHit, bool) {
	if len(blk) < 256 {
		return poolTagHit{}, false
	}
	maxScan := len(blk) - 16
	if maxScan > 200 {
		maxScan = 200
	}
	for off := 16; off <= maxScan; off += 2 {
		if binary.LittleEndian.Uint16(blk[off:off+2]) != 2 { // AF_INET
			continue
		}
		lPort := binary.BigEndian.Uint16(blk[off+2 : off+4])
		if lPort == 0 {
			continue
		}
		lIP := netip.AddrFrom4([4]byte{blk[off+4], blk[off+5], blk[off+6], blk[off+7]})
		if lIP.IsMulticast() || (lIP.As4()[0] >= 240) {
			continue
		}
		ts := findValidFiletime(blk[16:minInt(len(blk), 256)])
		if ts.IsZero() {
			continue
		}
		return poolTagHit{
			tag:        "TcpL",
			kind:       "tcp_listener",
			offset:     absOff,
			createTime: ts,
			localAddr:  lIP.String(),
			localPort:  lPort,
			summary:    fmt.Sprintf("Carved TcpL listener %s:%d (created %s)", lIP, lPort, ts.Format(time.RFC3339)),
		}, true
	}
	return poolTagHit{}, false
}

// parseProcPool validates a Windows EPROCESS pool allocation carrying a
// 15-byte null-terminated ImageFileName ending in ".exe" (or "System") and a
// valid Windows CreateTime FILETIME within the EPROCESS body.
func parseProcPool(blk []byte, absOff int64, tg []byte) (poolTagHit, bool) {
	scanLen := minInt(len(blk), 2048)
	if scanLen < 256 {
		return poolTagHit{}, false
	}
	window := blk[16:scanLen]
	ts := findValidFiletime(window)
	if ts.IsZero() {
		return poolTagHit{}, false
	}

	// Find a plausible 15-byte ImageFileName (null-terminated ASCII ending in .exe).
	imgName, imgRelOff := findEprocessImageNameWithOffset(window)
	if imgName == "" {
		return poolTagHit{}, false
	}
	pid, ppid := extractEprocessPIDPPID(window, imgRelOff)
	tagStr := "Proc"
	if tg[3] == 0xE3 {
		tagStr = "Pro\xE3"
	}
	summary := fmt.Sprintf("Carved EPROCESS pool allocation (%s, created %s)", imgName, ts.Format(time.RFC3339))
	if pid > 0 {
		summary = fmt.Sprintf("Carved EPROCESS pool allocation (%s, PID %d, PPID %d, created %s)", imgName, pid, ppid, ts.Format(time.RFC3339))
	}
	return poolTagHit{
		tag:        tagStr,
		kind:       "eprocess_stub",
		offset:     absOff,
		createTime: ts,
		imageName:  imgName,
		pid:        pid,
		ppid:       ppid,
		summary:    summary,
	}, true
}

func findEprocessImageName(b []byte) string {
	name, _ := findEprocessImageNameWithOffset(b)
	return name
}

func findEprocessImageNameWithOffset(b []byte) (string, int) {
	// Match ASCII ".exe\x00" case-insensitively directly on raw bytes without
	// bytes.ToLower (which expands invalid UTF-8 binary bytes into U+FFFD).
	// A real _EPROCESS.ImageFileName[15] is null-terminated within 15 bytes
	// (so <= 14 name characters + 1 NUL byte) and starts at a clean NUL-padded
	// or header/control boundary (never immediately following an ASCII
	// letter/digit/path delimiter, which eliminates truncated substrings like
	// "krnl.exe" from "ntoskrnl.exe" or "host.exe" from "svchost.exe").
	for i := 1; i+5 <= len(b); i++ {
		if b[i] != '.' || b[i+4] != 0 {
			continue
		}
		if (b[i+1] != 'e' && b[i+1] != 'E') ||
			(b[i+2] != 'x' && b[i+2] != 'X') ||
			(b[i+3] != 'e' && b[i+3] != 'E') {
			continue
		}
		end := i + 4
		start := i
		for start > 0 && isImageNameChar(b[start-1]) {
			start--
		}
		if start == 0 || start == i {
			continue
		}
		if !isCleanImageNameBoundary(b[start-1]) {
			continue
		}
		nameLen := end - start
		// Null-terminated within the 15-byte ImageFileName[15] buffer:
		// 1..10 char stem + ".exe" (4 chars) + '\x00' (1 byte) <= 15 bytes.
		if nameLen < 5 || nameLen > 14 {
			continue
		}
		if !isAlphaNum(b[start]) || b[i-1] == '.' || !hasASCIIAlpha(b[start:i]) {
			continue
		}
		return string(b[start:end]), start
	}
	// Fallback for executables whose filename exceeds 14 bytes and is therefore
	// truncated inside Windows _EPROCESS.ImageFileName[15] (14 ASCII bytes +
	// NUL, e.g. "EndpointAgent.\x00" for "EndpointAgent.exe", "SearchProtocol\x00"
	// for "SearchProtocolHost.exe"). Require strict structural corroboration:
	// exact 14-byte NUL-terminated identifier at a clean boundary AND a valid
	// (PID, PPID) pair at documented Windows x64 _EPROCESS offsets.
	for start := 1; start+15 <= len(b); start++ {
		if b[start+14] != 0 || !isCleanImageNameBoundary(b[start-1]) || !isAlphaNum(b[start]) {
			continue
		}
		valid := true
		hasAlpha := false
		for j := 0; j < 14; j++ {
			c := b[start+j]
			if !isImageNameChar(c) {
				valid = false
				break
			}
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				hasAlpha = true
			}
		}
		if !valid || !hasAlpha {
			continue
		}
		if pid, _ := extractEprocessPIDPPID(b, start); pid > 0 {
			return string(b[start : start+14]), start
		}
	}
	return "", -1
}

// extractEprocessPIDPPID reads UniqueProcessId and InheritedFromUniqueProcessId
// relative to ImageFileName across documented Windows 10/11 x64 _EPROCESS
// layouts (1903/2004/21H2/22H2/Win11: PID at -0x168, PPID at -0x68;
// 1709/1803/1809: PID at -0x170, PPID at -0x70). Both values must be plausible
// Windows process IDs (4-byte aligned, <= 131072, non-zero PID).
func extractEprocessPIDPPID(window []byte, imgOff int) (uint32, uint32) {
	type layout struct {
		pidDelta  int
		ppidDelta int
	}
	layouts := []layout{
		{pidDelta: -0x168, ppidDelta: -0x68}, // Win10 1903+ / Win11 x64
		{pidDelta: -0x170, ppidDelta: -0x70}, // Win10 1709-1809 x64
	}
	for _, l := range layouts {
		po := imgOff + l.pidDelta
		ppo := imgOff + l.ppidDelta
		if po < 0 || ppo < 0 || po+8 > len(window) || ppo+8 > len(window) {
			continue
		}
		pid := binary.LittleEndian.Uint64(window[po : po+8])
		ppid := binary.LittleEndian.Uint64(window[ppo : ppo+8])
		if pid >= 4 && pid <= 131072 && pid%4 == 0 && ppid <= 131072 && ppid%4 == 0 && pid != ppid {
			return uint32(pid), uint32(ppid)
		}
	}
	return 0, 0
}

func isCleanImageNameBoundary(c byte) bool {
	if c == 0x00 || c == 0xff {
		return true
	}
	// Accept non-whitespace control bytes (kernel struct/header boundaries),
	// rejecting printable ASCII (0x20..0x7e) and whitespace so paths, prose,
	// and mid-word substrings never match.
	return c < 0x20 && c != '\t' && c != '\n' && c != '\r'
}

func hasASCIIAlpha(b []byte) bool {
	for _, c := range b {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			return true
		}
	}
	return false
}

func isImageNameChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'
}

func isAlphaNum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func isPlausibleSocketIP(ip netip.Addr) bool {
	b := ip.As4()
	if b[0] == 0 || b[0] >= 224 { // disallow 0.x, multicast, reserved
		return false
	}
	return true
}

func findValidFiletime(b []byte) time.Time {
	const (
		// Realistic forensic range: 1995-01-01T00:00:00Z .. 2030-01-01T00:00:00Z
		// in Windows FILETIME (100-ns intervals since 1601-01-01T00:00:00Z).
		minFT uint64 = 124333920000000000 // 1995-01-01T00:00:00Z
		maxFT uint64 = 135379296000000000 // 2030-01-01T00:00:00Z
		diff  uint64 = 116444736000000000 // 1970-01-01T00:00:00Z
	)
	for off := 0; off+8 <= len(b); off += 8 {
		ft := binary.LittleEndian.Uint64(b[off : off+8])
		if ft >= minFT && ft <= maxFT {
			return time.Unix(0, int64(ft-diff)*100).UTC()
		}
	}
	return time.Time{}
}

func (st *scanState) recordPoolHit(hit poolTagHit) {
	key := fmt.Sprintf("%s|%s|%s:%d->%s:%d|%s", hit.kind, hit.imageName, hit.localAddr, hit.localPort, hit.remoteAddr, hit.remotePort, hit.createTime.Format(time.RFC3339))
	if _, exists := st.poolHits[key]; exists {
		return
	}
	if len(st.poolOrder) >= defaultMaxPoolTagHits {
		st.poolCapped = true
		st.rep.Capped[EventPoolTagArtifact] = true
		return
	}
	h := hit
	st.poolHits[key] = &h
	st.poolOrder = append(st.poolOrder, &h)
}

func (st *scanState) emitPoolTagArtifacts() error {
	for _, h := range st.poolOrder {
		ts := h.createTime
		if ts.IsZero() {
			ts = st.snapshot
		}
		ref := fmt.Sprintf("pooltag:%s:off:%d", strings.ToLower(h.kind), h.offset)
		ev := modelEvent(ts, EventPoolTagArtifact, ref, 0.8)
		extra := st.baseExtra()
		extra["claim_scope"] = "memory_pooltag_carved"
		extra["pool_tag"] = h.tag
		extra["pool_kind"] = h.kind
		extra["memory_offset"] = fmt.Sprintf("0x%x", h.offset)
		extra["summary"] = h.summary
		if !h.createTime.IsZero() {
			extra["timestamp_basis"] = "pool_create_time"
			delete(extra, "timestamp_note")
		}
		if h.imageName != "" {
			ev.ProcessName = h.imageName
			extra["image_name"] = h.imageName
		}
		if h.pid > 0 {
			ev.PID = int64(h.pid)
			extra["pid"] = fmt.Sprintf("%d", h.pid)
		}
		if h.ppid > 0 {
			ev.PPID = int64(h.ppid)
			extra["ppid"] = fmt.Sprintf("%d", h.ppid)
		}
		if h.localAddr != "" {
			ev.NetworkSource = h.localAddr
			extra["local_port"] = fmt.Sprintf("%d", h.localPort)
		}
		if h.remoteAddr != "" {
			ev.NetworkDest = h.remoteAddr
			ev.NetworkDestPort = int(h.remotePort)
		}
		ev.CommandLine = h.summary
		ev.Extra = extra
		if err := st.emitOne(ev); err != nil {
			return err
		}
	}
	return nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
