package criu

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"unicode/utf8"
)

// Known CRIU image magic numbers (little-endian uint32).
var criuMagics = map[uint32]bool{
	0x54564319: true, // IMG_COMMON_MAGIC (V1.1)
	0x55105940: true, // IMG_SERVICE_MAGIC
	0x50272756: true, // PSTREE_MAGIC
	0x55053847: true, // CORE_MAGIC
	0x50177565: true, // FILES_MAGIC
	0x50113677: true, // REG_FILES_MAGIC
	0x52172849: true, // GHOST_FILE_MAGIC
	0x51113211: true, // TCP_STREAM_MAGIC
	0x56111375: true, // INETSK_MAGIC
	0x54370545: true, // UNIXSK_MAGIC
	0x58313116: true, // INVENTORY_MAGIC
	0x57111214: true, // FDINFO_MAGIC
	0x57263847: true, // MM_MAGIC
	0x52596764: true, // CGROUP_MAGIC
}

// readCRIUFrames reads length-prefixed protobuf frames from a CRIU .img file.
// CRIU v1.1+ images start with a 4-byte IMG_COMMON_MAGIC or IMG_SERVICE_MAGIC
// followed by a 4-byte image-specific magic, then repeated [uint32 LE size][payload].
// CRIU v1.0 images start with a single 4-byte image-specific magic.
func readCRIUFrames(data []byte) [][]byte {
	if len(data) < 8 {
		return nil
	}
	offset := 0
	m0 := binary.LittleEndian.Uint32(data[0:4])
	if criuMagics[m0] {
		offset = 4
		if len(data) >= 8 {
			m1 := binary.LittleEndian.Uint32(data[4:8])
			if (m0 == 0x54564319 || m0 == 0x55105940) || criuMagics[m1] {
				offset = 8
			}
		}
	}

	var frames [][]byte
	for offset+4 <= len(data) && len(frames) < maxEventsPerFile*2 {
		size := int(binary.LittleEndian.Uint32(data[offset : offset+4]))
		if size <= 0 || offset+4+size > len(data) {
			break
		}
		frames = append(frames, data[offset+4:offset+4+size])
		offset += 4 + size
	}
	return frames
}

// extractGhostPayload returns the raw file payload portion of a ghost-file-*.img,
// skipping any leading CRIU header and protobuf metadata frame if present.
func extractGhostPayload(data []byte) []byte {
	if len(data) < 12 {
		return data
	}
	offset := 0
	m0 := binary.LittleEndian.Uint32(data[0:4])
	if !criuMagics[m0] {
		return data
	}
	offset = 4
	if len(data) >= 8 {
		m1 := binary.LittleEndian.Uint32(data[4:8])
		if m0 == 0x54564319 || m0 == 0x55105940 || criuMagics[m1] {
			offset = 8
		}
	}
	if offset+4 <= len(data) {
		hdrSize := int(binary.LittleEndian.Uint32(data[offset : offset+4]))
		if hdrSize > 0 && offset+4+hdrSize <= len(data) {
			rest := data[offset+4+hdrSize:]
			if len(rest) > 0 {
				return rest
			}
		}
	}
	return data
}

type protoField struct {
	num      uint64
	wireType uint64
	varint   uint64
	fixed32  uint32
	fixed64  uint64
	bytesVal []byte
}

func decodeProtoFields(buf []byte) ([]protoField, bool) {
	var out []protoField
	pos := 0
	for pos < len(buf) {
		tag, n := readUvarint(buf[pos:])
		if n <= 0 || tag == 0 {
			return nil, false
		}
		pos += n
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 0 || fieldNum > 10000 {
			return nil, false
		}
		f := protoField{num: fieldNum, wireType: wireType}
		switch wireType {
		case 0: // varint
			v, vn := readUvarint(buf[pos:])
			if vn <= 0 {
				return nil, false
			}
			f.varint = v
			pos += vn
		case 1: // 64-bit
			if pos+8 > len(buf) {
				return nil, false
			}
			f.fixed64 = binary.LittleEndian.Uint64(buf[pos : pos+8])
			pos += 8
		case 2: // length-delimited
			ln, lnn := readUvarint(buf[pos:])
			if lnn <= 0 || ln > uint64(len(buf)-pos-lnn) {
				return nil, false
			}
			pos += lnn
			f.bytesVal = buf[pos : pos+int(ln)]
			pos += int(ln)
		case 5: // 32-bit
			if pos+4 > len(buf) {
				return nil, false
			}
			f.fixed32 = binary.LittleEndian.Uint32(buf[pos : pos+4])
			pos += 4
		default:
			return nil, false
		}
		out = append(out, f)
	}
	return out, len(out) > 0
}

func readUvarint(b []byte) (uint64, int) {
	var x uint64
	var s uint
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		if c < 0x80 {
			if i == 9 && c > 1 {
				return 0, 0
			}
			return x | uint64(c)<<s, i + 1
		}
		x |= uint64(c&0x7f) << s
		s += 7
	}
	return 0, 0
}

type pstreeEntry struct {
	pid     int
	ppid    int
	pgid    int
	sid     int
	threads []int
	comm    string
}

func decodePstreeEntry(frame []byte) pstreeEntry {
	fields, ok := decodeProtoFields(frame)
	if !ok {
		return pstreeEntry{}
	}
	var e pstreeEntry
	for _, f := range fields {
		switch {
		case f.num == 1 && f.wireType == 0:
			e.pid = int(f.varint)
		case f.num == 2 && f.wireType == 0:
			e.ppid = int(f.varint)
		case f.num == 3 && f.wireType == 0:
			e.pgid = int(f.varint)
		case f.num == 4 && f.wireType == 0:
			e.sid = int(f.varint)
		case f.num == 5 && f.wireType == 0:
			e.threads = append(e.threads, int(f.varint))
		case f.num == 5 && f.wireType == 2:
			// Packed repeated varint threads.
			pos := 0
			for pos < len(f.bytesVal) {
				v, n := readUvarint(f.bytesVal[pos:])
				if n <= 0 {
					break
				}
				e.threads = append(e.threads, int(v))
				pos += n
			}
		case f.num == 6 && f.wireType == 2:
			if s := cleanUTF8Token(f.bytesVal); s != "" && isPlausibleComm(s) {
				e.comm = s
			}
		}
	}
	return e
}

type coreEntry struct {
	pid         int
	comm        string
	cmdline     string
	taskState   int
	loginUID    int
	hasLoginUID bool
}

func decodeCoreEntry(frame []byte) coreEntry {
	fields, ok := decodeProtoFields(frame)
	if !ok {
		return coreEntry{}
	}
	var out coreEntry
	// CRIU core_entry has field 4 = task_core_entry (nested message).
	// Within task_core_entry:
	//   field 1 = task_state (uint32)
	//   field 2 = exit_code (uint32)
	//   field 3 = personality (uint32)
	//   field 4 = flags (uint32)
	//   field 5 = blk_sigset (uint64)
	//   field 6 = comm (string, in CRIU task_core_entry!)
	// Some synthetic or versioned core fixtures place comm in field 4 or 6.
	for _, f := range fields {
		if f.wireType == 2 && len(f.bytesVal) > 0 {
			if sub, subOK := decodeProtoFields(f.bytesVal); subOK {
				for _, sf := range sub {
					switch {
					case sf.num == 1 && sf.wireType == 0 && out.taskState == 0:
						out.taskState = int(sf.varint)
					case (sf.num == 4 || sf.num == 6) && sf.wireType == 2:
						if s := cleanUTF8Token(sf.bytesVal); s != "" && isPlausibleComm(s) {
							out.comm = s
						}
					case sf.num == 7 && sf.wireType == 2:
						if s := cleanUTF8Token(sf.bytesVal); s != "" && len(s) >= 2 {
							out.cmdline = s
						}
					case sf.num == 14 && sf.wireType == 0:
						out.loginUID = int(sf.varint)
						out.hasLoginUID = true
					}
				}
			} else if s := cleanUTF8Token(f.bytesVal); s != "" {
				if out.comm == "" && isPlausibleComm(s) {
					out.comm = s
				} else if out.cmdline == "" && looksLikeCommandLine(s) {
					out.cmdline = s
				}
			}
		}
	}
	return out
}

func decodeFilePaths(frame []byte) []string {
	var paths []string
	seen := map[string]bool{}
	walkProtoStrings(frame, 0, func(s string) {
		s = strings.TrimSpace(s)
		if !strings.HasPrefix(s, "/") || len(s) < 2 {
			return
		}
		if !seen[s] {
			seen[s] = true
			paths = append(paths, s)
		}
	})
	return paths
}

func walkProtoStrings(buf []byte, depth int, fn func(string)) {
	if depth > 4 {
		return
	}
	fields, ok := decodeProtoFields(buf)
	if !ok {
		return
	}
	for _, f := range fields {
		if f.wireType != 2 || len(f.bytesVal) == 0 {
			continue
		}
		if s := cleanUTF8Token(f.bytesVal); s != "" {
			fn(s)
		}
		// Recurse into nested sub-messages (e.g. file_entry -> reg_file_entry).
		walkProtoStrings(f.bytesVal, depth+1, fn)
	}
}

type inetSocket struct {
	proto   int
	state   int
	srcPort int
	dstPort int
	srcIP   string
	dstIP   string
}

func decodeInetSockets(frame []byte) []inetSocket {
	var out []inetSocket
	walkInetSockets(frame, 0, &out)
	return out
}

// CRIU inet_sk_entry protobuf fields:
//   1: id, 2: ino, 3: family (AF_INET=2, AF_INET6=10), 4: type, 5: proto (TCP=6, UDP=17),
//   6: state, 7: src_port, 8: dst_port, 9: flags, 10: backlog,
//   11: src_addr (repeated uint32), 12: dst_addr (repeated uint32)
func walkInetSockets(buf []byte, depth int, out *[]inetSocket) {
	if depth > 4 {
		return
	}
	fields, ok := decodeProtoFields(buf)
	if !ok {
		return
	}

	var family, proto, state, srcPort, dstPort int
	var srcAddrs, dstAddrs []uint32

	for _, f := range fields {
		switch {
		case f.num == 3 && f.wireType == 0:
			family = int(f.varint)
		case f.num == 5 && f.wireType == 0:
			proto = int(f.varint)
		case f.num == 6 && f.wireType == 0:
			state = int(f.varint)
		case f.num == 7 && f.wireType == 0:
			srcPort = int(f.varint)
		case f.num == 8 && f.wireType == 0:
			dstPort = int(f.varint)
		case f.num == 11 && f.wireType == 0:
			srcAddrs = append(srcAddrs, uint32(f.varint))
		case f.num == 11 && f.wireType == 5:
			srcAddrs = append(srcAddrs, f.fixed32)
		case f.num == 12 && f.wireType == 0:
			dstAddrs = append(dstAddrs, uint32(f.varint))
		case f.num == 12 && f.wireType == 5:
			dstAddrs = append(dstAddrs, f.fixed32)
		case f.wireType == 2 && len(f.bytesVal) >= 4:
			walkInetSockets(f.bytesVal, depth+1, out)
		}
	}

	if (family == 2 || family == 0) && (proto == 6 || proto == 17) && (dstPort > 0 || srcPort > 0) && (len(dstAddrs) == 1 || len(srcAddrs) == 1) {
		sk := inetSocket{
			proto:   proto,
			state:   state,
			srcPort: srcPort,
			dstPort: dstPort,
		}
		if len(srcAddrs) == 1 {
			sk.srcIP = uint32ToIPv4(srcAddrs[0])
		}
		if len(dstAddrs) == 1 {
			sk.dstIP = uint32ToIPv4(dstAddrs[0])
		}
		if sk.srcPort <= 65535 && sk.dstPort <= 65535 {
			*out = append(*out, sk)
		}
	}
}

func uint32ToIPv4(v uint32) string {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}

func cleanUTF8Token(b []byte) string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 || !utf8.Valid(b) {
		return ""
	}
	for _, c := range b {
		if c < 0x20 && c != '\t' {
			return ""
		}
	}
	return strings.TrimSpace(string(b))
}

func extractPrintableStrings(data []byte, minLen, maxStrLen int) []string {
	var out []string
	start := -1
	for i, c := range data {
		printable := (c >= 0x20 && c <= 0x7e) || c == '\t'
		if printable {
			if start < 0 {
				start = i
			}
			if i-start >= maxStrLen {
				out = append(out, string(data[start:i]))
				start = i
			}
		} else {
			if start >= 0 && i-start >= minLen {
				out = append(out, string(data[start:i]))
			}
			start = -1
		}
	}
	if start >= 0 && len(data)-start >= minLen {
		out = append(out, string(data[start:]))
	}
	return out
}

func bytesHasELFMagic(b []byte) bool {
	return len(b) >= 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F'
}

func bytesHasShebang(b []byte) bool {
	return len(b) >= 2 && b[0] == '#' && b[1] == '!'
}

func sanitizePreview(b []byte) string {
	limit := len(b)
	if limit > 512 {
		limit = 512
	}
	var sb strings.Builder
	for _, c := range b[:limit] {
		if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c <= 0x7e) {
			sb.WriteByte(c)
		}
	}
	return strings.TrimSpace(sb.String())
}

func isPlausibleComm(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	hasAlpha := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			hasAlpha = true
		}
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '-' || c == '.' || c == ':' || c == '/' || c == '+') {
			return false
		}
	}
	return hasAlpha
}

func looksLikeCommandLine(s string) bool {
	if len(s) < 4 || len(s) > 1024 {
		return false
	}
	if strings.HasPrefix(s, "/") && strings.Contains(s, " ") {
		return true
	}
	low := strings.ToLower(s)
	for _, kw := range []string{"/bin/", "/usr/bin/", "/tmp/", "/dev/shm/", "stratum+", "python", "xmrig", "curl ", "wget "} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

// Unused import guard for fmt if needed.
var _ = fmt.Sprintf
