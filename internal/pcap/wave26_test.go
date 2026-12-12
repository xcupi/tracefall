package pcap

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func buildUSBPcapFrame(bus, dev uint16, ep byte, report [8]byte) []byte {
	hdr := make([]byte, 27+8)
	binary.LittleEndian.PutUint16(hdr[0:2], 27) // headerLen
	hdr[16] = 0x01                              // PDO -> FDO (IN)
	binary.LittleEndian.PutUint16(hdr[17:19], bus)
	binary.LittleEndian.PutUint16(hdr[19:21], dev)
	hdr[21] = ep   // 0x81 Interrupt IN
	hdr[22] = 0x01 // Interrupt transfer
	binary.LittleEndian.PutUint32(hdr[23:27], 8)
	copy(hdr[27:], report[:])
	return hdr
}

func buildUSBMonFrame(bus uint16, dev, ep byte, report [8]byte) []byte {
	hdr := make([]byte, 48+8)
	hdr[8] = 'C'  // complete
	hdr[9] = 0x01 // interrupt
	hdr[10] = ep
	hdr[11] = dev
	binary.LittleEndian.PutUint16(hdr[12:14], bus)
	binary.LittleEndian.PutUint32(hdr[36:40], 8)
	copy(hdr[48:], report[:])
	return hdr
}

func TestWave26_USBHIDKeyboardUSBPcapAndUSBMon(t *testing.T) {
	// Type GUI+r, then "cmd\n", then "echo Hi!" with Shift and Backspace.
	reports := [][8]byte{
		{0x08, 0, 0x15, 0, 0, 0, 0, 0}, // GUI+r
		{0x00, 0, 0x00, 0, 0, 0, 0, 0}, // release
		{0x00, 0, 0x06, 0, 0, 0, 0, 0}, // c
		{0x00, 0, 0x06, 0, 0, 0, 0, 0}, // held c (must not duplicate)
		{0x00, 0, 0x10, 0, 0, 0, 0, 0}, // m
		{0x00, 0, 0x07, 0, 0, 0, 0, 0}, // d
		{0x00, 0, 0x28, 0, 0, 0, 0, 0}, // Enter
		{0x00, 0, 0x08, 0, 0, 0, 0, 0}, // e
		{0x00, 0, 0x06, 0, 0, 0, 0, 0}, // c
		{0x00, 0, 0x0b, 0, 0, 0, 0, 0}, // h
		{0x00, 0, 0x12, 0, 0, 0, 0, 0}, // o
		{0x00, 0, 0x2c, 0, 0, 0, 0, 0}, // space
		{0x02, 0, 0x0b, 0, 0, 0, 0, 0}, // Shift+H
		{0x00, 0, 0x0c, 0, 0, 0, 0, 0}, // i
		{0x00, 0, 0x1b, 0, 0, 0, 0, 0}, // x (typo)
		{0x00, 0, 0x2a, 0, 0, 0, 0, 0}, // Backspace
		{0x02, 0, 0x1e, 0, 0, 0, 0, 0}, // Shift+1 -> !
	}
	t0 := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)

	var buf bytes.Buffer
	// Classic PCAP header with LINKTYPE_USBPCAP (249).
	var ghdr [24]byte
	binary.LittleEndian.PutUint32(ghdr[0:4], pcapMagicMicro)
	binary.LittleEndian.PutUint16(ghdr[4:6], 2)
	binary.LittleEndian.PutUint16(ghdr[6:8], 4)
	binary.LittleEndian.PutUint32(ghdr[16:20], 65535)
	binary.LittleEndian.PutUint32(ghdr[20:24], LinkUSBPcap)
	buf.Write(ghdr[:])
	for i, rep := range reports {
		pkt := buildUSBPcapFrame(1, 3, 0x81, rep)
		ts := t0.Add(time.Duration(i) * 10 * time.Millisecond)
		var phdr [16]byte
		binary.LittleEndian.PutUint32(phdr[0:4], uint32(ts.Unix()))
		binary.LittleEndian.PutUint32(phdr[4:8], uint32(ts.Nanosecond()/1000))
		binary.LittleEndian.PutUint32(phdr[8:12], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(phdr[12:16], uint32(len(pkt)))
		buf.Write(phdr[:])
		buf.Write(pkt)
	}

	rd, err := NewReader(&buf)
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	an := Analyze(rd, DefaultLimits())
	if len(an.USBKeyboards) != 1 {
		t.Fatalf("got %d USB keyboard sessions, want 1", len(an.USBKeyboards))
	}
	kb := an.USBKeyboards[0]
	if kb.Text != "cmd\necho Hi!" {
		t.Fatalf("reconstructed text = %q, want %q", kb.Text, "cmd\necho Hi!")
	}
	if len(kb.SpecialKeys) != 1 || kb.SpecialKeys[0] != "GUI+r" {
		t.Fatalf("special_keys = %v, want [GUI+r]", kb.SpecialKeys)
	}
	inds := strings.Join(kb.Indicators, ",")
	if !strings.Contains(inds, "gui_run_shortcut") || !strings.Contains(inds, "cmd_command") {
		t.Fatalf("usb indicators = %q, want gui_run_shortcut and cmd_command", inds)
	}

	// Also test Linux USBMon (189) directly via analyzer.inspectUSB.
	var buf2 bytes.Buffer
	binary.LittleEndian.PutUint32(ghdr[20:24], LinkUSBLinux)
	buf2.Write(ghdr[:])
	for i, rep := range [][8]byte{{0x00, 0, 0x0c, 0, 0, 0, 0, 0}, {0x00, 0, 0x07, 0, 0, 0, 0, 0}} {
		pkt := buildUSBMonFrame(2, 4, 0x81, rep)
		ts := t0.Add(time.Duration(i) * 10 * time.Millisecond)
		var phdr [16]byte
		binary.LittleEndian.PutUint32(phdr[0:4], uint32(ts.Unix()))
		binary.LittleEndian.PutUint32(phdr[8:12], uint32(len(pkt)))
		binary.LittleEndian.PutUint32(phdr[12:16], uint32(len(pkt)))
		buf2.Write(phdr[:])
		buf2.Write(pkt)
	}
	rd2, err := NewReader(&buf2)
	if err != nil {
		t.Fatalf("NewReader usbmon: %v", err)
	}
	an2 := Analyze(rd2, DefaultLimits())
	if len(an2.USBKeyboards) != 1 || an2.USBKeyboards[0].Text != "id" {
		t.Fatalf("usbmon session = %+v, want text 'id'", an2.USBKeyboards)
	}
}

func TestWave26_HavocDemonFrameAndCVE20244577(t *testing.T) {
	// 1. Havoc Demon POST frame: [size=24][0xDEADBEEF][agent=0x11223344][cmd=0x0063][8 bytes payload]
	frame := make([]byte, 24)
	binary.BigEndian.PutUint32(frame[0:4], 24)
	binary.BigEndian.PutUint32(frame[4:8], 0xdeadbeef)
	binary.BigEndian.PutUint32(frame[8:12], 0x11223344)
	binary.BigEndian.PutUint32(frame[12:16], 0x00000063)
	ag, cm, ok := detectHavocDemonFrame(frame, 24)
	if !ok || ag != "11223344" || cm != "0063" {
		t.Fatalf("detectHavocDemonFrame got (%q, %q, %v), want (11223344, 0063, true)", ag, cm, ok)
	}
	// Normal POST must not match.
	if _, _, ok := detectHavocDemonFrame([]byte(`{"hello":"world","count":1}`), 27); ok {
		t.Fatalf("normal JSON POST falsely matched Havoc Demon frame")
	}

	// 2. CVE-2024-4577 URI check
	uri := "/php-cgi/php-cgi.exe?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input"
	if !isCVE20244577URI(uri) {
		t.Fatalf("expected CVE-2024-4577 URI match")
	}
	if isCVE20244577URI("/index.php?page=home&id=42") {
		t.Fatalf("benign PHP URI falsely matched CVE-2024-4577")
	}

	// 3. Base64 + raw deflate response decoding
	var flateBuf bytes.Buffer
	fw, _ := flate.NewWriter(&flateBuf, flate.DefaultCompression)
	_, _ = fw.Write([]byte("uid=0(root) gid=0(root) groups=0(root)\n"))
	_ = fw.Close()
	respBody := []byte(base64.StdEncoding.EncodeToString(flateBuf.Bytes()))
	dec := decodeCompressedBase64Response(respBody)
	if !strings.Contains(dec, "uid=0(root)") {
		t.Fatalf("decodeCompressedBase64Response = %q, want uid=0(root)", dec)
	}
}

func TestWave26_MySQLChunkedBinaryReassembly(t *testing.T) {
	// Synthesize a minimal ELF header + embedded C2 callback URL, split into 3 base64 INSERT chunks.
	elf := append([]byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte("...http://198.51.100.42:8443/beacon...")...)
	wantSum := sha256.Sum256(elf)
	wantSHA := hex.EncodeToString(wantSum[:])
	b64 := base64.StdEncoding.EncodeToString(elf)
	c1, c2, c3 := b64[:24], b64[24:48], b64[48:]

	st := &mysqlState{}
	st.recordStagedInsertChunk("INSERT INTO stage_tbl (chunk) VALUES ('" + c1 + "')")
	st.recordStagedInsertChunk("INSERT INTO stage_tbl (chunk) VALUES ('" + c2 + "')")
	st.recordStagedInsertChunk("INSERT INTO stage_tbl (chunk) VALUES ('" + c3 + "')")

	magic, sha, sz, urls, ok := st.tryReassembleStagedBinary("SELECT FROM_BASE64(GROUP_CONCAT(chunk SEPARATOR '')) FROM stage_tbl INTO DUMPFILE '/usr/lib/mysql/plugin/udf.so'")
	if !ok {
		t.Fatalf("expected MySQL chunked binary reassembly to succeed")
	}
	if !strings.Contains(strings.ToLower(magic), "elf") {
		t.Fatalf("magic = %q, want ELF executable", magic)
	}
	if sha != wantSHA {
		t.Fatalf("sha256 = %q, want %q", sha, wantSHA)
	}
	if sz != uint64(len(elf)) {
		t.Fatalf("size = %d, want %d", sz, len(elf))
	}
	if len(urls) != 1 || urls[0] != "http://198.51.100.42:8443/beacon" {
		t.Fatalf("urls = %v, want [http://198.51.100.42:8443/beacon]", urls)
	}
}
