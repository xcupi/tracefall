package procmon

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
)

func utf16LEBytes(s string, nul bool) []byte {
	u := utf16.Encode([]rune(s))
	if nul {
		u = append(u, 0)
	}
	buf := make([]byte, len(u)*2)
	for i, v := range u {
		binary.LittleEndian.PutUint16(buf[i*2:i*2+2], v)
	}
	return buf
}

func toFiletime(t time.Time) uint64 {
	return uint64(t.UTC().UnixNano()/100) + filetimeEpoch
}

func buildSyntheticPML(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	// Reserve 0x3a8 header space.
	hdr := make([]byte, 0x3a8)
	copy(hdr[0:4], []byte("PML_"))
	binary.LittleEndian.PutUint32(hdr[4:8], 9)
	binary.LittleEndian.PutUint32(hdr[8:12], 1) // 64-bit
	copy(hdr[0x0c:0x2c], utf16LEBytes("WS-LAB01", true))
	buf.Write(hdr)

	eventsOff := uint64(buf.Len())
	ts := time.Date(2024, 8, 16, 15, 51, 0, 0, time.UTC)
	ft := toFiletime(ts)

	var eventOffsets []uint32
	writeEvent := func(pidx, tid, cls uint32, op uint16, detail []byte) {
		eventOffsets = append(eventOffsets, uint32(buf.Len()))
		eh := make([]byte, eventHeaderSize)
		binary.LittleEndian.PutUint32(eh[0:4], pidx)
		binary.LittleEndian.PutUint32(eh[4:8], tid)
		binary.LittleEndian.PutUint32(eh[8:12], cls)
		binary.LittleEndian.PutUint16(eh[12:14], op)
		binary.LittleEndian.PutUint64(eh[28:36], ft)
		binary.LittleEndian.PutUint32(eh[36:40], 0) // SUCCESS
		binary.LittleEndian.PutUint16(eh[40:42], 0) // stack depth 0
		binary.LittleEndian.PutUint32(eh[44:48], uint32(len(detail)))
		buf.Write(eh)
		buf.Write(detail)
	}

	// 1. Profiling event (skipped)
	writeEvent(1, 100, classProfiling, 1, nil)

	// 2. Process Start (op=7)
	var procDetail bytes.Buffer
	_ = binary.Write(&procDetail, binary.LittleEndian, uint32(4200)) // child pid
	_ = binary.Write(&procDetail, binary.LittleEndian, uint32(0))
	_ = binary.Write(&procDetail, binary.LittleEndian, uint32(1100)) // parent pid
	procDetail.Write(utf16LEBytes(`"C:\Users\analyst\Desktop\helper.exe" /run`, true))
	writeEvent(1, 101, classProcess, 7, procDetail.Bytes())

	// 3. Load Image (op=5)
	var loadDetail bytes.Buffer
	loadDetail.Write(make([]byte, 12))
	imgStr := `C:\Users\analyst\Desktop\helper.exe`
	_ = binary.Write(&loadDetail, binary.LittleEndian, uint16(0x8000|len(imgStr)))
	_ = binary.Write(&loadDetail, binary.LittleEndian, uint16(0))
	loadDetail.WriteString(imgStr)
	writeEvent(1, 101, classProcess, 5, loadDetail.Bytes())

	// 4. Network TCP Connect (op=5)
	netDet := make([]byte, 48)
	binary.LittleEndian.PutUint16(netDet[0:2], 0x0007) // TCP + IPv4
	binary.LittleEndian.PutUint32(netDet[4:8], 128)
	copy(netDet[8:12], []byte{192, 0, 2, 10})
	copy(netDet[24:28], []byte{198, 51, 100, 55})
	binary.LittleEndian.PutUint16(netDet[40:42], 49944)
	binary.LittleEndian.PutUint16(netDet[42:44], 443)
	writeEvent(1, 101, classNetwork, 5, netDet)

	// 5. File CreateFile (op=20)
	var fileDet bytes.Buffer
	fileDet.Write(make([]byte, 64))
	fp := `C:\Users\analyst\AppData\Local\Temp\stage.dll`
	_ = binary.Write(&fileDet, binary.LittleEndian, uint16(0x8000|len(fp)))
	_ = binary.Write(&fileDet, binary.LittleEndian, uint16(0))
	fileDet.WriteString(fp)
	writeEvent(1, 101, classFile, 20, fileDet.Bytes())

	// 6. Registry RegSetValue (op=4)
	var regDet bytes.Buffer
	rp := `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater`
	_ = binary.Write(&regDet, binary.LittleEndian, uint16(0x8000|len(rp)))
	regDet.Write(make([]byte, 6))
	regDet.WriteString(rp)
	writeEvent(1, 101, classRegistry, 4, regDet.Bytes())

	// Index table
	indexOff := uint64(buf.Len())
	for _, eo := range eventOffsets {
		_ = binary.Write(&buf, binary.LittleEndian, eo)
		buf.WriteByte(0)
	}

	// String table
	strs := []string{
		"",
		"High",
		`WORKGROUP\analyst`,
		"helper.exe",
		`C:\Users\analyst\Desktop\helper.exe`,
		`"C:\Users\analyst\Desktop\helper.exe" /run`,
		"Example Corp",
		"1.0",
		"Helper Utility",
	}
	strOff := uint64(buf.Len())
	var strData bytes.Buffer
	strRelOffs := make([]uint32, len(strs))
	strHeaderLen := uint32(4 + len(strs)*4)
	for i, s := range strs {
		strRelOffs[i] = strHeaderLen + uint32(strData.Len())
		raw := utf16LEBytes(s, true)
		_ = binary.Write(&strData, binary.LittleEndian, uint32(len(raw)))
		strData.Write(raw)
	}
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(strs)))
	for _, ro := range strRelOffs {
		_ = binary.Write(&buf, binary.LittleEndian, ro)
	}
	buf.Write(strData.Bytes())

	// Process table (1 process: index 1)
	procOff := uint64(buf.Len())
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1))  // count
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1))  // proc_indices[0]
	_ = binary.Write(&buf, binary.LittleEndian, uint32(12)) // proc_offsets[0]
	prec := make([]byte, 0x60)
	binary.LittleEndian.PutUint32(prec[0x00:0x04], 1)    // pidx
	binary.LittleEndian.PutUint32(prec[0x04:0x08], 4200) // pid
	binary.LittleEndian.PutUint32(prec[0x08:0x0c], 1100) // ppid
	binary.LittleEndian.PutUint32(prec[0x18:0x1c], 1)    // session
	binary.LittleEndian.PutUint32(prec[0x38:0x3c], 1)    // integrity
	binary.LittleEndian.PutUint32(prec[0x3c:0x40], 2)    // user
	binary.LittleEndian.PutUint32(prec[0x40:0x44], 3)    // name
	binary.LittleEndian.PutUint32(prec[0x44:0x48], 4)    // imagePath
	binary.LittleEndian.PutUint32(prec[0x48:0x4c], 5)    // cmdline
	binary.LittleEndian.PutUint32(prec[0x4c:0x50], 6)    // company
	binary.LittleEndian.PutUint32(prec[0x50:0x54], 7)    // version
	binary.LittleEndian.PutUint32(prec[0x54:0x58], 8)    // description
	buf.Write(prec)

	// Patch header
	out := buf.Bytes()
	binary.LittleEndian.PutUint32(out[0x234:0x238], uint32(len(eventOffsets)))
	binary.LittleEndian.PutUint64(out[0x240:0x248], eventsOff)
	binary.LittleEndian.PutUint64(out[0x248:0x250], indexOff)
	binary.LittleEndian.PutUint64(out[0x250:0x258], procOff)
	binary.LittleEndian.PutUint64(out[0x258:0x260], strOff)
	return out
}

func TestProcmonParseSyntheticPML(t *testing.T) {
	p := New()
	if !p.Detect("suspicious/Logfile.PML") || p.Detect("notes.txt") {
		t.Fatal("Detect mismatch")
	}
	pmlBytes := buildSyntheticPML(t)
	if !p.ConfirmContent(pmlBytes[:64]) {
		t.Fatal("ConfirmContent returned false on valid PML")
	}
	if p.ConfirmContent([]byte("NOT_PML_DATA")) {
		t.Fatal("ConfirmContent returned true on invalid data")
	}

	fpath := filepath.Join(t.TempDir(), "Logfile.PML")
	if err := os.WriteFile(fpath, pmlBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := p.Parse(fpath)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if res.Coverage == nil || res.Coverage.RecordsRead != 6 || res.Coverage.Mapped != 5 || res.Coverage.Unmapped != 1 {
		t.Fatalf("unexpected coverage: %+v", res.Coverage)
	}

	var sawProc, sawNet, sawFile, sawReg bool
	for _, ev := range res.Events {
		if ev.Host != "WS-LAB01" || ev.PID != 4200 || ev.PPID != 1100 {
			t.Errorf("unexpected host/pid/ppid: %q %d %d", ev.Host, ev.PID, ev.PPID)
		}
		if ev.Timestamp.IsZero() {
			t.Errorf("expected dated event: %+v", ev)
		}
		switch ev.EventType {
		case model.EventProcessCreate:
			sawProc = true
		case model.EventNetworkConnection:
			if ev.NetworkSource == "192.0.2.10" && ev.NetworkDest == "198.51.100.55" && ev.NetworkDestPort == 443 {
				sawNet = true
			}
		case model.EventProcmonActivity:
			if ev.FilePath == `C:\Users\analyst\AppData\Local\Temp\stage.dll` {
				sawFile = true
			}
			if ev.RegistryPath == `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Updater` {
				sawReg = true
			}
		}
	}
	if !sawProc || !sawNet || !sawFile || !sawReg {
		t.Fatalf("missing expected events: proc=%v net=%v file=%v reg=%v", sawProc, sawNet, sawFile, sawReg)
	}
}
