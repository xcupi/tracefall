package kdump

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

func buildDiskDumpHeader(t *testing.T, sysname, nodename, release, version, machine, domain string, ts time.Time, blockSize, nrCPUs int32) []byte {
	t.Helper()
	hdr := make([]byte, 4096)
	copy(hdr[0:8], "KDUMP   ")
	binary.LittleEndian.PutUint32(hdr[8:12], 6)
	copy(hdr[12:77], sysname)
	copy(hdr[77:142], nodename)
	copy(hdr[142:207], release)
	copy(hdr[207:272], version)
	copy(hdr[272:337], machine)
	copy(hdr[337:402], domain)
	binary.LittleEndian.PutUint64(hdr[408:416], uint64(ts.Unix()))
	binary.LittleEndian.PutUint64(hdr[416:424], 123456)
	binary.LittleEndian.PutUint32(hdr[428:432], uint32(blockSize))
	binary.LittleEndian.PutUint32(hdr[432:436], 1)
	binary.LittleEndian.PutUint32(hdr[460:464], uint32(nrCPUs))
	return hdr
}

func writeFlatSegment(buf *bytes.Buffer, offset int64, payload []byte) {
	var sh [16]byte
	binary.BigEndian.PutUint64(sh[0:8], uint64(offset))
	binary.BigEndian.PutUint64(sh[8:16], uint64(len(payload)))
	buf.Write(sh[:])
	buf.Write(payload)
}

func TestDetectAndConfirmContent(t *testing.T) {
	p := New()
	for _, ok := range []string{"crash/dump.kdump", "var/crash/vmcore", "evidence/linux.vmcore"} {
		if !p.Detect(ok) {
			t.Errorf("Detect(%q) = false, want true", ok)
		}
	}
	for _, no := range []string{"mem.raw", "crash.dmp", "notes.txt"} {
		if p.Detect(no) {
			t.Errorf("Detect(%q) = true, want false", no)
		}
	}

	flatMagic := append([]byte("makedumpfile\x00\x00\x00\x00"), make([]byte, 16)...)
	if !p.ConfirmContent(flatMagic) || !p.DetectContent(flatMagic) {
		t.Error("failed to confirm makedumpfile magic")
	}
	kdumpMagic := append([]byte("KDUMP   "), make([]byte, 16)...)
	if !p.ConfirmContent(kdumpMagic) || !p.DetectContent(kdumpMagic) {
		t.Error("failed to confirm KDUMP magic")
	}
	if p.ConfirmContent([]byte("ELF\x00not a kdump")) || p.ConfirmContent(nil) {
		t.Error("must reject non-kdump headers")
	}
}

func TestParse_MakedumpfileFlattenedWithVmcoreinfo(t *testing.T) {
	panicTime := time.Date(2025, 11, 20, 18, 45, 12, 0, time.UTC)
	diskHdr := buildDiskDumpHeader(t, "Linux", "prod-web01", "6.1.0-18-amd64", "#1 SMP PREEMPT_DYNAMIC", "x86_64", "corp.local", panicTime, 4096, 8)
	vmcoreinfo := []byte("OSRELEASE=6.1.0-18-amd64\nPAGESIZE=4096\nKERNELOFFSET=1a200000\nCRASHTIME=1763664312\n")

	var out bytes.Buffer
	flatHdr := make([]byte, 4096)
	copy(flatHdr[0:16], "makedumpfile\x00\x00\x00\x00")
	binary.BigEndian.PutUint64(flatHdr[16:24], 1) // type
	binary.BigEndian.PutUint64(flatHdr[24:32], 1) // version
	out.Write(flatHdr)

	writeFlatSegment(&out, 0, diskHdr)
	writeFlatSegment(&out, 4096, append(make([]byte, 64), vmcoreinfo...))
	// End-of-stream marker (-1, -1).
	var endMarker [16]byte
	for i := range endMarker {
		endMarker[i] = 0xff
	}
	out.Write(endMarker[:])

	path := filepath.Join(t.TempDir(), "linux.kdump")
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().ParseWithContext(path, parsers.ParseContext{EvidencePath: "memory/linux.kdump"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventServiceMessage || ev.ArtifactType != model.ArtifactLinuxKdump {
		t.Errorf("type/artifact = %q/%q", ev.EventType, ev.ArtifactType)
	}
	if ev.Host != "prod-web01" || ev.Extra["category"] != "linux_kernel_crash_dump" || ev.Extra["dump_format"] != "makedumpfile_flattened" {
		t.Errorf("unexpected metadata: host=%q extra=%+v", ev.Host, ev.Extra)
	}
	if ev.Extra["release"] != "6.1.0-18-amd64" || ev.Extra["machine"] != "x86_64" || ev.Extra["nr_cpus"] != "8" || ev.Extra["block_size"] != "4096" {
		t.Errorf("unexpected utsname/cpu/block fields: %+v", ev.Extra)
	}
	if ev.Extra["os_release"] != "6.1.0-18-amd64" || ev.Extra["kernel_offset"] != "1a200000" || ev.Extra["crashtime"] != "1763664312" {
		t.Errorf("unexpected VMCOREINFO fields: %+v", ev.Extra)
	}
	if !ev.Timestamp.Truncate(time.Second).Equal(panicTime) {
		t.Errorf("timestamp = %v, want %v", ev.Timestamp, panicTime)
	}
	if !strings.Contains(ev.Extra["message"], "prod-web01") || !strings.Contains(ev.Extra["message"], "6.1.0-18-amd64") {
		t.Errorf("message = %q", ev.Extra["message"])
	}
}

func TestParse_StandardKdumpAndBoundedMemoryScan(t *testing.T) {
	// Zero header timestamp -> must fall back to VMCOREINFO CRASHTIME.
	diskHdr := buildDiskDumpHeader(t, "Linux", "db-node02", "5.15.0-91-generic", "#101-Ubuntu SMP", "x86_64", "(none)", time.Time{}, 4096, 4)
	subHdr := make([]byte, 4096)
	vmOff := uint64(8192)
	vmInfo := []byte("OSRELEASE=5.15.0-91-generic\nKERNELOFFSET=2b400000\nCRASHTIME=1705315200\nPAGESIZE=4096\n")
	binary.LittleEndian.PutUint64(subHdr[32:40], vmOff)
	binary.LittleEndian.PutUint64(subHdr[40:48], uint64(len(vmInfo)))

	var out bytes.Buffer
	out.Write(diskHdr)
	out.Write(subHdr)
	out.Write(vmInfo)

	path := filepath.Join(t.TempDir(), "vmcore")
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := New().Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	wantTS := time.Unix(1705315200, 0).UTC()
	if !ev.Timestamp.Equal(wantTS) {
		t.Errorf("fallback CRASHTIME timestamp = %v, want %v", ev.Timestamp, wantTS)
	}
	if ev.Host != "db-node02" || ev.Extra["dump_format"] != "kdump" || ev.Extra["kernel_offset"] != "2b400000" {
		t.Errorf("unexpected kdump event: %+v", ev)
	}
}
