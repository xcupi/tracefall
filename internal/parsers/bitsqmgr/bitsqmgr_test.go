package bitsqmgr_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"tracefall/internal/ese/esegen"
	"tracefall/internal/model"
	"tracefall/internal/parsers/bitsqmgr"
)

func lpUTF16(s string) []byte {
	u := append(esegen.UTF16(s), 0, 0)
	charCount := uint32(len(u) / 2)
	b := make([]byte, 4+len(u))
	binary.LittleEndian.PutUint32(b[:4], charCount)
	copy(b[4:], u)
	return b
}

func filetimeBytes(t time.Time) []byte {
	return esegen.Le64(uint64(t.Unix()+11644473600) * 10000000)
}

func TestBITSQmgr_ESEQmgrDBAndDefunctRow(t *testing.T) {
	ts := time.Date(2026, 4, 15, 11, 22, 33, 0, time.UTC)
	jobGUID := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	fileGUID := []byte{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb}

	var jobBlob bytes.Buffer
	jobBlob.Write(esegen.Le32(0)) // job type
	jobBlob.Write(lpUTF16("UpdateTask"))
	jobBlob.Write(lpUTF16(`C:\Windows\System32\cmd.exe`))
	jobBlob.Write(lpUTF16(`/c C:\Users\Public\stage.exe`))
	jobBlob.Write(lpUTF16("S-1-5-21-100-200-300-1001"))
	jobBlob.Write(filetimeBytes(ts))
	jobBlob.Write(fileGUID) // embedded file GUID reference

	var fileBlob bytes.Buffer
	fileBlob.Write(esegen.Le32(1))
	fileBlob.Write(lpUTF16(`C:\Users\Public\stage.exe`))
	fileBlob.Write(lpUTF16("http://198.51.100.44:8080/stage.exe"))
	fileBlob.Write(lpUTF16(`C:\Users\Public\BIT1234.tmp`))

	tables := []esegen.Table{
		{
			Name: "Jobs",
			Columns: []esegen.Column{
				{ID: 1, Name: "Id", Type: esegen.GUID},
				{ID: 256, Name: "Blob", Type: esegen.LongBinary},
			},
			Records: []esegen.Record{
				{
					Fixed:  map[uint32][]byte{1: jobGUID},
					Tagged: []esegen.Tagged{{ID: 256, Data: jobBlob.Bytes()}},
				},
			},
		},
		{
			Name: "Files",
			Columns: []esegen.Column{
				{ID: 1, Name: "Id", Type: esegen.GUID},
				{ID: 256, Name: "Blob", Type: esegen.LongBinary},
			},
			Records: []esegen.Record{
				{
					Fixed:   map[uint32][]byte{1: fileGUID},
					Tagged:  []esegen.Tagged{{ID: 256, Data: fileBlob.Bytes()}},
					Defunct: true, // verify unreclaimed deleted BITS records are recovered
				},
			},
		},
	}

	dbBytes := esegen.Build(tables, esegen.Options{})
	path := filepath.Join(t.TempDir(), "qmgr.db")
	if err := os.WriteFile(path, dbBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	p := bitsqmgr.New()
	if !p.Detect(`ProgramData\Microsoft\Network\Downloader\qmgr.db`) {
		t.Fatal("Detect failed for qmgr.db")
	}
	if !p.ConfirmContent(dbBytes[:512]) {
		t.Fatal("ConfirmContent returned false for ESE qmgr.db")
	}

	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventBITSTransfer || ev.ArtifactType != model.ArtifactWindowsBITSQmgr {
		t.Fatalf("unexpected types: %q / %q", ev.EventType, ev.ArtifactType)
	}
	if ev.Extra["job_name"] != "UpdateTask" {
		t.Errorf("job_name = %q, want UpdateTask", ev.Extra["job_name"])
	}
	if ev.Extra["notify_cmdline"] != `C:\Windows\System32\cmd.exe` {
		t.Errorf("notify_cmdline = %q", ev.Extra["notify_cmdline"])
	}
	if ev.Extra["owner_sid"] != "S-1-5-21-100-200-300-1001" {
		t.Errorf("owner_sid = %q", ev.Extra["owner_sid"])
	}
	if ev.Extra["remote_url"] != "http://198.51.100.44:8080/stage.exe" {
		t.Errorf("remote_url = %q", ev.Extra["remote_url"])
	}
	if ev.Extra["local_path"] != `C:\Users\Public\stage.exe` {
		t.Errorf("local_path = %q", ev.Extra["local_path"])
	}
	if ev.Extra["ese_record_state"] != "deleted_unreclaimed" {
		t.Errorf("ese_record_state = %q, want deleted_unreclaimed", ev.Extra["ese_record_state"])
	}
	if !ev.Timestamp.Equal(ts) {
		t.Errorf("Timestamp = %s, want %s", ev.Timestamp, ts)
	}
}

func TestBITSQmgr_LegacyQMGR0Dat(t *testing.T) {
	var raw bytes.Buffer
	// Legacy BITS queue header GUID {9B063547-6A6E-475E-8B84-F3F2E8D86A50}
	raw.Write([]byte{0x47, 0x35, 0x06, 0x9b, 0x6e, 0x6a, 0x5e, 0x47, 0x8b, 0x84, 0xf3, 0xf2, 0xe8, 0xd8, 0x6a, 0x50})
	raw.Write(make([]byte, 16))
	raw.Write(esegen.UTF16("http://203.0.113.10/dropper.ps1"))
	raw.Write([]byte{0, 0, 0, 0})
	raw.Write(esegen.UTF16(`C:\Windows\Temp\dropper.ps1`))
	raw.Write([]byte{0, 0, 0, 0})
	raw.Write(esegen.UTF16("S-1-5-21-555-666-777-500"))
	raw.Write([]byte{0, 0})

	path := filepath.Join(t.TempDir(), "qmgr0.dat")
	if err := os.WriteFile(path, raw.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	p := bitsqmgr.New()
	if !p.Detect(`ProgramData\Microsoft\Network\Downloader\qmgr0.dat`) {
		t.Fatal("Detect failed for qmgr0.dat")
	}
	if !p.ConfirmContent(raw.Bytes()) {
		t.Fatal("ConfirmContent returned false for legacy qmgr0.dat")
	}

	res, err := p.Parse(path)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(res.Events) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.Extra["bits_source"] != "qmgr_dat" {
		t.Errorf("bits_source = %q", ev.Extra["bits_source"])
	}
	if ev.Extra["remote_url"] != "http://203.0.113.10/dropper.ps1" {
		t.Errorf("remote_url = %q", ev.Extra["remote_url"])
	}
	if ev.Extra["local_path"] != `C:\Windows\Temp\dropper.ps1` {
		t.Errorf("local_path = %q", ev.Extra["local_path"])
	}
}
