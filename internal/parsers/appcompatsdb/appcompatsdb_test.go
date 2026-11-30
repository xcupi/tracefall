package appcompatsdb

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unicode/utf16"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

type sdbBuilder struct {
	strBuf bytes.Buffer
	strOff map[string]uint32
}

func newSDBBuilder() *sdbBuilder {
	return &sdbBuilder{strOff: make(map[string]uint32)}
}

func (b *sdbBuilder) addString(s string) uint32 {
	if off, ok := b.strOff[s]; ok {
		return off
	}
	off := uint32(b.strBuf.Len())
	u := utf16.Encode([]rune(s + "\x00"))
	raw := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(raw[i*2:], c)
	}
	_ = binary.Write(&b.strBuf, binary.LittleEndian, uint16(tagStringTableItem))
	_ = binary.Write(&b.strBuf, binary.LittleEndian, uint32(len(raw)))
	b.strBuf.Write(raw)
	b.strOff[s] = off
	return off
}

func writeTLVList(tag uint16, body []byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, tag)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(body)))
	buf.Write(body)
	return buf.Bytes()
}

func writeTLVStringRef(tag uint16, off uint32) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, tag)
	_ = binary.Write(&buf, binary.LittleEndian, off)
	return buf.Bytes()
}

func writeTLVQWord(tag uint16, v uint64) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, tag)
	_ = binary.Write(&buf, binary.LittleEndian, v)
	return buf.Bytes()
}

func writeTLVBinary(tag uint16, b []byte) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, tag)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(b)))
	buf.Write(b)
	return buf.Bytes()
}

func buildSyntheticSDB(compileTS time.Time) []byte {
	b := newSDBBuilder()
	dbNameOff := b.addString("PersistenceDB")
	shimNameOff := b.addString("InjectDll")
	dllOff := b.addString(`C:\ProgramData\helper.dll`)
	exeNameOff := b.addString("notepad.exe")
	appNameOff := b.addString("Notepad")
	cmdOff := b.addString(`C:\ProgramData\helper.dll`)

	// Library -> Shim
	var shimBody bytes.Buffer
	shimBody.Write(writeTLVStringRef(tagName, shimNameOff))
	shimBody.Write(writeTLVStringRef(tagDLLFile, dllOff))
	libBody := writeTLVList(tagShim, shimBody.Bytes())

	// Exe -> ShimRef
	var srBody bytes.Buffer
	srBody.Write(writeTLVStringRef(tagName, shimNameOff))
	srBody.Write(writeTLVStringRef(tagCommandLine, cmdOff))

	var exeBody bytes.Buffer
	exeBody.Write(writeTLVStringRef(tagName, exeNameOff))
	exeBody.Write(writeTLVStringRef(tagAppName, appNameOff))
	exeBody.Write(writeTLVList(tagShimRef, srBody.Bytes()))

	// Database
	var dbBody bytes.Buffer
	dbBody.Write(writeTLVStringRef(tagName, dbNameOff))
	ft := uint64(compileTS.UTC().UnixNano()/100 + filetimeEpoch)
	dbBody.Write(writeTLVQWord(tagTime, ft))
	guid := []byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00}
	dbBody.Write(writeTLVBinary(tagDatabaseID, guid))
	dbBody.Write(writeTLVList(tagLibrary, libBody))
	dbBody.Write(writeTLVList(tagExe, exeBody.Bytes()))

	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, uint32(3))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	out.Write(sdbfMagic)
	out.Write(writeTLVList(tagDatabase, dbBody.Bytes()))
	out.Write(writeTLVList(tagStringTable, b.strBuf.Bytes()))
	return out.Bytes()
}

func TestDetectAndConfirm(t *testing.T) {
	p := New()
	if !p.Detect(`Windows\AppPatch\Custom\{11111111-2222-3333-4444-555555555555}.sdb`) {
		t.Fatal("expected Detect true for custom .sdb")
	}
	if p.Detect(`Windows\System32\cmd.exe`) {
		t.Fatal("expected Detect false for cmd.exe")
	}
	if p.ConfirmContent([]byte("not an sdbf file header")) {
		t.Fatal("expected ConfirmContent false for plain text")
	}
}

func TestParseCustomAndStockSDB(t *testing.T) {
	ts := time.Date(2026, 4, 15, 12, 30, 0, 0, time.UTC)
	data := buildSyntheticSDB(ts)

	dir := t.TempDir()
	fp := filepath.Join(dir, "{11111111-2222-3333-4444-555555555555}.sdb")
	if err := os.WriteFile(fp, data, 0o600); err != nil {
		t.Fatal(err)
	}

	p := New()
	if !p.DetectContent(data[:16]) || !p.ConfirmContent(data[:16]) {
		t.Fatal("expected DetectContent & ConfirmContent true")
	}

	// Custom SDB under AppPatch/Custom
	res, err := p.ParseWithContext(fp, parsers.ParseContext{
		EvidencePath: "Windows/AppPatch/Custom/{11111111-2222-3333-4444-555555555555}.sdb",
	})
	if err != nil {
		t.Fatalf("ParseWithContext error: %v", err)
	}
	if len(res.Events) != 1 || len(res.Raw) != 1 {
		t.Fatalf("got %d events, want 1", len(res.Events))
	}
	ev := res.Events[0]
	if ev.EventType != model.EventAppCompatShim || ev.ProcessName != "notepad.exe" {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if ev.Extra["sdb_stock"] != "false" || ev.Extra["shim_name"] != "InjectDll" || ev.Extra["shim_dll"] != `C:\ProgramData\helper.dll` || ev.Extra["sdb_name"] != "PersistenceDB" {
		t.Fatalf("unexpected extra: %+v", ev.Extra)
	}
	if !ev.Timestamp.Equal(ts) {
		t.Fatalf("timestamp = %v, want %v", ev.Timestamp, ts)
	}

	// Stock sysmain.sdb under Windows/AppPatch/ must be marked sdb_stock="true"
	resStock, err := p.ParseWithContext(fp, parsers.ParseContext{
		EvidencePath: "Windows/AppPatch/sysmain.sdb",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resStock.Events) != 1 || resStock.Events[0].Extra["sdb_stock"] != "true" {
		t.Fatalf("expected sdb_stock=true for Windows/AppPatch/sysmain.sdb, got %+v", resStock.Events)
	}

	// Masqueraded sysmain.sdb inside AppPatch/Custom/ must still be sdb_stock="false"
	resMasq, err := p.ParseWithContext(fp, parsers.ParseContext{
		EvidencePath: "Windows/AppPatch/Custom/sysmain.sdb",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resMasq.Events) != 1 || resMasq.Events[0].Extra["sdb_stock"] != "false" {
		t.Fatalf("expected sdb_stock=false for AppPatch/Custom/sysmain.sdb, got %+v", resMasq.Events)
	}
}
