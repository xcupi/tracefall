package pcap

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
)

func encodeTDSUTF16(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, len(u)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[i*2:], c)
	}
	return out
}

func wrapTDSPacket(pktType byte, body []byte) []byte {
	hdr := make([]byte, 8)
	hdr[0] = pktType
	hdr[1] = 0x01 // EOM
	binary.BigEndian.PutUint16(hdr[2:4], uint16(8+len(body)))
	hdr[6] = 1 // PacketID
	return append(hdr, body...)
}

func TestTDSLogin7SQLBatchAndRPC(t *testing.T) {
	a := &analyzer{lim: DefaultLimits(), an: &Analysis{Stats: Stats{LinkTypes: map[int]uint64{}}}}
	now := time.Date(2026, 4, 15, 18, 0, 0, 0, time.UTC)
	f := &flow{
		conv:   &Conversation{},
		client: endpoint{netip.MustParseAddr("10.0.0.5"), 51000},
		server: endpoint{netip.MustParseAddr("10.0.0.20"), 1433},
	}

	// 1. LOGIN7 packet (must extract User/Host/App/DB and NEVER read Password)
	hostB := encodeTDSUTF16("WS-ATTACKER")
	userB := encodeTDSUTF16("sa")
	passB := []byte{0xaa, 0xbb, 0xcc, 0xdd} // obfuscated password bytes
	appB := encodeTDSUTF16("Impacket")
	dbB := encodeTDSUTF16("master")

	loginBody := make([]byte, 94)
	off := 94
	putStr := func(pos int, data []byte) {
		binary.LittleEndian.PutUint16(loginBody[pos:pos+2], uint16(off))
		binary.LittleEndian.PutUint16(loginBody[pos+2:pos+4], uint16(len(data)/2))
		loginBody = append(loginBody, data...)
		off += len(data)
	}
	putStr(36, hostB)
	putStr(40, userB)
	putStr(44, passB)
	putStr(48, appB)
	putStr(68, dbB)
	binary.LittleEndian.PutUint32(loginBody[0:4], uint32(len(loginBody)))

	if !a.inspectTDS(f, true, now, wrapTDSPacket(tdsTypeLogin7, loginBody)) {
		t.Fatal("expected LOGIN7 parsed")
	}

	// 2. SQL Batch with ALL_HEADERS + PASSWORD redaction
	var batch bytes.Buffer
	// ALL_HEADERS: totalLen=14, hdrLen=10, hdrType=0x0002 (TransactionDescriptor)
	_ = binary.Write(&batch, binary.LittleEndian, uint32(14))
	_ = binary.Write(&batch, binary.LittleEndian, uint32(10))
	_ = binary.Write(&batch, binary.LittleEndian, uint16(2))
	batch.Write(make([]byte, 4))
	batch.Write(encodeTDSUTF16("EXEC xp_cmdshell 'whoami'; CREATE LOGIN backdoor WITH PASSWORD='SuperSecretPassword123!'"))

	if !a.inspectTDS(f, true, now.Add(time.Second), wrapTDSPacket(tdsTypeSQLBatch, batch.Bytes())) {
		t.Fatal("expected SQL Batch parsed")
	}

	// 3. RPC call to xp_cmdshell
	var rpc bytes.Buffer
	procName := "xp_cmdshell"
	_ = binary.Write(&rpc, binary.LittleEndian, uint16(len(procName)))
	rpc.Write(encodeTDSUTF16(procName))
	rpc.Write([]byte{0x00, 0x00, 0xe7, 0x40, 0x00})
	rpc.Write(encodeTDSUTF16("powershell -enc SQBFAFgA"))

	if !a.inspectTDS(f, true, now.Add(2*time.Second), wrapTDSPacket(tdsTypeRPC, rpc.Bytes())) {
		t.Fatal("expected RPC parsed")
	}

	if len(a.an.TDS) != 3 {
		t.Fatalf("got %d TDS records, want 3: %+v", len(a.an.TDS), a.an.TDS)
	}
	if a.an.TDS[0].User != "sa" || a.an.TDS[0].ClientHost != "WS-ATTACKER" || a.an.TDS[0].AppName != "Impacket" || a.an.TDS[0].Database != "master" {
		t.Fatalf("unexpected LOGIN7: %+v", a.an.TDS[0])
	}
	if strings.Contains(a.an.TDS[1].Statement, "SuperSecretPassword123!") || !strings.Contains(a.an.TDS[1].Statement, "[REDACTED]") {
		t.Fatalf("expected password redacted in SQL batch, got %q", a.an.TDS[1].Statement)
	}
	if a.an.TDS[2].ProcName != "xp_cmdshell" || !strings.Contains(a.an.TDS[2].Statement, "powershell -enc") {
		t.Fatalf("unexpected RPC record: %+v", a.an.TDS[2])
	}
}
