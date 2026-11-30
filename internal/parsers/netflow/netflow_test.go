package netflow

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"tracefall/internal/model"
)

func TestParseNfdumpCSVAndJSON(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. nfdump CSV
	csvData := "ts,te,td,sa,da,sp,dp,pr,flg,fwd,stos,ipkt,ibyt,opkt,obyt\n" +
		"2026-04-15 10:00:00,2026-04-15 10:00:12,12.000,10.0.0.5,203.0.113.99,51000,443,TCP,.AP.SF,0,0,5000,20971520,50,4096\n" +
		"Summary,1,2,3,4,5,6,7,8,9,10,11,12,13,14\n"
	fpCSV := filepath.Join(dir, "nfdump_export.csv")
	if err := os.WriteFile(fpCSV, []byte(csvData), 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent([]byte(csvData)) {
		t.Fatal("expected DetectContent true for nfdump CSV")
	}
	resCSV, err := p.Parse(fpCSV)
	if err != nil {
		t.Fatal(err)
	}
	if len(resCSV.Events) != 1 || resCSV.Events[0].EventType != model.EventNetworkConnection || resCSV.Events[0].Extra["bytes_to_server"] != "20971520" {
		t.Fatalf("unexpected nfdump CSV events: %+v", resCSV.Events)
	}

	// 2. nfdump JSON
	jsonData := `{"first":"2026-04-15T10:05:00Z","last":"2026-04-15T10:05:05Z","src4_addr":"10.0.0.5","dst4_addr":"198.51.100.20","src_port":51001,"dst_port":8443,"proto":6,"tcp_flags":".AP.SF","in_packets":100,"in_bytes":65536,"out_packets":20,"out_bytes":4096}` + "\n"
	fpJSON := filepath.Join(dir, "nfdump_export.json")
	if err := os.WriteFile(fpJSON, []byte(jsonData), 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent([]byte(jsonData)) {
		t.Fatal("expected DetectContent true for nfdump JSON")
	}
	resJSON, err := p.Parse(fpJSON)
	if err != nil {
		t.Fatal(err)
	}
	if len(resJSON.Events) != 1 || resJSON.Events[0].NetworkDest != "198.51.100.20" || resJSON.Events[0].NetworkDestPort != 8443 {
		t.Fatalf("unexpected nfdump JSON events: %+v", resJSON.Events)
	}
}

func TestParseBinaryNetFlowV5AndIPFIX(t *testing.T) {
	p := New()
	dir := t.TempDir()

	// 1. Binary NetFlow v5 (24-byte header + 1 * 48-byte record)
	var v5 bytes.Buffer
	_ = binary.Write(&v5, binary.BigEndian, uint16(5))          // version
	_ = binary.Write(&v5, binary.BigEndian, uint16(1))          // count
	_ = binary.Write(&v5, binary.BigEndian, uint32(100000))     // sysUptime
	_ = binary.Write(&v5, binary.BigEndian, uint32(1776247200)) // unix_secs
	_ = binary.Write(&v5, binary.BigEndian, uint32(0))          // unix_nsecs
	_ = binary.Write(&v5, binary.BigEndian, uint32(1))          // flow_seq
	v5.Write([]byte{0, 0, 0, 0})                                // engine/sampling

	rec := make([]byte, 48)
	copy(rec[0:4], []byte{10, 0, 0, 5})
	copy(rec[4:8], []byte{198, 51, 100, 44})
	binary.BigEndian.PutUint32(rec[16:20], 42)
	binary.BigEndian.PutUint32(rec[20:24], 123456)
	binary.BigEndian.PutUint32(rec[24:28], 95000)
	binary.BigEndian.PutUint32(rec[28:32], 100000)
	binary.BigEndian.PutUint16(rec[32:34], 51234)
	binary.BigEndian.PutUint16(rec[34:36], 443)
	rec[37] = 0x12 // SYN+ACK
	rec[38] = 6    // TCP
	v5.Write(rec)

	fpV5 := filepath.Join(dir, "netflow_v5.bin")
	if err := os.WriteFile(fpV5, v5.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent(v5.Bytes()) {
		t.Fatal("expected DetectContent true for NetFlow v5")
	}
	resV5, err := p.Parse(fpV5)
	if err != nil {
		t.Fatal(err)
	}
	if len(resV5.Events) != 1 || resV5.Events[0].NetworkDest != "198.51.100.44" || resV5.Events[0].Extra["bytes_to_server"] != "123456" {
		t.Fatalf("unexpected NetFlow v5 events: %+v", resV5.Events)
	}

	// 2. Binary IPFIX (RFC 7011): Template Set (ID 2) + Data Set (ID 256)
	var tmplSet bytes.Buffer
	_ = binary.Write(&tmplSet, binary.BigEndian, uint16(256)) // template ID
	_ = binary.Write(&tmplSet, binary.BigEndian, uint16(6))   // 6 fields
	for _, f := range [][2]uint16{{8, 4}, {12, 4}, {7, 2}, {11, 2}, {4, 1}, {1, 8}} {
		_ = binary.Write(&tmplSet, binary.BigEndian, f[0])
		_ = binary.Write(&tmplSet, binary.BigEndian, f[1])
	}
	var dataSet bytes.Buffer
	dataSet.Write([]byte{10, 0, 0, 9})
	dataSet.Write([]byte{203, 0, 113, 50})
	_ = binary.Write(&dataSet, binary.BigEndian, uint16(54321))
	_ = binary.Write(&dataSet, binary.BigEndian, uint16(4444))
	dataSet.WriteByte(6)
	_ = binary.Write(&dataSet, binary.BigEndian, uint64(999999))

	var body bytes.Buffer
	_ = binary.Write(&body, binary.BigEndian, uint16(2))
	_ = binary.Write(&body, binary.BigEndian, uint16(4+tmplSet.Len()))
	body.Write(tmplSet.Bytes())
	_ = binary.Write(&body, binary.BigEndian, uint16(256))
	_ = binary.Write(&body, binary.BigEndian, uint16(4+dataSet.Len()))
	body.Write(dataSet.Bytes())

	var ipfix bytes.Buffer
	_ = binary.Write(&ipfix, binary.BigEndian, uint16(10))            // IPFIX v10
	_ = binary.Write(&ipfix, binary.BigEndian, uint16(16+body.Len())) // total length
	_ = binary.Write(&ipfix, binary.BigEndian, uint32(1776247200))    // export time
	_ = binary.Write(&ipfix, binary.BigEndian, uint32(1))             // seq
	_ = binary.Write(&ipfix, binary.BigEndian, uint32(1))             // obs domain
	ipfix.Write(body.Bytes())

	fpIPFIX := filepath.Join(dir, "ipfix_capture.bin")
	if err := os.WriteFile(fpIPFIX, ipfix.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if !p.DetectContent(ipfix.Bytes()) {
		t.Fatal("expected DetectContent true for IPFIX")
	}
	resIPFIX, err := p.Parse(fpIPFIX)
	if err != nil {
		t.Fatal(err)
	}
	if len(resIPFIX.Events) != 1 || resIPFIX.Events[0].NetworkDest != "203.0.113.50" || resIPFIX.Events[0].NetworkDestPort != 4444 || resIPFIX.Events[0].Extra["bytes_to_server"] != "999999" {
		t.Fatalf("unexpected IPFIX events: %+v", resIPFIX.Events)
	}
}
