package memscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestScanImage_PoolTagCarvingAndExpandedYaraLite(t *testing.T) {
	blob := make([]byte, 64*1024)
	ts := time.Date(2026, 2, 10, 14, 30, 0, 0, time.UTC)
	ft := uint64(ts.UnixNano()/100) + 116444736000000000

	// 1. Synthetic TcpE pool allocation at offset 4096
	tcpOff := 4096
	blob[tcpOff+2] = 0x20 // BlockSize
	blob[tcpOff+3] = 0x02 // NonPagedPool
	copy(blob[tcpOff+4:tcpOff+8], "TcpE")
	binary.LittleEndian.PutUint16(blob[tcpOff+32:tcpOff+34], 2)  // AF_INET
	binary.BigEndian.PutUint16(blob[tcpOff+34:tcpOff+36], 51422) // local port
	binary.BigEndian.PutUint16(blob[tcpOff+36:tcpOff+38], 8443)  // remote port
	copy(blob[tcpOff+40:tcpOff+44], []byte{192, 0, 2, 10})       // local IP (RFC 5737)
	copy(blob[tcpOff+44:tcpOff+48], []byte{198, 51, 100, 44})    // remote IP (RFC 5737)
	binary.LittleEndian.PutUint64(blob[tcpOff+64:tcpOff+72], ft) // CreateTime FILETIME

	// 2. Synthetic Pro\xE3 EPROCESS pool allocation at offset 8192
	procOff := 8192
	blob[procOff+2] = 0x40
	blob[procOff+3] = 0x02
	copy(blob[procOff+4:procOff+8], []byte{'P', 'r', 'o', 0xE3})
	binary.LittleEndian.PutUint64(blob[procOff+48:procOff+56], ft)
	copy(blob[procOff+120:], "beacon_x64.exe\x00")

	// 3. Expanded YARA-lite hit: Chisel/Ligolo pivot agent in memory
	copy(blob[16384:], "github.com/nicocha30/ligolo-ng/cmd/agent ... ligolo-ng/pkg/protocol")

	sc := New(Options{ChunkSize: 64 * 1024, Overlap: 4096})
	var evs []model.Event
	_, err := sc.ScanImage(context.Background(), bytes.NewReader(blob), int64(len(blob)), []Span{{Off: 0, Len: int64(len(blob))}}, func(e model.Event) error {
		evs = append(evs, e)
		return nil
	})
	if err != nil {
		t.Fatalf("ScanImage failed: %v", err)
	}

	var sawTcpE, sawProc, sawLigolo bool
	for _, e := range evs {
		switch e.EventType {
		case EventPoolTagArtifact:
			if e.Extra["pool_kind"] == "tcp_endpoint" && e.NetworkDest == "198.51.100.44" && e.NetworkDestPort == 8443 {
				sawTcpE = true
			}
			if e.Extra["pool_kind"] == "eprocess_stub" && e.ProcessName == "beacon_x64.exe" {
				sawProc = true
			}
		case EventYaraMatch:
			if e.Extra["yara_rule"] == "chisel_or_ligolo_pivot_markers" {
				sawLigolo = true
			}
		}
	}
	if !sawTcpE || !sawProc || !sawLigolo {
		t.Fatalf("missing expected memory findings: tcpE=%v proc=%v ligoloYara=%v (total events=%d)",
			sawTcpE, sawProc, sawLigolo, len(evs))
	}
}
