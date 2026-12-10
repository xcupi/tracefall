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

func toWinFiletime(t time.Time) uint64 {
	return uint64(t.UTC().UnixNano()/100) + 116444736000000000
}

func TestPoolTag_RejectsOutOfRangeCreateTime(t *testing.T) {
	// Verify exact forensic bounds 1995-01-01T00:00:00Z .. 2030-01-01T00:00:00Z.
	cases := []struct {
		name string
		ts   time.Time
		want bool
	}{
		{"pre_1995_rejected", time.Date(1994, 12, 31, 23, 59, 59, 0, time.UTC), false},
		{"min_bound_1995_accepted", time.Date(1995, 1, 1, 0, 0, 0, 0, time.UTC), true},
		{"modern_2025_accepted", time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC), true},
		{"max_bound_2030_accepted", time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), true},
		{"after_2030_rejected", time.Date(2030, 1, 1, 0, 0, 1, 0, time.UTC), false},
		{"future_2034_rejected", time.Date(2034, 8, 20, 12, 0, 0, 0, time.UTC), false},
		{"future_2058_rejected", time.Date(2058, 4, 12, 9, 15, 0, 0, time.UTC), false},
		{"future_2090_rejected", time.Date(2090, 11, 3, 0, 0, 0, 0, time.UTC), false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blob := make([]byte, 64*1024)
			procOff := 8192
			blob[procOff+2] = 0x40
			blob[procOff+3] = 0x02
			copy(blob[procOff+4:procOff+8], []byte{'P', 'r', 'o', 0xE3})
			binary.LittleEndian.PutUint64(blob[procOff+48:procOff+56], toWinFiletime(tc.ts))
			copy(blob[procOff+120:], "svchost.exe\x00")

			sc := New(Options{ChunkSize: 64 * 1024, Overlap: 4096})
			var sawProc bool
			_, err := sc.ScanImage(context.Background(), bytes.NewReader(blob), int64(len(blob)), []Span{{Off: 0, Len: int64(len(blob))}}, func(e model.Event) error {
				if e.EventType == EventPoolTagArtifact && e.Extra["pool_kind"] == "eprocess_stub" {
					sawProc = true
				}
				return nil
			})
			if err != nil {
				t.Fatalf("ScanImage failed: %v", err)
			}
			if sawProc != tc.want {
				t.Fatalf("ts=%s: sawProc=%v, want %v", tc.ts.Format(time.RFC3339), sawProc, tc.want)
			}
		})
	}
}

func TestPoolTag_RejectsTruncatedAndUnalignedEprocessImageNames(t *testing.T) {
	validTS := time.Date(2026, 3, 1, 8, 0, 0, 0, time.UTC)
	validFT := toWinFiletime(validTS)

	t.Run("rejects_truncated_krnl_at_window_start", func(t *testing.T) {
		blob := make([]byte, 64*1024)
		procOff := 8192
		blob[procOff+2] = 0x40
		blob[procOff+3] = 0x02
		copy(blob[procOff+4:procOff+8], "Proc")
		// "ntoskrnl.exe\x00" straddling blk[12..25], so window[0] begins at "krnl.exe\x00".
		copy(blob[procOff+12:], "ntoskrnl.exe\x00")
		binary.LittleEndian.PutUint64(blob[procOff+48:procOff+56], validFT)

		sc := New(Options{ChunkSize: 64 * 1024, Overlap: 4096})
		var hits []model.Event
		_, err := sc.ScanImage(context.Background(), bytes.NewReader(blob), int64(len(blob)), []Span{{Off: 0, Len: int64(len(blob))}}, func(e model.Event) error {
			if e.EventType == EventPoolTagArtifact && e.Extra["pool_kind"] == "eprocess_stub" {
				hits = append(hits, e)
			}
			return nil
		})
		if err != nil {
			t.Fatalf("ScanImage failed: %v", err)
		}
		if len(hits) != 0 {
			t.Fatalf("expected truncated krnl.exe candidate to be rejected, got %d hit(s): %q", len(hits), hits[0].ProcessName)
		}
	})

	t.Run("rejects_overlong_and_non_nul_bounded_names", func(t *testing.T) {
		badBuffers := []struct {
			name string
			buf  []byte
		}{
			{"truncated_krnl_no_prefix", []byte("krnl.exe\x00")},
			{"truncated_host_no_prefix", []byte("host.exe\x00")},
			{"path_prefixed_svchost", []byte("C:\\Windows\\System32\\svchost.exe\x00")},
			{"space_prefixed_exe", []byte(" svchost.exe\x00")},
			{"overlong_runtimebroker", []byte("\x00RuntimeBroker.exe\x00")},
			{"overlong_15char_authservice", []byte("\x00AuthService.exe\x00")},
			{"missing_nul_terminator", []byte("\x00beacon_x64.exeX")},
			{"numeric_only_stem", []byte("\x001234.exe\x00")},
			{"double_dot_stem", []byte("\x00bad..exe\x00")},
		}
		for _, tc := range badBuffers {
			if got := findEprocessImageName(tc.buf); got != "" {
				t.Errorf("%s: findEprocessImageName(%q) = %q, want empty", tc.name, tc.buf, got)
			}
		}
	})

	t.Run("accepts_clean_nul_and_kernel_ptr_boundaries", func(t *testing.T) {
		goodBuffers := []struct {
			name string
			buf  []byte
			want string
		}{
			{"nul_bounded_svchost", []byte("\x00svchost.exe\x00\x00\x00\x00"), "svchost.exe"},
			{"nul_bounded_14char_powershell", []byte("\x00powershell.exe\x00"), "powershell.exe"},
			{"kernel_ptr_high_byte_boundary", []byte("\xffexplorer.exe\x00\x00\x00"), "explorer.exe"},
		}
		for _, tc := range goodBuffers {
			if got := findEprocessImageName(tc.buf); got != tc.want {
				t.Errorf("%s: findEprocessImageName = %q, want %q", tc.name, got, tc.want)
			}
		}
	})

	t.Run("rejects_unaligned_pool_header", func(t *testing.T) {
		blob := make([]byte, 64*1024)
		// Unaligned offset (8192 + 5 is not 16-byte aligned).
		procOff := 8197
		blob[procOff+2] = 0x40
		blob[procOff+3] = 0x02
		copy(blob[procOff+4:procOff+8], "Proc")
		binary.LittleEndian.PutUint64(blob[procOff+48:procOff+56], validFT)
		copy(blob[procOff+120:], "svchost.exe\x00")

		sc := New(Options{ChunkSize: 64 * 1024, Overlap: 4096})
		var sawProc bool
		_, err := sc.ScanImage(context.Background(), bytes.NewReader(blob), int64(len(blob)), []Span{{Off: 0, Len: int64(len(blob))}}, func(e model.Event) error {
			if e.EventType == EventPoolTagArtifact && e.Extra["pool_kind"] == "eprocess_stub" {
				sawProc = true
			}
			return nil
		})
		if err != nil {
			t.Fatalf("ScanImage failed: %v", err)
		}
		if sawProc {
			t.Fatalf("expected unaligned Proc pool header at offset %d to be rejected", procOff)
		}
	})
}
