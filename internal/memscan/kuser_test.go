package memscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestScanKUserSharedDataExtractsAcquisitionClock(t *testing.T) {
	// Place a valid page-aligned KUSER_SHARED_DATA at offset 0x2000.
	buf := make([]byte, 0x4000)
	page := buf[0x2000:0x3000]
	wantTime := time.Date(2024, 5, 10, 14, 30, 45, 0, time.UTC)
	ft := uint64(wantTime.UnixNano()/100) + 116444736000000000
	binary.LittleEndian.PutUint32(page[0x14:0x18], uint32(ft))
	binary.LittleEndian.PutUint32(page[0x18:0x1c], uint32(ft>>32))
	binary.LittleEndian.PutUint32(page[0x1c:0x20], uint32(ft>>32))
	// TimeZoneBias = +300 minutes (UTC-5) in 100ns ticks.
	tz := int64(300) * 600_000_000
	binary.LittleEndian.PutUint32(page[0x20:0x24], uint32(tz))
	binary.LittleEndian.PutUint32(page[0x24:0x28], uint32(uint64(tz)>>32))
	binary.LittleEndian.PutUint32(page[0x28:0x2c], uint32(uint64(tz)>>32))
	copy(page[0x30:], kuserSysRootUpper)
	binary.LittleEndian.PutUint32(page[0x26C:0x270], 10)
	binary.LittleEndian.PutUint32(page[0x270:0x274], 0)

	sc := New(Options{ChunkSize: 64 * 1024, Overlap: 4096})
	var evs []model.Event
	res, err := sc.ScanImage(context.Background(), bytes.NewReader(buf), int64(len(buf)), []Span{{Off: 0, Len: int64(len(buf))}}, func(e model.Event) error {
		evs = append(evs, e)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var cov *model.Event
	for i := range evs {
		if evs[i].EventType == EventImageCoverage {
			cov = &evs[i]
			break
		}
	}
	if cov == nil {
		t.Fatalf("missing coverage event (res=%+v)", res)
	}
	if cov.Extra["kuser_system_time_utc"] != wantTime.Format(time.RFC3339) {
		t.Errorf("kuser_system_time_utc = %q, want %q", cov.Extra["kuser_system_time_utc"], wantTime.Format(time.RFC3339))
	}
	if cov.Extra["kuser_nt_version"] != "10.0" {
		t.Errorf("kuser_nt_version = %q", cov.Extra["kuser_nt_version"])
	}
	if cov.Extra["kuser_tz_bias_minutes"] != "300" {
		t.Errorf("kuser_tz_bias_minutes = %q", cov.Extra["kuser_tz_bias_minutes"])
	}
	if !cov.Timestamp.IsZero() {
		t.Errorf("coverage event must stay undated, got %v", cov.Timestamp)
	}
}

func TestPoolTagEprocessExtractsPIDAndPPID(t *testing.T) {
	// Synthesize a Win10 1903+ x64 EPROCESS layout inside a 4 KiB buffer:
	// Pool header at 0x40 (BlockSize at +2, PoolType at +3, Tag "Pro\xE3" at +4).
	buf := make([]byte, 0x2000)
	procOff := 0x40
	buf[procOff+2] = 0x40
	buf[procOff+3] = 0x02
	copy(buf[procOff+4:procOff+8], []byte{'P', 'r', 'o', 0xE3})
	ts := time.Date(2024, 5, 10, 14, 0, 0, 0, time.UTC)
	ft := uint64(ts.UnixNano()/100) + 116444736000000000
	binary.LittleEndian.PutUint64(buf[procOff+0x40:procOff+0x48], ft)
	imgOff := procOff + 0x5a8
	copy(buf[imgOff:], []byte("svchost.exe\x00"))
	binary.LittleEndian.PutUint64(buf[imgOff-0x168:imgOff-0x160], 4120) // PID
	binary.LittleEndian.PutUint64(buf[imgOff-0x68:imgOff-0x60], 680)    // PPID

	sc := New(Options{ChunkSize: 64 * 1024, Overlap: 4096})
	var evs []model.Event
	_, err := sc.ScanImage(context.Background(), bytes.NewReader(buf), int64(len(buf)), []Span{{Off: 0, Len: int64(len(buf))}}, func(e model.Event) error {
		evs = append(evs, e)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, ev := range evs {
		if ev.EventType == EventPoolTagArtifact && ev.ProcessName == "svchost.exe" {
			found = true
			if ev.PID != 4120 || ev.PPID != 680 {
				t.Fatalf("got pid=%d ppid=%d, want pid=4120 ppid=680", ev.PID, ev.PPID)
			}
		}
	}
	if !found {
		t.Fatalf("expected carved EPROCESS event for svchost.exe (events=%d)", len(evs))
	}
}

func TestCOMHijack_SuppressesAVSignaturePagesAndShellFolder(t *testing.T) {
	// Simulate an AV signature engine page containing a CLSID + shellfolder
	// next to an unrelated command-line detection signature.
	buf := []byte(
		"padding Behavior:Win32/Generic.A !#TEL:SampleSig " +
			"clsid\\{0A29FF9E-7F9C-4437-8B11-F424491E3931}\\shellfolder " +
			"powershell.exe -enc SQBFAFgA " +
			"Trojan:Win32/OtherSig @uav padding",
	)
	sc := New(Options{ChunkSize: 64 * 1024, Overlap: 4096})
	var evs []model.Event
	_, err := sc.ScanImage(context.Background(), bytes.NewReader(buf), int64(len(buf)), []Span{{Off: 0, Len: int64(len(buf))}}, func(e model.Event) error {
		evs = append(evs, e)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.EventType == EventCOMHijack {
			t.Fatalf("expected AV signature page / shellfolder CLSID to be suppressed, got %+v", ev)
		}
	}
}
