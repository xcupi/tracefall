package memscan

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"tracefall/internal/model"
)

func TestLinuxTriage_BannerModuleAndUID0(t *testing.T) {
	buf := make([]byte, 32768)

	// 1. Linux kernel banner at offset 0x100
	banner := "Linux version 5.15.0-91-generic (buildd@lcy02-amd64-045) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023\x00"
	copy(buf[0x100:], banner)

	// 2. Out-of-tree kernel module .modinfo block at offset 0x1000
	modinfo := "\x00name=audit_hook\x00author=ops\x00description=Kernel telemetry hook\x00license=GPL\x00vermagic=5.15.0-91-generic SMP mod_unload modversions \x00"
	copy(buf[0x1000:], modinfo)

	// 3. Memory-resident /etc/passwd containing root (ignored) and non-root UID-0 backdoor (reported)
	passwd := "root:x:0:0:root:/root:/bin/bash\n" +
		"svc_maint:x:0:0:Maintenance:/home/svc_maint:/bin/bash\n" +
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
	copy(buf[0x2000:], passwd)

	sc := New(Options{DisableYaraLite: true, DisableDeepCarve: true})
	var evs []model.Event
	_, err := sc.ScanImage(context.Background(), bytes.NewReader(buf), int64(len(buf)), []Span{{0, int64(len(buf))}}, func(e model.Event) error {
		evs = append(evs, e)
		return nil
	})
	if err != nil {
		t.Fatalf("ScanImage: %v", err)
	}

	var sawBanner, sawMod, sawUID0, sawCovBanner bool
	for _, e := range evs {
		switch e.EventType {
		case EventStringIndicator:
			switch e.Extra["kind"] {
			case "linux_kernel_banner":
				if strings.Contains(e.Extra["indicator"], "5.15.0-91-generic") {
					sawBanner = true
				}
			case "linux_kernel_module":
				if e.Extra["indicator"] == "audit_hook" && strings.Contains(e.Extra["context"], "out_of_tree_candidate=true") {
					sawMod = true
				}
			case "linux_uid0_account":
				if strings.HasPrefix(e.Extra["indicator"], "svc_maint:x:0:0:") {
					sawUID0 = true
				}
				if strings.HasPrefix(e.Extra["indicator"], "root:x:0:0:") {
					t.Errorf("standard root entry should not be flagged as backdoor: %q", e.Extra["indicator"])
				}
			}
		case EventImageCoverage:
			if strings.Contains(e.Extra["linux_kernel_banner"], "5.15.0-91-generic") {
				sawCovBanner = true
			}
		}
	}
	if !sawBanner || !sawCovBanner {
		t.Errorf("expected linux_kernel_banner indicator=%v coverage=%v", sawBanner, sawCovBanner)
	}
	if !sawMod {
		t.Errorf("expected linux_kernel_module audit_hook")
	}
	if !sawUID0 {
		t.Errorf("expected linux_uid0_account for svc_maint")
	}
}

func TestPoolTag_Truncated15ByteEProcessNameAndKUserBuild(t *testing.T) {
	buf := make([]byte, 16384)

	// 1. Page-aligned KUSER_SHARED_DATA at 0x1000 with NtBuildNumber=19041
	page := buf[0x1000:0x2000]
	sysRoot := []byte{'C', 0, ':', 0, '\\', 0, 'W', 0, 'I', 0, 'N', 0, 'D', 0, 'O', 0, 'W', 0, 'S', 0, 0, 0}
	copy(page[0x30:], sysRoot)
	ft := uint64(time.Date(2024, 6, 15, 12, 0, 0, 0, time.UTC).UnixNano()/100) + 116444736000000000
	binary.LittleEndian.PutUint32(page[0x14:], uint32(ft))
	binary.LittleEndian.PutUint32(page[0x18:], uint32(ft>>32))
	binary.LittleEndian.PutUint32(page[0x1C:], uint32(ft>>32))
	binary.LittleEndian.PutUint32(page[0x260:], 19041)
	binary.LittleEndian.PutUint32(page[0x26C:], 10)
	binary.LittleEndian.PutUint32(page[0x270:], 0)

	// 2. 16-byte aligned Pro\xE3 EPROCESS pool allocation at 0x2000 with
	//    14-char truncated ImageFileName "EndpointAgent.\x00" (from EndpointAgent.exe)
	//    and Win10 1903+ x64 PID/PPID offsets (-0x168 / -0x68).
	blk := buf[0x2000 : 0x2000+1536]
	blk[2] = 0x50 // BlockSize
	blk[3] = 0x02 // PoolType
	copy(blk[4:8], tagProE)
	win := blk[16:]
	imgOff := 0x300
	binary.LittleEndian.PutUint64(win[0x20:0x28], ft)               // CreateTime
	binary.LittleEndian.PutUint64(win[imgOff-0x168:], 4208)         // PID
	binary.LittleEndian.PutUint64(win[imgOff-0x68:], 684)           // PPID
	copy(win[imgOff:], "EndpointAgent.\x00")                        // 14 chars + NUL

	sc := New(Options{DisableYaraLite: true, DisableDeepCarve: true})
	var evs []model.Event
	_, err := sc.ScanImage(context.Background(), bytes.NewReader(buf), int64(len(buf)), []Span{{0, int64(len(buf))}}, func(e model.Event) error {
		evs = append(evs, e)
		return nil
	})
	if err != nil {
		t.Fatalf("ScanImage: %v", err)
	}

	var sawProc, sawBuild bool
	for _, e := range evs {
		if e.EventType == EventPoolTagArtifact && e.ProcessName == "EndpointAgent." && e.PID == 4208 && e.PPID == 684 {
			sawProc = true
		}
		if e.EventType == EventImageCoverage && e.Extra["kuser_nt_build_number"] == "19041" {
			sawBuild = true
		}
	}
	if !sawProc {
		t.Errorf("expected carved EPROCESS pool hit for 15-byte truncated EndpointAgent.")
	}
	if !sawBuild {
		t.Errorf("expected kuser_nt_build_number=19041 in coverage event")
	}
}
