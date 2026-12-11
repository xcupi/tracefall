package image_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
	imageparser "tracefall/internal/parsers/image"
)

// buildDynamicVHDX wraps an arbitrary raw disk byte slice inside a valid
// MS-VHDX dynamic container (1 MiB blocks, omitting all-zero blocks as
// PAYLOAD_BLOCK_NOT_PRESENT, matching real dynamic KAPE/Hyper-V VHDX layout).
func buildDynamicVHDX(t testing.TB, rawDisk []byte, lss uint32) []byte {
	t.Helper()
	const mib = 1 << 20
	const blockSize = uint32(mib)
	const pss = uint32(4096)

	if lss == 0 {
		lss = 512
	}
	// Pad virtual disk size to a multiple of logical sector size.
	vsize := uint64(len(rawDisk))
	if rem := vsize % uint64(lss); rem != 0 {
		vsize += uint64(lss) - rem
	}

	castagnoli := crc32.MakeTable(crc32.Castagnoli)
	putCRC := func(buf []byte, at int) {
		binary.LittleEndian.PutUint32(buf[at:], 0)
		binary.LittleEndian.PutUint32(buf[at:], crc32.Checksum(buf, castagnoli))
	}
	guidBytes := func(s string) []byte {
		h := strings.ReplaceAll(s, "-", "")
		raw := make([]byte, 16)
		for i := range raw {
			var v byte
			for _, c := range h[2*i : 2*i+2] {
				v <<= 4
				if c >= '0' && c <= '9' {
					v |= byte(c - '0')
				} else {
					v |= byte(c-'A') + 10
				}
			}
			raw[i] = v
		}
		out := make([]byte, 16)
		out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
		out[4], out[5] = raw[5], raw[4]
		out[6], out[7] = raw[7], raw[6]
		copy(out[8:], raw[8:])
		return out
	}

	ratio := (uint64(1) << 23) * uint64(lss) / uint64(blockSize)
	numBlocks := int((vsize + uint64(blockSize) - 1) / uint64(blockSize))

	type allocBlock struct {
		diskIdx int
		fileMiB uint64
	}
	batEntries := make(map[int]uint64, numBlocks)
	var allocs []allocBlock
	nextMiB := uint64(3) // 0=header, 1=metadata, 2=BAT, 3+=payload

	for i := 0; i < numBlocks; i++ {
		lo := i * int(blockSize)
		hi := lo + int(blockSize)
		if hi > len(rawDisk) {
			hi = len(rawDisk)
		}
		var nonZero bool
		if lo < len(rawDisk) {
			for _, b := range rawDisk[lo:hi] {
				if b != 0 {
					nonZero = true
					break
				}
			}
		}
		batIdx := i + i/int(ratio)
		if nonZero {
			batEntries[batIdx] = 6 | (nextMiB << 20)
			allocs = append(allocs, allocBlock{diskIdx: i, fileMiB: nextMiB})
			nextMiB++
		} else {
			batEntries[batIdx] = 0 // PAYLOAD_BLOCK_NOT_PRESENT
		}
	}

	out := make([]byte, int(nextMiB*mib))

	// File type identifier.
	copy(out[0:], "vhdxfile")
	for i, r := range "kape-vhdx-synthetic" {
		binary.LittleEndian.PutUint16(out[8+2*i:], uint16(r))
	}

	// Headers at 64 KiB and 128 KiB.
	writeHeader := func(off int, seq uint64) {
		h := out[off : off+4096]
		copy(h, "head")
		binary.LittleEndian.PutUint64(h[8:], seq)
		copy(h[16:], bytes.Repeat([]byte{0x11}, 16))
		copy(h[32:], bytes.Repeat([]byte{0x22}, 16))
		// LogGuid (48..64) = zero (cleanly flushed log).
		binary.LittleEndian.PutUint16(h[64:], 0)
		binary.LittleEndian.PutUint16(h[66:], 1) // version 1
		binary.LittleEndian.PutUint32(h[68:], mib)
		binary.LittleEndian.PutUint64(h[72:], 4*mib)
		putCRC(h, 4)
	}
	writeHeader(64<<10, 1)
	writeHeader(128<<10, 2)

	// Region table at 192 KiB and 256 KiB.
	rt := make([]byte, 64<<10)
	copy(rt, "regi")
	binary.LittleEndian.PutUint32(rt[8:], 2)
	writeReg := func(idx int, guid string, off, length uint64) {
		o := 16 + 32*idx
		copy(rt[o:], guidBytes(guid))
		binary.LittleEndian.PutUint64(rt[o+16:], off)
		binary.LittleEndian.PutUint32(rt[o+24:], uint32(length))
		binary.LittleEndian.PutUint32(rt[o+28:], 1)
	}
	writeReg(0, "2DC27766-F623-4200-9D64-115E9BFD4A08", 2*mib, mib) // BAT
	writeReg(1, "8B7CA206-4790-4B9A-B8FE-575F050F886E", 1*mib, mib) // Metadata
	putCRC(rt, 4)
	copy(out[192<<10:], rt)
	copy(out[256<<10:], rt)

	// Metadata region at 1 MiB.
	md := out[mib : 2*mib]
	copy(md, "metadata")
	fp := make([]byte, 8)
	binary.LittleEndian.PutUint32(fp[0:], blockSize)
	binary.LittleEndian.PutUint32(fp[4:], 0) // dynamic
	vs := make([]byte, 8)
	binary.LittleEndian.PutUint64(vs, vsize)
	lb := make([]byte, 4)
	binary.LittleEndian.PutUint32(lb, lss)
	pb := make([]byte, 4)
	binary.LittleEndian.PutUint32(pb, pss)
	items := []struct {
		guid  string
		data  []byte
		flags uint32
	}{
		{"CAA16737-FA36-4D43-B3B6-33F0AA44E76B", fp, 4},
		{"2FA54224-CD1B-4876-B211-5DBED83BF4B8", vs, 6},
		{"BECA12AB-B2E6-4523-93EF-C309E000C746", guidBytes("AABBCCDD-1122-3344-5566-778899AABBCC"), 6},
		{"8141BF1D-A96F-4709-BA47-F233A8FAAB5F", lb, 6},
		{"CDA348C7-445D-4471-9CC9-E9885251C556", pb, 6},
	}
	binary.LittleEndian.PutUint16(md[10:], uint16(len(items)))
	for i, it := range items {
		o := 32 + 32*i
		dat := 65536 + 256*i
		copy(md[o:], guidBytes(it.guid))
		binary.LittleEndian.PutUint32(md[o+16:], uint32(dat))
		binary.LittleEndian.PutUint32(md[o+20:], uint32(len(it.data)))
		binary.LittleEndian.PutUint32(md[o+24:], it.flags)
		copy(md[dat:], it.data)
	}

	// BAT at 2 MiB.
	for idx, entry := range batEntries {
		binary.LittleEndian.PutUint64(out[2*mib+idx*8:], entry)
	}

	// Payload blocks.
	for _, a := range allocs {
		lo := a.diskIdx * int(blockSize)
		hi := lo + int(blockSize)
		if hi > len(rawDisk) {
			hi = len(rawDisk)
		}
		copy(out[int(a.fileMiB*mib):], rawDisk[lo:hi])
	}

	return out
}

func loadFixtureDisk(t testing.TB, name string) []byte {
	t.Helper()
	p := filepath.Join("..", "..", "..", "testdata", "images", name)
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("open fixture %s: %v", name, err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip %s: %v", name, err)
	}
	defer gz.Close()
	b, err := io.ReadAll(gz)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return b
}

func TestDiskImageParser_DetectAndSniff(t *testing.T) {
	p := imageparser.NewDiskImage()
	if p.Name() != "diskimage@1" {
		t.Fatalf("Name = %q", p.Name())
	}
	if p.ArtifactType() != imageparser.ArtifactDiskImageTriage {
		t.Fatalf("ArtifactType = %q", p.ArtifactType())
	}

	wantTrue := []string{
		"KAPE/C_drive.vhdx",
		"disk.VHD",
		"vm/host.vmdk",
		"acq/evidence.E01",
		"acq/disk.raw",
		"acq/disk.dd",
		"acq/usb.img",
	}
	for _, rel := range wantTrue {
		if !p.Detect(rel) {
			t.Errorf("Detect(%q) = false, want true", rel)
		}
	}

	wantFalse := []string{
		"vm/host-flat.vmdk",
		"vm/host-s001.vmdk",
		"KAPE/._C_drive.vhdx",
		"Users/alice/photo.jpg",
		"Users/alice/archive.zip",
		"dir/",
		"",
	}
	for _, rel := range wantFalse {
		if p.Detect(rel) {
			t.Errorf("Detect(%q) = true, want false", rel)
		}
	}

	// DetectContent for unambiguous container signatures.
	if !p.DetectContent([]byte("vhdxfile\x00\x00\x00\x00")) {
		t.Error("DetectContent missed VHDX")
	}
	if !p.DetectContent([]byte("EVF\x09\x0d\x0a\xff\x00")) {
		t.Error("DetectContent missed E01")
	}
	if !p.DetectContent([]byte("conectix\x00\x00")) {
		t.Error("DetectContent missed VHD")
	}
	if !p.DetectContent([]byte("KDMV\x01\x00\x00\x00")) {
		t.Error("DetectContent missed sparse VMDK")
	}
	if !p.DetectContent([]byte("# Disk DescriptorFile\nversion=1\n")) {
		t.Error("DetectContent missed VMDK descriptor")
	}
	if p.DetectContent([]byte("PK\x03\x04\x14\x00")) {
		t.Error("DetectContent falsely matched ZIP")
	}

	// ConfirmContent accepts boot sectors / MBR and rejects non-disk impostors.
	ntfsBoot := make([]byte, 512)
	copy(ntfsBoot[3:], "NTFS    ")
	if !p.ConfirmContent(ntfsBoot) {
		t.Error("ConfirmContent rejected bare NTFS boot sector")
	}
	mbr := make([]byte, 512)
	mbr[510], mbr[511] = 0x55, 0xAA
	if !p.ConfirmContent(mbr) {
		t.Error("ConfirmContent rejected MBR sector")
	}
	impostor := make([]byte, 512)
	copy(impostor, "PK\x03\x04fake zip")
	if p.ConfirmContent(impostor) {
		t.Error("ConfirmContent accepted ZIP impostor")
	}
}

func TestDiskImageParser_DynamicVHDX_GPT_NTFS_InventoryAndExtract(t *testing.T) {
	raw := loadFixtureDisk(t, "gpt.dd.gz")
	vhdxBytes := buildDynamicVHDX(t, raw, 512)

	vhdxPath := filepath.Join(t.TempDir(), "kape_triage.vhdx")
	if err := os.WriteFile(vhdxPath, vhdxBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	p := imageparser.NewDiskImage()
	res, err := p.ParseWithContext(vhdxPath, parsers.ParseContext{EvidencePath: "triage/kape_triage.vhdx"})
	if err != nil {
		t.Fatalf("ParseWithContext: %v", err)
	}
	if len(res.Events) != len(res.Raw) {
		t.Fatalf("Events=%d != Raw=%d", len(res.Events), len(res.Raw))
	}

	var containerEv *model.Event
	var partEvs []model.Event
	foundArtifacts := map[string]model.Event{}
	for i := range res.Events {
		ev := res.Events[i]
		switch ev.EventType {
		case imageparser.EventDiskImageInspected:
			containerEv = &res.Events[i]
		case imageparser.EventDiskImagePartition:
			partEvs = append(partEvs, ev)
		case imageparser.EventDiskImageArtifactDiscovered:
			foundArtifacts[strings.ToLower(ev.Extra["inner_path"])] = ev
		}
	}

	if containerEv == nil {
		t.Fatal("missing disk_image_inspected summary event")
	}
	if containerEv.Extra["container_format"] != "vhdx" {
		t.Errorf("container_format = %q, want vhdx", containerEv.Extra["container_format"])
	}
	if containerEv.Extra["vhdx_type"] != "dynamic" {
		t.Errorf("vhdx_type = %q, want dynamic", containerEv.Extra["vhdx_type"])
	}
	if containerEv.Extra["partition_scheme"] != "gpt" {
		t.Errorf("partition_scheme = %q, want gpt", containerEv.Extra["partition_scheme"])
	}
	if len(partEvs) == 0 || partEvs[0].Extra["filesystem"] != "ntfs" {
		t.Fatalf("expected NTFS partition event, got %+v", partEvs)
	}

	// Verify key DFIR artifacts inside the VHDX NTFS volume were surfaced.
	wantArtifacts := map[string]string{
		"$mft": "ntfs_mft",
		"windows/system32/winevt/logs/security.evtx":                                                  "evtx",
		"windows/system32/winevt/logs/microsoft-windows-sysmon%4operational.evtx":                     "evtx",
		"users/alice/ntuser.dat":                                                                      "registry_hive",
		"windows/system32/config/system":                                                              "registry_hive",
		"windows/system32/config/software":                                                            "registry_hive",
		"windows/prefetch/edge.exe-11111111.pf":                                                       "prefetch",
		"windows/prefetch/update.exe-0badf00d.pf":                                                     "prefetch",
		"users/alice/appdata/roaming/microsoft/windows/powershell/psreadline/consolehost_history.txt": "powershell_history",
		"ads.txt": "ntfs_ads",
	}
	for wantPath, wantCat := range wantArtifacts {
		ev, ok := foundArtifacts[wantPath]
		if !ok {
			t.Errorf("expected DFIR artifact %q to be discovered inside VHDX", wantPath)
			continue
		}
		if ev.Extra["artifact_category"] != wantCat {
			t.Errorf("%s: artifact_category = %q, want %q", wantPath, ev.Extra["artifact_category"], wantCat)
		}
	}

	// Verify ExtractKeyArtifacts writes authentic byte-for-byte artifacts.
	extractDir := filepath.Join(t.TempDir(), "extracted")
	extracted, err := imageparser.ExtractKeyArtifacts(vhdxPath, extractDir)
	if err != nil {
		t.Fatalf("ExtractKeyArtifacts: %v", err)
	}
	if len(extracted) < len(wantArtifacts) {
		t.Fatalf("extracted %d files, want at least %d", len(extracted), len(wantArtifacts))
	}

	// Cross-check extracted Security.evtx and NTUSER.DAT SHA-256 against manifest.json.
	manBytes, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "images", "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man struct {
		Volume struct {
			Files map[string]struct {
				SHA256 string `json:"sha256"`
				Size   int64  `json:"size"`
			} `json:"files"`
		} `json:"volume"`
	}
	if err := json.Unmarshal(manBytes, &man); err != nil {
		t.Fatal(err)
	}
	checkExtractedHash := func(manifestKey string) {
		t.Helper()
		rel := strings.TrimPrefix(manifestKey, "/")
		p := filepath.Join(extractDir, "vol1", filepath.FromSlash(rel))
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("reading extracted %s: %v", manifestKey, err)
		}
		sum := sha256.Sum256(data)
		got := hex.EncodeToString(sum[:])
		want := man.Volume.Files[manifestKey].SHA256
		if got != want {
			t.Errorf("%s SHA256 = %s, want %s", manifestKey, got, want)
		}
	}
	checkExtractedHash("/Windows/System32/winevt/Logs/Security.evtx")
	checkExtractedHash("/Users/alice/NTUSER.DAT")
	checkExtractedHash("/Windows/Prefetch/UPDATE.EXE-0BADF00D.pf")
}

func TestDiskImageParser_VHDX_4KLogicalSectorFallback(t *testing.T) {
	// Wrap a 512B-sector MBR+NTFS disk inside a 4096B logical-sector VHDX.
	raw := loadFixtureDisk(t, "mbr.dd.gz")
	vhdxBytes := buildDynamicVHDX(t, raw, 4096)

	vhdxPath := filepath.Join(t.TempDir(), "mbr_4k.vhdx")
	if err := os.WriteFile(vhdxPath, vhdxBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := imageparser.NewDiskImage().Parse(vhdxPath)
	if err != nil {
		t.Fatalf("Parse 4K VHDX: %v", err)
	}

	var sawNTFS, sawSecurityEVTX bool
	for _, ev := range res.Events {
		if ev.EventType == imageparser.EventDiskImageInspected {
			if ev.Extra["vhdx_logical_sector"] != "4096" {
				t.Errorf("vhdx_logical_sector = %q, want 4096", ev.Extra["vhdx_logical_sector"])
			}
		}
		if ev.EventType == imageparser.EventDiskImagePartition && ev.Extra["filesystem"] == "ntfs" {
			sawNTFS = true
		}
		if ev.EventType == imageparser.EventDiskImageArtifactDiscovered &&
			strings.EqualFold(ev.Extra["inner_path"], "Windows/System32/winevt/Logs/Security.evtx") {
			sawSecurityEVTX = true
		}
	}
	if !sawNTFS || !sawSecurityEVTX {
		t.Fatalf("expected NTFS partition (%v) and Security.evtx (%v) from 4K VHDX", sawNTFS, sawSecurityEVTX)
	}
}

func TestDiskImageParser_VHDX_SuperfloppyBareNTFSAtOffsetZero(t *testing.T) {
	// Extract just the raw NTFS volume (no MBR/GPT) and put it at offset 0 of a VHDX.
	raw := loadFixtureDisk(t, "gpt.dd.gz")
	const volStart = 2048 * 512
	const volBytes = 49152 * 512
	bareNTFS := append([]byte(nil), raw[volStart:volStart+volBytes]...)
	// Clear both DOS boot jump (0..2) and 0x55 0xAA boot signature (510..511),
	// matching non-bootable capture volumes produced by forensic collectors.
	bareNTFS[0], bareNTFS[1], bareNTFS[2] = 0, 0, 0
	bareNTFS[510], bareNTFS[511] = 0, 0

	vhdxBytes := buildDynamicVHDX(t, bareNTFS, 512)
	vhdxPath := filepath.Join(t.TempDir(), "superfloppy_ntfs.vhdx")
	if err := os.WriteFile(vhdxPath, vhdxBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := imageparser.NewDiskImage().Parse(vhdxPath)
	if err != nil {
		t.Fatalf("Parse superfloppy VHDX: %v", err)
	}

	var scheme string
	var sawNTFS, sawNTUSER bool
	for _, ev := range res.Events {
		if ev.EventType == imageparser.EventDiskImageInspected {
			scheme = ev.Extra["partition_scheme"]
		}
		if ev.EventType == imageparser.EventDiskImagePartition && ev.Extra["filesystem"] == "ntfs" {
			sawNTFS = true
		}
		if ev.EventType == imageparser.EventDiskImageArtifactDiscovered &&
			strings.EqualFold(ev.Extra["inner_path"], "Users/alice/NTUSER.DAT") {
			sawNTUSER = true
		}
	}
	if scheme != "none" || !sawNTFS || !sawNTUSER {
		t.Fatalf("superfloppy NTFS failed: scheme=%q sawNTFS=%v sawNTUSER=%v", scheme, sawNTFS, sawNTUSER)
	}
}

func TestDiskImageParser_VHDX_MissingMBRBootSignatureRecovery(t *testing.T) {
	// Simulate a KAPE VHDX whose MBR 0x55 0xAA boot signature is missing, while
	// the NTFS volume starts at the standard 1 MiB (2048*512) partition offset.
	raw := loadFixtureDisk(t, "mbr.dd.gz")
	raw[510], raw[511] = 0, 0

	vhdxBytes := buildDynamicVHDX(t, raw, 512)
	vhdxPath := filepath.Join(t.TempDir(), "kape_no_mbr_sig.vhdx")
	if err := os.WriteFile(vhdxPath, vhdxBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	res, err := imageparser.NewDiskImage().Parse(vhdxPath)
	if err != nil {
		t.Fatalf("Parse KAPE VHDX without MBR sig: %v", err)
	}

	var sawRecoveredWarning, sawNTFS, sawSystemHive bool
	for _, ev := range res.Events {
		if ev.EventType == imageparser.EventDiskImageInspected {
			if strings.Contains(ev.Extra["warnings"], "recovered ntfs volume directly") {
				sawRecoveredWarning = true
			}
		}
		if ev.EventType == imageparser.EventDiskImagePartition && ev.Extra["filesystem"] == "ntfs" {
			sawNTFS = true
		}
		if ev.EventType == imageparser.EventDiskImageArtifactDiscovered &&
			strings.EqualFold(ev.Extra["inner_path"], "Windows/System32/config/SYSTEM") {
			sawSystemHive = true
		}
	}
	if !sawRecoveredWarning || !sawNTFS || !sawSystemHive {
		t.Fatalf("expected recovery warning (%v), NTFS (%v), and SYSTEM hive (%v)", sawRecoveredWarning, sawNTFS, sawSystemHive)
	}
}
