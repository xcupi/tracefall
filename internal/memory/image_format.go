package memory

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	// imageHeaderProbeBytes is the bounded number of header bytes inspected by
	// InspectImageFile so multi-terabyte images are never loaded into memory.
	imageHeaderProbeBytes = 4096

	// filetimeEpochDiff is the number of 100-nanosecond intervals between
	// 1601-01-01T00:00:00Z (Windows FILETIME epoch) and 1970-01-01T00:00:00Z.
	filetimeEpochDiff uint64 = 116444736000000000

	// Mach-O 64-bit constants (FOR518 §5.6).
	machoMagic64LE   uint32 = 0xCFFAEDFE // bytes: CF FA ED FE (little-endian MH_MAGIC_64)
	machoMagic64BE   uint32 = 0xFEEDFACF // bytes: FE ED FA CF (big-endian MH_MAGIC_64)
	machoFileTypeCore uint32 = 4          // MH_CORE
	machoCPUTypeX64  uint32 = 0x01000007 // CPU_TYPE_X86_64
	machoCPUTypeARM64 uint32 = 0x0100000C // CPU_TYPE_ARM64
)

// ImageFormat describes the detected memory image container/header format.
type ImageFormat struct {
	Kind        string            `json:"kind"`                  // e.g. "hiberfil_win7", "hiberfil_win8plus", "hiberfil_zeroed_header", "avml", "lime", "macho_ram", "windows_crashdump", "windows_minidump", "encrypted_dmg", "raw"
	OSHint      string            `json:"os_hint"`               // "windows", "linux", "macos", "unknown"
	Compressed  bool              `json:"compressed"`
	Compression string            `json:"compression,omitempty"` // e.g. "xpress", "xpress_huffman_or_lznt1", "snappy", "none"
	Details     map[string]string `json:"details,omitempty"`
	Note        string            `json:"note,omitempty"`
}

// InspectImageFile opens path read-only (including Copy-stored 7z archives via
// OpenImage), reads at most the first 4096 bytes, and classifies the image
// header format without loading large files into RAM.
func InspectImageFile(path string) (ImageFormat, error) {
	img, err := OpenImage(path)
	if err != nil {
		return ImageFormat{}, err
	}
	defer img.Close()

	probeLen := int64(imageHeaderProbeBytes)
	if img.Size < probeLen {
		probeLen = img.Size
	}
	var buf []byte
	if probeLen > 0 {
		buf = make([]byte, probeLen)
		n, readErr := img.Reader.ReadAt(buf, 0)
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return ImageFormat{}, readErr
		}
		buf = buf[:n]
	}
	return InspectImageHeader(buf, img.Name), nil
}

// InspectImageHeader inspects the leading bytes of a memory image (and its
// filename hint) to identify known forensic image container formats.
func InspectImageHeader(header []byte, filename string) ImageFormat {
	// 8-byte exact signatures first.
	if len(header) >= 8 {
		sig8 := string(header[:8])
		switch sig8 {
		case "PAGEDUMP":
			return ImageFormat{
				Kind:        "windows_crashdump",
				OSHint:      "windows",
				Compressed:  false,
				Compression: "none",
				Details: map[string]string{
					"signature": sig8,
					"arch":      "x86",
				},
				Note: "Windows 32-bit kernel/full crash dump; supported natively by Volatility 3.",
			}
		case "PAGEDU64":
			return ImageFormat{
				Kind:        "windows_crashdump",
				OSHint:      "windows",
				Compressed:  false,
				Compression: "none",
				Details: map[string]string{
					"signature": sig8,
					"arch":      "x64",
				},
				Note: "Windows 64-bit kernel/full crash dump; supported natively by Volatility 3.",
			}
		case "encrcdsa":
			return ImageFormat{
				Kind:        "encrypted_dmg",
				OSHint:      "macos",
				Compressed:  true,
				Compression: "encrypted",
				Details: map[string]string{
					"signature":              sig8,
					"dmg_encryption_version": "2",
				},
				Note: "macOS encrypted DMG v2 container (CDSA); requires decryption key or passphrase before forensic inspection.",
			}
		case "cdsaencr":
			return ImageFormat{
				Kind:        "encrypted_dmg",
				OSHint:      "macos",
				Compressed:  true,
				Compression: "encrypted",
				Details: map[string]string{
					"signature":              sig8,
					"dmg_encryption_version": "1",
				},
				Note: "macOS encrypted DMG v1 container (CDSA); requires decryption key or passphrase before forensic inspection.",
			}
		}
	}

	// 4-byte signatures.
	if len(header) >= 4 {
		sig4 := string(header[:4])

		// Windows Hibernation File (FOR526): "hibr", "HIBR", "wake", "WAKE".
		sig4Lower := strings.ToLower(sig4)
		if sig4Lower == "hibr" || sig4Lower == "wake" {
			return parseHiberfilHeader(header, sig4)
		}

		// Microsoft AVML (FOR509 §3.5): "AVML" (0x41 0x56 0x4D 0x4C).
		if sig4 == "AVML" {
			details := map[string]string{
				"signature": sig4,
			}
			if len(header) >= 8 {
				ver := binary.LittleEndian.Uint32(header[4:8])
				details["version"] = strconv.FormatUint(uint64(ver), 10)
			}
			if len(header) >= 16 {
				details["s_addr"] = fmt.Sprintf("0x%x", binary.LittleEndian.Uint64(header[8:16]))
			}
			if len(header) >= 24 {
				details["e_addr"] = fmt.Sprintf("0x%x", binary.LittleEndian.Uint64(header[16:24]))
			}
			return ImageFormat{
				Kind:        "avml",
				OSHint:      "linux",
				Compressed:  true,
				Compression: "snappy",
				Details:     details,
				Note:        "Microsoft AVML Linux memory image (Snappy-compressed ranges); decompress with avml-convert if tooling requires raw or LiME input.",
			}
		}

		// Linux LiME (FOR509 §3.5): magic 0x4C694D45 little-endian ("EMiL").
		if sig4 == "EMiL" {
			details := map[string]string{
				"signature": sig4,
			}
			if len(header) >= 8 {
				details["version"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(header[4:8])), 10)
			}
			if len(header) >= 16 {
				details["s_addr"] = fmt.Sprintf("0x%x", binary.LittleEndian.Uint64(header[8:16]))
			}
			if len(header) >= 24 {
				details["e_addr"] = fmt.Sprintf("0x%x", binary.LittleEndian.Uint64(header[16:24]))
			}
			return ImageFormat{
				Kind:        "lime",
				OSHint:      "linux",
				Compressed:  false,
				Compression: "none",
				Details:     details,
				Note:        "Linux Memory Extractor (LiME) memory image; supported natively by Volatility 3 LimeLayer.",
			}
		}

		// Windows Minidump (MDMP: 0x504D444D LE).
		if sig4 == "MDMP" {
			details := map[string]string{
				"signature": sig4,
			}
			if len(header) >= 6 {
				details["version"] = fmt.Sprintf("0x%04x", binary.LittleEndian.Uint16(header[4:6]))
			}
			if len(header) >= 12 {
				details["number_of_streams"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(header[8:12])), 10)
			}
			return ImageFormat{
				Kind:        "windows_minidump",
				OSHint:      "windows",
				Compressed:  false,
				Compression: "none",
				Details:     details,
				Note:        "Windows Minidump (MDMP); Tracefall includes a native Go MDMP parser (minidump@1).",
			}
		}

		// macOS 64-bit Mach-O RAM dump (osxpmem, FOR518 §5.6).
		if machoFmt, ok := parseMachORAMHeader(header); ok {
			return machoFmt
		}
	}

	// Zeroed-header hiberfil.sys (Windows fast-startup / cleared first 4 KiB).
	if base := baseFilename(filename); strings.EqualFold(base, "hiberfil.sys") &&
		len(header) >= imageHeaderProbeBytes && isAllZero(header[:imageHeaderProbeBytes]) {
		return ImageFormat{
			Kind:       "hiberfil_zeroed_header",
			OSHint:     "windows",
			Compressed: false,
			Details: map[string]string{
				"filename":            base,
				"zeroed_header_bytes": strconv.Itoa(imageHeaderProbeBytes),
			},
			Note: "hiberfil.sys first 4 KiB header is all zero (Windows fast-startup or post-resume cleared header); standard Volatility hibernation header parsing is unavailable—use streaming triage or slack inspection.",
		}
	}

	return ImageFormat{
		Kind:        "raw",
		OSHint:      "unknown",
		Compressed:  false,
		Compression: "none",
	}
}

func parseHiberfilHeader(header []byte, sig string) ImageFormat {
	details := map[string]string{
		"signature": sig,
	}
	var (
		version    uint32
		hasVersion bool
	)
	if len(header) >= 8 {
		version = binary.LittleEndian.Uint32(header[4:8])
		hasVersion = true
		details["version"] = strconv.FormatUint(uint64(version), 10)
	}
	if len(header) >= 12 {
		details["length_self"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(header[8:12])), 10)
	}
	if len(header) >= 16 {
		details["page_self"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(header[12:16])), 10)
	}
	if len(header) >= 20 {
		details["page_size"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(header[16:20])), 10)
	}
	if len(header) >= 24 {
		details["image_type"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(header[20:24])), 10)
	}
	if len(header) >= 32 {
		ft := binary.LittleEndian.Uint64(header[24:32])
		if t, ok := filetimeToUTC(ft); ok {
			details["system_time"] = t.Format(time.RFC3339)
		}
	}

	// Windows 8/8.1/10/11 switched the PO_MEMORY_IMAGE signature to uppercase
	// "HIBR"/"WAKE" and/or bumped Version >= 1, using Xpress Huffman / LZNT1.
	// Windows Vista/7 uses lowercase "hibr"/"wake" with Version == 0 and Xpress.
	isWin8Plus := sig == "HIBR" || sig == "WAKE" || (hasVersion && version >= 1)
	if isWin8Plus {
		return ImageFormat{
			Kind:        "hiberfil_win8plus",
			OSHint:      "windows",
			Compressed:  true,
			Compression: "xpress_huffman_or_lznt1",
			Details:     details,
			Note:        "Windows 8/8.1/10/11 hibernation file (Xpress Huffman / LZNT1 compression); requires decompression before standard Volatility 3 analysis or use streaming triage.",
		}
	}
	return ImageFormat{
		Kind:        "hiberfil_win7",
		OSHint:      "windows",
		Compressed:  true,
		Compression: "xpress",
		Details:     details,
		Note:        "Windows Vista/7 hibernation file (Xpress compression); supported natively by Volatility 3 hibernation layer.",
	}
}

func parseMachORAMHeader(header []byte) (ImageFormat, bool) {
	if len(header) < 16 {
		return ImageFormat{}, false
	}
	magicBE := binary.BigEndian.Uint32(header[0:4])
	var bo binary.ByteOrder
	var endian string
	switch magicBE {
	case machoMagic64LE:
		bo = binary.LittleEndian
		endian = "little"
	case machoMagic64BE:
		bo = binary.BigEndian
		endian = "big"
	default:
		return ImageFormat{}, false
	}

	fileType := bo.Uint32(header[12:16])
	if fileType != machoFileTypeCore {
		return ImageFormat{}, false
	}

	cpuType := bo.Uint32(header[4:8])
	cpuName := fmt.Sprintf("0x%08x", cpuType)
	switch cpuType {
	case machoCPUTypeX64:
		cpuName = "x86_64"
	case machoCPUTypeARM64:
		cpuName = "arm64"
	}

	details := map[string]string{
		"cputype": cpuName,
		"endian":  endian,
	}
	if len(header) >= 20 {
		details["ncmds"] = strconv.FormatUint(uint64(bo.Uint32(header[16:20])), 10)
	}

	return ImageFormat{
		Kind:        "macho_ram",
		OSHint:      "macos",
		Compressed:  false,
		Compression: "none",
		Details:     details,
		Note:        "macOS 64-bit Mach-O MH_CORE RAM dump (e.g. osxpmem); inspect with Volatility 3 macOS plugins and matching ISF symbols.",
	}, true
}

func filetimeToUTC(ft uint64) (time.Time, bool) {
	if ft == 0 || ft < filetimeEpochDiff {
		return time.Time{}, false
	}
	ticks := ft - filetimeEpochDiff
	sec := int64(ticks / 10000000)
	nsec := int64((ticks % 10000000) * 100)
	t := time.Unix(sec, nsec).UTC()
	if t.Year() < 1970 || t.Year() > 2200 {
		return time.Time{}, false
	}
	return t, true
}

func baseFilename(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		return name[i+1:]
	}
	return name
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
