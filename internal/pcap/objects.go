package pcap

import (
	"math"
	"net/netip"
	"path"
	"strings"
	"time"
)

const defaultMaxObjects = 20_000

// ExtractedObject represents a transferred payload classified from network
// traffic (HTTP/HTTP2 response/upload) with SHA-256 hash, exact streaming
// Shannon entropy, magic-byte signature, and MIME/extension masquerading check.
type ExtractedObject struct {
	Time          time.Time
	Client        netip.Addr
	Server        netip.Addr
	ClientPort    uint16
	ServerPort    uint16
	Protocol      string // "http", "http2", "smb2"
	Filename      string
	URI           string
	ContentType   string
	MagicType     string // sniffed binary magic (e.g. "pe", "elf", "zip", "pdf")
	Size          uint64
	SHA256        string
	Entropy       float64 // 0.0..8.0 Shannon entropy over complete body
	MagicMismatch bool    // true when executable/archive magic masquerades as image/text/document
}

// ShannonEntropyHistogram computes exact Shannon entropy (bits per byte, 0..8)
// from a 256-entry byte frequency histogram without holding the payload in RAM.
func ShannonEntropyHistogram(hist [256]uint64, total uint64) float64 {
	if total == 0 {
		return 0
	}
	var ent float64
	inv := 1.0 / float64(total)
	for _, c := range hist {
		if c == 0 {
			continue
		}
		p := float64(c) * inv
		ent -= p * math.Log2(p)
	}
	return math.Round(ent*1000) / 1000
}

// isExecutableOrArchiveMagic reports whether a sniffed magic signature names
// a binary executable, script container, or archive of high forensic interest.
func isExecutableOrArchiveMagic(sig string) bool {
	s := strings.ToLower(strings.TrimSpace(sig))
	switch s {
	case "pe", "elf", "macho", "zip", "7z", "rar", "gzip", "cab", "msi", "ole", "iso", "lnk":
		return true
	}
	return strings.Contains(s, "pe") || strings.Contains(s, "elf") || strings.Contains(s, "zip") || strings.Contains(s, "executable")
}

// detectMagicMismatch returns true when an executable binary (PE/ELF/Mach-O)
// is delivered under a misleading image/text/document Content-Type or filename
// extension (classic C2 payload masquerading).
func detectMagicMismatch(sig, contentType, filename string) bool {
	s := strings.ToLower(strings.TrimSpace(sig))
	isExec := s == "pe" || s == "elf" || s == "macho" || strings.Contains(s, "pe32") || strings.Contains(s, "executable")
	if !isExec {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if strings.HasPrefix(ct, "image/") || strings.HasPrefix(ct, "text/") || strings.HasPrefix(ct, "font/") || strings.HasPrefix(ct, "audio/") || strings.HasPrefix(ct, "video/") {
		return true
	}
	ext := strings.ToLower(path.Ext(strings.TrimSpace(filename)))
	switch ext {
	case ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".svg", ".txt", ".css", ".html", ".json", ".xml", ".pdf", ".docx", ".xlsx":
		return true
	}
	return false
}

func (a *analyzer) recordHTTPObject(tx HTTPTransaction, hist [256]uint64) {
	if tx.BodySize == 0 {
		return
	}
	ent := ShannonEntropyHistogram(hist, tx.BodySize)
	fname := tx.Disposition
	if fname == "" && tx.URI != "" {
		u := strings.SplitN(tx.URI, "?", 2)[0]
		base := path.Base(u)
		if base != "" && base != "/" && base != "." {
			fname = base
		}
	}
	mismatch := detectMagicMismatch(tx.Signature, tx.ContentType, fname)
	interesting := mismatch || isExecutableOrArchiveMagic(tx.Signature) || (tx.BodySize >= 4096 && ent >= 7.35)
	if !interesting {
		return
	}
	maxObj := a.lim.MaxObjects
	if maxObj <= 0 {
		maxObj = defaultMaxObjects
	}
	if len(a.an.Objects) >= maxObj {
		return
	}
	a.an.Objects = append(a.an.Objects, ExtractedObject{
		Time:          tx.ResponseAt,
		Client:        tx.Client,
		Server:        tx.Server,
		ClientPort:    tx.ClientPort,
		ServerPort:    tx.ServerPort,
		Protocol:      "http",
		Filename:      fname,
		URI:           tx.URI,
		ContentType:   tx.ContentType,
		MagicType:     tx.Signature,
		Size:          tx.BodySize,
		SHA256:        tx.BodySHA256,
		Entropy:       ent,
		MagicMismatch: mismatch,
	})
}
