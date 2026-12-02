// Package sqlitewal implements a pure-Go forensic carver/parser for SQLite
// Write-Ahead Log (-wal) files. It recovers active frames, historical
// salt-mismatched pre-checkpoint frames, and B-tree leaf freeblock deleted
// strings (URLs, emails, filesystem paths, and deleted row fragments) that
// standard SQLite queries cannot see.
package sqlitewal

import (
	"encoding/binary"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"

	"tracefall/internal/carve"
	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const (
	walMagicLE uint32 = 0x377F0682
	walMagicBE uint32 = 0x377F0683
	walFormat  uint32 = 3007000

	maxRecordsPerWAL = 1500
)

var secretRedactionRe = regexp.MustCompile(`(?i)\b(token|bearer|authorization|password|passwd|secret|api[_-]?key|session[_-]?id)\s*[:=]\s*[^\s&;,\"']{4,}`)

// Parser parses SQLite Write-Ahead Log (-wal) files via internal/carve.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p *Parser) Name() string         { return "sqlitewal@1" }
func (p *Parser) ArtifactType() string { return model.ArtifactSQLiteWAL }

func (p *Parser) Detect(relPath string) bool {
	base := strings.ToLower(path.Base(strings.ReplaceAll(relPath, "\\", "/")))
	return strings.HasSuffix(base, "-wal") || strings.HasSuffix(base, ".sqlite-wal") || strings.HasSuffix(base, ".db-wal")
}

// ConfirmContent verifies the 32-byte SQLite WAL header magic and format version.
func (p *Parser) ConfirmContent(header []byte) bool {
	return isValidWALHeader(header)
}

func isValidWALHeader(header []byte) bool {
	if len(header) < 12 {
		return false
	}
	magic := binary.BigEndian.Uint32(header[0:4])
	if magic != walMagicLE && magic != walMagicBE {
		return false
	}
	if binary.BigEndian.Uint32(header[4:8]) != walFormat {
		return false
	}
	pageSize := binary.BigEndian.Uint32(header[8:12])
	return pageSize >= 512 && pageSize <= 65536 && (pageSize&(pageSize-1)) == 0
}

func (p *Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p *Parser) ParseWithContext(absPath string, ctx parsers.ParseContext) (parsers.ParseResult, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return parsers.ParseResult{}, err
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return parsers.ParseResult{}, err
	}
	var hdr [32]byte
	if _, err := f.ReadAt(hdr[:], 0); err != nil {
		return parsers.ParseResult{}, fmt.Errorf("read WAL header: %w", err)
	}
	if !isValidWALHeader(hdr[:]) {
		return parsers.ParseResult{}, fmt.Errorf("not a valid SQLite WAL file")
	}

	records, err := carve.CarveSQLiteWAL(f, st.Size(), maxRecordsPerWAL)
	if err != nil {
		return parsers.ParseResult{}, err
	}

	evPath := ctx.EvidencePath
	if evPath == "" {
		evPath = path.Base(strings.ReplaceAll(absPath, "\\", "/"))
	}
	user := inferWindowsOrMacUser(evPath)
	parentDB := strings.TrimSuffix(path.Base(strings.ReplaceAll(evPath, "\\", "/")), "-wal")

	var res parsers.ParseResult
	for i, rec := range records {
		sanitized := redactSecrets(rec.Text)
		histStr := "false"
		if rec.Historical {
			histStr = "true"
		}
		ref := fmt.Sprintf("frame:%d:page:%d:off:%d:%d", rec.FrameIndex, rec.PageNumber, rec.Offset, i)
		extra := map[string]string{
			"parent_database": parentDB,
			"wal_region":      rec.Region,
			"wal_historical":  histStr,
			"wal_frame":       fmt.Sprintf("%d", rec.FrameIndex),
			"wal_page":        fmt.Sprintf("%d", rec.PageNumber),
			"wal_offset":      fmt.Sprintf("%d", rec.Offset),
			"extracted_text":  sanitized,
			"evidence_path":   evPath,
		}
		ev := model.Event{
			ArtifactType:    model.ArtifactSQLiteWAL,
			EventType:       model.EventSQLiteWALCarved,
			User:            user,
			FilePath:        evPath,
			CommandLine:     sanitized,
			SourceReference: ref,
			Parser:          p.Name(),
			Confidence:      0.8,
			Extra:           extra,
		}
		if rec.Historical || rec.Region == "wal_freeblock" {
			ev.Confidence = 0.9
		}
		rawLine := fmt.Sprintf("wal=%s frame=%d page=%d historical=%t region=%s text=%s",
			parentDB, rec.FrameIndex, rec.PageNumber, rec.Historical, rec.Region, sanitized)
		res.Events = append(res.Events, ev)
		res.Raw = append(res.Raw, model.RawEvidence{
			SourceReference: ref,
			Raw:             rawLine,
		})
	}
	return res, nil
}

func redactSecrets(s string) string {
	return secretRedactionRe.ReplaceAllString(s, "$1=[REDACTED]")
}

func inferWindowsOrMacUser(evPath string) string {
	norm := strings.ReplaceAll(evPath, "\\", "/")
	parts := strings.Split(norm, "/")
	for i := 0; i+1 < len(parts); i++ {
		seg := strings.ToLower(parts[i])
		if seg == "users" || seg == "home" {
			u := parts[i+1]
			if u != "" && !strings.EqualFold(u, "public") && !strings.EqualFold(u, "default") {
				return u
			}
		}
	}
	return ""
}
