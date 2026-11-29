// Package sqltrace reads the SQL Server default trace (the always-on
// log_*.trc files) without assigning a zone to the server's local clock.
//
// The bytes are read by a bounded, fail-closed frame reader: the file header,
// the one definition container and every row must agree with the layout the
// real files obey, or the parse fails instead of inventing an event. See
// REPORT_ID.md for the format as derived from the evidence.
package sqltrace

import (
	"context"
	"path"
	"strings"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

// Parser reads SQL Server default-trace files.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (p Parser) Name() string         { return "sqltrace@1" }
func (p Parser) ArtifactType() string { return model.ArtifactSQLTrace }

// Detect claims log_<n>.trc under an MSSQL/Log directory. The name alone is not
// proof -- a .trc is also an ETL trace, an Excel export or anything else -- so
// the parser also asks for ConfirmContent, which checks the header bytes.
func (p Parser) Detect(relPath string) bool {
	s := strings.ReplaceAll(relPath, `\`, "/")
	lower := strings.ToLower(s)
	if !strings.Contains(lower, "/mssql/log/") && !strings.HasPrefix(lower, "mssql/log/") {
		return false
	}
	base := strings.ToLower(path.Base(lower))
	if !strings.HasPrefix(base, "log_") || !strings.HasSuffix(base, ".trc") {
		return false
	}
	stem := strings.TrimSuffix(strings.TrimPrefix(base, "log_"), ".trc")
	if stem == "" {
		return false
	}
	for _, r := range stem {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ConfirmContent requires the UTF-16LE BOM, a plausible header length and the
// engine's product string. A file that fails this is not offered to Parse.
func (p Parser) ConfirmContent(header []byte) bool {
	if len(header) < 8 || header[0] != 0xFF || header[1] != 0xFE {
		return false
	}
	size := int(header[2]) | int(header[3])<<8
	if size < 0x30 || size > maxHeaderBytes || size%2 != 0 {
		return false
	}
	if len(header) < 6+len("Microsoft SQL Server")*2+2 {
		return false
	}
	n := len(header)
	if n > size {
		n = size
	}
	got := utf16leString(header[productOffset:n])
	return strings.HasPrefix(got, "Microsoft SQL Server")
}

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

// ParseWithContext collects the streaming read. The evidence path travels onto
// every event; the trace's own local readings stay zone-less.
func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	return p.parseContext(context.Background(), absPath, pc)
}

// parseContext is the single collector behind Parse and ParseWithContext. It
// takes a context so the non-stream path honours the same stop conditions as
// ParseStream: a cancelled read emits nothing and reports the cancellation.
func (p Parser) parseContext(ctx context.Context, absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.ParseStream(ctx, absPath, pc, func(batch parsers.ParseResult) error {
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	out.Coverage = cov
	return out, err
}

var _ parsers.ArtifactParser = Parser{}
var _ parsers.ContentConfirmer = Parser{}
var _ parsers.ContextualParser = Parser{}
