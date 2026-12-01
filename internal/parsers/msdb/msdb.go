// Package msdb reads a SQL Server msdb data file (MSDBData.mdf) directly.
//
// It parses 8 KiB pages, bootstraps the system catalogue from the file's own
// sysschobjs / syscolpars / sysrowsets / sysallocunits rows, and reads the
// Agent job, step, history, schedule, operator, proxy, SSIS package and
// backup tables with the column layout it discovered. Nothing is hardcoded
// to a SQL Server version: the page header is the documented 96-byte header,
// the catalogue rows name their own object ids, and every derived offset is
// checked against the page's pminlen before a row is trusted.
//
// The parser is strictly read-only. It never executes SQL, never attaches the
// database, and never replays MSDBLog.ldf; a row is what the file holds, and
// the text of a job step is configuration, not proof that it ran.
package msdb

import (
	"context"
	"fmt"

	"tracefall/internal/model"
	"tracefall/internal/parsers"
)

const parserName = "msdb@1"

// Parser implements parsers.ArtifactParser and parsers.StreamingParser.
type Parser struct{}

func New() *Parser { return &Parser{} }

func (Parser) Name() string         { return parserName }
func (Parser) ArtifactType() string { return model.ArtifactMSDB }

// Detect claims an MSDBData.mdf by name. The msdb data file has no magic
// number of its own, and a name alone is not proof, so ConfirmContent checks
// the page-0 file header and the logical file name before the file is read.
func (Parser) Detect(relPath string) bool { return detectMSDBPath(relPath) }

// ConfirmContent requires a SQL Server file-header page at page 0 (header
// version 1, type 15) and the UTF-16 logical name MSDBData somewhere in the
// first bytes. A renamed or unrelated file called MSDBData.mdf is refused.
func (Parser) ConfirmContent(header []byte) bool { return confirmMSDBHeader(header) }

func (p Parser) Parse(absPath string) (parsers.ParseResult, error) {
	return p.ParseWithContext(absPath, parsers.ParseContext{})
}

func (p Parser) ParseWithContext(absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	return p.parseContext(context.Background(), absPath, pc)
}

func (p Parser) ParseStream(ctx context.Context, absPath string, pc parsers.ParseContext, sink parsers.RecordSink) (*model.ParseCoverage, error) {
	return p.stream(ctx, absPath, pc, sink)
}

func (p Parser) parseContext(ctx context.Context, absPath string, pc parsers.ParseContext) (parsers.ParseResult, error) {
	var out parsers.ParseResult
	cov, err := p.stream(ctx, absPath, pc, func(batch parsers.ParseResult) error {
		out.Events = append(out.Events, batch.Events...)
		out.Raw = append(out.Raw, batch.Raw...)
		return nil
	})
	out.Coverage = cov
	return out, err
}

// errUnsupported is returned when the file cannot be an msdb data file at all.
func errUnsupported(format string, args ...any) error {
	return fmt.Errorf("msdb: "+format, args...)
}

var _ parsers.ArtifactParser = Parser{}
var _ parsers.ContentConfirmer = Parser{}
var _ parsers.ContextualParser = Parser{}
var _ parsers.StreamingParser = Parser{}
