package api

import (
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path"
	"path/filepath"
	"strings"

	"tracefall/internal/ad1"
	"tracefall/internal/model"
	"tracefall/internal/regf"
)

// Registry transaction-log companions of a hive extracted from an AD1 image.
//
// Mirrors diskimage_companion.go so hives inside an AD1 container receive the
// exact same sibling .LOG1/.LOG2/.LOG extraction and replay behavior as hives
// inside a disk image:
//   - Only regular (non-directory) sibling entries in the same directory whose
//     name matches regf.IsCompanionLogName(hiveBase, logBase) (case-insensitive)
//     are extracted.
//   - Bounded per log by maxCompanionLogBytes (regf.MaxLogFileBytes) and across
//     one import by maxCompanionTotalBytes, enforced both on declared size and
//     on actual decompressed bytes written.
//   - Extracted logs are hashed, labeled companion_of their hive, and remain
//     unsupported (not independent evidence).
//   - Any persisted or rendered failure uses the path-free companionFailureClass.

var errCompanionOversize = errors.New("companion log exceeds byte limit")

type boundedCompanionWriter struct {
	w         io.Writer
	remaining int64
}

func (b *boundedCompanionWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > b.remaining {
		return 0, errCompanionOversize
	}
	n, err := b.w.Write(p)
	b.remaining -= int64(n)
	return n, err
}

func (x *ad1Extractor) companionRow(p string) (model.SourceFile, bool) {
	if x.rows == nil {
		x.rows = map[string]model.SourceFile{}
		if files, err := x.svc.store.ListSourceFilesByCollection(x.collectionID); err == nil {
			for _, f := range files {
				if f.ArtifactType == model.ArtifactRegistryTransactionLog {
					x.rows[f.Path] = f
				}
			}
		}
	}
	f, ok := x.rows[p]
	return f, ok
}

// selectCompanionEntries collapses duplicate entries that share an exact AD1
// path using the same selection rule as entryFor (catalog size match, else
// last entry in walk order), while preserving distinct paths in walk order.
func (x *ad1Extractor) selectCompanionEntries(entries []ad1.Entry) []ad1.Entry {
	if len(entries) <= 1 {
		return entries
	}
	var order []string
	grouped := map[string][]ad1.Entry{}
	for _, e := range entries {
		if _, seen := grouped[e.Path]; !seen {
			order = append(order, e.Path)
		}
		grouped[e.Path] = append(grouped[e.Path], e)
	}
	out := make([]ad1.Entry, 0, len(order))
	for _, p := range order {
		cands := grouped[p]
		chosen := cands[len(cands)-1]
		if row, ok := x.companionRow(p); ok {
			for _, e := range cands {
				if e.SizeBytes == row.SizeBytes {
					chosen = e
					break
				}
			}
		}
		out = append(out, chosen)
	}
	return out
}

// extractCompanions copies the transaction logs that sit beside an already
// extracted AD1 hive and records what became of each. It never returns an error:
// a log that cannot be had is a visible status on the hive, not a failed import.
func (x *ad1Extractor) extractCompanions(hive model.SourceFile) {
	var res []model.HiveCompanion
	dir, name := path.Split(hive.Path)
	for _, suf := range companionSuffixes {
		for _, entry := range x.selectCompanionEntries(x.logs[strings.ToLower(dir+name+suf)]) {
			entryDir, entryName := path.Split(entry.Path)
			if !strings.EqualFold(entryDir, dir) || !regf.IsCompanionLogName(name, entryName) {
				continue
			}
			res = append(res, x.extractCompanion(hive, entry))
		}
	}
	x.companions[hive.Path] = res
}

func (x *ad1Extractor) extractCompanion(hive model.SourceFile, entry ad1.Entry) model.HiveCompanion {
	out := model.HiveCompanion{Path: entry.Path, SizeBytes: entry.SizeBytes}
	dest := filepath.Join(x.svc.files.EvidenceDir(x.caseID, x.collectionID), filepath.FromSlash(entry.Path))
	notExtracted := func() {
		_ = os.Remove(dest)
		if row, ok := x.companionRow(entry.Path); ok {
			_ = x.svc.store.SetSourceFileSHA256(row.ID, "")
		}
	}
	switch {
	case entry.SizeBytes > maxCompanionLogBytes:
		notExtracted()
		out.Status = model.CompanionOversize
		out.Detail = fmt.Sprintf("%d bytes is above the %d byte limit for a transaction log, so it was not extracted and could not be replayed", entry.SizeBytes, maxCompanionLogBytes)
		return out
	case x.companionBytes+entry.SizeBytes > maxCompanionTotalBytes:
		notExtracted()
		out.Status = model.CompanionOversize
		out.Detail = fmt.Sprintf("extracting it would pass the %d byte per-import limit for all transaction logs (%d bytes already extracted), so it was not extracted and could not be replayed", maxCompanionTotalBytes, x.companionBytes)
		return out
	}

	remainingBudget := maxCompanionTotalBytes - x.companionBytes
	writeCap := maxCompanionLogBytes
	if remainingBudget < writeCap {
		writeCap = remainingBudget
	}
	sum, written, err := x.writeEntry(entry.Path, entry.Name, entry, writeCap)
	if err != nil {
		notExtracted()
		if errors.Is(err, errCompanionOversize) {
			out.Status = model.CompanionOversize
			if writeCap == maxCompanionLogBytes {
				out.Detail = fmt.Sprintf("exceeded the %d byte limit for a transaction log while extracting, so it was not extracted and could not be replayed", maxCompanionLogBytes)
			} else {
				out.Detail = fmt.Sprintf("extracting it would pass the %d byte per-import limit for all transaction logs (%d bytes already extracted), so it was not extracted and could not be replayed", maxCompanionTotalBytes, x.companionBytes)
			}
			return out
		}
		out.Status = model.CompanionFailed
		class := companionFailureClass(err)
		log.Printf("registry companion %s of %s not extracted (%s): %v", entry.Path, hive.Path, class, err)
		out.Detail = fmt.Sprintf("it could not be extracted (%s)", class)
		return out
	}
	if written > 0 {
		out.SizeBytes = written
	}
	x.companionBytes += written
	out.Status, out.SHA256 = model.CompanionExtracted, sum
	if row, ok := x.companionRow(entry.Path); ok {
		_ = x.svc.store.SetSourceFileSHA256(row.ID, sum)
		if row.ParseCoverage == nil || row.ParseCoverage.CompanionOf != hive.Path {
			_ = x.svc.store.SetSourceFileCompanion(row.ID, hive.Path)
		}
	}
	return out
}

func (x *ad1Extractor) mergeHiveReplay(sf *model.SourceFile, events []model.Event) {
	mergeHiveReplayStatus(sf, events, x.companions[sf.Path], x.logsTruncated, x.companionIndexLimit, "AD1 image")
}

// extractSQLiteSidecars stages any sibling SQLite WAL/SHM/journal files
// (-wal, -shm, -journal) beside an extracted AD1 file before parsers open it,
// ensuring uncommitted WAL transactions (e.g. ActivitiesCache.db-wal,
// places.sqlite-wal, History-wal) are visible to SQLite readers.
func (x *ad1Extractor) extractSQLiteSidecars(sf model.SourceFile) {
	if len(x.sqliteSidecars) == 0 {
		return
	}
	dir, name := path.Split(sf.Path)
	for _, suf := range sqliteSidecarSuffixes {
		entries := x.sqliteSidecars[strings.ToLower(dir+name+suf)]
		if len(entries) == 0 {
			continue
		}
		for _, entry := range x.selectCompanionEntries(entries) {
			entryDir, entryName := path.Split(entry.Path)
			if !strings.EqualFold(entryDir, dir) || !strings.EqualFold(entryName, name+suf) {
				continue
			}
			if entry.SizeBytes > maxCompanionLogBytes || x.companionBytes+entry.SizeBytes > maxCompanionTotalBytes {
				continue
			}
			remaining := maxCompanionTotalBytes - x.companionBytes
			writeCap := maxCompanionLogBytes
			if remaining < writeCap {
				writeCap = remaining
			}
			_, written, err := x.writeEntry(entry.Path, entry.Name, entry, writeCap)
			if err == nil {
				x.companionBytes += written
			}
		}
	}
}
