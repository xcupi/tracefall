package ext4

import (
	"math"
	"sort"
	"strings"
	"time"
)

// DefaultSystemBinDirs lists standard Linux system binary and library
// directories checked by ScanInodeAnomalies when no explicit directories are
// provided.
var DefaultSystemBinDirs = []string{
	"bin",
	"sbin",
	"usr/bin",
	"usr/sbin",
	"lib",
	"usr/lib",
}

const minAnomalyBaselineFiles = 5

// InodeAnomaly reports a regular file whose inode number and/or timestamps
// deviate significantly from the distribution of its containing directory.
type InodeAnomaly struct {
	Inode            uint64
	Path             string
	Directory        string
	DirMedianInode   uint64
	DirIQR           float64
	InodeDelta       int64
	MTime            time.Time
	CTime            time.Time
	CRTime           time.Time
	TimestompSuspect bool
	Reason           string
}

type dirFileMeta struct {
	ino    uint64
	name   string
	mtime  uint32
	ctime  uint32
	crtime uint32
}

// ScanInodeAnomalies inspects each existing directory in dirs (or
// DefaultSystemBinDirs if none are given) for regular files with
// out-of-sequence inode numbers or timestomping indicators.
func (v *Volume) ScanInodeAnomalies(dirs ...string) ([]InodeAnomaly, error) {
	if len(dirs) == 0 {
		dirs = DefaultSystemBinDirs
	}

	minJump := v.inodes / 100
	if minJump < 50 {
		minJump = 50
	}
	if minJump > 1000 {
		minJump = 1000
	}

	seenDirs := make(map[string]bool, len(dirs))
	var anomalies []InodeAnomaly

	for _, rawDir := range dirs {
		dirIno, dirLabel, pathPrefix, ok := v.resolveDir(rawDir)
		if !ok {
			continue
		}
		if seenDirs[dirLabel] {
			continue
		}
		seenDirs[dirLabel] = true

		entries, err := v.dirEntries(dirIno)
		if err != nil {
			continue
		}

		var files []dirFileMeta
		for _, de := range entries {
			child, err := v.readInode(de.ino)
			if err != nil || !child.inUse() || !child.isReg() {
				continue
			}
			files = append(files, dirFileMeta{
				ino:    child.num,
				name:   de.name,
				mtime:  child.mtime,
				ctime:  child.ctime,
				crtime: child.crtime,
			})
		}

		if len(files) < minAnomalyBaselineFiles {
			continue
		}

		inodes := make([]uint64, len(files))
		var mtimes []uint32
		for i, f := range files {
			inodes[i] = f.ino
			if f.mtime > 0 {
				mtimes = append(mtimes, f.mtime)
			}
		}
		sort.Slice(inodes, func(i, j int) bool { return inodes[i] < inodes[j] })
		sort.Slice(mtimes, func(i, j int) bool { return mtimes[i] < mtimes[j] })

		q1 := percentileUint64(inodes, 0.25)
		q2 := percentileUint64(inodes, 0.50)
		q3 := percentileUint64(inodes, 0.75)
		iqr := q3 - q1
		medianInode := uint64(math.Round(q2))

		var dirMedianMTime time.Time
		if len(mtimes) > 0 {
			mid := len(mtimes) / 2
			if len(mtimes)%2 == 1 {
				dirMedianMTime = ts(mtimes[mid])
			} else {
				avg := (uint64(mtimes[mid-1]) + uint64(mtimes[mid])) / 2
				dirMedianMTime = ts(uint32(avg))
			}
		}

		jump := math.Max(3*iqr, float64(minJump))
		highThreshold := float64(medianInode) + jump
		moderateThreshold := float64(medianInode) + float64(minJump)/2.0

		for _, f := range files {
			mtime := ts(f.mtime)
			ctime := ts(f.ctime)
			crtime := ts(f.crtime)

			highInode := float64(f.ino) > highThreshold
			moderateHighInode := float64(f.ino) > moderateThreshold

			mtimeBeforeCtime60s := !mtime.IsZero() && !ctime.IsZero() && mtime.Before(ctime.Add(-60*time.Second))
			mtimeBeforeCtime24h := !mtime.IsZero() && !ctime.IsZero() && mtime.Before(ctime.Add(-24*time.Hour))
			mtimeLeMedian := !mtime.IsZero() && !dirMedianMTime.IsZero() && !mtime.After(dirMedianMTime)

			var reasons []string
			timestomp := false

			if highInode {
				reasons = append(reasons, "out-of-sequence high inode")
				if mtimeBeforeCtime60s {
					timestomp = true
					reasons = append(reasons, "mtime precedes ctime by >60s")
				}
				if mtimeLeMedian {
					timestomp = true
					reasons = append(reasons, "mtime <= directory median despite high inode")
				}
			} else if moderateHighInode && mtimeBeforeCtime24h {
				timestomp = true
				reasons = append(reasons, "elevated inode with mtime preceding ctime by >24h")
			}

			if len(reasons) == 0 {
				continue
			}

			anomalies = append(anomalies, InodeAnomaly{
				Inode:            f.ino,
				Path:             pathPrefix + "/" + f.name,
				Directory:        dirLabel,
				DirMedianInode:   medianInode,
				DirIQR:           iqr,
				InodeDelta:       int64(f.ino) - int64(medianInode),
				MTime:            mtime,
				CTime:            ctime,
				CRTime:           crtime,
				TimestompSuspect: timestomp,
				Reason:           strings.Join(reasons, "; "),
			})
		}
	}

	sort.Slice(anomalies, func(i, j int) bool {
		if anomalies[i].Directory != anomalies[j].Directory {
			return anomalies[i].Directory < anomalies[j].Directory
		}
		if anomalies[i].Path != anomalies[j].Path {
			return anomalies[i].Path < anomalies[j].Path
		}
		return anomalies[i].Inode < anomalies[j].Inode
	})

	return anomalies, nil
}

// resolveDir walks from rootIno along the slash-separated path and returns the
// target directory inode, its canonical label (e.g. "/usr/bin"), and its path
// prefix ("" for root, "/usr/bin" otherwise). Symlinks are not followed.
func (v *Volume) resolveDir(rel string) (*inode, string, string, bool) {
	cur, err := v.readInode(rootIno)
	if err != nil || !cur.inUse() || !cur.isDir() {
		return nil, "", "", false
	}

	rawParts := strings.Split(strings.Trim(rel, "/"), "/")
	var parts []string
	for _, p := range rawParts {
		if p != "" && p != "." {
			parts = append(parts, p)
		}
	}
	if len(parts) == 0 {
		return cur, "/", "", true
	}

	for _, seg := range parts {
		entries, err := v.dirEntries(cur)
		if err != nil {
			return nil, "", "", false
		}
		var nextIno uint64
		for _, de := range entries {
			if de.name == seg {
				nextIno = de.ino
				break
			}
		}
		if nextIno == 0 {
			return nil, "", "", false
		}
		next, err := v.readInode(nextIno)
		if err != nil || !next.inUse() || !next.isDir() {
			return nil, "", "", false
		}
		cur = next
	}

	label := "/" + strings.Join(parts, "/")
	return cur, label, label, true
}

// percentileUint64 computes the p-th percentile (0 <= p <= 1) of a non-empty
// sorted slice using linear interpolation.
func percentileUint64(sorted []uint64, p float64) float64 {
	n := len(sorted)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return float64(sorted[0])
	}
	idx := p * float64(n-1)
	lo := int(math.Floor(idx))
	hi := int(math.Ceil(idx))
	if lo == hi {
		return float64(sorted[lo])
	}
	frac := idx - float64(lo)
	return float64(sorted[lo])*(1-frac) + float64(sorted[hi])*frac
}
