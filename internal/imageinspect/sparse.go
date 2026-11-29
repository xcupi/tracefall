package imageinspect

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"tracefall/internal/fsvol"
)

// CopySparse preserves logical offsets, reading only stored allocated ranges.
// The returned digest hashes concatenated extent bytes, NOT the logical stream.
// Range boundaries in the manifest are required to interpret this digest.
func CopySparse(dst *os.File, src fsvol.Reader, cap int64) (int64, string, error) {
	ranges := src.AllocatedRanges()
	var total, end int64
	if src.Size() < 0 || cap < 0 {
		return 0, "", fmt.Errorf("invalid size/cap")
	}
	for _, r := range ranges {
		if r[0] < end || r[1] <= r[0] || r[1] > src.Size() || r[1]-r[0] > cap-total {
			return 0, "", fmt.Errorf("invalid/over-cap allocated ranges")
		}
		total += r[1] - r[0]
		end = r[1]
	}
	if e := dst.Truncate(src.Size()); e != nil {
		return 0, "", e
	}
	h := sha256.New()
	buf := make([]byte, 128<<10)
	var done int64
	for _, r := range ranges {
		for off := r[0]; off < r[1]; {
			want := int64(len(buf))
			if r[1]-off < want {
				want = r[1] - off
			}
			n, e := src.ReadAt(buf[:want], off)
			if int64(n) != want {
				return done, "", fmt.Errorf("short extent read at %d: %d/%d: %v", off, n, want, e)
			}
			if e != nil && !(e == io.EOF && off+int64(n) == src.Size()) {
				return done, "", e
			}
			k, e := dst.WriteAt(buf[:n], off)
			if e != nil {
				return done, "", e
			}
			if k != n {
				return done, "", io.ErrShortWrite
			}
			h.Write(buf[:n])
			done += int64(n)
			off += int64(n)
		}
	}
	return done, hex.EncodeToString(h.Sum(nil)), nil
}
