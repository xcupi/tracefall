package imageinspect

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
)

// CopyStream reads exactly size bytes in fixed bounded chunks. A short read,
// even with nil error, is an error. Hashes are returned only on full success.
func CopyStream(dst io.Writer, src io.ReaderAt, size, cap int64) (int64, string, error) {
	if size < 0 || cap < 0 || size > cap {
		return 0, "", fmt.Errorf("stream size %d exceeds cap %d or is invalid", size, cap)
	}
	h := sha256.New()
	w := io.MultiWriter(dst, h)
	buf := make([]byte, 128<<10)
	var done int64
	for done < size {
		want := int64(len(buf))
		if size-done < want {
			want = size - done
		}
		n, e := src.ReadAt(buf[:want], done)
		if n < 0 || int64(n) > want {
			return done, "", fmt.Errorf("invalid read count %d", n)
		}
		if int64(n) != want {
			return done, "", fmt.Errorf("short read at %d: got %d want %d: %v", done, n, want, e)
		}
		if e != nil && !(e == io.EOF && done+int64(n) == size) {
			return done, "", e
		}
		k, e := w.Write(buf[:n])
		done += int64(k)
		if e != nil {
			return done, "", e
		}
		if k != n {
			return done, "", io.ErrShortWrite
		}
	}
	return done, hex.EncodeToString(h.Sum(nil)), nil
}
