//go:build !linux

package api

import (
	"fmt"
	"os"
)

// statWatchFile is the non-Linux implementation. st_blocks is a Unix/Linux
// concept; elsewhere the stability rule uses the two facts the platform does
// expose (size and mtime) plus the read-only-open check. The watch status
// still reports last_blocks as 0, and this file states the limitation rather
// than pretending the third fact was measured.
func statWatchFile(path string) (watchFileStamp, error) {
	info, err := os.Stat(path)
	if err != nil {
		return watchFileStamp{}, err
	}
	if info.IsDir() {
		return watchFileStamp{}, fmt.Errorf("%s is a directory, not a memory image", path)
	}
	if !info.Mode().IsRegular() {
		return watchFileStamp{}, fmt.Errorf("%s is not a regular file, so it cannot be a memory image", path)
	}
	return watchFileStamp{size: info.Size(), mtime: info.ModTime(), blocks: 0}, nil
}
