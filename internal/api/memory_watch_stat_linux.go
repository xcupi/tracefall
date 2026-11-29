//go:build linux

package api

import (
	"fmt"
	"os"
	"syscall"
)

// statWatchFile observes the three facts the stability rule needs: logical
// size, mtime, and st_blocks (allocated 512-byte blocks). On a CIFS share the
// logical size of the target image is final from the moment it is created,
// while the allocated blocks keep growing; without st_blocks a watcher would
// treat a file that is 99% holes as finished.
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
	blocks := int64(0)
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		blocks = st.Blocks
	}
	return watchFileStamp{size: info.Size(), mtime: info.ModTime(), blocks: blocks}, nil
}
