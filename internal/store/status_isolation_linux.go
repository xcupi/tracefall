//go:build linux

package store

import (
	"fmt"
	"syscall"
)

// Fail closed on unknown and network filesystems. WAL requires shared memory
// and locking semantics not provided by network filesystems.
func statusLocalFilesystem(path string) error {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return err
	}
	switch uint64(st.Type) {
	case 0xef53, 0x58465342, 0x9123683e:
		return nil
	} // ext*, XFS, Btrfs
	return fmt.Errorf("status isolation requires a supported local filesystem (ext/XFS/Btrfs); filesystem type %#x refused", st.Type)
}
