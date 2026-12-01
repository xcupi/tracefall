package ext4

import (
	"fmt"
	"sort"
	"strings"
)

const (
	// XattrMagic is the on-disk ext4 extended attribute header magic (EXT4_XATTR_MAGIC).
	XattrMagic = 0xEA020000

	// Linux kernel ext4_xattr_handler_map name index constants.
	XattrIndexUser            = 1
	XattrIndexPosixACLAccess  = 2
	XattrIndexPosixACLDefault = 3
	XattrIndexTrusted         = 4
	XattrIndexSecurity        = 6
	XattrIndexSystem          = 7
	XattrIndexRichACL         = 8

	xattrMaxEntries     = 256
	defaultMaxScanFiles = 50_000

	vfsCapRevisionMask   = 0xFF000000
	vfsCapRevision1      = 0x01000000
	vfsCapRevision2      = 0x02000000
	vfsCapRevision3      = 0x03000000
	vfsCapFlagsEffective = 0x00000001
)

var xattrPrefixes = map[uint8]string{
	XattrIndexUser:            "user.",
	XattrIndexPosixACLAccess:  "system.posix_acl_access",
	XattrIndexPosixACLDefault: "system.posix_acl_default",
	XattrIndexTrusted:         "trusted.",
	XattrIndexSecurity:        "security.",
	XattrIndexSystem:          "system.",
	XattrIndexRichACL:         "system.richacl",
}

// linuxCapNames maps Linux capability bit positions 0..40 (uapi/linux/capability.h).
var linuxCapNames = []string{
	"cap_chown",              // 0
	"cap_dac_override",       // 1
	"cap_dac_read_search",    // 2
	"cap_fowner",             // 3
	"cap_fsetid",             // 4
	"cap_kill",               // 5
	"cap_setgid",             // 6
	"cap_setuid",             // 7
	"cap_setpcap",            // 8
	"cap_linux_immutable",    // 9
	"cap_net_bind_service",   // 10
	"cap_net_broadcast",      // 11
	"cap_net_admin",          // 12
	"cap_net_raw",            // 13
	"cap_ipc_lock",           // 14
	"cap_ipc_owner",          // 15
	"cap_sys_module",         // 16
	"cap_sys_rawio",          // 17
	"cap_sys_chroot",         // 18
	"cap_sys_ptrace",         // 19
	"cap_sys_pacct",          // 20
	"cap_sys_admin",          // 21
	"cap_sys_boot",           // 22
	"cap_sys_nice",           // 23
	"cap_sys_resource",       // 24
	"cap_sys_time",           // 25
	"cap_sys_tty_config",     // 26
	"cap_mknod",              // 27
	"cap_lease",              // 28
	"cap_audit_write",        // 29
	"cap_audit_control",      // 30
	"cap_setfcap",            // 31
	"cap_mac_override",       // 32
	"cap_mac_admin",          // 33
	"cap_syslog",             // 34
	"cap_wake_alarm",         // 35
	"cap_block_suspend",      // 36
	"cap_audit_read",         // 37
	"cap_perfmon",            // 38
	"cap_bpf",                // 39
	"cap_checkpoint_restore", // 40
}

// Xattr represents a single ext4 extended attribute name/value pair.
type Xattr struct {
	Name  string
	Value []byte
}

// FileCapabilities represents a decoded Linux security.capability xattr (vfs_cap_data).
type FileCapabilities struct {
	Version     int
	Effective   bool
	Permitted   []string
	Inheritable []string
	RootID      uint32
	HasRootID   bool
}

// CapabilityHit describes a regular file carrying a security.capability xattr.
type CapabilityHit struct {
	Inode          uint64
	Path           string
	Capabilities   FileCapabilities
	SELinuxContext string
	RawCapability  []byte
}

// ReadXattrs reads both inline (ibody) and external-block extended attributes
// for inode ino, returning them deduplicated and sorted by Name.
func (v *Volume) ReadXattrs(ino uint64) ([]Xattr, error) {
	in, raw, err := v.readInodeRaw(ino)
	if err != nil {
		return nil, err
	}
	return v.readXattrsFromRaw(in, raw), nil
}

func (v *Volume) readXattrsFromRaw(in *inode, raw []byte) []Xattr {
	seen := make(map[string][]byte)

	// Inline (ibody) xattrs stored in the inode tail beyond 128 + i_extra_isize.
	if v.isize > 128 && len(raw) >= 130 {
		extraIsize := int(u16(raw, 128))
		base := 128 + extraIsize
		if base >= 128 && base+4 <= len(raw) && u32(raw, base) == XattrMagic {
			parseXattrEntries(raw, base+4, base+4, seen)
		}
	}

	// External xattr block referenced by i_file_acl_lo / l_i_file_acl_high.
	if in.fileACL > 0 && in.fileACL < v.blocks {
		off := int64(in.fileACL) * v.bs
		if off >= 0 && off+v.bs <= v.size {
			blk := make([]byte, v.bs)
			if n, _ := v.r.ReadAt(blk, off); n == len(blk) {
				if len(blk) >= 32 && u32(blk, 0) == XattrMagic {
					parseXattrEntries(blk, 32, 0, seen)
				}
			}
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]Xattr, 0, len(seen))
	for name, val := range seen {
		out = append(out, Xattr{Name: name, Value: val})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// parseXattrEntries parses a sequence of ext4_xattr_entry structs starting at
// entriesStart within buf, resolving e_value_offs relative to valBase.
// Malformed or out-of-bounds entries are safely ignored without panicking.
func parseXattrEntries(buf []byte, entriesStart, valBase int, seen map[string][]byte) {
	if entriesStart < 0 || entriesStart >= len(buf) || valBase < 0 || valBase > len(buf) {
		return
	}
	pos := entriesStart
	for count := 0; count < xattrMaxEntries && pos+4 <= len(buf); count++ {
		// Linux IS_LAST_ENTRY checks whether the first 4 bytes are zero
		// (e_name_len == 0 && e_name_index == 0 && e_value_offs == 0).
		if u32(buf, pos) == 0 {
			break
		}
		if pos+16 > len(buf) {
			break
		}
		nameLen := int(buf[pos])
		nameIdx := buf[pos+1]
		valOffs := int(u16(buf, pos+2))
		valInum := u32(buf, pos+4)
		valSize := uint64(u32(buf, pos+8))
		if nameLen == 0 && nameIdx == 0 && valOffs == 0 && valInum == 0 {
			break
		}
		entryLen := (16 + nameLen + 3) &^ 3
		if entryLen < 16 || pos+entryLen > len(buf) {
			break
		}
		nameBytes := buf[pos+16 : pos+16+nameLen]
		pos += entryLen

		// Skip external-inode xattr values (e_value_inum != 0).
		if valInum != 0 {
			continue
		}
		prefix, ok := xattrPrefixes[nameIdx]
		if !ok {
			continue
		}
		valStart := valBase + valOffs
		if valStart < valBase || valStart > len(buf) || valSize > uint64(len(buf)-valStart) {
			continue
		}
		val := make([]byte, int(valSize))
		copy(val, buf[valStart:valStart+int(valSize)])
		fullName := prefix + string(nameBytes)
		if _, exists := seen[fullName]; !exists {
			seen[fullName] = val
		}
	}
}

// DecodeFileCapabilities parses a raw Linux security.capability xattr value
// (vfs_cap_data / vfs_ns_cap_data v1, v2, or v3).
func DecodeFileCapabilities(raw []byte) (FileCapabilities, error) {
	if len(raw) < 4 {
		return FileCapabilities{}, fmt.Errorf("security.capability xattr too short: %d bytes", len(raw))
	}
	magicEtc := u32(raw, 0)
	rev := magicEtc & vfsCapRevisionMask
	caps := FileCapabilities{
		Effective: (magicEtc & vfsCapFlagsEffective) != 0,
	}

	var perm, inh uint64
	switch rev {
	case vfsCapRevision1:
		if len(raw) < 12 {
			return FileCapabilities{}, fmt.Errorf("security.capability v1 too short: %d bytes", len(raw))
		}
		caps.Version = 1
		perm = uint64(u32(raw, 4))
		inh = uint64(u32(raw, 8))
	case vfsCapRevision2:
		if len(raw) < 20 {
			return FileCapabilities{}, fmt.Errorf("security.capability v2 too short: %d bytes", len(raw))
		}
		caps.Version = 2
		perm = uint64(u32(raw, 4)) | uint64(u32(raw, 12))<<32
		inh = uint64(u32(raw, 8)) | uint64(u32(raw, 16))<<32
	case vfsCapRevision3:
		if len(raw) < 24 {
			return FileCapabilities{}, fmt.Errorf("security.capability v3 too short: %d bytes", len(raw))
		}
		caps.Version = 3
		perm = uint64(u32(raw, 4)) | uint64(u32(raw, 12))<<32
		inh = uint64(u32(raw, 8)) | uint64(u32(raw, 16))<<32
		caps.RootID = u32(raw, 20)
		caps.HasRootID = true
	default:
		return FileCapabilities{}, fmt.Errorf("unsupported security.capability revision 0x%08x", rev)
	}

	caps.Permitted = decodeCapMask(perm)
	caps.Inheritable = decodeCapMask(inh)
	return caps, nil
}

func decodeCapMask(mask uint64) []string {
	var out []string
	for bit := 0; bit < 64; bit++ {
		if mask&(1<<uint(bit)) == 0 {
			continue
		}
		if bit < len(linuxCapNames) {
			out = append(out, linuxCapNames[bit])
		} else {
			out = append(out, fmt.Sprintf("cap_%d", bit))
		}
	}
	return out
}

// ScanCapabilities walks regular files in the volume (bounded by maxFiles,
// defaulting to 50,000 when <= 0), reads their xattrs, and returns every file
// carrying a security.capability attribute along with any security.selinux
// context.
func (v *Volume) ScanCapabilities(maxFiles int) ([]CapabilityHit, error) {
	if maxFiles <= 0 {
		maxFiles = defaultMaxScanFiles
	}
	type dirJob struct {
		ino  uint64
		path string
	}
	seenDir := map[uint64]bool{rootIno: true}
	stack := []dirJob{{ino: rootIno, path: ""}}
	scanned := 0
	var hits []CapabilityHit

	for len(stack) > 0 && scanned < maxFiles {
		job := stack[len(stack)-1]
		stack = stack[:len(stack)-1]

		dir, err := v.readInode(job.ino)
		if err != nil || !dir.isDir() {
			continue
		}
		entries, err := v.dirEntries(dir)
		if err != nil {
			continue
		}
		for _, de := range entries {
			if scanned >= maxFiles {
				break
			}
			child, raw, err := v.readInodeRaw(de.ino)
			if err != nil || !child.inUse() {
				continue
			}
			path := job.path + "/" + de.name
			if child.isDir() {
				if !seenDir[child.num] {
					seenDir[child.num] = true
					stack = append(stack, dirJob{ino: child.num, path: path})
				}
				continue
			}
			if !child.isReg() {
				continue
			}
			scanned++
			xattrs := v.readXattrsFromRaw(child, raw)
			if len(xattrs) == 0 {
				continue
			}
			var capRaw []byte
			var selinux string
			for _, xa := range xattrs {
				switch xa.Name {
				case "security.capability":
					capRaw = xa.Value
				case "security.selinux":
					selinux = strings.TrimRight(string(xa.Value), "\x00")
				}
			}
			if capRaw == nil {
				continue
			}
			caps, err := DecodeFileCapabilities(capRaw)
			if err != nil {
				continue
			}
			rawCopy := make([]byte, len(capRaw))
			copy(rawCopy, capRaw)
			hits = append(hits, CapabilityHit{
				Inode:          child.num,
				Path:           path,
				Capabilities:   caps,
				SELinuxContext: selinux,
				RawCapability:  rawCopy,
			})
		}
	}

	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Path != hits[j].Path {
			return hits[i].Path < hits[j].Path
		}
		return hits[i].Inode < hits[j].Inode
	})
	return hits, nil
}
