// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strings"
	"syscall"
	"unsafe"
)

const (
	fsIocGetflags = 0x80086601 // _IOR('f', 1, long)
	fsIocSetflags = 0x40086602 // _IOW('f', 2, long)
	fsImmutableFl = 0x10
	fsAppendFl    = 0x20
)

// advancedState reads links, change time, inode flags, extended attributes,
// SELinux label, POSIX ACL and file capabilities.
func advancedState(p string, fs *FileState, fi os.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		fs.Nlink = uint32(st.Nlink)
		fs.CtimeNs = st.Ctim.Sec*1e9 + st.Ctim.Nsec
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		fs.Link, _ = os.Readlink(p)
		return
	}
	fs.Flags = inodeFlags(p)
	readXattrs(p, fs)
}

func inodeFlags(p string) string {
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NOATIME, 0)
	if err != nil {
		if fd, err = syscall.Open(p, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0); err != nil {
			return ""
		}
	}
	defer syscall.Close(fd)
	var flags int64
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), fsIocGetflags, uintptr(unsafe.Pointer(&flags))); e != 0 {
		return ""
	}
	s := ""
	if flags&fsImmutableFl != 0 {
		s += "i"
	}
	if flags&fsAppendFl != 0 {
		s += "a"
	}
	return s
}

// setImmutable sets or clears the immutable flag (chattr ±i).
func setImmutable(p string, on bool) error {
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var flags int64
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), fsIocGetflags, uintptr(unsafe.Pointer(&flags))); e != 0 {
		return e
	}
	if on {
		flags |= fsImmutableFl
	} else {
		flags &^= fsImmutableFl
	}
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), fsIocSetflags, uintptr(unsafe.Pointer(&flags))); e != 0 {
		return e
	}
	return nil
}

func readXattrs(p string, fs *FileState) {
	buf := make([]byte, 4096)
	n, err := syscall.Listxattr(p, buf)
	if err == syscall.ERANGE {
		if sz, err2 := syscall.Listxattr(p, nil); err2 == nil && sz < 1<<20 {
			buf = make([]byte, sz)
			n, err = syscall.Listxattr(p, buf)
		}
	}
	if err != nil || n <= 0 {
		return
	}
	var other []string
	for _, name := range strings.Split(strings.TrimRight(string(buf[:n]), "\x00"), "\x00") {
		if name == "" {
			continue
		}
		v := getXattr(p, name)
		switch name {
		case "security.selinux", "security.SMACK64":
			fs.Label = strings.TrimRight(string(v), "\x00")
		case "security.capability":
			fs.Caps = decodeCaps(v)
		case "system.posix_acl_access":
			fs.ACL = decodePosixACL(v)
		case "system.posix_acl_default":
			if d := decodePosixACL(v); d != "" {
				fs.ACL = strings.TrimPrefix(fs.ACL+" default:"+d, " ")
			}
		default:
			h := sha256.Sum256(v)
			other = append(other, name+"="+hex.EncodeToString(h[:6]))
		}
	}
	sort.Strings(other)
	fs.Xattrs = strings.Join(other, ";")
}

func getXattr(p, name string) []byte {
	buf := make([]byte, 1024)
	n, err := syscall.Getxattr(p, name, buf)
	if err == syscall.ERANGE {
		if sz, err2 := syscall.Getxattr(p, name, nil); err2 == nil && sz < 1<<20 {
			buf = make([]byte, sz)
			n, err = syscall.Getxattr(p, name, buf)
		}
	}
	if err != nil || n < 0 {
		return nil
	}
	return buf[:n]
}

var capNames = []string{"chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
	"linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner", "sys_module",
	"sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time",
	"sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap", "mac_override", "mac_admin", "syslog",
	"wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore"}

// decodeCaps turns a vfs_cap_data value into "cap_a,cap_b=eip" (getcap form).
func decodeCaps(v []byte) string {
	if len(v) < 12 {
		return ""
	}
	magic := binary.LittleEndian.Uint32(v[0:])
	perm := uint64(binary.LittleEndian.Uint32(v[4:]))
	inh := uint64(binary.LittleEndian.Uint32(v[8:]))
	if len(v) >= 20 {
		perm |= uint64(binary.LittleEndian.Uint32(v[12:])) << 32
		inh |= uint64(binary.LittleEndian.Uint32(v[16:])) << 32
	}
	var names []string
	for i := 0; i < 64; i++ {
		if (perm|inh)&(1<<i) != 0 {
			if i < len(capNames) {
				names = append(names, "cap_"+capNames[i])
			} else {
				names = append(names, fmt.Sprintf("cap_%d", i))
			}
		}
	}
	flags := ""
	if magic&1 != 0 {
		flags += "e"
	}
	if inh != 0 {
		flags += "i"
	}
	if perm != 0 {
		flags += "p"
	}
	s := strings.Join(names, ",") + "=" + flags
	if len(v) >= 24 && magic>>24 == 3 {
		if root := binary.LittleEndian.Uint32(v[20:]); root != 0 {
			s += fmt.Sprintf(" [rootid=%d]", root)
		}
	}
	return s
}

// decodePosixACL renders a system.posix_acl_* value in getfacl short form.
func decodePosixACL(v []byte) string {
	if len(v) < 4 {
		return ""
	}
	var out []string
	for i := 4; i+8 <= len(v); i += 8 {
		tag := binary.LittleEndian.Uint16(v[i:])
		perm := binary.LittleEndian.Uint16(v[i+2:])
		id := binary.LittleEndian.Uint32(v[i+4:])
		rwx := []byte("---")
		if perm&4 != 0 {
			rwx[0] = 'r'
		}
		if perm&2 != 0 {
			rwx[1] = 'w'
		}
		if perm&1 != 0 {
			rwx[2] = 'x'
		}
		switch tag {
		case 0x01:
			out = append(out, "u::"+string(rwx))
		case 0x02:
			out = append(out, fmt.Sprintf("u:%d:%s", id, rwx))
		case 0x04:
			out = append(out, "g::"+string(rwx))
		case 0x08:
			out = append(out, fmt.Sprintf("g:%d:%s", id, rwx))
		case 0x10:
			out = append(out, "m::"+string(rwx))
		case 0x20:
			out = append(out, "o::"+string(rwx))
		}
	}
	// a minimal ACL (owner/group/other only) is just the mode: not reported
	if len(out) <= 3 {
		return ""
	}
	return strings.Join(out, ",")
}
