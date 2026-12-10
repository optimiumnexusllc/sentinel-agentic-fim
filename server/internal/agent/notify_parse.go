// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"encoding/binary"
	"unicode/utf16"
)

// notifyRec is one FILE_NOTIFY_INFORMATION record (ReadDirectoryChangesW).
type notifyRec struct {
	Action uint32 // 1 added, 2 removed, 3 modified, 4 renamed (old), 5 renamed (new)
	Name   string // relative to the watched directory
}

// parseNotify decodes a ReadDirectoryChangesW buffer. Kept platform-neutral
// so that it is unit-tested on every build.
func parseNotify(buf []byte) []notifyRec {
	var out []notifyRec
	off := 0
	for off+12 <= len(buf) {
		next := binary.LittleEndian.Uint32(buf[off:])
		act := binary.LittleEndian.Uint32(buf[off+4:])
		nlen := int(binary.LittleEndian.Uint32(buf[off+8:]))
		if off+12+nlen > len(buf) || nlen%2 != 0 {
			break
		}
		u := make([]uint16, nlen/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(buf[off+12+2*i:])
		}
		out = append(out, notifyRec{Action: act, Name: string(utf16.Decode(u))})
		if next == 0 {
			break
		}
		off += int(next)
	}
	return out
}
