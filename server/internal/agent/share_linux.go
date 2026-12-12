// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"os"
	"strings"
)

var netFSTypes = map[string]bool{"cifs": true, "smb3": true, "smbfs": true, "nfs": true, "nfs4": true, "fuse.sshfs": true, "glusterfs": true, "ceph": true, "fuse.glusterfs": true, "9p": true, "afs": true, "beegfs": true, "lustre": true, "gpfs": true}

// onNetworkFS: the filesystem type of the mount holding p (mountinfo).
func onNetworkFS(p string) bool {
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return false
	}
	best, typ := "", ""
	for _, l := range strings.Split(string(b), "\n") {
		left, right, ok := strings.Cut(l, " - ")
		if !ok {
			continue
		}
		f := strings.Fields(left)
		r := strings.Fields(right)
		if len(f) < 5 || len(r) < 1 {
			continue
		}
		m := strings.ReplaceAll(f[4], `\040`, " ")
		if (p == m || strings.HasPrefix(p, strings.TrimSuffix(m, "/")+"/") || m == "/") && len(m) >= len(best) {
			best, typ = m, r[0]
		}
	}
	return netFSTypes[typ]
}
