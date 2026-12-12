// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: monitored paths on network shares.
//
// A NAS (NetApp, Isilon, Synology…) takes no agent. Its shares are monitored
// from a server that mounts them: SMB/NFS mounts (Linux) do not notify the
// changes made by other clients, so the roots on a network filesystem get a
// dedicated, more frequent scan. On Windows, UNC paths are also watched in
// real time (SMB change notification); the writer of a remote change cannot
// be attributed from the client.

package agent

import "sync/atomic"

var shareRunning atomic.Bool

// networkRoots keeps the roots located on a network filesystem.
func networkRoots(roots []string) []string {
	var out []string
	for _, r := range roots {
		if onNetworkFS(r) {
			out = append(out, r)
		}
	}
	return out
}
