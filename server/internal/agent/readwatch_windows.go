// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"log"
	"sync"
)

var readWarnOnce sync.Once

// platformReadWatch: ReadData audit entry on each file (events 4663).
func platformReadWatch(a *Agent, files []string) []string {
	ww, _ := a.watcher.(*winWatcher)
	if ww == nil || ww.audit == nil {
		if len(files) > 0 {
			readWarnOnce.Do(func() { log.Printf("surveillance des lectures : audit Windows inactif (politique windows_audit)") })
		}
		return nil
	}
	return ww.audit.applyReadFiles(files)
}
