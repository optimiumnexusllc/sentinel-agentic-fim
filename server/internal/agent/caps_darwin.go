// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"os"
	"syscall"
)

// Capabilities reports what the agent can use on this Mac.
func Capabilities() []Capability {
	var out []Capability
	kq, err := syscall.Kqueue()
	if err == nil {
		syscall.Close(kq)
	}
	out = append(out, Capability{err == nil, "Surveillance temps réel (kqueue)", nzErrS(err, "disponible")})
	out = append(out, Capability{false, "Attribution du programme", "non disponible sur macOS (Endpoint Security non utilisé) : l'analyse et kqueue détectent sans attribuer"})
	out = append(out, Capability{os.Geteuid() == 0, "Droits root", "lecture de tous les fichiers surveillés"})
	return out
}
