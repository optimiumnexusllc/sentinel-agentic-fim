// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build !windows

package agent

import (
	"os/exec"
	"strings"
)

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return &cmdErr{strings.TrimSpace(string(out))}
	}
	return nil
}

type cmdErr struct{ s string }

func (e *cmdErr) Error() string { return e.s }

func ServiceInstall(exe, config string) error {
	if err := systemctl("daemon-reload"); err != nil {
		return err
	}
	return systemctl("enable", "sentinel-fim-agent")
}
func ServiceStart() error { return systemctl("start", "sentinel-fim-agent") }
func ServiceStop() error  { return systemctl("stop", "sentinel-fim-agent") }
func ServiceUninstall() error {
	systemctl("stop", "sentinel-fim-agent")
	return systemctl("disable", "sentinel-fim-agent")
}
func ServiceState() string {
	out, _ := exec.Command("systemctl", "is-active", "sentinel-fim-agent").Output()
	return strings.TrimSpace(string(out))
}
