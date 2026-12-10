// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build windows

package agent

import (
	"os"
	"syscall"
)

// Capability is a local acceptance check.
type Capability struct {
	OK            bool
	Label, Detail string
}

func Capabilities() []Capability {
	var out []Capability
	dir := os.Getenv("SystemRoot") + `\System32\drivers\etc`
	p, _ := syscall.UTF16PtrFromString(dir)
	h, err := syscall.CreateFile(p, fileListDirectory, syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE, nil, syscall.OPEN_EXISTING, syscall.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err == nil {
		syscall.CloseHandle(h)
	}
	out = append(out, Capability{err == nil, "Surveillance temps réel (NTFS)", errS(err, dir)})
	_, err = regOpen(`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`)
	out = append(out, Capability{err == nil, "Lecture du registre (Run)", errS(err, "accessible")})
	_, err = os.ReadFile(os.Getenv("SystemRoot") + `\System32\drivers\etc\hosts`)
	out = append(out, Capability{err == nil, "Lecture des fichiers système", errS(err, "hosts lisible")})
	return out
}

func errS(err error, ok string) string {
	if err != nil {
		return err.Error()
	}
	return ok
}
