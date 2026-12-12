// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: pieces shared by the Unix systems that
// are neither Linux nor Windows (macOS, AIX, Solaris, BSD): inventory through
// the system tools, no package or signature verification.

//go:build !linux && !windows

package agent

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"time"
)

type SigCheck struct {
	Status string `json:"status"`
	Signer string `json:"signer,omitempty"`
	Detail string `json:"detail,omitempty"`
}

type PkgCheck struct {
	Manager string `json:"manager"`
	Package string `json:"package,omitempty"`
	Status  string `json:"status"`
	Detail  string `json:"detail,omitempty"`
}

func verifySignatureSHA(string, string) *SigCheck { return nil }
func verifyPackage(string) *PkgCheck              { return nil }

func registryRows([]pathCond) ([]map[string]any, error) {
	return nil, errors.New("registre : Windows uniquement")
}

// run executes a system tool with a bounded duration.
func run(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

func processes() ([]map[string]any, error) {
	out, err := run("ps", "-axo", "pid=,ppid=,user=,comm=")
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		rows = append(rows, map[string]any{"pid": f[0], "parent": f[1], "username": f[2], "path": strings.Join(f[3:], " "), "name": f[len(f)-1]})
	}
	return rows, nil
}

func loggedInUsers() ([]map[string]any, error) {
	out, err := run("who")
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			rows = append(rows, map[string]any{"user": f[0], "tty": f[1], "time": strings.Join(f[2:], " ")})
		}
	}
	return rows, nil
}

func lastLogins() ([]map[string]any, error) {
	out, err := run("last", "-20")
	if err != nil {
		return nil, err
	}
	var rows []map[string]any
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] != "wtmp" {
			rows = append(rows, map[string]any{"username": f[0], "tty": f[1], "line": l})
		}
	}
	return rows, nil
}

type Capability struct {
	OK            bool
	Label, Detail string
}

func nzErrS(err error, ok string) string {
	if err != nil {
		return err.Error()
	}
	return ok
}
