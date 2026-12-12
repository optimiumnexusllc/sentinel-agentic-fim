// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build !windows

package agent

import (
	"fmt"
	"os/exec"
	"os/user"
	"strconv"
	"sync/atomic"
	"syscall"
)

var dbRunning atomic.Bool

// asOSUser runs a database client as a local account (peer / socket
// authentication of PostgreSQL, MySQL and Oracle).
func asOSUser(cmd *exec.Cmd, name string) error {
	if name == "" {
		return nil
	}
	u, err := user.Lookup(name)
	if err != nil {
		return fmt.Errorf("compte %s : %v", name, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	cmd.Dir = "/"
	cmd.Env = append(cmd.Env, "HOME="+u.HomeDir, "USER="+name, "LOGNAME="+name)
	return nil
}
