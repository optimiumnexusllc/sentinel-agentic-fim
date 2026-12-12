// Copyright (c) Optimium Nexus LLC. All rights reserved.

package agent

import (
	"errors"
	"os/exec"
	"sync/atomic"
)

var dbRunning atomic.Bool

func asOSUser(cmd *exec.Cmd, name string) error {
	if name != "" {
		return errors.New("os_user : Linux uniquement")
	}
	return nil
}
