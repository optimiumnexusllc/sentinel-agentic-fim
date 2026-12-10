// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build !windows

package agent

import (
	"context"
	"errors"
)

// ErrNotService: on Unix the service manager (systemd) runs the agent in the
// foreground.
var ErrNotService = errors.New("pas de gestionnaire de services Windows")

func RunService(string, func(context.Context)) error { return ErrNotService }
