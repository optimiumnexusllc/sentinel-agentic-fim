// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build !windows

package agent

// RestoreAudit: Windows only.
func RestoreAudit(string) error { return nil }
