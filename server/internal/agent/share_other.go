// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build !linux && !windows

package agent

func onNetworkFS(p string) bool { return false }
