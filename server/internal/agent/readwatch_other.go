// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build !windows && !(linux && (amd64 || arm64))

package agent

func platformReadWatch(a *Agent, files []string) []string { return nil }
