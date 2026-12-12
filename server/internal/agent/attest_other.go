// Copyright (c) Optimium Nexus LLC. All rights reserved.

//go:build !linux

package agent

import (
	"context"
	"errors"
)

func (a *Agent) attest(ctx context.Context, nonce string) (map[string]any, error) {
	return nil, errors.New("attestation TPM disponible sous Linux uniquement")
}
