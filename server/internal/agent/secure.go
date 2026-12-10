// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — local protection of the agent's secrets and state.

package agent

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// writeSecret stores a secret value: DPAPI (machine scope) on Windows,
// 0600 root-only files elsewhere.
func (a *Agent) writeSecret(name string, data []byte) error {
	enc, err := protectData(data)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(a.cfg.DataDir, name), enc, 0o600)
}

func (a *Agent) readSecret(name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(a.cfg.DataDir, name))
	if err != nil {
		return nil, err
	}
	return unprotectData(b)
}

// stateKey seals the integrity state: an attacker who edits state.json to
// hide a change (or to make a file look known) is detected.
func (a *Agent) stateKey() []byte {
	m := hmac.New(sha256.New, []byte(a.nodeKey))
	m.Write([]byte("sentinel-state-v1|" + a.hostID))
	return m.Sum(nil)
}

type sealedState struct {
	MAC   string               `json:"mac"`
	Files map[string]FileState `json:"files"`
}

func sealState(key []byte, files map[string]FileState) ([]byte, error) {
	body, err := json.Marshal(files)
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key)
	m.Write(body)
	return json.Marshal(struct {
		MAC   string          `json:"mac"`
		Files json.RawMessage `json:"files"`
	}{hex.EncodeToString(m.Sum(nil)), body})
}

var errStateTampered = errors.New("état d'intégrité local altéré (scellement HMAC invalide)")

func openState(key, raw []byte) (map[string]FileState, error) {
	var s struct {
		MAC   string          `json:"mac"`
		Files json.RawMessage `json:"files"`
	}
	if json.Unmarshal(raw, &s) != nil || s.Files == nil {
		return nil, errStateTampered
	}
	m := hmac.New(sha256.New, key)
	m.Write(s.Files)
	want, _ := hex.DecodeString(s.MAC)
	if !hmac.Equal(want, m.Sum(nil)) {
		return nil, errStateTampered
	}
	var files map[string]FileState
	if err := json.Unmarshal(s.Files, &files); err != nil {
		return nil, errStateTampered
	}
	return files, nil
}

// CheckPermissions is exported for the command line.
func CheckPermissions(paths ...string) error { return checkPermissions(paths...) }
