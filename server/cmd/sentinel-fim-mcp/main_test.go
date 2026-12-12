// Copyright (c) Optimium Nexus LLC. All rights reserved.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBridge(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer saf_mcp_x_y" {
			w.WriteHeader(401)
			return
		}
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "notifications/") {
			w.WriteHeader(202)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte("{\n \"jsonrpc\": \"2.0\", \"id\": 1, \"result\": {}\n}"))
	}))
	defer srv.Close()
	ca := srv.Certificate()
	dir := t.TempDir()
	caf := filepath.Join(dir, "ca.pem")
	os.WriteFile(caf, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}), 0o600)
	h := sha256.Sum256(ca.Raw)
	for _, c := range []struct{ file, sha string }{{caf, ""}, {"", hex.EncodeToString(h[:])}} {
		client, err := httpClient(c.file, c.sha)
		if err != nil {
			t.Fatal(err)
		}
		in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
		var out bytes.Buffer
		if err := bridge(in, &out, client, srv.URL+"/mcp", "saf_mcp_x_y"); err != nil {
			t.Fatal(err)
		}
		if out.String() != "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n" {
			t.Fatalf("sortie : %q", out.String())
		}
	}
	// wrong pin: no answer from the server, an error to the client
	client, _ := httpClient("", strings.Repeat("0", 64))
	var out bytes.Buffer
	bridge(strings.NewReader(`{"jsonrpc":"2.0","id":7,"method":"ping"}`+"\n"), &out, client, srv.URL+"/mcp", "saf_mcp_x_y")
	if !strings.Contains(out.String(), `"id":7`) || !strings.Contains(out.String(), "injoignable") {
		t.Fatalf("épinglage : %s", out.String())
	}
	// refused token
	client, _ = httpClient(caf, "")
	out.Reset()
	bridge(strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"ping"}`+"\n"), &out, client, srv.URL+"/mcp", "saf_mcp_bad")
	if !strings.Contains(out.String(), "-32001") {
		t.Fatalf("jeton refusé : %s", out.String())
	}
}
