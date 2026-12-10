package agent

import (
	"os"
	"strconv"
	"testing"
)

func TestLinuxIdentitySelf(t *testing.T) {
	id := linuxIdentity(int64(os.Getpid()), strconv.Itoa(os.Getuid()))
	if id.Account == "" || id.Kind == "" || id.Kind == "unknown" {
		t.Fatalf("identité du processus courant : %+v", id)
	}
	if a := lookupAccount("4294967295"); a.name != "" {
		t.Fatal("uid non défini résolu")
	}
	if a := lookupAccount("987654"); a.kind != "unknown" || a.name != "uid 987654" {
		t.Fatalf("uid inconnu : %+v", a)
	}
}
