package saf

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestDeployKubernetesManifest(t *testing.T) {
	a := newTestApp(t)
	call := adminCaller(t, a)
	if w := call("GET", "/api/deploy/kubernetes?group=inconnu", nil); w.Code != 400 {
		t.Fatalf("groupe sans secret : %d", w.Code)
	}
	a.Store.mu.Lock()
	a.Store.Secrets["enr_k8s"] = &EnrollSecret{ID: "enr_k8s", Name: "K8s", Group: "kubernetes", Secret: "s3cr3t-k8s"}
	a.Store.mu.Unlock()
	if w := call("GET", "/api/deploy/kubernetes?image=evil%20%24(rm)", nil); w.Code != 400 {
		t.Fatalf("image invalide acceptée : %d", w.Code)
	}
	w := call("GET", "/api/deploy/kubernetes?image=registry.bank/sentinel-fim-agent:1.9.0&server=10.0.0.1:8443", nil)
	y := w.Body.String()
	if w.Code != 200 || !strings.Contains(y, "kind: DaemonSet") || !strings.Contains(y, "image: registry.bank/sentinel-fim-agent:1.9.0") ||
		!strings.Contains(y, "enroll_secret: "+base64.StdEncoding.EncodeToString([]byte("s3cr3t-k8s"))) ||
		!strings.Contains(y, "server: "+base64.StdEncoding.EncodeToString([]byte("10.0.0.1:8443"))) || strings.Contains(y, "{{") {
		t.Fatalf("manifeste : %d\n%s", w.Code, y)
	}
	if p := a.Store.Profiles["prf_kubernetes_node"]; p == nil || !contains(p.Groups, "kubernetes") {
		t.Fatal("profil des nœuds Kubernetes absent")
	}
	if a.Store.Rules["rul_k8s_static_pod"] == nil {
		t.Fatal("règle des pods statiques absente")
	}
}
