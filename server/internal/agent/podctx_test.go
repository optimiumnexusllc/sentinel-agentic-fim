package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPodContext(t *testing.T) {
	root := t.TempDir()
	podRoot = root
	defer func() { podRoot = "/" }()
	cd := strings.Repeat("a", 64)
	p := filepath.Join(root, "run/containerd/io.containerd.runtime.v2.task/k8s.io", cd)
	os.MkdirAll(p, 0o755)
	os.WriteFile(filepath.Join(p, "config.json"), []byte(`{"ociVersion":"1.0","annotations":{"io.kubernetes.cri.container-type":"container","io.kubernetes.cri.sandbox-name":"payments-api-7d9f","io.kubernetes.cri.sandbox-namespace":"banking","io.kubernetes.cri.container-name":"api","io.kubernetes.cri.image-name":"registry.bank/payments-api:2.4.1","io.kubernetes.cri.sandbox-uid":"u-1"}}`), 0o644)
	if pi := podOf(cd); pi == nil || pi.Pod != "payments-api-7d9f" || pi.Namespace != "banking" || pi.Container != "api" || pi.Image != "registry.bank/payments-api:2.4.1" || pi.Runtime != "containerd" {
		t.Fatalf("containerd : %+v", pi)
	}
	co := strings.Repeat("b", 64)
	q := filepath.Join(root, "run/containers/storage/overlay-containers", co, "userdata")
	os.MkdirAll(q, 0o755)
	os.WriteFile(filepath.Join(q, "config.json"), []byte(`{"annotations":{"io.kubernetes.pod.name":"etl-0","io.kubernetes.pod.namespace":"data","io.kubernetes.container.name":"worker","io.kubernetes.cri-o.ImageName":"quay.io/x/etl:1"}}`), 0o644)
	if pi := podOf(co); pi == nil || pi.Runtime != "cri-o" || pi.Pod != "etl-0" || pi.Namespace != "data" {
		t.Fatalf("CRI-O : %+v", pi)
	}
	dk := strings.Repeat("c", 64)
	r := filepath.Join(root, "var/lib/docker/containers", dk)
	os.MkdirAll(r, 0o755)
	os.WriteFile(filepath.Join(r, "config.v2.json"), []byte(`{"Name":"/nginx-front","Config":{"Image":"nginx:1.27","Labels":{}}}`), 0o644)
	if pi := podOf(dk); pi == nil || pi.Runtime != "docker" || pi.Container != "nginx-front" || pi.Image != "nginx:1.27" || pi.Pod != "" {
		t.Fatalf("Docker : %+v", pi)
	}
	if podOf(strings.Repeat("d", 64)) != nil || podOf("short") != nil {
		t.Fatal("conteneur inconnu")
	}
}
