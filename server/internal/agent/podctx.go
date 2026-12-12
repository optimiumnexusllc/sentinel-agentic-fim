// Copyright (c) Optimium Nexus LLC. All rights reserved.
// SENTINEL-AGENTIC-FIM — native agent: container and Kubernetes context.
//
// When the writer of a file runs in a container, the agent reads the
// container's runtime metadata on the node — no API call: containerd and
// CRI-O bundles (OCI annotations of the CRI), Docker container
// configuration — to name the pod, its namespace, the container and its
// image. A pod that writes a static pod manifest or a kubelet certificate is
// then named in the alert.

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// PodInfo is the context of a container (Kubernetes or Docker).
type PodInfo struct {
	Runtime   string `json:"runtime"` // containerd | cri-o | docker
	Pod       string `json:"pod,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Container string `json:"container,omitempty"`
	Image     string `json:"image,omitempty"`
	UID       string `json:"uid,omitempty"`
}

var podCache sync.Map // full container id -> *PodInfo (nil when unknown)

// podRoot is "/" on a node; tests point it elsewhere.
var podRoot = "/"

func readAnnotations(p string) (map[string]string, bool) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, false
	}
	var spec struct {
		Annotations map[string]string `json:"annotations"`
	}
	if json.Unmarshal(b, &spec) != nil {
		return nil, false
	}
	return spec.Annotations, true
}

// podOf resolves the context of a full (64 hexadecimal) container id.
func podOf(id string) *PodInfo {
	if len(id) != 64 {
		return nil
	}
	if v, ok := podCache.Load(id); ok {
		pi, _ := v.(*PodInfo)
		return pi
	}
	pi := lookupPod(id)
	podCache.Store(id, pi)
	return pi
}

func lookupPod(id string) *PodInfo {
	// containerd (CRI plugin): OCI bundle of the task
	if m, _ := filepath.Glob(filepath.Join(podRoot, "run/containerd/io.containerd.runtime.v2.task/*", id, "config.json")); len(m) > 0 {
		if a, ok := readAnnotations(m[0]); ok {
			pi := &PodInfo{Runtime: "containerd", Pod: a["io.kubernetes.cri.sandbox-name"], Namespace: a["io.kubernetes.cri.sandbox-namespace"],
				Container: a["io.kubernetes.cri.container-name"], Image: a["io.kubernetes.cri.image-name"], UID: a["io.kubernetes.cri.sandbox-uid"]}
			if pi.Container == "" && a["io.kubernetes.cri.container-type"] == "sandbox" {
				pi.Container = "(sandbox)"
			}
			return pi
		}
	}
	// CRI-O
	if a, ok := readAnnotations(filepath.Join(podRoot, "run/containers/storage/overlay-containers", id, "userdata/config.json")); ok {
		return &PodInfo{Runtime: "cri-o", Pod: a["io.kubernetes.pod.name"], Namespace: a["io.kubernetes.pod.namespace"],
			Container: a["io.kubernetes.container.name"], Image: a["io.kubernetes.cri-o.ImageName"], UID: a["io.kubernetes.pod.uid"]}
	}
	// Docker (Kubernetes labels when present)
	if b, err := os.ReadFile(filepath.Join(podRoot, "var/lib/docker/containers", id, "config.v2.json")); err == nil {
		var c struct {
			Name   string `json:"Name"`
			Config struct {
				Image  string            `json:"Image"`
				Labels map[string]string `json:"Labels"`
			} `json:"Config"`
		}
		if json.Unmarshal(b, &c) == nil {
			l := c.Config.Labels
			return &PodInfo{Runtime: "docker", Pod: l["io.kubernetes.pod.name"], Namespace: l["io.kubernetes.pod.namespace"],
				Container: nzStr(l["io.kubernetes.container.name"], strings.TrimPrefix(c.Name, "/")), Image: c.Config.Image, UID: l["io.kubernetes.pod.uid"]}
		}
	}
	return nil
}
